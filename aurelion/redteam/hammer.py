import hashlib
import hmac
import os
import re
import struct
import tempfile
from pathlib import Path

import cbor2
import numpy as np

from aurelion import AAD, KeyPair, Recipient, SignKeyPair, decrypt, encrypt, format as fmt, keys
from aurelion import core
from aurelion.ml.guard import Guard
from aurelion.xwing import XWingPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WHITELIST = (
    fmt.FormatError,
    fmt.AuthenticationError,
    fmt.NoRecipientError,
    fmt.SignatureError,
    ValueError,
)


def encode_stanza(stanza):
    parts = [
        struct.pack(">H", stanza.kind),
        struct.pack(">I", len(stanza.key_id)),
        stanza.key_id,
    ]
    if stanza.kind == fmt.STANZA_XWING:
        parts.append(struct.pack(">I", len(stanza.kem_ct)))
        parts.append(stanza.kem_ct)
    elif stanza.kind == fmt.STANZA_PASSPHRASE:
        parts.append(
            struct.pack(
                ">III16s",
                stanza.memory_cost,
                stanza.time_cost,
                stanza.parallelism,
                stanza.salt,
            )
        )
    parts.append(stanza.wrap_nonce)
    parts.append(struct.pack(">H", len(stanza.wrapped_dek)))
    parts.append(stanza.wrapped_dek)
    return b"".join(parts)


def craft(message_id, commitment, flags, aad_bytes, stanzas, chunk_size, payload_len, mac, payload=b"", trailer=b""):
    parts = [
        struct.pack(">8sHHH", fmt.MAGIC, fmt.VERSION, flags, fmt.SUITE_XWING_AES256GCM),
        message_id,
        commitment,
        struct.pack(">I", len(aad_bytes)),
        aad_bytes,
        struct.pack(">H", len(stanzas)),
    ]
    for stanza in stanzas:
        parts.append(encode_stanza(stanza))
    parts.append(struct.pack(">I", 0))
    parts.append(struct.pack(">IQ", chunk_size, payload_len))
    prefix = b"".join(parts)
    return prefix + mac + payload + trailer


class Campaign:
    def __init__(self, seed=0):
        self.seed = seed
        self.temporary = tempfile.TemporaryDirectory(prefix="aurelion-redteam-")
        self.root = Path(self.temporary.name)
        derive = lambda tag: hashlib.sha256(f"aurelion-{seed}-{tag}".encode()).digest()
        self.identities = [KeyPair.from_seed_bytes(derive(f"recipient-{i}")) for i in range(4)]
        self.alice, self.bob = self.identities[0], self.identities[1]
        self.signer = SignKeyPair.from_seed_bytes(derive("signer-good"))
        self.other_signer = SignKeyPair.from_seed_bytes(derive("signer-bad"))
        self.results = []
        self.counter = 0
        self.base = self.make_package("base", b"AURELION REDTEAM BASELINE" * 10)
        self.signed = self.make_package(
            "signed", b"SIGNED PAYLOAD" * 10, signer=self.signer
        )
        self.multi = self.make_package(
            "multi", os.urandom(20000), recipients=[self.alice, self.bob], chunk_size=4096
        )
        self.passphrase_package = self.make_passphrase_package()
        self.empty = self.make_package("empty", b"", chunk_size=4096)

    def make_package(self, name, payload, signer=None, recipients=None, chunk_size=4096):
        source = self.root / (name + ".src")
        source.write_bytes(payload)
        target = self.root / (name + ".aurelion")
        encrypt(
            source,
            target,
            [Recipient.from_public_bytes((recipients or [self.alice])[0].public_bytes())]
            + [
                Recipient.from_public_bytes(identity.public_bytes())
                for identity in (recipients or [self.alice])[1:]
            ],
            signer=signer,
            chunk_size=chunk_size,
        )
        return target

    def make_passphrase_package(self):
        source = self.root / "passphrase.src"
        source.write_bytes(b"passphrase payload")
        target = self.root / "passphrase.aurelion"
        encrypt(source, target, [Recipient.from_passphrase("hunter2")])
        return target

    def record(self, name, passed, detail=""):
        self.results.append({"name": name, "passed": bool(passed), "detail": detail})

    def safe_error(self, text):
        if "seed" in text.lower():
            return False
        if re.search(r"[0-9a-fA-F]{40,}", text):
            return False
        return True

    def attempt(self, name, data, identity=None, passphrase=None, verifier=None, expected=WHITELIST):
        self.counter += 1
        path = self.root / f"attack-{self.counter}.aurelion"
        path.write_bytes(data)
        output = self.root / f"attack-{self.counter}.out"
        try:
            decrypt(
                path,
                output,
                identity=identity,
                passphrase=passphrase,
                verify_public_key=verifier,
            )
        except expected as error:
            message = str(error)
            passed = not output.exists() and self.safe_error(message)
            detail = "" if passed else f"leaked or output created: {message!r}"
        except Exception as error:
            passed = False
            detail = f"unexpected {type(error).__name__}: {error}"
        else:
            passed = False
            detail = "attack unexpectedly succeeded"
        if output.exists():
            output.unlink()
        leftovers = list(self.root.glob(".aurelion-*"))
        if leftovers:
            passed = False
            detail += "; leftover temp files"
        self.record(name, passed, detail)
        return passed

    def expect_success(self, name, data, identity=None, passphrase=None, verifier=None, expected_plain=None):
        self.counter += 1
        path = self.root / f"success-{self.counter}.aurelion"
        path.write_bytes(data)
        output = self.root / f"success-{self.counter}.out"
        try:
            decrypt(path, output, identity=identity, passphrase=passphrase, verify_public_key=verifier)
        except Exception as error:
            self.record(name, False, f"unexpected {type(error).__name__}: {error}")
            return False
        passed = output.exists() and (
            expected_plain is None or output.read_bytes() == expected_plain
        )
        self.record(name, passed, "" if passed else "plaintext mismatch")
        return passed

    def data(self, path):
        return Path(path).read_bytes()

    def header_fields(self, path):
        with open(path, "rb") as handle:
            header = fmt.parse_header(handle)
        data = self.data(path)
        return header, data

    def format_attacks(self):
        original = self.data(self.base)
        for index in range(0, len(original), max(1, len(original) // 120)):
            self.attempt(f"truncate@{index}", original[:index], identity=self.alice)
        for suffix in [b"X", bytes(64), bytes(1024 * 1024)]:
            self.attempt(f"append-{len(suffix)}", original + suffix, identity=self.alice)
        self.attempt("empty-file", b"", identity=self.alice)
        self.attempt("magic-only", fmt.MAGIC, identity=self.alice)

        message_id = os.urandom(32)
        commitment = bytes(32)
        stanza = fmt.Stanza(
            kind=fmt.STANZA_XWING,
            key_id=os.urandom(16),
            kem_ct=bytes(1120),
            wrap_nonce=bytes(12),
            wrapped_dek=bytes(48),
        )
        aad_bytes = cbor2.dumps({"name": "attack"}, canonical=True)
        base_args = (message_id, commitment, 0, aad_bytes, [stanza])

        craft_cases = {
            "aad-len-max": original[:78] + b"\xff\xff\xff\xff" + original[82:],
            "stanza-count-zero": craft(*base_args[:4], [], 4096, 0, bytes(32)),
            "stanza-count-overflow": craft(*base_args[:4], [stanza] * 65, 4096, 0, bytes(32)),
            "duplicate-key-id": craft(*base_args[:4], [stanza, stanza], 4096, 0, bytes(32)),
            "kem-ct-len-zero": craft(
                *base_args[:4],
                [fmt.Stanza(kind=1, key_id=stanza.key_id, kem_ct=b"", wrap_nonce=bytes(12), wrapped_dek=bytes(48))],
                4096,
                0,
                bytes(32),
            ),
            "wrapped-len-wrong": craft(
                *base_args[:4],
                [fmt.Stanza(kind=1, key_id=stanza.key_id, kem_ct=bytes(1120), wrap_nonce=bytes(12), wrapped_dek=bytes(47))],
                4096,
                0,
                bytes(32),
            ),
            "unknown-stanza-kind": craft(
                *base_args[:4],
                [fmt.Stanza(kind=99, key_id=stanza.key_id, wrap_nonce=bytes(12), wrapped_dek=bytes(48))],
                4096,
                0,
                bytes(32),
            ),
            "argon2-memory-low": craft(
                *base_args[:4],
                [fmt.Stanza(kind=2, key_id=stanza.key_id, wrap_nonce=bytes(12), wrapped_dek=bytes(48), salt=bytes(16), memory_cost=8, time_cost=1, parallelism=1)],
                4096,
                0,
                bytes(32),
            ),
            "argon2-work-budget": craft(
                *base_args[:4],
                [fmt.Stanza(kind=2, key_id=stanza.key_id, wrap_nonce=bytes(12), wrapped_dek=bytes(48), salt=bytes(16), memory_cost=262144, time_cost=10, parallelism=4)],
                4096,
                0,
                bytes(32),
            ),
            "chunk-size-zero": craft(*base_args, 0, 0, bytes(32)),
            "chunk-size-one": craft(*base_args, 1, 0, bytes(32)),
            "chunk-size-overflow": craft(*base_args, 1 << 24, 0, bytes(32)),
            "payload-len-max": craft(*base_args, 4096, (1 << 64) - 1, bytes(32)),
            "aad-noncanonical": craft(*base_args[:3], cbor2.dumps({"b": "2", "a": "1"}, canonical=False), [stanza], 4096, 0, bytes(32)),
            "aad-array": craft(*base_args[:3], cbor2.dumps([1, 2, 3]), [stanza], 4096, 0, bytes(32)),
            "aad-malformed": craft(*base_args[:3], b"\x9f\xff", [stanza], 4096, 0, bytes(32)),
            "aad-deep": craft(*base_args[:3], cbor2.dumps({"x": [[[[[[[[[[1]]]]]]]]]]}), [stanza], 4096, 0, bytes(32)),
            "aad-duplicate-keys": craft(*base_args[:3], b"\xa2\x61a\x61x\x61a\x61y", [stanza], 4096, 0, bytes(32)),
        }
        for name, payload in craft_cases.items():
            self.attempt(name, payload, identity=self.alice)

        mutated = {}
        mutated["version-wrong"] = original[:8] + b"\xff\xff" + original[10:]
        mutated["flags-unknown"] = original[:10] + b"\x00\x02" + original[12:]
        mutated["suite-unknown"] = original[:12] + b"\x00\x02" + original[14:]
        mutated["ext-len-nonzero"] = original[:-48] + b"\x00\x00\x00\x01" + original[-44:]
        for name, payload in mutated.items():
            self.attempt(name, payload, identity=self.alice)

    def crypto_attacks(self):
        header, original = self.header_fields(self.base)
        start = header.header_end
        ciphertext_size = fmt.ciphertext_length(header.payload_len, header.chunk_size)
        kem_offset = original.find(header.stanzas[0].kem_ct)
        for label, offset in [
            ("ciphertext-first", start),
            ("ciphertext-middle", start + ciphertext_size // 2),
            ("ciphertext-last", start + ciphertext_size - 17),
            ("tag", start + ciphertext_size - 1),
            ("commitment", 46),
            ("header-mac", start - 1),
            ("wrapped-dek", start - 1 - 48),
            ("kem-ct", kem_offset),
        ]:
            data = bytearray(original)
            data[offset] ^= 1
            self.attempt(f"bitflip-{label}", bytes(data), identity=self.alice)

        header, multi = self.header_fields(self.multi)
        start = header.header_end
        chunk = header.chunk_size + 16
        data = bytearray(multi)
        data[start : start + chunk], data[start + chunk : start + 2 * chunk] = (
            data[start + chunk : start + 2 * chunk],
            data[start : start + chunk],
        )
        self.attempt("swap-chunks", bytes(data), identity=self.alice)

        data = bytearray(multi)
        data[start + chunk - 16 : start + chunk], data[start + 2 * chunk - 16 : start + 2 * chunk] = (
            data[start + 2 * chunk - 16 : start + 2 * chunk],
            data[start + chunk - 16 : start + chunk],
        )
        self.attempt("swap-tags", bytes(data), identity=self.alice)

        data = bytearray(multi)
        data[start + 4096 + 1088 : start + 4096 + 1120] = bytes(32)
        self.attempt("all-zero-x25519-share", bytes(data), identity=self.alice)

        data = bytearray(multi)
        data[start + 200 : start + 1288] = os.urandom(1088)
        self.attempt("random-mlkem-ct", bytes(data), identity=self.alice)

        signed_header, signed = self.header_fields(self.signed)
        suffix = signed[signed_header.header_end + fmt.ciphertext_length(signed_header.payload_len, signed_header.chunk_size) :]
        self.attempt("strip-signature-flags", signed[:10] + b"\x00\x00" + signed[12:], identity=self.alice, verifier=self.signer.public_key())
        self.attempt("strip-signature-and-trailer", signed[:10] + b"\x00\x00" + signed[12:-len(suffix)], identity=self.alice, verifier=self.signer.public_key())
        data = bytearray(signed)
        data[-1] ^= 1
        self.attempt("flip-signature-byte", bytes(data), identity=self.alice, verifier=self.signer.public_key())
        data = bytearray(signed)
        data[-3309 - 4 - 32] ^= 1
        self.attempt("flip-signer-id", bytes(data), identity=self.alice, verifier=self.signer.public_key())
        data = bytearray(signed)
        data[-3309 - 4 : -3309] = struct.pack(">I", 3308)
        self.attempt("signature-len-tamper", bytes(data), identity=self.alice, verifier=self.signer.public_key())
        self.attempt("signed-without-verifier", signed, identity=self.alice)
        self.attempt(
            "signed-wrong-verifier",
            signed,
            identity=self.alice,
            verifier=self.other_signer.public_key(),
        )
        self.expect_success(
            "signed-valid-control",
            signed,
            identity=self.alice,
            verifier=self.signer.public_key(),
        )
        self.attempt("wrong-passphrase", self.data(self.passphrase_package), passphrase="wrong")
        self.attempt("wrong-recipient", self.data(self.base), identity=self.bob)
        self.attempt("no-identity", self.data(self.base))
        self.attempt("identity-for-passphrase-package", self.data(self.passphrase_package), identity=self.alice)
        self.attempt("passphrase-for-xwing-package", self.data(self.base), passphrase="hunter2")

    def commitment_attack(self):
        plaintext = b"one plaintext for alice, a different key for bob"
        message_id = os.urandom(32)
        dek_alice = os.urandom(32)
        dek_bob = os.urandom(32)
        stanzas = []
        for identity, dek in [(self.alice, dek_alice), (self.bob, dek_bob)]:
            shared, kem_ct = identity.public_key().encapsulate()
            stanza = fmt.Stanza(
                kind=fmt.STANZA_XWING,
                key_id=keys.key_id(identity.public_bytes()),
                kem_ct=kem_ct,
                wrap_nonce=bytes(12),
            )
            wrap_key = core._hkdf(shared, message_id, core._wrap_info(stanza))
            stanza.wrapped_dek = AESGCM(wrap_key).encrypt(
                stanza.wrap_nonce, dek, stanza.key_id
            )
            stanzas.append(stanza)
        prefix = fmt.build_prefix(
            message_id,
            core._commit(dek_alice),
            0,
            AAD(),
            stanzas,
            4096,
            len(plaintext),
        )
        mac = hmac.new(
            core._hkdf(dek_alice, message_id, core.HEADER_INFO),
            prefix,
            hashlib.sha256,
        ).digest()
        payload_key = core._hkdf(dek_alice, message_id, core.PAYLOAD_INFO)
        ciphertext = AESGCM(payload_key).encrypt(
            core._chunk_nonce(0, True),
            plaintext,
            core._chunk_aad(hashlib.sha256(prefix).digest(), 0, len(plaintext), 4096),
        )
        package = fmt.finish_header(prefix, mac) + ciphertext
        self.expect_success("commitment-alice-control", package, identity=self.alice, expected_plain=plaintext)
        self.attempt("commitment-bob-dual-dek", package, identity=self.bob)

    def resource_attacks(self):
        message_id = os.urandom(32)
        stanza = fmt.Stanza(
            kind=fmt.STANZA_XWING,
            key_id=os.urandom(16),
            kem_ct=bytes(1120),
            wrap_nonce=bytes(12),
            wrapped_dek=bytes(48),
        )
        aad = cbor2.dumps({"name": "resource"}, canonical=True)
        args = (message_id, bytes(32), 0, aad, [stanza])
        cases = {
            "header-exhaustion": craft(*args[:4], [stanza] * 64, 4096, 0, bytes(32)),
            "aad-4mib": craft(*args[:3], bytes(4 * 1024 * 1024), [stanza], 4096, 0, bytes(32)),
            "payload-sparse-huge": craft(*args, 4096, 1 << 50, bytes(32)),
            "chunk-count-exhaustion": craft(*args, 4096, (1 << 20) * 4096, bytes(32)),
        }
        for name, payload in cases.items():
            self.attempt(name, payload, identity=self.alice)

    def behavioral_attacks(self):
        source = self.root / "self.src"
        source.write_bytes(b"same path")
        for name, action in [
            ("encrypt-same-path", lambda: encrypt(source, source, [Recipient.from_public_bytes(self.alice.public_bytes())])),
            ("decrypt-same-path", lambda: decrypt(self.base, self.base, identity=self.alice)),
        ]:
            try:
                action()
            except ValueError as error:
                self.record(name, self.safe_error(str(error)))
            except Exception as error:
                self.record(name, False, f"unexpected {type(error).__name__}")
            else:
                self.record(name, False, "same-path attack succeeded")

        sentinel = self.root / "sentinel.out"
        sentinel.write_bytes(b"DO NOT TOUCH")
        data = bytearray(self.data(self.base))
        data[-1] ^= 1
        attacked = self.root / "sentinel.aurelion"
        attacked.write_bytes(data)
        try:
            decrypt(attacked, sentinel, identity=self.alice)
        except fmt.AuthenticationError:
            self.record("preserve-existing-output", sentinel.read_bytes() == b"DO NOT TOUCH")
        except Exception as error:
            self.record("preserve-existing-output", False, f"unexpected {type(error).__name__}")
        else:
            self.record("preserve-existing-output", False, "attack succeeded")

    def adaptive_ml_fuzz(self, generations=3, population_size=36):
        guard = Guard()
        population = [bytearray(self.data(self.base))]
        for generation in range(generations):
            scored = []
            for individual in population:
                path = self.root / "fuzz-candidate.aurelion"
                path.write_bytes(individual)
                risk = guard.score(path)["risk"]
                try:
                    with open(path, "rb") as handle:
                        depth = fmt.parse_header(handle).header_end
                except Exception:
                    depth = 0
                scored.append((risk + depth / 100000.0, individual))
            scored.sort(key=lambda item: item[0], reverse=True)
            parents = [individual for _, individual in scored[:6]] or [bytearray(self.data(self.base))]
            rng = np.random.default_rng(self.seed * 10000 + 1000 + generation)
            next_population = []
            for parent in parents:
                for _ in range(population_size // len(parents)):
                    child = bytearray(parent)
                    for _ in range(int(rng.integers(1, 9))):
                        if child:
                            position = int(rng.integers(0, len(child)))
                            value = int(rng.integers(0, 256))
                            if value == child[position]:
                                value ^= 1
                            child[position] = value
                    next_population.append(child)
                    self.attempt(f"ml-adaptive-g{generation}-{len(next_population)}", bytes(child), identity=self.alice)
            population = next_population

    def random_fuzz(self, samples=150):
        rng = np.random.default_rng(7)
        for index in range(samples):
            size = int(rng.integers(0, 512))
            data = bytes(rng.integers(0, 256, size=size, dtype=np.uint8))
            self.attempt(f"random-noise-{index}", data, identity=self.alice)

    def deep_barrage(self, total=250):
        rng = np.random.default_rng(9000 + self.seed)
        sources = [
            self.data(self.base),
            self.data(self.signed),
            self.data(self.multi),
            self.data(self.empty),
            self.data(self.passphrase_package),
        ]
        for index in range(total):
            source = sources[index % len(sources)]
            data = bytearray(source)
            mode = index % 12
            if mode == 0 and data:
                data[int(rng.integers(0, len(data)))] ^= 1 << int(rng.integers(0, 8))
            elif mode == 1 and data:
                position = int(rng.integers(0, len(data)))
                value = int(rng.integers(0, 256))
                if value == data[position]:
                    value ^= 1
                data[position] = value
            elif mode == 2 and data:
                data = data[: int(rng.integers(0, len(data)))]
            elif mode == 3:
                data.extend(rng.integers(0, 256, size=int(rng.integers(1, 256)), dtype=np.uint8).tobytes())
            elif mode == 4 and len(data) > 64:
                left = int(rng.integers(0, len(data) - 32))
                right = int(rng.integers(0, len(data) - 32))
                data[left : left + 32], data[right : right + 32] = (
                    data[right : right + 32],
                    data[left : left + 32],
                )
            elif mode == 5 and len(data) > 80:
                start = int(rng.integers(0, len(data) - 80))
                data[start : start + 40] = data[start + 40 : start + 80]
            elif mode == 6 and len(data) > 64:
                start = int(rng.integers(0, len(data) - 64))
                data[start : start + 32] = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
            elif mode == 7 and len(data) > 92:
                data[78:82] = int(rng.integers(0, 1 << 32)).to_bytes(4, "big")
            elif mode == 8 and len(data) > 48:
                data[-48:-44] = int(rng.integers(0, 1 << 32)).to_bytes(4, "big")
            elif mode == 9 and len(data) > 32:
                data[-32:] = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
            elif mode == 10:
                other = bytearray(sources[int(rng.integers(0, len(sources)))][: len(data)])
                if other:
                    other[int(rng.integers(0, len(other)))] ^= 1
                data = other
            else:
                data = bytearray(rng.integers(0, 256, size=int(rng.integers(0, 512)), dtype=np.uint8).tobytes())
            identity = self.alice if index % 5 else self.bob
            self.attempt(
                f"barrage-s{self.seed}-{index}",
                bytes(data),
                identity=identity,
                verifier=self.signer.public_key(),
            )

    def run(self):
        self.format_attacks()
        self.crypto_attacks()
        self.commitment_attack()
        self.resource_attacks()
        self.behavioral_attacks()
        self.adaptive_ml_fuzz()
        self.random_fuzz()
        failed = [item for item in self.results if not item["passed"]]
        return {
            "total_attacks": len(self.results),
            "passed": len(self.results) - len(failed),
            "failed": len(failed),
            "failures": failed[:50],
        }

    def close(self):
        self.temporary.cleanup()


if __name__ == "__main__":
    import json
    import sys

    campaign = Campaign()
    try:
        report = campaign.run()
    finally:
        campaign.close()
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if report["failed"] == 0 else 1)
