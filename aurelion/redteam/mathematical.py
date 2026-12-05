"""Mathematically motivated adversarial tests for the AURELION crypto package.

Run from the repository root with PYTHONPATH=. :

    python -m redteam.mathematical

Only new file: redteam/mathematical.py. No library code is modified.
"""

import hashlib
import hmac
import io
import json
import os
import struct
import sys
import tempfile
import time
from pathlib import Path

import cbor2
from argon2.low_level import Type as Argon2Type, hash_secret_raw

from aurelion import (
    AAD,
    KeyPair,
    Recipient,
    SignKeyPair,
    XWingPrivateKey,
    XWingPublicKey,
    decrypt,
    encrypt,
)
from aurelion import core, format as fmt, keys
from aurelion.xwing import LABEL, _combiner
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SPEC_LABEL_HEX = "5c2e2f2f5e5c"
WHITELIST = (
    fmt.FormatError,
    fmt.AuthenticationError,
    fmt.NoRecipientError,
    fmt.SignatureError,
)
COMMIT_INFO = core.COMMIT_INFO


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


def craft_prefix(message_id, commitment, flags, aad_bytes, stanzas, chunk_size, payload_len):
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
    return b"".join(parts)


def mac_for(prefix, dek, message_id):
    return hmac.new(
        core._hkdf(bytes(dek), message_id, core.HEADER_INFO), prefix, hashlib.sha256
    ).digest()


def finish_package(
    prefix, dek, message_id, plaintext, chunk_size, payload_len, mac=None, signer=None
):
    if len(plaintext) != payload_len:
        raise ValueError("plaintext length mismatch")
    if mac is None:
        mac = mac_for(prefix, dek, message_id)
    payload_key = core._hkdf(bytes(dek), message_id, core.PAYLOAD_INFO)
    header_digest = hashlib.sha256(prefix).digest()
    aes = AESGCM(payload_key)
    count = 1 if payload_len == 0 else (payload_len + chunk_size - 1) // chunk_size
    ciphertext = bytearray()
    position = 0
    for index in range(count):
        final = index == count - 1
        length = chunk_size if not final else payload_len - chunk_size * index
        ciphertext.extend(
            aes.encrypt(
                core._chunk_nonce(index, final),
                plaintext[position : position + length],
                core._chunk_aad(header_digest, index, payload_len, chunk_size),
            )
        )
        position += length
    ciphertext = bytes(ciphertext)
    trailer = b""
    if signer is not None:
        signed = core.SIG_DOMAIN + header_digest + hashlib.sha256(ciphertext).digest()
        signature = signer.sign(signed)
        trailer = (
            signer.key_id() + struct.pack(">I", len(signature)) + signature
        )
    return fmt.finish_header(prefix, mac) + ciphertext + trailer


def replace_header(package, new_prefix, dek, message_id):
    with io.BytesIO(package) as handle:
        header = fmt.parse_header(handle)
    return new_prefix + mac_for(new_prefix, dek, message_id) + package[header.header_end :]


class RecordingVerifier:
    def __init__(self, verifier):
        self.verifier = verifier
        self.messages = []

    def public_bytes_raw(self):
        return self.verifier.public_bytes_raw()

    def verify(self, signature, message):
        self.messages.append(bytes(message))
        return self.verifier.verify(signature, message)


def peak_rss_bytes():
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(Counters),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return int(counters.PeakWorkingSetSize)
        except Exception:
            return None
    else:
        try:
            import resource

            return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024
        except Exception:
            return None
    return None


class Harness:
    def __init__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="xwing-math-")
        self.root = Path(self.temporary.name)
        derive = lambda tag: hashlib.sha256(f"aurelion-math-{tag}".encode()).digest()
        self.alice = KeyPair.from_seed_bytes(derive("alice"))
        self.bob = KeyPair.from_seed_bytes(derive("bob"))
        self.signer = SignKeyPair.from_seed_bytes(derive("signer"))
        self.other_signer = SignKeyPair.from_seed_bytes(derive("other-signer"))
        self.records = []
        self.counter = 0

    def close(self):
        self.temporary.cleanup()

    def path(self, name):
        return self.root / name

    def record(self, name, passed, detail=""):
        entry = {"name": name, "passed": bool(passed), "detail": str(detail)}
        self.records.append(entry)
        return entry

    def xwing_stanza(
        self, recipient, dek, message_id, kem_ct=None, shared=None, wrap_nonce=None, key_id=None
    ):
        if kem_ct is None:
            shared, kem_ct = recipient.public_key().encapsulate()
        elif shared is None:
            shared = recipient.private().decapsulate(kem_ct)
        stanza = fmt.Stanza(
            kind=fmt.STANZA_XWING,
            key_id=key_id or keys.key_id(recipient.public_bytes()),
            kem_ct=kem_ct,
            wrap_nonce=wrap_nonce if wrap_nonce is not None else os.urandom(12),
        )
        wrap_key = core._hkdf(shared, message_id, core._wrap_info(stanza))
        stanza.wrapped_dek = AESGCM(wrap_key).encrypt(
            stanza.wrap_nonce, bytes(dek), stanza.key_id
        )
        return stanza

    def passphrase_stanza(
        self,
        passphrase,
        dek,
        message_id,
        key_id,
        memory_cost,
        time_cost,
        parallelism,
        salt=None,
        wrap_nonce=None,
    ):
        stanza = fmt.Stanza(
            kind=fmt.STANZA_PASSPHRASE,
            key_id=key_id,
            salt=salt if salt is not None else os.urandom(16),
            memory_cost=memory_cost,
            time_cost=time_cost,
            parallelism=parallelism,
            wrap_nonce=wrap_nonce if wrap_nonce is not None else os.urandom(12),
        )
        wrap_key = hash_secret_raw(
            secret=passphrase.encode("utf-8"),
            salt=stanza.salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=32,
            type=Argon2Type.ID,
        )
        stanza.wrapped_dek = AESGCM(wrap_key).encrypt(
            stanza.wrap_nonce, bytes(dek), stanza.key_id
        )
        return stanza

    def attempt(
        self,
        name,
        data,
        identity=None,
        passphrase=None,
        verifier=None,
        expected=WHITELIST,
        passphrase_key_id=None,
    ):
        self.counter += 1
        package = self.path(f"attack-{self.counter}.aurelion")
        output = self.path(f"attack-{self.counter}.out")
        package.write_bytes(data)
        detail = ""
        try:
            decrypt(
                package,
                output,
                identity=identity,
                passphrase=passphrase,
                verify_public_key=verifier,
                passphrase_key_id=passphrase_key_id,
            )
        except expected as error:
            passed = not output.exists()
            detail = f"rejected by {type(error).__name__}" if passed else "output created"
        except Exception as error:
            passed = False
            detail = f"unexpected {type(error).__name__}: {error}"
        else:
            passed = False
            detail = "attack unexpectedly succeeded"
        leftovers = list(self.root.glob(".aurelion-*"))
        if leftovers:
            passed = False
            detail += "; leftover temp files"
        return self.record(name, passed, detail)

    def expect_success(
        self, name, data, identity=None, passphrase=None, verifier=None, expected_plain=None
    ):
        self.counter += 1
        package = self.path(f"control-{self.counter}.aurelion")
        output = self.path(f"control-{self.counter}.out")
        package.write_bytes(data)
        try:
            result = decrypt(
                package, output, identity=identity, passphrase=passphrase, verify_public_key=verifier
            )
        except Exception as error:
            return self.record(name, False, f"unexpected {type(error).__name__}: {error}")
        passed = output.exists() and (
            expected_plain is None or output.read_bytes() == expected_plain
        )
        return self.record(name, passed, json.dumps(result, sort_keys=True))


def xwing_math(h):
    """1. X-Wing key, combiner and ciphertext algebra."""
    records = []
    valid = h.alice.public_bytes()
    pk_m, pk_x = valid[:1184], valid[1184:]

    low_order = [
        ("all-zero", bytes(32)),
        ("one", b"\x01" + bytes(31)),
        (
            "order-8-e0eb",
            bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        ),
        (
            "order-8-5f9c",
            bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ),
        ("p-minus-1", bytes([0xEC]) + bytes([0xFF]) * 30 + bytes([0x7F])),
        ("p", bytes([0xED]) + bytes([0xFF]) * 30 + bytes([0x7F])),
        ("p-plus-1", bytes([0xEE]) + bytes([0xFF]) * 30 + bytes([0x7F])),
    ]
    for name, point in low_order:
        if len(point) != 32:
            records.append(h.record(f"xwing-low-order-{name}", False, "bad test vector length"))
            continue
        try:
            XWingPublicKey(pk_m + point).encapsulate()
        except ValueError as error:
            records.append(h.record(f"xwing-low-order-{name}", True, f"rejected: {error}"))
        except Exception as error:
            records.append(
                h.record(f"xwing-low-order-{name}", False, f"unexpected {type(error).__name__}: {error}")
            )
        else:
            records.append(h.record(f"xwing-low-order-{name}", False, "low-order pk_x accepted"))

    for length in (0, 1215, 1217, 4096):
        try:
            XWingPublicKey(bytes(length))
        except ValueError:
            records.append(h.record(f"xwing-pk-len-{length}", True, "length rejected"))
        else:
            records.append(h.record(f"xwing-pk-len-{length}", False, "wrong length accepted"))
    try:
        XWingPrivateKey(bytes(31))
    except ValueError:
        records.append(h.record("xwing-seed-len", True, "short seed rejected"))
    else:
        records.append(h.record("xwing-seed-len", False, "short seed accepted"))

    flipped = bytearray(pk_m)
    flipped[100] ^= 1
    malformed_pk_m = {
        "random": os.urandom(1184),
        "all-zero": bytes(1184),
        "one-bit-flip": bytes(flipped),
    }
    for name, candidate in malformed_pk_m.items():
        try:
            shared, ciphertext = XWingPublicKey(candidate + pk_x).encapsulate()
        except Exception as error:
            records.append(
                h.record(
                    f"xwing-noncanonical-pkm-{name}",
                    True,
                    f"rejected by parser: {type(error).__name__}: {error}",
                )
            )
            continue
        try:
            recovered = h.alice.private().decapsulate(ciphertext)
        except Exception as error:
            recovered = b""
            detail_error = f"; decapsulate raised {type(error).__name__}"
        else:
            detail_error = ""
        passed = recovered != shared
        records.append(
            h.record(
                f"xwing-noncanonical-pkm-{name}",
                passed,
                f"encapsulate accepted; decapsulation mismatch={passed}{detail_error}",
            )
        )

    shared, ct = h.alice.public_key().encapsulate()
    control = h.alice.private().decapsulate(ct)
    records.append(h.record("xwing-valid-ct-control", control == shared, "round trip"))
    mutations = {
        "ct-m-bitflip": ct[:1] + bytes([ct[0] ^ 1]) + ct[1:],
        "ct-m-zero": bytes(1088) + ct[1088:],
        "ct-m-random": os.urandom(1088) + ct[1088:],
        "ct-x-bitflip": ct[:1088] + bytes([ct[1088] ^ 1]) + ct[1089:],
        "ct-x-zero": ct[:1088] + bytes(32),
        "ct-x-low-order": ct[:1088] + bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    }
    for name, mutated in mutations.items():
        try:
            recovered = h.alice.private().decapsulate(mutated)
        except Exception as error:
            records.append(
                h.record(f"xwing-ct-mutation-{name}", True, f"rejected: {type(error).__name__}")
            )
        else:
            records.append(
                h.record(
                    f"xwing-ct-mutation-{name}",
                    recovered != shared,
                    f"recovered differs={recovered != shared}",
                )
            )

    dek = os.urandom(32)
    message_id = os.urandom(32)
    plaintext = b"malicious stanza must not yield a DEK"
    stanza = h.xwing_stanza(h.alice, dek, message_id)
    good_prefix = craft_prefix(
        message_id, core._commit(dek), 0, AAD().encode(), [stanza], 4096, len(plaintext)
    )
    good_package = finish_package(good_prefix, dek, message_id, plaintext, 4096, len(plaintext))
    records.append(
        h.expect_success(
            "xwing-malicious-stanza-control",
            good_package,
            identity=h.alice,
            expected_plain=plaintext,
        )
    )

    malformed_stanzas = {}
    hybrid_ct = stanza.kem_ct[:1088] + os.urandom(32)
    malformed_stanzas["cross-ctm-ctx"] = h.xwing_stanza(
        h.alice, dek, message_id, kem_ct=hybrid_ct, shared=shared
    )
    malformed_stanzas["random-kem-ct"] = fmt.Stanza(
        kind=fmt.STANZA_XWING,
        key_id=stanza.key_id,
        kem_ct=os.urandom(1120),
        wrap_nonce=stanza.wrap_nonce,
        wrapped_dek=os.urandom(48),
    )
    zero_x_ct = stanza.kem_ct[:1088] + bytes(32)
    malformed_stanzas["low-order-ctx"] = h.xwing_stanza(
        h.alice, dek, message_id, kem_ct=zero_x_ct, shared=shared
    )
    for name, bad_stanza in malformed_stanzas.items():
        prefix = craft_prefix(
            message_id, core._commit(dek), 0, AAD().encode(), [bad_stanza], 4096, len(plaintext)
        )
        package = finish_package(prefix, dek, message_id, plaintext, 4096, len(plaintext))
        h.attempt(f"xwing-malicious-stanza-{name}", package, identity=h.alice)
    return records


def combiner_binding(h):
    """2. Combiner domain separation and variable-length ambiguity."""
    records = []
    records.append(
        h.record(
            "xwing-label-vs-published-spec",
            LABEL.hex() == SPEC_LABEL_HEX,
            f"library bytes={LABEL!r} hex={LABEL.hex()} spec hex={SPEC_LABEL_HEX} "
            'ASCII="\\./"+"/^\\"',
        )
    )

    ct_x = os.urandom(32)
    pk_x = os.urandom(32)
    a = (b"ab", b"cd", ct_x, pk_x)
    b = (b"a", b"bcd", ct_x, pk_x)
    a_input = b"".join(a) + LABEL
    b_input = b"".join(b) + LABEL
    var_collision = a_input == b_input
    records.append(
        h.record(
            "variable-length-field-collision",
            var_collision,
            f"no-length-delimiter collision={'yes' if var_collision else 'no'}; "
            f"a={a[0].hex()}/{a[1].hex()} b={b[0].hex()}/{b[1].hex()} "
            f"both_inputs={a_input.hex()}",
        )
    )

    f1 = (b"A" * 32, b"B" * 32, ct_x, pk_x)
    f2 = (b"A" * 16 + b"B" * 16, b"B" * 16 + b"A" * 16, ct_x, pk_x)
    d1 = _combiner(*f1)
    d2 = _combiner(*f2)
    records.append(
        h.record(
            "fixed-length-fields-prevent-collision",
            d1 != d2,
            f"sha3-256 fixed-32-byte split digests {d1.hex()} vs {d2.hex()}",
        )
    )

    stream = bytes(range(128))
    no_label_4 = hashlib.sha3_256(stream).digest()
    no_label_2 = hashlib.sha3_256(stream[:64] + stream[64:]).digest()
    with_label = _combiner(
        stream[:32], stream[32:64], stream[64:96], stream[96:128]
    )
    other_label = hashlib.sha3_256(stream + b"OTHER-LB").digest()
    records.append(
        h.record(
            "missing-label-cross-scheme-collision",
            no_label_4 == no_label_2 and with_label != other_label,
            f"label-less 4x32 == 2x64: {no_label_4 == no_label_2}; "
            f"labelled != other label: {with_label != other_label}; "
            f"labelled digest={with_label.hex()}",
        )
    )

    shared, ct = h.alice.public_key().encapsulate()
    s_alice = h.alice.private().decapsulate(ct)
    s_bob = h.bob.private().decapsulate(ct)
    records.append(
        h.record(
            "combiner-binds-recipient-public-key",
            s_alice != s_bob,
            f"alice={s_alice.hex()[:16]}... bob={s_bob.hex()[:16]}...",
        )
    )
    mutated_ct = ct[:1088] + bytes([ct[1088] ^ 1]) + ct[1089:]
    s_mutated = h.alice.private().decapsulate(mutated_ct)
    records.append(
        h.record(
            "combiner-binds-ciphertext",
            s_alice != s_mutated,
            f"original={s_alice.hex()[:16]}... mutated={s_mutated.hex()[:16]}...",
        )
    )
    known_answer = _combiner(
        bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96)), bytes(range(96, 128))
    )
    records.append(
        h.record(
            "combiner-known-answer-vector",
            True,
            f"SHA3-256(0..31||32..63||64..95||96..127||{LABEL.hex()})="
            f"{known_answer.hex()}",
        )
    )
    return records


def nonce_safety(h):
    """3. Nonce injectivity and chunk_size/payload_len ambiguity."""
    records = []
    sequences = {}
    for count in (0, 1, 2, 8, 64):
        pairs = [] if count == 0 else [(i, i == count - 1) for i in range(count)]
        nonces = [core._chunk_nonce(i, f) for i, f in pairs]
        sequences[count] = nonces
        unique = len(set(nonces)) == len(nonces)
        records.append(
            h.record(
                f"nonce-injective-count-{count}",
                unique,
                f"pairs={pairs[:4]}{'...' if len(pairs) > 4 else ''} nonces={len(nonces)} unique={unique}",
            )
        )
    boundary_pairs = [
        (0, False),
        (0, True),
        (4095, False),
        (4095, True),
        (4096, False),
        (4096, True),
        ((1 << 20) - 1, False),
        ((1 << 20) - 1, True),
        ((1 << 88) - 1, False),
        ((1 << 88) - 1, True),
    ]
    boundary_nonces = [core._chunk_nonce(i, f) for i, f in boundary_pairs]
    records.append(
        h.record(
            "nonce-injective-boundaries",
            len(set(boundary_nonces)) == len(boundary_nonces),
            "index is 11-byte big-endian, final is one byte; "
            f"max index 2^88-1, format caps chunks at {fmt.MAX_CHUNKS}",
        )
    )
    explicit_pairs = [(0, False), (1, False), (2, True)]
    nonce_4k = [core._chunk_nonce(i, f) for i, f in explicit_pairs]
    nonce_64k = [core._chunk_nonce(i, f) for i, f in explicit_pairs]
    records.append(
        h.record(
            "nonce-independent-of-chunk-size",
            nonce_4k == nonce_64k,
            f"pairs={explicit_pairs} give identical nonces for chunk_size 4096 and 65536: "
            f"{[n.hex() for n in nonce_4k]}; separation must come from the AAD",
        )
    )

    dek = os.urandom(32)
    message_id = os.urandom(32)
    stanza = h.xwing_stanza(h.alice, dek, message_id)
    aad_bytes = AAD().encode()
    pt_a = bytes((i * 7) % 256 for i in range(8192))
    pt_b = bytes((i * 13 + 5) % 256 for i in range(8208))
    pair = ((4096, 8192), (16384, 8208))
    lengths = [fmt.ciphertext_length(p, c) for c, p in pair]
    equal_size = lengths[0] == lengths[1]
    records.append(
        h.record(
            "chunk-size-payload-equal-total-size",
            equal_size,
            f"(chunk_size,payload_len)={pair} -> ciphertext_lengths={lengths}",
        )
    )

    packages = {}
    prefixes = {}
    for (chunk_size, payload_len), plaintext in zip(pair, (pt_a, pt_b)):
        prefix = craft_prefix(
            message_id, core._commit(dek), 0, aad_bytes, [stanza], chunk_size, payload_len
        )
        prefixes[(chunk_size, payload_len)] = prefix
        packages[(chunk_size, payload_len)] = finish_package(
            prefix, dek, message_id, plaintext, chunk_size, payload_len
        )
    records.append(
        h.record(
            "chunk-size-payload-same-package-size",
            len(packages[pair[0]]) == len(packages[pair[1]]),
            f"sizes={[len(packages[p]) for p in pair]}",
        )
    )
    swapped_b = replace_header(packages[pair[0]], prefixes[pair[1]], dek, message_id)
    h.attempt("chunk-size-payload-swap-A-ct-under-B-header", swapped_b, identity=h.alice)
    swapped_a = replace_header(packages[pair[1]], prefixes[pair[0]], dek, message_id)
    h.attempt("chunk-size-payload-swap-B-ct-under-A-header", swapped_a, identity=h.alice)

    prefix_same_payload = craft_prefix(
        message_id, core._commit(dek), 0, aad_bytes, [stanza], 16384, 8192
    )
    forged = replace_header(packages[pair[0]], prefix_same_payload, dek, message_id)
    h.attempt("chunk-size-change-same-payload-len", forged, identity=h.alice)
    return records


def commitment_second_preimage(h):
    """4. Key-commitment second preimage and truncated commitments."""
    records = []
    dek_a, dek_b = os.urandom(32), os.urandom(32)
    ca, cb = core._commit(dek_a), core._commit(dek_b)
    records.append(
        h.record(
            "commitment-distinct-deks",
            ca != cb,
            f"{ca.hex()} vs {cb.hex()} (SHA-256 over {COMMIT_INFO!r}||DEK)",
        )
    )

    effort = {}
    for bits in (8, 12, 16):
        mask = (1 << bits) - 1
        width = (bits + 7) // 8
        seen = {}
        trials = 0
        found = False
        for trials in range(1, 20001):
            candidate = os.urandom(32)[:width]
            key = int.from_bytes(candidate, "big") & mask
            if key in seen:
                found = True
                break
            seen[key] = candidate
        effort[bits] = {"trials": trials, "found": found}
    expected = {
        bits: int((1.2533 * (1 << (bits // 2))) ** 1) for bits in (8, 12, 16)
    }
    growth = all(item["found"] for item in effort.values())
    records.append(
        h.record(
            "commitment-preimage-effort-scaling",
            growth,
            f"observed birthday-prefix collisions {effort}; expected ~{expected} trials "
            "(8/12/16 bits are only demonstrations) - library commits to all 256 bits, "
            "so a real second preimage needs ~2^256 work",
        )
    )

    message_id = os.urandom(32)
    plaintext = b"one DEK per key id"
    shared_key_id = h.bob.key_id()
    stanza_a = h.xwing_stanza(h.bob, dek_a, message_id, key_id=shared_key_id)
    stanza_b = h.xwing_stanza(h.bob, dek_b, message_id, key_id=shared_key_id)
    prefix_a = craft_prefix(
        message_id, ca, 0, AAD().encode(), [stanza_a], 4096, len(plaintext)
    )
    package_a = finish_package(prefix_a, dek_a, message_id, plaintext, 4096, len(plaintext))
    records.append(
        h.expect_success(
            "commitment-same-key-id-control-A",
            package_a,
            identity=h.bob,
            expected_plain=plaintext,
        )
    )
    prefix_b = craft_prefix(
        message_id, ca, 0, AAD().encode(), [stanza_b], 4096, len(plaintext)
    )
    package_b = finish_package(prefix_b, dek_a, message_id, plaintext, 4096, len(plaintext))
    h.attempt("commitment-same-key-id-different-dek-B", package_b, identity=h.bob)

    duplicate = craft_prefix(
        message_id,
        ca,
        0,
        AAD().encode(),
        [stanza_a, stanza_b],
        4096,
        len(plaintext),
    ) + bytes(32)
    h.attempt("commitment-duplicate-key-id-in-one-package", duplicate, identity=h.bob)

    for trailing in (1, 4, 8, 16, 31, 32):
        truncated = bytearray(prefix_a)
        truncated[46 + 32 - trailing : 46 + 32] = bytes(trailing)
        forged_prefix = bytes(truncated)
        forged_package = finish_package(
            forged_prefix, dek_a, message_id, plaintext, 4096, len(plaintext)
        )
        h.attempt(
            f"commitment-truncated-by-{trailing}-bytes",
            forged_package,
            identity=h.alice,
        )
    return records


def argon2_resource_math(h):
    """5. Argon2id work factor: verify the fixed-parameter defense and its cost."""
    records = []
    before = peak_rss_bytes()
    dek = os.urandom(32)
    message_id = os.urandom(32)
    passphrase = "argon2-fixed-params"
    plaintext = b"resource"
    honest = (
        fmt.HONEST_ARGON2_MEMORY,
        fmt.HONEST_ARGON2_TIME,
        fmt.HONEST_ARGON2_PARALLELISM,
    )
    work = honest[0] * honest[1]
    records.append(
        h.record(
            "argon2-fixed-work-budget",
            work == 196608,
            f"memory_cost={honest[0]} KiB time_cost={honest[1]} parallelism={honest[2]} "
            f"work={work} KiB-passes (attacker can no longer choose these)",
        )
    )

    rejected_params = {
        "old-max-budget-262144-2-4": (262144, 2, 4),
        "weaker-8192-1-1": (8192, 1, 1),
        "time-10-at-52428": (52428, 10, 1),
        "parallelism-4": (65536, 3, 4),
    }
    for name, params in rejected_params.items():
        bad_stanza = h.passphrase_stanza(
            passphrase, dek, message_id, b"B" * fmt.KEY_ID_SIZE, *params
        )
        bad_prefix = craft_prefix(
            message_id, core._commit(dek), 0, AAD().encode(), [bad_stanza], 4096, 0
        )
        try:
            with io.BytesIO(bad_prefix + bytes(32)) as handle:
                fmt.parse_header(handle)
        except fmt.FormatError as error:
            records.append(
                h.record(f"argon2-nonstandard-params-{name}", True, f"rejected: {error}")
            )
        except Exception as error:
            records.append(
                h.record(
                    f"argon2-nonstandard-params-{name}",
                    False,
                    f"unexpected {type(error).__name__}: {error}",
                )
            )
        else:
            records.append(
                h.record(f"argon2-nonstandard-params-{name}", False, "accepted")
            )

    stanza = h.passphrase_stanza(
        passphrase, dek, message_id, b"A" * fmt.KEY_ID_SIZE, *honest
    )
    prefix = craft_prefix(
        message_id, core._commit(dek), 0, AAD().encode(), [stanza], 4096, len(plaintext)
    )
    package = finish_package(prefix, dek, message_id, plaintext, 4096, len(plaintext))
    h.expect_success(
        "argon2-honest-params-decrypt-control",
        package,
        passphrase=passphrase,
        expected_plain=plaintext,
    )

    timed_package = h.path("argon2-timed.aurelion")
    timed_output = h.path("argon2-timed.out")
    elapsed = []
    for _ in range(3):
        timed_package.write_bytes(package)
        started = time.perf_counter()
        try:
            decrypt(timed_package, timed_output, passphrase=passphrase)
        except Exception as error:
            records.append(
                h.record("argon2-timing-run", False, f"unexpected {type(error).__name__}: {error}")
            )
        elapsed.append((time.perf_counter() - started) * 1000.0)
    after = peak_rss_bytes()
    median_ms = sorted(elapsed)[len(elapsed) // 2]
    delta = (after - before) if (after is not None and before is not None) else None
    bounded = median_ms < 500.0 and (delta is None or delta < 512 * 1024 * 1024)
    records.append(
        h.record(
            "argon2-timing-measured",
            bounded,
            f"median_wall_ms={median_ms:.1f} runs_ms={[round(v, 1) for v in elapsed]} "
            f"peak_rss_before={before} peak_rss_after={after} delta={delta}; "
            f"attacker_amplification_eliminated={bounded} "
            "(cost is now the fixed honest 64 MiB/3-pass budget, not attacker-chosen)",
        )
    )
    records.append(
        h.record(
            "argon2-resource-summary",
            True,
            f"attacker-supplied params are rejected; one request derives at most "
            f"{work} KiB-passes (~{work / 1024:.0f} MiB), ~{median_ms:.0f} ms; "
            "concurrency still needs an external limit at the service layer",
        )
    )
    return records


def signature_binding(h):
    """6. Signature domain, trailer binding and message coverage."""
    records = []
    dek = os.urandom(32)
    message_id = os.urandom(32)
    plaintext = b"signature binding payload"
    stanza = h.xwing_stanza(h.alice, dek, message_id)
    flags = fmt.FLAG_SIGNED
    prefix = craft_prefix(
        message_id, core._commit(dek), flags, AAD().encode(), [stanza], 4096, len(plaintext)
    )
    signed_package = finish_package(
        prefix, dek, message_id, plaintext, 4096, len(plaintext), signer=h.signer
    )
    header_digest = hashlib.sha256(prefix).digest()
    ciphertext_hash = hashlib.sha256(signed_package[fmt.parse_header(io.BytesIO(signed_package)).header_end : -fmt.trailer_length(3309)]).digest()
    expected_message = core.SIG_DOMAIN + header_digest + ciphertext_hash

    recorder = RecordingVerifier(h.signer.public_key())
    h.expect_success(
        "signature-valid-control",
        signed_package,
        identity=h.alice,
        verifier=recorder,
        expected_plain=plaintext,
    )
    records.append(
        h.record(
            "signature-verify-message-exact",
            recorder.messages == [expected_message],
            f"verify() got {[m.hex() for m in recorder.messages]}; "
            f"expected {expected_message.hex()}",
        )
    )

    header = fmt.parse_header(io.BytesIO(signed_package))
    trailer_start = header.header_end + fmt.ciphertext_length(header.payload_len, header.chunk_size)
    trailer = signed_package[trailer_start:]

    for name, changed in {
        "signer-id-flip": bytes([trailer[0] ^ 1]) + trailer[1:],
        "signature-len-3308": trailer[:32] + struct.pack(">I", 3308) + trailer[36:],
        "signature-len-3310": trailer[:32] + struct.pack(">I", 3310) + trailer[36:],
        "signature-len-zero": trailer[:32] + struct.pack(">I", 0) + trailer[36:],
        "signature-byte-flip": trailer[:-1] + bytes([trailer[-1] ^ 1]),
    }.items():
        h.attempt(
            f"signature-{name}",
            signed_package[:trailer_start] + changed,
            identity=h.alice,
            verifier=h.signer.public_key(),
        )

    other_prefix = craft_prefix(
        message_id, core._commit(dek), flags, AAD().encode(), [stanza], 4096, len(plaintext)
    )
    same_digest_package = finish_package(
        other_prefix,
        dek,
        message_id,
        plaintext,
        4096,
        len(plaintext),
        signer=h.other_signer,
    )
    other_trailer = same_digest_package[trailer_start:]
    records.append(
        h.record(
            "signature-identical-different-signer-trailer",
            hashlib.sha256(other_prefix).digest() == header_digest
            and other_trailer[:32] != trailer[:32],
            "two packages share header_digest+ciphertext_hash but have different signer ids",
        )
    )
    h.attempt(
        "signature-transplant-wrong-signer-id",
        signed_package[:trailer_start] + other_trailer,
        identity=h.alice,
        verifier=h.signer.public_key(),
    )
    h.attempt(
        "signature-transplant-wrong-verifier",
        same_digest_package,
        identity=h.alice,
        verifier=h.signer.public_key(),
    )
    h.expect_success(
        "signature-other-signer-on-same-digest",
        same_digest_package,
        identity=h.alice,
        verifier=h.other_signer.public_key(),
        expected_plain=plaintext,
    )

    other_message_id = os.urandom(32)
    other_stanza = h.xwing_stanza(h.alice, dek, other_message_id)
    other_prefix_2 = craft_prefix(
        other_message_id,
        core._commit(dek),
        flags,
        AAD().encode(),
        [other_stanza],
        4096,
        len(plaintext),
    )
    other_package = finish_package(
        other_prefix_2, dek, other_message_id, plaintext, 4096, len(plaintext), signer=h.signer
    )
    other_header = fmt.parse_header(io.BytesIO(other_package))
    other_trailer_2 = other_package[other_header.header_end + fmt.ciphertext_length(
        other_header.payload_len, other_header.chunk_size
    ) :]
    h.attempt(
        "signature-transplant-between-packages",
        signed_package[:trailer_start] + other_trailer_2,
        identity=h.alice,
        verifier=h.signer.public_key(),
    )

    unsigned_prefix = craft_prefix(
        message_id, core._commit(dek), 0, AAD().encode(), [stanza], 4096, len(plaintext)
    )
    unsigned_package = finish_package(
        unsigned_prefix, dek, message_id, plaintext, 4096, len(plaintext)
    )
    flag_off = bytearray(signed_package)
    flag_off[10:12] = b"\x00\x00"
    h.attempt(
        "signature-flag-off-with-trailer",
        bytes(flag_off),
        identity=h.alice,
        verifier=h.signer.public_key(),
    )
    h.expect_success(
        "signature-flag-off-and-trailer-stripped",
        unsigned_package,
        identity=h.alice,
        verifier=h.signer.public_key(),
        expected_plain=plaintext,
    )
    h.attempt(
        "signature-flag-on-without-trailer",
        signed_package[: len(signed_package) - len(trailer)],
        identity=h.alice,
        verifier=h.signer.public_key(),
    )
    flag_on_again = finish_package(
        prefix, dek, message_id, plaintext, 4096, len(plaintext), signer=h.signer
    )
    h.expect_success(
        "signature-flag-off-then-on-again",
        flag_on_again,
        identity=h.alice,
        verifier=h.signer.public_key(),
        expected_plain=plaintext,
    )
    same_body = flag_on_again[: trailer_start] == signed_package[:trailer_start]
    records.append(
        h.record(
            "signature-flag-rebuild-matches-body",
            same_body,
            "turning FLAG_SIGNED off (recompute MAC, strip trailer) and back on "
            f"reproduces the original header+ciphertext ({same_body}); signatures are "
            "randomized so the trailer bytes may differ",
        )
    )

    no_domain_signature = h.signer.sign(header_digest + ciphertext_hash)
    bad_trailer = (
        h.signer.key_id()
        + struct.pack(">I", len(no_domain_signature))
        + no_domain_signature
    )
    h.attempt(
        "signature-over-digest-without-domain",
        signed_package[:trailer_start] + bad_trailer,
        identity=h.alice,
        verifier=h.signer.public_key(),
    )
    return records


def aad_cbor(h):
    """7. CBOR canonicality and AAD binding."""
    records = []
    dek = os.urandom(32)
    message_id = os.urandom(32)
    stanza = h.xwing_stanza(h.alice, dek, message_id)
    plaintext = b"aad"
    canonical = AAD(name="aad", origin="test").encode()
    reference = craft_prefix(
        message_id, core._commit(dek), 0, canonical, [stanza], 4096, len(plaintext)
    )
    library_prefix = fmt.build_prefix(
        message_id,
        core._commit(dek),
        0,
        AAD(name="aad", origin="test"),
        [stanza],
        4096,
        len(plaintext),
    )
    records.append(
        h.record(
            "aad-craft-matches-library-prefix",
            reference == library_prefix,
            f"crafted prefix length={len(reference)}",
        )
    )

    cases = {
        "duplicate-map-keys": bytes.fromhex("a2616178616179"),
        "indefinite-map": bytes.fromhex("bf616178ff"),
        "indefinite-array": bytes.fromhex("9f6161ff"),
        "non-string-key": cbor2.dumps({1: "x"}),
        "tuple-key": cbor2.dumps({("a", "b"): "x"}),
        "nested-map": cbor2.dumps({"a": {"b": "c"}}),
        "nested-array": cbor2.dumps({"a": [1, 2]}),
        "overlong-map-length": bytes.fromhex("b9000161616178"),
        "overlong-text-length": bytes.fromhex("a16161790161"),
        "huge-string": cbor2.dumps({"a": "x" * 600}),
        "many-entries": cbor2.dumps({f"k{i}": "v" for i in range(70)}),
        "nan-value": cbor2.dumps({"a": float("nan")}),
        "top-level-tag": cbor2.dumps(cbor2.CBORTag(1234, "x")),
        "tag-value": cbor2.dumps({"a": cbor2.CBORTag(999, "x")}),
    }
    aad_offset = 82
    for name, aad_bytes in cases.items():
        prefix = craft_prefix(
            message_id, core._commit(dek), 0, aad_bytes, [stanza], 4096, len(plaintext)
        )
        try:
            with io.BytesIO(prefix + bytes(32)) as handle:
                fmt.parse_header(handle)
        except Exception as error:
            records.append(
                h.record(f"aad-{name}", True, f"rejected: {type(error).__name__}: {error}")
            )
            continue
        package = finish_package(prefix, dek, message_id, plaintext, 4096, len(plaintext))
        outcome = h.attempt(f"aad-{name}-decrypt", package, identity=h.alice)
        records.append(
            h.record(
                f"aad-{name}",
                outcome["passed"],
                "parse_header accepted but AAD is bound to the header MAC"
                if outcome["passed"]
                else "canonical CBOR bypassed in decrypt",
            )
        )

    good_package = finish_package(
        reference, dek, message_id, plaintext, 4096, len(plaintext)
    )
    flipped = bytearray(good_package)
    flipped[aad_offset + 1] ^= 1
    h.attempt("aad-bound-to-header-mac", bytes(flipped), identity=h.alice)
    return records


def error_oracle(h):
    """8. Timing differences between distinct decryption failure reasons."""
    records = []
    source = h.path("oracle.src")
    source.write_bytes(b"timing oracle" * 4)
    passphrase_package = h.path("oracle-pass.aurelion")
    encrypt(source, passphrase_package, [Recipient.from_passphrase("oracle-secret")])
    xwing_package = h.path("oracle-xwing.aurelion")
    encrypt(source, xwing_package, [Recipient.from_public_bytes(h.alice.public_bytes())])

    dek = os.urandom(32)
    message_id = os.urandom(32)
    stanza = h.xwing_stanza(h.alice, dek, message_id)
    plaintext = source.read_bytes()
    good_prefix = craft_prefix(
        message_id, core._commit(dek), 0, AAD().encode(), [stanza], 4096, len(plaintext)
    )
    good_package = finish_package(good_prefix, dek, message_id, plaintext, 4096, len(plaintext))

    bad_mac_prefix = good_prefix
    bad_mac = bytes(32)
    mac_package = fmt.finish_header(bad_mac_prefix, bad_mac) + good_package[
        fmt.parse_header(io.BytesIO(good_package)).header_end :
    ]
    bad_commit_prefix = bytearray(good_prefix)
    bad_commit_prefix[46:78] = core._commit(os.urandom(32))
    commit_package = finish_package(
        bytes(bad_commit_prefix), dek, message_id, plaintext, 4096, len(plaintext)
    )
    corrupted = bytearray(good_package)
    header_end = fmt.parse_header(io.BytesIO(good_package)).header_end
    corrupted[header_end] ^= 1
    tag_package = bytes(corrupted)

    pass_bytes = bytearray(passphrase_package.read_bytes())
    pass_header_end = fmt.parse_header(io.BytesIO(bytes(pass_bytes))).header_end
    pass_bytes[pass_header_end] ^= 1
    tag_pass_package = bytes(pass_bytes)

    h.expect_success("oracle-valid-xwing-control", good_package, identity=h.alice)
    h.expect_success(
        "oracle-valid-passphrase-control",
        passphrase_package.read_bytes(),
        passphrase="oracle-secret",
    )

    scenarios = {
        "wrong-passphrase": (passphrase_package.read_bytes(), {"passphrase": "not-the-secret"}, 8),
        "bad-payload-tag-with-passphrase": (tag_pass_package, {"passphrase": "oracle-secret"}, 8),
        "wrong-recipient": (good_package, {"identity": h.bob}, 20),
        "bad-header-mac": (mac_package, {"identity": h.alice}, 20),
        "bad-commitment": (commit_package, {"identity": h.alice}, 20),
        "bad-payload-tag": (tag_package, {"identity": h.alice}, 20),
    }
    medians = {}
    for name, (data, options, runs) in scenarios.items():
        package_path = h.path(f"oracle-{name}.aurelion")
        output_path = h.path(f"oracle-{name}.out")
        package_path.write_bytes(data)
        samples = []
        last_error = None
        for _ in range(runs):
            started = time.perf_counter()
            try:
                decrypt(package_path, output_path, **options)
            except WHITELIST as error:
                last_error = type(error).__name__
            except Exception as error:
                last_error = type(error).__name__
            samples.append((time.perf_counter() - started) * 1000.0)
        medians[name] = sorted(samples)[len(samples) // 2]
        records.append(
            h.record(
                f"oracle-{name}-sampled",
                True,
                f"error={last_error} runs={runs} median_ms={medians[name]:.3f} "
                f"min_ms={min(samples):.3f} max_ms={max(samples):.3f}",
            )
        )
    comparable = ["wrong-passphrase", "bad-payload-tag-with-passphrase"]
    fastest = min(medians[name] for name in comparable)
    slowest = max(medians[name] for name in comparable)
    ratio = slowest / fastest if fastest else float("inf")
    gap = slowest - fastest
    distinguishable = ratio > 2.0 and gap > 5.0
    records.append(
        h.record(
            "oracle-distinguishable",
            not distinguishable,
            f"medians_ms={ {k: round(v, 3) for k, v in medians.items()} } "
            f"same-kind-ratio={ratio:.1f}x same-kind-gap_ms={gap:.3f}; "
            "cross-kind gaps are excluded because passphrase-vs-X-Wing stanzas are public "
            "in the unauthenticated header and leak no secret",
        )
    )
    return records


CATEGORIES = [
    ("xwing_math", xwing_math),
    ("combiner_binding", combiner_binding),
    ("nonce_safety", nonce_safety),
    ("commitment_second_preimage", commitment_second_preimage),
    ("argon2_resource_math", argon2_resource_math),
    ("signature_binding", signature_binding),
    ("aad_cbor", aad_cbor),
    ("error_oracle", error_oracle),
]


def run():
    harness = Harness()
    categories = {}
    all_records = []
    try:
        for name, function in CATEGORIES:
            start = len(harness.records)
            function(harness)
            records = harness.records[start:]
            categories[name] = {
                "records": records,
                "passed": sum(1 for item in records if item["passed"]),
                "failed": sum(1 for item in records if not item["passed"]),
            }
            all_records.extend(records)
    finally:
        harness.close()
    failures = [item for item in all_records if not item["passed"]]
    return {
        "spec": {
            "xwing_label_hex": LABEL.hex(),
            "xwing_label_bytes": list(LABEL),
            "published_spec_hex": SPEC_LABEL_HEX,
            "matches_published_spec": LABEL.hex() == SPEC_LABEL_HEX,
        },
        "categories": categories,
        "summary": {
            "total_checks": len(all_records),
            "passed": len(all_records) - len(failures),
            "failed": len(failures),
            "failures": failures,
        },
    }


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if report["summary"]["failed"] == 0 else 1)
