import hashlib
import hmac
import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aurelion import AAD, KeyPair, Recipient, SignKeyPair, decrypt, encrypt, inspect
from aurelion import core, format as fmt, keys


class Round2CoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.identity = KeyPair.generate()

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def craft_legacy_package(self, name, plaintext):
        message_id = os.urandom(32)
        dek = os.urandom(32)
        key_id = self.identity.key_id()
        shared, kem_ct = self.identity.public_key().encapsulate()
        stanza = fmt.Stanza(
            kind=fmt.STANZA_XWING,
            key_id=key_id,
            kem_ct=kem_ct,
            wrap_nonce=bytes(fmt.NONCE_SIZE),
        )
        legacy_info = core.WRAP_INFO + b"X" + key_id + kem_ct
        wrap_key = core._hkdf(shared, message_id, legacy_info)
        stanza.wrapped_dek = AESGCM(wrap_key).encrypt(stanza.wrap_nonce, dek, key_id)

        prefix = bytearray(
            fmt.build_prefix(
                message_id,
                core._commit(dek),
                0,
                AAD(),
                [stanza],
                fmt.DEFAULT_CHUNK_SIZE,
                len(plaintext),
            )
        )
        prefix[8:10] = struct.pack(">H", fmt.LEGACY_VERSION)
        prefix = bytes(prefix)
        digest = hashlib.sha256(prefix).digest()
        header_mac = hmac.new(
            core._hkdf(dek, message_id, core.HEADER_INFO), prefix, hashlib.sha256
        ).digest()
        payload = AESGCM(core._hkdf(dek, message_id, core.PAYLOAD_INFO)).encrypt(
            core._chunk_nonce(0, True),
            plaintext,
            core._chunk_aad(digest, 0, len(plaintext), fmt.DEFAULT_CHUNK_SIZE),
        )
        return self.write(name, fmt.finish_header(prefix, header_mac) + payload)

    def test_legacy_v2_package_decrypts(self):
        plaintext = b"legacy version two payload"
        package = self.craft_legacy_package("legacy.aurelion", plaintext)
        self.assertEqual(inspect(package)["version"], fmt.LEGACY_VERSION)
        output = self.directory / "legacy.out"
        decrypt(package, output, identity=self.identity)
        self.assertEqual(output.read_bytes(), plaintext)

    def test_v3_package_decrypts(self):
        plaintext = b"version three payload"
        source = self.write("current.src", plaintext)
        package = self.directory / "current.aurelion"
        encrypt(source, package, [Recipient.from_public_bytes(self.identity.public_bytes())])
        details = inspect(package)
        self.assertEqual(details["version"], fmt.VERSION)
        with open(package, "rb") as handle:
            header = fmt.parse_header(handle)
        self.assertEqual(header.version, fmt.VERSION)
        stanza = header.stanzas[0]
        self.assertNotEqual(stanza.wrap_nonce, bytes(fmt.NONCE_SIZE))
        self.assertEqual(core._wrap_info(stanza), core._wrap_info(stanza, fmt.VERSION))
        self.assertNotEqual(
            core._wrap_info(stanza), core._wrap_info(stanza, fmt.LEGACY_VERSION)
        )
        output = self.directory / "current.out"
        decrypt(package, output, identity=self.identity)
        self.assertEqual(output.read_bytes(), plaintext)

    def test_inspect_rejects_bad_signature_len(self):
        source = self.write("signed.src", b"signed payload")
        signer = SignKeyPair.generate()
        package = self.directory / "signed.aurelion"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.identity.public_bytes())],
            signer=signer,
        )
        details = inspect(package)
        self.assertEqual(details["signature_len"], core.MLDSA65_SIGNATURE_SIZE)

        data = bytearray(package.read_bytes())
        trailer_start = len(data) - fmt.trailer_length(core.MLDSA65_SIGNATURE_SIZE)
        length_offset = trailer_start + fmt.SIGNER_KEY_ID_SIZE
        data[length_offset : length_offset + 4] = struct.pack(">I", 3308)
        self.write("bad-len.aurelion", bytes(data))
        with self.assertRaises(fmt.FormatError):
            inspect(self.directory / "bad-len.aurelion")

        self.write("short-trailer.aurelion", bytes(data[:-1]))
        with self.assertRaises(fmt.FormatError):
            inspect(self.directory / "short-trailer.aurelion")

    def test_hard_link_destination_still_rejected_after_source_open(self):
        source = self.write("linked.src", b"do not overwrite")
        alias = self.directory / "linked.alias"
        os.link(source, alias)
        with open(source, "rb") as handle:
            with self.assertRaises(ValueError):
                core._ensure_distinct_opened(handle, alias)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo unavailable")
    def test_fifo_destination_does_not_block(self):
        source = self.write("fifo.src", b"payload")
        fifo = self.directory / "fifo.out"
        os.mkfifo(fifo)
        errors = []

        def check():
            try:
                with open(source, "rb") as handle:
                    core._ensure_distinct_opened(handle, fifo)
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=check, daemon=True)
        thread.start()
        thread.join(2.0)
        self.assertFalse(thread.is_alive(), "_ensure_distinct_opened blocked on a FIFO")
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
