import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aurelion import KeyPair, Recipient, SignKeyPair, decrypt, encrypt
from aurelion import format as fmt
from aurelion import core


class CoreHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.identity = KeyPair.generate()
        self.signer = SignKeyPair.generate()
        self.other_signer = SignKeyPair.generate()

    def tearDown(self):
        self.temporary.cleanup()

    def assert_clean(self):
        self.assertEqual(list(self.directory.glob(".aurelion-*")), [])

    def test_bad_signature_writes_no_plaintext_or_temp_files(self):
        source = self.directory / "signed.src"
        source.write_bytes(b"secret plaintext" * 8)
        package = self.directory / "signed.aurelion"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.identity.public_bytes())],
            signer=self.signer,
        )
        data = bytearray(package.read_bytes())
        data[-1] ^= 1
        tampered = self.directory / "tampered.aurelion"
        tampered.write_bytes(bytes(data))

        output = self.directory / "bad-signature.out"
        with self.assertRaises(fmt.SignatureError):
            decrypt(
                tampered,
                output,
                identity=self.identity,
                verify_public_key=self.signer.public_key(),
            )
        self.assertFalse(output.exists())
        self.assert_clean()

        wrong_output = self.directory / "wrong-verifier.out"
        with self.assertRaises(fmt.SignatureError):
            decrypt(
                package,
                wrong_output,
                identity=self.identity,
                verify_public_key=self.other_signer.public_key(),
            )
        self.assertFalse(wrong_output.exists())
        self.assert_clean()

    def test_hard_linked_input_output_rejected(self):
        source = self.directory / "link.src"
        payload = b"do not overwrite me"
        source.write_bytes(payload)
        alias = self.directory / "link.alias"
        os.link(source, alias)
        with self.assertRaises(ValueError):
            encrypt(
                source,
                alias,
                [Recipient.from_public_bytes(self.identity.public_bytes())],
            )
        self.assertEqual(source.read_bytes(), payload)
        self.assertEqual(alias.read_bytes(), payload)
        self.assert_clean()

        package = self.directory / "link.aurelion"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.identity.public_bytes())],
        )
        package_bytes = package.read_bytes()
        decrypt_alias = self.directory / "link-decrypt.alias"
        os.link(package, decrypt_alias)
        with self.assertRaises(ValueError):
            decrypt(package, decrypt_alias, identity=self.identity)
        self.assertEqual(package.read_bytes(), package_bytes)
        self.assertEqual(decrypt_alias.read_bytes(), package_bytes)
        self.assert_clean()

    def test_post_open_check_catches_hard_links_without_cheap_check(self):
        source = self.directory / "open.src"
        payload = b"same inode"
        source.write_bytes(payload)
        alias = self.directory / "open.alias"
        os.link(source, alias)
        with mock.patch.object(core, "_ensure_distinct", lambda *_: None):
            with self.assertRaises(ValueError):
                encrypt(
                    source,
                    alias,
                    [Recipient.from_public_bytes(self.identity.public_bytes())],
                )
            self.assertEqual(source.read_bytes(), payload)
            self.assertEqual(alias.read_bytes(), payload)

            package = self.directory / "open.aurelion"
            encrypt(
                source,
                package,
                [Recipient.from_public_bytes(self.identity.public_bytes())],
            )
            package_bytes = package.read_bytes()
            decrypt_alias = self.directory / "open-decrypt.alias"
            os.link(package, decrypt_alias)
            with self.assertRaises(ValueError):
                decrypt(package, decrypt_alias, identity=self.identity)
            self.assertEqual(package.read_bytes(), package_bytes)
            self.assertEqual(decrypt_alias.read_bytes(), package_bytes)
        self.assert_clean()

    def test_wrap_nonces_are_nonzero_and_distinct(self):
        source = self.directory / "two.src"
        source.write_bytes(b"two recipients")
        package = self.directory / "two.aurelion"
        other = KeyPair.generate()
        encrypt(
            source,
            package,
            [
                Recipient.from_public_bytes(self.identity.public_bytes()),
                Recipient.from_public_bytes(other.public_bytes()),
            ],
        )
        with open(package, "rb") as handle:
            stanzas = fmt.parse_header(handle).stanzas
        self.assertEqual(len(stanzas), 2)
        nonces = [stanza.wrap_nonce for stanza in stanzas]
        self.assertTrue(all(nonce != bytes(fmt.NONCE_SIZE) for nonce in nonces))
        self.assertNotEqual(nonces[0], nonces[1])
        for name, identity in [("alice.out", self.identity), ("bob.out", other)]:
            output = self.directory / name
            decrypt(package, output, identity=identity)
            self.assertEqual(output.read_bytes(), b"two recipients")


if __name__ == "__main__":
    unittest.main()
