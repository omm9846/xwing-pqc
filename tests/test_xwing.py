import tempfile
import unittest
from pathlib import Path

from xwing import AAD, KeyPair, Recipient, SignKeyPair, core, decrypt, encrypt, inspect
from xwing import format as fmt


class XWingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.alice = KeyPair.generate()
        self.bob = KeyPair.generate()
        self.signer = SignKeyPair.generate()
        self.other_signer = SignKeyPair.generate()

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def test_xwing_round_trip(self):
        public = self.alice.public_key()
        shared, ciphertext = public.encapsulate()
        self.assertEqual(len(shared), 32)
        self.assertEqual(len(ciphertext), 1120)
        self.assertEqual(self.alice.private().decapsulate(ciphertext), shared)

    def test_xwing_seed_is_deterministic(self):
        seed = bytes(range(32))
        first = KeyPair.from_seed_bytes(seed)
        second = KeyPair.from_seed_bytes(seed)
        self.assertEqual(first.public_bytes(), second.public_bytes())
        self.assertEqual(len(first.public_bytes()), 1216)

    def test_xwing_low_order_x25519_ciphertext_is_deterministic(self):
        _, ciphertext = self.alice.public_key().encapsulate()
        # RFC 7748 gives an all-zero X25519 shared secret for low-order inputs.
        # Decapsulation must fold that value in deterministically, never raise
        # or substitute random bytes.
        malformed = ciphertext[:-32] + bytes(32)
        first = self.alice.private().decapsulate(malformed)
        second = self.alice.private().decapsulate(malformed)
        self.assertEqual(len(first), 32)
        self.assertEqual(first, second)

    def test_xwing_rejects_low_order_recipient_public_key(self):
        public_bytes = self.alice.public_bytes()[:-32] + bytes(32)
        with self.assertRaises(ValueError):
            core.XWingPublicKey(public_bytes).encapsulate()

    def test_round_trip_small_and_empty(self):
        for name, payload in [("small.bin", b"xwing" * 17), ("empty.bin", b"")]:
            source = self.write(name, payload)
            package = self.directory / (name + ".xwing")
            encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
            output = self.directory / (name + ".out")
            result = decrypt(package, output, identity=self.alice)
            self.assertEqual(output.read_bytes(), payload)
            self.assertFalse(result["signed"])

    def test_round_trip_multi_chunk(self):
        payload = bytes(range(256)) * 900
        source = self.write("large.bin", payload)
        package = self.directory / "large.xwing"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.alice.public_bytes())],
            aad=AAD(name="large.bin", origin="test"),
            chunk_size=4096,
        )
        output = self.directory / "large.out"
        decrypt(package, output, identity=self.alice)
        self.assertEqual(output.read_bytes(), payload)

    def test_signed_round_trip_and_wrong_signer(self):
        source = self.write("signed.bin", b"authenticate me")
        package = self.directory / "signed.xwing"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.alice.public_bytes())],
            signer=self.signer,
        )
        output = self.directory / "signed.out"
        result = decrypt(
            package, output, identity=self.alice, verify_public_key=self.signer.public_key()
        )
        self.assertTrue(result["verified"])
        self.assertEqual(output.read_bytes(), b"authenticate me")
        with self.assertRaises(fmt.SignatureError):
            decrypt(
                package,
                self.directory / "bad.out",
                identity=self.alice,
                verify_public_key=self.other_signer.public_key(),
            )

    def test_passphrase_recipient(self):
        source = self.write("secret.bin", b"passphrase payload")
        package = self.directory / "secret.xwing"
        encrypt(source, package, [Recipient.from_passphrase("correct horse")])
        output = self.directory / "secret.out"
        decrypt(package, output, passphrase="correct horse")
        self.assertEqual(output.read_bytes(), b"passphrase payload")
        with self.assertRaises(fmt.AuthenticationError):
            decrypt(
                package,
                self.directory / "wrong.out",
                passphrase="wrong horse",
            )

    def test_multi_recipient(self):
        source = self.write("shared.bin", b"for two recipients")
        package = self.directory / "shared.xwing"
        encrypt(
            source,
            package,
            [
                Recipient.from_public_bytes(self.alice.public_bytes()),
                Recipient.from_public_bytes(self.bob.public_bytes()),
            ],
        )
        for name, identity in [("alice.out", self.alice), ("bob.out", self.bob)]:
            output = self.directory / name
            decrypt(package, output, identity=identity)
            self.assertEqual(output.read_bytes(), b"for two recipients")

    def test_wrong_recipient(self):
        source = self.write("private.bin", b"alice only")
        package = self.directory / "private.xwing"
        encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
        with self.assertRaises(fmt.NoRecipientError):
            decrypt(package, self.directory / "nope.out", identity=self.bob)

    def test_tamper_header_and_payload(self):
        source = self.write("tamper.bin", b"do not modify")
        package = self.directory / "tamper.xwing"
        encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
        details = inspect(package)
        original = package.read_bytes()
        header_tampered = bytearray(original)
        header_tampered[20] ^= 1
        package.write_bytes(header_tampered)
        with self.assertRaises(fmt.AuthenticationError):
            decrypt(package, self.directory / "header.out", identity=self.alice)
        payload_tampered = bytearray(original)
        payload_tampered[details["header_end"]] ^= 1
        package.write_bytes(payload_tampered)
        with self.assertRaises(fmt.AuthenticationError):
            decrypt(package, self.directory / "payload.out", identity=self.alice)

    def test_truncated_package(self):
        source = self.write("truncate.bin", b"truncate me")
        package = self.directory / "truncate.xwing"
        encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
        package.write_bytes(package.read_bytes()[:-4])
        with self.assertRaises(fmt.FormatError):
            decrypt(package, self.directory / "truncated.out", identity=self.alice)

    def test_inspect(self):
        source = self.write("inspect.bin", b"inspect")
        package = self.directory / "inspect.xwing"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.alice.public_bytes())],
            signer=self.signer,
            aad=AAD(name="inspect.bin"),
        )
        details = inspect(package)
        self.assertTrue(details["signed"])
        self.assertEqual(details["payload_len"], 7)
        self.assertEqual(details["aad"], {"name": "inspect.bin"})
        self.assertEqual(details["recipients"][0]["type"], "XWing")


    def test_signed_package_requires_verifier(self):
        source = self.write("mustverify.bin", b"verify me")
        package = self.directory / "mustverify.xwing"
        encrypt(
            source,
            package,
            [Recipient.from_public_bytes(self.alice.public_bytes())],
            signer=self.signer,
        )
        with self.assertRaises(fmt.SignatureError):
            decrypt(package, self.directory / "unverified.out", identity=self.alice)

    def test_chunk_size_is_authenticated_for_empty_payload(self):
        package = self.directory / "empty.xwing"
        encrypt(
            self.write("empty.bin", b""),
            package,
            [Recipient.from_public_bytes(self.alice.public_bytes())],
        )
        data = bytearray(package.read_bytes())
        data[-44:-40] = (8192).to_bytes(4, "big")
        package.write_bytes(data)
        with self.assertRaises(fmt.AuthenticationError):
            decrypt(package, self.directory / "empty.out", identity=self.alice)

    def test_key_commitment_is_authenticated(self):
        source = self.write("commit.bin", b"commitment")
        package = self.directory / "commit.xwing"
        encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
        data = bytearray(package.read_bytes())
        data[46] ^= 1
        package.write_bytes(data)
        with self.assertRaises(fmt.AuthenticationError):
            decrypt(package, self.directory / "commit.out", identity=self.alice)


    def test_multiple_passphrase_recipients_require_selector(self):
        source = self.write("multi-pass.bin", b"two passphrases")
        package = self.directory / "multi-pass.xwing"
        first_id = b"1" * fmt.KEY_ID_SIZE
        second_id = b"2" * fmt.KEY_ID_SIZE
        encrypt(
            source,
            package,
            [
                Recipient.from_passphrase("first secret", key_id=first_id),
                Recipient.from_passphrase("second secret", key_id=second_id),
            ],
        )
        with self.assertRaises(fmt.NoRecipientError):
            decrypt(package, self.directory / "ambiguous.out", passphrase="second secret")
        output = self.directory / "selected.out"
        decrypt(
            package,
            output,
            passphrase="second secret",
            passphrase_key_id=second_id,
        )
        self.assertEqual(output.read_bytes(), b"two passphrases")
        with self.assertRaises(fmt.AuthenticationError):
            decrypt(
                package,
                self.directory / "wrong-selected.out",
                passphrase="first secret",
                passphrase_key_id=second_id,
            )

    def test_duplicate_recipient_ids_rejected_before_package_write(self):
        source = self.write("duplicate-id.bin", b"duplicate ids")
        package = self.directory / "duplicate-id.xwing"
        shared_id = b"D" * fmt.KEY_ID_SIZE
        with self.assertRaises(ValueError):
            encrypt(
                source,
                package,
                [
                    Recipient.from_passphrase("one", key_id=shared_id),
                    Recipient.from_passphrase("two", key_id=shared_id),
                ],
            )
        self.assertFalse(package.exists())

    def test_unsigned_package_is_not_reported_as_verified(self):
        source = self.write("unsigned.bin", b"not signed")
        package = self.directory / "unsigned.xwing"
        encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
        result = decrypt(
            package,
            self.directory / "unsigned.out",
            identity=self.alice,
            verify_public_key=self.signer.public_key(),
        )
        self.assertFalse(result["verified"])
        self.assertFalse(result["signed"])

    def test_signature_policy_rejects_unsigned_package(self):
        source = self.write("policy.bin", b"signature policy")
        package = self.directory / "policy.xwing"
        encrypt(source, package, [Recipient.from_public_bytes(self.alice.public_bytes())])
        with self.assertRaises(fmt.SignatureError):
            decrypt(
                package,
                self.directory / "policy.out",
                identity=self.alice,
                require_signature=True,
            )
        self.assertFalse((self.directory / "policy.out").exists())

    def test_aad_rejects_duplicates_and_nonStrings(self):
        with self.assertRaises(ValueError):
            AAD.from_pairs(["a=1", "a=2"])
        with self.assertRaises(fmt.FormatError):
            fmt.validate_aad({"a": 1})
        with self.assertRaises(fmt.FormatError):
            fmt.validate_aad({("tuple",): "x"})


if __name__ == "__main__":
    unittest.main()
