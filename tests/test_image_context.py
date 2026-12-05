import contextlib
import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
import zlib
from unittest import mock

from xwing import core, format as fmt, keys
from xwing.cli import main
from xwing.image_context import DOMAIN, fingerprint_file, select_random_image


def make_png(red):
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xffffffff)

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes([0, red, 40, 80])))
        + chunk(b"IEND", b"")
    )


PNG = make_png(10)
PNG_ALT = make_png(220)
JPEG = b"\xff\xd8\xff" + b"\x00" * 16


class ImageContextTests(unittest.TestCase):
    def test_fingerprint_is_domain_separated_and_reproducible(self):
        with tempfile.TemporaryDirectory() as directory:
            image = os.path.join(directory, "stock-image.jpg")
            content = b"public stock image bytes"
            with open(image, "wb") as handle:
                handle.write(content)
            expected = hashlib.sha3_256(DOMAIN + content).hexdigest()
            self.assertEqual(fingerprint_file(image), expected)
            self.assertEqual(fingerprint_file(image), fingerprint_file(image))

    def test_random_selector_chooses_only_supported_images(self):
        with tempfile.TemporaryDirectory() as directory:
            first = os.path.join(directory, "one.png")
            second = os.path.join(directory, "two.png")
            ignored = os.path.join(directory, "notes.txt")
            for path, data in ((first, PNG), (second, PNG_ALT), (ignored, PNG)):
                with open(path, "wb") as handle:
                    handle.write(data)
            with mock.patch("xwing.image_context.secrets.choice", side_effect=lambda values: values[0]) as chooser:
                selected = select_random_image(directory)
            self.assertEqual(selected, os.path.abspath(first))
            self.assertEqual(len(chooser.call_args.args[0]), 2)

    def test_random_selector_rejects_empty_catalogue(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "no supported image"):
                select_random_image(directory)

    def test_fingerprint_rejects_oversized_and_non_regular_files(self):
        with tempfile.TemporaryDirectory() as directory:
            image = os.path.join(directory, "big.png")
            with open(image, "wb") as handle:
                handle.write(PNG)
            with mock.patch("xwing.image_context.MAX_IMAGE_BYTES", 4):
                with self.assertRaisesRegex(ValueError, "between 1 byte"):
                    fingerprint_file(image)

    def test_image_context_package_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "plain.txt")
            image = os.path.join(directory, "context.jpg")
            package = os.path.join(directory, "encrypted.xwing")
            recovered = os.path.join(directory, "recovered.txt")
            with open(source, "wb") as handle:
                handle.write(b"XWing image-context round-trip")
            with open(image, "wb") as handle:
                handle.write(JPEG)

            recipient = keys.KeyPair.from_seed_bytes(bytes(range(32)))
            fingerprint = fingerprint_file(image)
            result = core.encrypt(
                input=source,
                output=package,
                recipients=[core.Recipient.from_public_bytes(recipient.public_bytes())],
                image_context_path=image,
            )
            self.assertEqual(result["image_context_fingerprint"], fingerprint)
            details = core.inspect(package)
            self.assertEqual(details["aad"][core.IMAGE_CONTEXT_AAD_KEY], fingerprint)

            core.decrypt(input=package, output=recovered, identity=recipient)
            with open(recovered, "rb") as handle:
                self.assertEqual(handle.read(), b"XWing image-context round-trip")

    def test_cli_random_image_encrypt_decrypt_end_to_end(self):
        with tempfile.TemporaryDirectory() as directory:
            catalogue = os.path.join(directory, "catalogue")
            os.mkdir(catalogue)
            source = os.path.join(directory, "original.bin")
            package = os.path.join(directory, "original.bin.xwing")
            recovered = os.path.join(directory, "recovered.bin")
            identity = os.path.join(directory, "recipient.identity.json")
            public = os.path.join(directory, "recipient.public.json")

            with open(source, "wb") as handle:
                handle.write(bytes(range(256)) * 40)
            for name, data in (("stock-a.png", PNG), ("stock-b.png", PNG_ALT)):
                with open(os.path.join(catalogue, name), "wb") as handle:
                    handle.write(data)

            self.assertEqual(main(["keygen", "--out", identity, "--public", public]), 0)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main([
                    "encrypt", "--recipient", public,
                    "--image-context-random", catalogue,
                    "--input", source, "--output", package,
                ])
            self.assertEqual(code, 0)
            encrypted_result = json.loads(output.getvalue())
            self.assertIn(encrypted_result["image_context_selected"], {"stock-a.png", "stock-b.png"})
            self.assertEqual(len(encrypted_result["image_context_fingerprint"]), 64)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["inspect", "--input", package]), 0)
            inspected = json.loads(output.getvalue())
            self.assertEqual(
                inspected["aad"][core.IMAGE_CONTEXT_AAD_KEY],
                encrypted_result["image_context_fingerprint"],
            )

            self.assertEqual(main([
                "decrypt", "--identity", identity,
                "--input", package, "--output", recovered,
            ]), 0)
            with open(source, "rb") as original, open(recovered, "rb") as restored:
                self.assertEqual(original.read(), restored.read())

    def test_tampered_image_context_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "plain.txt")
            image = os.path.join(directory, "context.jpg")
            package = os.path.join(directory, "encrypted.xwing")
            with open(source, "wb") as handle:
                handle.write(b"tamper test")
            with open(image, "wb") as handle:
                handle.write(JPEG)
            recipient = keys.KeyPair.from_seed_bytes(bytes(range(32)))
            core.encrypt(
                input=source,
                output=package,
                recipients=[core.Recipient.from_public_bytes(recipient.public_bytes())],
                image_context_path=image,
            )
            raw = open(package, "rb").read()
            fingerprint = fingerprint_file(image).encode("ascii")
            replacement = (("0" if fingerprint[0:1] != b"0" else "1").encode() + fingerprint[1:])
            tampered = os.path.join(directory, "tampered.xwing")
            with open(tampered, "wb") as handle:
                handle.write(raw.replace(fingerprint, replacement, 1))
            with self.assertRaises((fmt.AuthenticationError, fmt.FormatError)):
                core.decrypt(
                    input=tampered,
                    output=os.path.join(directory, "out.bin"),
                    identity=recipient,
                )

    def test_image_context_requires_xwing_recipient_and_reserved_aad(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "plain.txt")
            image = os.path.join(directory, "context.jpg")
            with open(source, "wb") as handle:
                handle.write(b"passphrase only")
            with open(image, "wb") as handle:
                handle.write(JPEG)
            with self.assertRaisesRegex(ValueError, "X-Wing public-key recipient"):
                core.encrypt(
                    input=source,
                    output=os.path.join(directory, "out.a"),
                    recipients=[core.Recipient.from_passphrase("pw")],
                    image_context_path=image,
                )
            with self.assertRaisesRegex(ValueError, "reserved"):
                core.encrypt(
                    input=source,
                    output=os.path.join(directory, "out.b"),
                    recipients=[core.Recipient.from_passphrase("pw")],
                    aad={core.IMAGE_CONTEXT_AAD_KEY: "0" * 64},
                )

    def test_legacy_package_without_image_context_still_round_trips(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "plain.txt")
            package = os.path.join(directory, "encrypted.xwing")
            recovered = os.path.join(directory, "recovered.txt")
            with open(source, "wb") as handle:
                handle.write(b"legacy-compatible")
            recipient = keys.KeyPair.from_seed_bytes(bytes(range(32)))
            result = core.encrypt(
                input=source,
                output=package,
                recipients=[core.Recipient.from_public_bytes(recipient.public_bytes())],
            )
            self.assertIsNone(result["image_context_fingerprint"])
            core.decrypt(input=package, output=recovered, identity=recipient)
            with open(recovered, "rb") as handle:
                self.assertEqual(handle.read(), b"legacy-compatible")


if __name__ == "__main__":
    unittest.main()
