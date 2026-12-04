import hashlib
import os
import tempfile
import unittest

from aurelion import core, keys
from aurelion.image_context import DOMAIN, fingerprint_file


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

    def test_image_context_package_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "plain.txt")
            image = os.path.join(directory, "context.jpg")
            package = os.path.join(directory, "encrypted.xwing")
            recovered = os.path.join(directory, "recovered.txt")
            with open(source, "wb") as handle:
                handle.write(b"XWing image-context round-trip")
            with open(image, "wb") as handle:
                handle.write(b"licensed public image fixture")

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
