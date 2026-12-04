"""Live-image integration tests. Requires XWING_IMAGE_CATALOGUE from the CI fetch step."""
import hashlib
import json
import os
import pathlib
import shutil
import tempfile

from aurelion import core, format as fmt, keys
from aurelion.image_context import fingerprint_file, select_random_image

def main():
    catalogue = pathlib.Path(os.environ.get("XWING_IMAGE_CATALOGUE", "image-catalogue"))
    manifest = json.loads((catalogue / "manifest.json").read_text(encoding="utf-8"))
    images = [(catalogue / item["filename"]).resolve() for item in manifest["images"]]
    if len(images) < 2:
        raise SystemExit("live integration requires at least two fetched images")
    for item, path in zip(manifest["images"], images):
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != item["sha256"]:
            raise SystemExit("downloaded image checksum differs from manifest")
    selected = pathlib.Path(select_random_image(catalogue)).resolve()
    if selected not in images:
        raise SystemExit("selector returned an image outside the fetched catalogue")

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        plain = root / "input.bin"
        package = root / "sealed.xwing"
        recovered = root / "recovered.bin"
        identity = keys.KeyPair.generate()
        original = os.urandom(131071)
        plain.write_bytes(original)
        encrypted = core.encrypt(
            input=plain, output=package,
            recipients=[core.Recipient.from_public_bytes(identity.public_bytes())],
            image_context_path=selected,
        )
        details = core.inspect(package)
        fingerprint = fingerprint_file(selected)
        if encrypted["image_context_fingerprint"] != fingerprint:
            raise SystemExit("reported image fingerprint mismatch")
        if details["aad"].get(core.IMAGE_CONTEXT_AAD_KEY) != fingerprint:
            raise SystemExit("package metadata did not preserve the image fingerprint")

        # Decryption must not need the source image or a live image website.
        for image_path in images:\n            image_path.unlink()
        core.decrypt(input=package, output=recovered, identity=identity)
        if recovered.read_bytes() != original:
            raise SystemExit("live-image round trip changed plaintext")

        # Altering the authenticated image context must prevent key recovery.
        tampered = root / "tampered.xwing"
        raw = package.read_bytes()
        marker = fingerprint.encode("ascii")
        replacement = (("0" if fingerprint[0] != "0" else "1") + fingerprint[1:]).encode("ascii")
        if marker not in raw:
            raise SystemExit("fingerprint not found in package encoding")
        tampered.write_bytes(raw.replace(marker, replacement, 1))
        try:
            core.decrypt(input=tampered, output=root / "should-not-exist", identity=identity)
        except (fmt.AuthenticationError, fmt.FormatError):
            pass
        else:
            raise SystemExit("tampered image context unexpectedly decrypted")

        report = {
            "status": "passed",
            "source": manifest["source"],
            "images_fetched": len(images),
            "selected_image": selected.name,
            "image_fingerprint_sha3_256": fingerprint,
            "plaintext_sha256": hashlib.sha256(original).hexdigest(),
            "recovered_sha256": hashlib.sha256(recovered.read_bytes()).hexdigest(),
            "decryption_without_source_image": True,
            "tampered_context_rejected": True,
            "note": "Integration evidence only; not a cryptographic audit or proof of security.",
        }
        pathlib.Path("image-context-live-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
