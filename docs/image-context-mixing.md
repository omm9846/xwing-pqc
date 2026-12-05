# XWing Image Context Mixing (ICM)

Image Context Mixing is an optional, experimental way to bind a **public** image
file to an XWing package's X-Wing recipient key derivation.

> ICM is **not** an entropy source, does **not** increase the security level, and
> does **not** compensate for a weak CSPRNG, a compromised endpoint, or a broken
> KEM. Public images are observable and reproducible; hashing one creates no
> secret. ICM has not received independent cryptographic review.

## What it does

For a selected image, XWing computes:

```
SHA3-256("XWing/ImageContext/v1" || 0x00 || file_bytes)
```

The lowercase 64-character fingerprint is stored in authenticated package
metadata under `xwing_image_context_v1`. For each X-Wing recipient, the
fingerprint is appended to the HKDF-SHA-256 `info` input using the context
marker byte `0x49` (`I`). Decryption reads the fingerprint from the authenticated
metadata; the original image is **not** needed and no image is embedded.

ICM applies only to X-Wing recipient wrapping. Passphrase-only packages cannot
use it. Packages created without ICM keep the existing derivation and remain
compatible.

## Usage

```bash
# Bind a specific public image
python -m xwing encrypt -r alice.pub.json \
  --image-context ./stock-images/a.jpg \
  -i report.pdf -o report.pdf.xwing

# Randomly select from a local catalogue
python -m xwing encrypt -r alice.pub.json \
  --image-context-random ./stock-images \
  -i report.pdf -o report.pdf.xwing
```

The selector accepts JPEG, PNG, GIF and WebP files up to 25 MiB, ignores hidden
files and symlinks, validates magic bytes, and uses `secrets.choice` for
selection. Selection is convenience only and contributes no entropy.

## Images from online sources

Encryption and decryption never fetch remote images or URLs, so they do not
depend on a live service, mutable URLs, redirects, or remote content changing.
The repository ships a **test-only** helper that downloads explicitly CC0 /
Public Domain Mark images from Wikimedia Commons into a temporary catalogue:

```bash
python scripts/fetch_public_images.py image-catalogue
python scripts/live_image_context_test.py
```

Only the `upload.wikimedia.org` host is accepted, with MIME and magic-byte
checks, a 25 MiB cap, and a SHA-256 manifest. Downloaded images are never
committed. The live check runs only in the manual/scheduled workflow, not in the
blocking security CI.

## Security properties

- The OS CSPRNG still generates the DEK, message ID, ephemeral X25519 key, wrap
  nonces, and all other random values.
- The X-Wing KEM shared secret remains the secret input to recipient key
  derivation.
- The fingerprint is covered by the authenticated header, so tampering is
  detected during normal authenticated decryption.
- Anyone with the same exact image bytes can compute the same fingerprint;
  changing the image changes the context-bound derivation but adds no second
  independent secret.
