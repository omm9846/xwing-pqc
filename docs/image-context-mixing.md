# XWing Image Context Mixing (ICM)

## Random image selection

XWing can randomly select one image from a local catalogue of public stock images:

```bash
xwing encrypt \
  --recipient alice.recipient.json \
  --image-context-random ./stock-images \
  --input report.pdf \
  --output report.pdf.xwing
```

Download images from a source whose licence permits your use, and place the files in `./stock-images`. The selector accepts JPEG, PNG, GIF and WebP files up to 25 MiB each. It ignores hidden files, symlinks, unsupported extensions and invalid image signatures. Selection uses Python's `secrets` module, backed by the operating system's secure random facility. That random selection is not used as key material.

The chosen filename and fingerprint are printed by the encryption command. The package stores the fingerprint in authenticated metadata; it does not embed the image. Keep your own catalogue and licensing records if you need to reproduce the selection or document image provenance. The recipient does not need the catalogue or original image to decrypt.

XWing intentionally does not scrape stock-image websites or fetch arbitrary URLs during encryption. This avoids making encryption depend on an external service, mutable URLs, network availability, redirects or remote content changing. You can maintain a local catalogue using images you have downloaded from public stock libraries.

## Purpose and construction

Image Context Mixing (ICM) is an optional, experimental way to bind a public image file to an XWing package's X-Wing recipient key derivation.

For a selected image, XWing computes:

`SHA3-256("XWing/ImageContext/v1" || 0x00 || file_bytes)`

The lowercase 64-character fingerprint is stored in authenticated package metadata under `xwing_image_context_v1`. For each X-Wing recipient, the fingerprint is appended to the HKDF-SHA-256 `info` input using the context marker byte `0x49` (`I`). Decryption reads the fingerprint from the package metadata; the original image is not needed.

The context is applied only to X-Wing recipient wrapping. Passphrase-only packages cannot use this option. Packages created without ICM retain the existing derivation and remain compatible.

## Security properties and limits

- Public images are observable and reproducible. Hashing them does not create entropy.
- The operating system CSPRNG still generates the package DEK, message identifier, ephemeral X25519 key material and other required random values.
- X-Wing KEM shared-secret material remains the secret input to recipient key derivation.
- ICM does not increase the security level or compensate for a compromised CSPRNG, weak recipient private key, compromised endpoint or broken KEM.
- Anyone with the same exact image bytes can compute the same fingerprint.
- Changing the image changes the context-bound wrapping-key derivation; it does not add a second independent secret.
- The fingerprint is covered by the authenticated package header, so tampering is detected during normal authenticated decryption.
- Decryption does not fetch remote images and does not depend on a stock-image provider being available.

ICM is a research feature and has not received independent cryptographic review. It must not be marketed as a security upgrade, entropy harvesting, or a LavaRand-equivalent entropy source.
