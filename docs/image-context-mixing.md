# XWing Image Context Mixing (ICM)

## Purpose

Image Context Mixing (ICM) is an optional, experimental way to bind a public image file to an XWing package's X-Wing recipient key derivation.

It is **not** a random-number generator, entropy source, secret, password, or substitute for operating-system cryptographic randomness. Public stock images are observable and reproducible. Hashing them does not create entropy.

## Construction

When the CLI receives `--image-context PATH`:

1. XWing reads the exact image file bytes in bounded chunks.
2. It computes a domain-separated SHA3-256 fingerprint:

   `SHA3-256("XWing/ImageContext/v1" || 0x00 || file_bytes)`

3. The lowercase 64-character fingerprint is stored in authenticated package metadata under `xwing_image_context_v1`.
4. For each X-Wing recipient, the fingerprint is appended to the HKDF-SHA-256 `info` input using the context marker byte `0x49` (`I`). This is public context binding; the KEM shared secret remains the secret input.
5. Decryption reads the fingerprint from the authenticated package metadata. The original image is not needed to decrypt.

The context is applied only to X-Wing recipient wrapping. Passphrase-only packages cannot use this option. Packages created without ICM retain the existing derivation and remain compatible.

## Example

```bash
xwing encrypt \
  --recipient alice.recipient.json \
  --image-context licensed-stock-image.jpg \
  --input report.pdf \
  --output report.pdf.xwing
```

The image file is not embedded in the encrypted package and is not uploaded by XWing. The package stores only its fingerprint. Use images you are licensed to use and preserve their source and license information separately if required.

## Security properties and limits

- The operating system CSPRNG still generates the package DEK, message identifier, ephemeral X25519 key material and other required random values.
- X-Wing KEM shared-secret material remains the secret input to recipient key derivation.
- The image fingerprint is public, deterministic context. It does not increase entropy or security strength.
- ICM does not rescue a compromised or predictable CSPRNG, weak recipient private key, compromised endpoint, or broken KEM.
- Anyone with the same exact image bytes can compute the same fingerprint.
- Changing the image changes the context-bound wrapping key derivation; it does not add a second independent secret.
- The fingerprint is covered by the authenticated package header, so tampering is detected during normal authenticated decryption.
- Decryption does not fetch remote images and does not depend on a stock-image provider being available.

ICM is a research feature and has not received independent cryptographic review. It must not be marketed as a security upgrade, entropy harvesting, or a LavaRand-equivalent entropy source.
