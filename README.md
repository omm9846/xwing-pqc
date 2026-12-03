# AURELION (working name)

> Research prototype for recipient-based encrypted file packages using hybrid post-quantum key establishment.

**Status: experimental. Not audited. Do not use for production or irreplaceable data.**

AURELION packages a file into an authenticated encrypted container. It creates a fresh data-encryption key per package, encrypts the payload with AES-256-GCM in chunks, wraps the data key for each recipient using a custom implementation of the X-Wing hybrid KEM composition, and can sign the package using ML-DSA-65.

This repository is an engineering prototype, not a new cipher and not a certified cryptographic product.

## Current design

- Payload encryption: AES-256-GCM, chunked streaming.
- Recipient key establishment: X-Wing composition of ML-KEM-768 and X25519.
- Optional passphrase recipient: Argon2id-derived wrapping key.
- Optional sender signature: ML-DSA-65.
- Header: strict binary framing with canonical CBOR metadata.
- Failure handling: authenticated chunks and metadata; temporary output followed by atomic replacement.
- Experimental package triage: optional ML-based anomaly scoring. This is not authentication or malware detection.

The X-Wing construction is currently described in an IETF Internet-Draft, not a published RFC. The protocol and this implementation need independent review and algorithm-agility planning before any production claim.

## Install for development

Requires Python 3.12+ and a recent `cryptography` release exposing ML-KEM and ML-DSA APIs.

~~~powershell
cd aurelion
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
~~~

On macOS/Linux, activate with `source .venv/bin/activate`.

Optional components:

~~~bash
python -m pip install -e ".[guard]"     # experimental anomaly-scoring component
python -m pip install -e ".[service]"   # local demo HTTP service only
python -m pip install -e ".[dev]"      # test and development tools
~~~

## Quick start

Generate a recipient identity and public key:

~~~bash
aurelion keygen --out alice.id.json --public alice.pub.json
~~~

Generate a separate signing identity:

~~~bash
aurelion sign-keygen --out release.id.json --public release.pub.json
~~~

Encrypt for a recipient and sign the package:

~~~bash
aurelion encrypt -r alice.pub.json --sign release.id.json -i release.zip -o release.zip.aurelion
~~~

Verify the signature and decrypt:

~~~bash
aurelion decrypt -i release.zip.aurelion -I alice.id.json --verify release.pub.json -o release.zip
~~~

Passphrases are prompted interactively; do not put secrets directly in shell arguments. For multiple passphrase recipients, use `--passphrase-recipient-id` with the recipient ID reported by package inspection.

## Key handling limitations

- Identity JSON currently contains the raw private seed, base64-encoded. On POSIX systems, newly written identity files are created with owner-only permissions (0600). This is not encryption at rest.
- Windows users must protect identity files using restrictive NTFS ACLs. Prefer a future OS key store, hardware-backed key or KMS/HSM integration for serious deployments.
- Back up private identities securely. Losing a recipient key means previously encrypted packages may be unrecoverable.
- A valid signature proves possession of the corresponding signing key. It does not, by itself, prove a real-world sender identity. Verify signer fingerprints through a trusted out-of-band process or trusted directory.

## Important limitations

- No independent cryptographic audit or formal verification has been completed.
- No FIPS 140-3 validation is claimed.
- X-Wing is an Internet-Draft construction, not an IETF RFC.
- No forward secrecy for archived packages if a recipient's long-term private key is later compromised.
- No revocation of plaintext or packages already copied by recipients.
- Python cannot guarantee complete secret zeroization or constant-time behavior for application-level operations.
- The HTTP service uses deterministic test identities and is an adversarial-test fixture. **Never expose it to a network or use it with real files or keys.**
- The ML guard is trained on synthetic data and does not have a demonstrated real-world false-negative/false-positive rate. It is optional triage only and must never replace cryptographic verification or format validation.

## Tests

~~~bash
python -m unittest discover -s tests -v
python -m redteam.hammer
~~~

The red-team harness is a regression suite authored with this project. Passing it is useful but is not independent evidence of security. Add external test vectors, property-based tests, coverage-guided fuzzing and third-party review before any production deployment.

## Security

Read [SECURITY.md](SECURITY.md) before handling real data. Please report suspected vulnerabilities privately rather than publishing exploit details before a fix is available.

## License

No license has been added yet. Until one is selected and committed, do not assume the code is licensed for reuse or commercial redistribution.
