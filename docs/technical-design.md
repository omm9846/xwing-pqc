# XWing Technical Design Reference

This document preserves the detailed implementation notes previously published in the README. It describes the current code, not a security proof or certification. For a concise project overview, see [README](../README.md).

**XWing is an experimental, open-source post-quantum file-packaging prototype.** It combines hybrid public-key encapsulation, authenticated symmetric encryption, optional sender signatures, recipient-specific key wrapping, and a bounded binary container format.

> [!WARNING]
> **Research software — not production-ready.** XWing has not undergone an independent cryptographic audit, formal verification, certification, or a complete interoperability review. Do not use it to protect production secrets, regulated data, safety-critical systems, or assets whose compromise would cause harm. Passing tests does not establish cryptographic security.

## What it does

XWing encrypts a file into a single package that can be opened by one or more intended recipients. Each package receives a fresh random 256-bit data-encryption key (DEK). The DEK is wrapped separately for each recipient. The file itself is encrypted in authenticated chunks.

A recipient can be:

- An X-Wing public key (the hybrid ML-KEM-768 + X25519 KEM construction described by the current X-Wing Internet-Draft); or
- A passphrase, processed with Argon2id.

The sender can optionally sign the package using ML-DSA-65. A signed package is not silently treated as verified: decryption requires a verifier public key, and callers can require signatures even when opening unsigned packages would otherwise be allowed.

The current implementation is a Python command-line prototype. Its HTTP demo service is deliberately disabled. A static browser-based package inspector is provided separately; it parses package structure locally and does not upload files.

## Cryptographic construction

This section describes the implementation as it exists today. It is an engineering description, not a proof that the construction is secure.

### 1. Fresh package key

For every encryption operation, XWing obtains:

\[
K_{DEK} \leftarrow \{0,1\}^{256}
\]

from the operating system's cryptographically secure random-number generator. The DEK is held in a mutable byte array where practical and is used to derive separate subkeys. The package also receives a fresh 256-bit message identifier.

A fresh DEK per package is important: the chunk nonce sequence starts from zero for each package, so nonce uniqueness depends on never reusing a DEK for another package.

### 2. Recipient key establishment with X-Wing

X-Wing is a hybrid post-quantum/traditional KEM combining ML-KEM-768 and X25519. It is not an authenticated KEM: a KEM ciphertext alone does not prove who created it. XWing's optional ML-DSA signature is a separate sender-authentication mechanism.

The implementation uses these fixed sizes:

| X-Wing value | Size |
|---|---:|
| Private seed | 32 bytes |
| Public key | 1,216 bytes |
| Ciphertext | 1,120 bytes |
| Shared secret | 32 bytes |
| ML-KEM-768 public key | 1,184 bytes |
| ML-KEM-768 ciphertext | 1,088 bytes |
| X25519 public key / ephemeral public value | 32 bytes |

The private seed is expanded as:

\[
E = \operatorname{SHAKE256}(seed, 96\text{ bytes})
\]

\[
(d,z) = E[0:64], \qquad sk_X = E[64:96]
\]

The first 64 bytes are supplied to ML-KEM-768 deterministic key generation as its two 32-byte seed inputs. The final 32 bytes form the X25519 private scalar. The public key is the concatenation:

\[
pk = pk_M \parallel pk_X
\]

with lengths 1,184 and 32 bytes respectively.

For encapsulation, the sender creates an ephemeral X25519 key pair and performs ML-KEM-768 encapsulation:

\[
(ss_X, ct_X) = \operatorname{X25519-DH}(esk_X, pk_X)
\]

\[
(ss_M, ct_M) = \operatorname{ML\text{-}KEM\text{-}768.Encaps}(pk_M)
\]

The combined shared secret follows the X-Wing draft's combiner:

\[
ss = \operatorname{SHA3\text{-}256}(
ss_M \parallel ss_X \parallel ct_X \parallel pk_X \parallel L
)
\]

where the six-byte domain label is:

\[
L = \texttt{5c2e2f2f5e5c}
\]

The X-Wing ciphertext is:

\[
ct = ct_M \parallel ct_X
\]

**Important:** the X-Wing construction intentionally does not include the ML-KEM ciphertext \(ct_M\) in this combiner. That is a property of the specified construction, not an omission to "fix" casually. The security analysis depends on the specific ML-KEM Fujisaki–Okamoto construction and must not be generalised to arbitrary KEM combinations.

The implementation rejects low-order X25519 inputs when the cryptographic backend reports an all-zero shared secret; it does not substitute fresh random bytes for that failed component. The backend's ML-KEM decapsulation behaviour is relied upon for ML-KEM's specified implicit-rejection handling.

The implementation was reviewed against [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), dated 23 September 2026. The draft is work in progress, not an RFC or an IETF-endorsed standard. Its current Appendix C still marks X-Wing test vectors as TODO, so this repository does not claim an official X-Wing known-answer-vector match. Independent test vectors and cross-implementation interoperability remain release blockers. Record the exact draft revision used for every future review or release.

### 3. Wrapping the DEK for each recipient

For an X-Wing recipient, XWing derives a wrapping key with HKDF-SHA-256 from the 32-byte KEM shared secret. The salt is the package message identifier, and the info string is domain-separated and bound to the recipient stanza, key identifier and X-Wing ciphertext.

The wrapping-key derivation is:

\[
K_{wrap} = \operatorname{HKDF\text{-}SHA256}(
ss, salt=message\_id,
info=\texttt{"aurelion/wrap/v1"} \parallel \texttt{0x58}
\parallel key\_id \parallel ct
)
\]

The DEK is then wrapped with AES-256-GCM using the recipient key identifier as associated data. The wrapped DEK is 48 bytes: 32 bytes of encrypted DEK plus a 16-byte authentication tag. The X-Wing stanza uses a fixed all-zero wrapping nonce; this is safe only under the design assumption that each stanza's derived wrapping key is unique. The KEM ciphertext and recipient key identifier are included in the HKDF info to bind the wrapping key to that stanza.

For a passphrase recipient, the wrapping key is derived using Argon2id with the current creation parameters:

| Parameter | Current value |
|---|---:|
| Memory | 65,536 KiB (64 MiB) |
| Iterations | 3 |
| Parallelism | 1 |
| Salt | 16 random bytes |
| Output | 32 bytes |

The parser enforces bounds on Argon2 parameters to limit attacker-controlled work. Multiple passphrase recipients require an explicit recipient key identifier at decryption time; the implementation does not silently guess which stanza to use.

### 4. Payload encryption

The file payload is encrypted with AES-256-GCM in independently authenticated chunks. The default chunk size is 64 KiB; supported values are bounded between 4 KiB and 1 MiB.

For chunk index \(i\), the 96-bit nonce is:

\[
N_i = \operatorname{I2OSP}(i, 11) \parallel f_i
\]

where \(f_i\) is one byte indicating whether the chunk is the final chunk. Each chunk's associated data binds it to the package header digest, chunk index, total plaintext length and configured chunk size:

\[
AAD_i = H_{header} \parallel \operatorname{I2OSP}(i,8)
\parallel \operatorname{I2OSP}(n,8)
\parallel \operatorname{I2OSP}(c,4)
\]

Every chunk adds a 16-byte GCM tag. The implementation bounds the number of chunks and rejects invalid layouts.

### 5. Header integrity and key commitment

The package header contains recipient stanzas, metadata, chunk parameters, a key commitment and a header MAC.

The key commitment is:

\[
C = \operatorname{SHA256}(D_{commit} \parallel K_{DEK}),
\qquad D_{commit}=\texttt{"aurelion/keycommit/v1"}
\]

Two independent subkeys are derived from the DEK using HKDF-SHA-256 with the package message identifier as salt:

\[
K_{header}=\operatorname{HKDF}(K_{DEK}, message\_id,
\texttt{"aurelion/header-mac/v1"})
\]

\[
K_{payload}=\operatorname{HKDF}(K_{DEK}, message\_id,
\texttt{"aurelion/payload/v1"})
\]

The header MAC is HMAC-SHA-256 over the encoded header prefix. The payload key encrypts the file chunks. The distinct labels are domain separation: they keep keys intended for different purposes from being accidentally interchangeable.

### 6. Optional sender signatures

When signing is enabled, XWing signs a domain-separated message containing the header-prefix digest and a SHA-256 digest of the encrypted payload:

\[
m_{sig} = D_{sig} \parallel H_{header}
\parallel \operatorname{SHA256}(ciphertext)
\]

The signature algorithm is ML-DSA-65. Its current domain string is \(D_{sig}=\texttt{0x01} \parallel \texttt{"aurelion-sig-v1"}\). The signature trailer contains a 32-byte signer key identifier, a four-byte signature length and the signature bytes.

A successful signature check proves that the corresponding signing private key produced the signature, subject to the algorithm and implementation assumptions. It does **not** prove a person's identity by itself. Users must authenticate signer public-key fingerprints through an independent trusted channel.

## Optional public image context (ICM)

XWing supports an optional public image-context fingerprint for X-Wing recipient key wrapping. The CLI accepts `--image-context PATH` or `--image-context-random DIRECTORY`. The latter randomly selects a supported image from a local catalogue (JPEG, PNG, GIF or WebP, up to 25 MiB per file). The implementation hashes the exact file bytes as SHA3-256(`"XWing/ImageContext/v1" || 0x00 || file_bytes`), stores the lowercase fingerprint in authenticated metadata, and appends the decoded fingerprint to the X-Wing recipient HKDF-SHA-256 `info` value with a context marker. Decryption reads the fingerprint from the package and does not need the original image.

Random selection uses the operating system-backed `secrets` module for convenience; the selected public image is still deterministic public context, **not entropy harvesting**. It does not add secret randomness, increase the security level, or compensate for a compromised CSPRNG. The operating system CSPRNG and X-Wing shared secret remain the sources of cryptographic secret material. The option requires at least one X-Wing public-key recipient; passphrase-only packages cannot enable it. See [Image Context Mixing](image-context-mixing.md) for the exact construction and security boundaries.

## Package format

The current version-2 container has the magic value `AUREPKT2`. This is a legacy on-disk identifier from the prototype's earlier internal name. It is retained for compatibility; changing it requires a versioned format migration, not a cosmetic text replacement.

The container is structured as:

1. Fixed prefix: magic, version, flags and suite identifier.
2. Random message identifier and key commitment.
3. Canonical CBOR authenticated metadata map.
4. Recipient count and recipient stanzas.
5. Header extension length (currently zero).
6. Chunk size and original payload length.
7. Header HMAC.
8. AES-256-GCM ciphertext chunks.
9. Optional ML-DSA-65 signature trailer.

Recipient identifiers are 16 bytes. X-Wing recipient identifiers are derived from the public key; passphrase recipient identifiers are random. Duplicate recipient identifiers are rejected both when creating and parsing packages.

The parser enforces limits on header size, metadata count and size, recipient count, key identifier length, KEM ciphertext length, Argon2 work parameters, chunk size and total chunk count. It rejects unknown flags, suites, recipient types and nonzero header extensions.

The format is a project-specific experimental container. It is not HPKE, CMS, age, OpenPGP, a NIST standard, or a drop-in replacement for any of them.

## Implementation layout

The Python project currently lives in `aurelion/`. The product-facing name and CLI are XWing; the Python import namespace and some serialized identifiers retain legacy names pending a deliberate compatibility migration.

| Path | Purpose |
|---|---|
| `aurelion/aurelion/core.py` | File encryption/decryption, recipient stanzas, key derivation, chunk processing and signatures |
| `aurelion/aurelion/xwing.py` | X-Wing key derivation, encapsulation, decapsulation and combiner |
| `aurelion/aurelion/format.py` | Binary package encoding, parsing, canonical metadata and resource limits |
| `aurelion/aurelion/keys.py` | Key generation, serialization, key identifiers and loading |
| `aurelion/aurelion/cli.py` | Command-line interface |
| `aurelion/aurelion/ml/` | Experimental anomaly-scoring research, separate from the cryptographic path |
| `aurelion/redteam/` | Deterministic mutation and malformed-input testing |
| `aurelion/service/` | Disabled HTTP demonstration service |
| `aurelion/tests/` | Unit and regression tests |
| `.github/workflows/security.yml` | CI dependency install, unit tests and mutation campaign |
| `site/` | Static, local-only package inspector |

### Main dependencies

- Python 3.13 in CI.
- [cryptography](https://cryptography.io/) for AES-GCM, HKDF, X25519, ML-KEM and ML-DSA primitives.
- [argon2-cffi](https://argon2-cffi.readthedocs.io/) for Argon2id.
- [cbor2](https://cbor2.readthedocs.io/) for canonical CBOR metadata.
- Flask/Werkzeug for the disabled HTTP demonstration and its local rejection tests.
- NumPy, scikit-learn and joblib for the optional experimental anomaly-scoring module.

XWing delegates low-level cryptographic primitives to its dependencies rather than implementing AES, ML-KEM, ML-DSA, X25519 or SHA-3 from scratch. The X-Wing hybrid composition and file-container protocol are project code and require independent review.

## Install and run

Requirements: Python 3.13 and a supported platform/build of the dependencies.

```bash
git clone https://github.com/omm9846/pqc.git
cd pqc/aurelion
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
PYTHONPATH=. python -m aurelion --help
```

### Generate recipient and signing keys

```bash
PYTHONPATH=. python -m aurelion keygen \
  --out alice.identity.json \
  --public alice.recipient.json

PYTHONPATH=. python -m aurelion sign-keygen \
  --out sender.signing.json \
  --public sender.signer.json
```

Private identity files currently contain raw seed material encoded in JSON. They are created with restrictive permissions where supported, but they are **not encrypted at rest**. Use encrypted storage, protect backups, restrict access and never commit private identity files to source control. The current key format is a prototype, not a hardware-backed key store.

### Encrypt, inspect and decrypt

```bash
PYTHONPATH=. python -m aurelion encrypt \
  --recipient alice.recipient.json \
  --sign sender.signing.json \
  --input report.pdf \
  --output report.pdf.xwing

PYTHONPATH=. python -m aurelion inspect --input report.pdf.xwing

PYTHONPATH=. python -m aurelion decrypt \
  --identity alice.identity.json \
  --verify sender.signer.json \
  --require-signature \
  --input report.pdf.xwing \
  --output report.recovered.pdf
```

The exact CLI flags can be checked with `PYTHONPATH=. python -m aurelion <command> --help`. Passphrase recipients can be supplied with `--passphrase`; if a package has multiple passphrase recipients, select the intended stanza using `--passphrase-recipient-id` with the hexadecimal key identifier shown by `inspect`.

## Web experience

The `site/` directory contains a static package inspector intended for GitHub Pages. It reads only the package header from a file selected in the user's browser, checks structural lengths and displays metadata such as suite, recipients, chunk size and payload size.

- The selected file is processed locally in the browser.
- The site does not upload the file, private keys or passphrases.
- It does not decrypt files, verify the header MAC, verify signatures or establish authenticity.
- A structurally valid package is not necessarily cryptographically valid.
- It is a format-inspection aid, not a secure hosted encryption service.

The GitHub Pages workflow deploys the static `site/` directory. Enable Pages in repository settings and select **GitHub Actions** as the build/deployment source. The site is not a server-side Python deployment.

A future browser encryption/decryption client must use a reviewed, interoperable X-Wing implementation and pass independent known-answer tests. A different browser-native hybrid KEM must not be substituted and labelled X-Wing merely because it combines ML-KEM and X25519.

## Security model and limitations

### Intended protections

Subject to correct implementation, uncompromised endpoints and secure key handling, the design aims to provide:

- Confidentiality of encrypted payload chunks against parties without an intended recipient secret.
- Detection of modification, truncation and reordering of authenticated chunks.
- Header integrity after successful DEK recovery.
- Optional sender-key authentication through ML-DSA-65 signatures.
- Recipient-specific DEK wrapping for multiple recipients.
- Bounded parsing and bounded Argon2id parameters to reduce resource-exhaustion exposure.

### What it does not provide

- **No authenticated KEM:** X-Wing does not authenticate the sender. Use and verify a trusted ML-DSA signer key when sender authentication is required.
- **No forward secrecy for archived packages:** later compromise of a recipient's long-term private key can expose old packages encrypted to that key.
- **No endpoint protection:** malware, compromised operating systems, screen capture, memory inspection and stolen private keys are outside the package format's protection.
- **No traffic-analysis protection:** package size, timing, recipient count and visible header fields may reveal information.
- **No secure deletion:** removing a file does not guarantee erasure from SSDs, backups, snapshots or filesystem journals.
- **No guaranteed zeroization:** Python and its dependencies may create immutable copies and internal buffers that cannot be reliably wiped.
- **No encrypted private-key storage:** identity JSON files contain plaintext seed material.
- **No availability guarantee:** an attacker can still consume resources or prevent delivery.
- **No compliance claim:** this project is not FIPS 140-3 validated, certified, or approved for regulated use.
- **No production audit:** no independent cryptographic audit or formal verification has been completed.

### Security strength is not one interchangeable number

ML-KEM-768 is a FIPS 203 parameter set in NIST security category 3. The X-Wing draft describes its hybrid construction as targeting roughly 128-bit security and informally relies on SHA-3 plus either the X25519 or ML-KEM component remaining secure. The classical X25519 component is not post-quantum. Do not describe the complete file format as "256-bit quantum security" merely because AES-256-GCM is used for the payload.

ML-DSA-65 is specified by FIPS 204. Using a standardised primitive does not make this surrounding protocol, file format, implementation or deployment FIPS validated.

### Experimental ML guard

The optional `ml/` module scores package characteristics using a machine-learning model. It is not part of encryption, decryption, authentication or signature verification. It must never be treated as malware detection, a cryptographic control or a reason to accept a package that fails cryptographic verification.

The model was trained on synthetic project data. Its measured performance is not evidence of real-world detection rates. The model file uses a Python object-serialization format; load only the trusted model distributed with the project because loading untrusted joblib/pickle data can execute code.

### HTTP service

The former demo service generated private keys deterministically from public strings. That design was unsafe. Its encryption, decryption and guard endpoints are therefore disabled and return HTTP 503. Do not expose or deploy it. A real network service needs a new design for identity provisioning, key custody, authentication, authorization, abuse controls, rate limits, logging, secure upload handling and operational isolation.

## Testing and adversarial evaluation

Run the test suite from the Python project directory:

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python -m redteam.hammer
PYTHONPATH=. python -m redteam.barrage --seeds 2 --attacks 120
PYTHONPATH=. python -m redteam.web_attacks
```

The repository includes regression tests for:

- X-Wing key sizes and encapsulation/decapsulation round trips.
- Deterministic private-seed expansion.
- Empty, small and multi-chunk payloads.
- Multiple public-key recipients and passphrase recipients.
- Signed and unsigned packages.
- Wrong signer, wrong recipient and incorrect passphrase.
- Header and ciphertext tampering.
- Truncation and malformed package structure.
- Key commitment and authenticated chunk-size fields.
- Duplicate recipient identifiers.
- Ambiguous passphrase-recipient selection.
- Required-signature policy.
- Metadata validation.

The deterministic red-team harness mutates valid packages and exercises format, cryptographic, resource and behavioural failure paths. The multi-seed barrage runs additional adaptive mutations across independently seeded campaigns. The HTTP harness checks that the disabled demo endpoints continue to reject requests without echoing submitted data. CI runs all three campaigns in addition to the unit/regression suite.

A passing campaign means only that the tested inputs were rejected or handled as expected under the harness's oracle. It does not prove that every attack class is covered, that the oracle is complete, or that the cryptography is secure. The project still needs independent X-Wing known-answer vectors, cross-implementation interoperability, coverage-guided parser fuzzing, property-based testing, fault injection, cross-platform testing and independent review.

## Reproducibility and research roadmap

The next technical milestones are:

1. Pin and record exact dependency versions and cryptographic backend details for each release.
2. Add independent X-Wing known-answer tests and compare against at least one independent implementation.
3. Add ML-DSA-65 known-answer tests and signature malformed-input tests.
4. Add coverage-guided fuzzing for the binary parser and CBOR metadata decoder.
5. Add property-based tests for chunk boundaries, empty files, maximum limits and recipient combinations.
6. Add fault-injection tests for partial writes, disk-full conditions, interrupted processes and atomic rename behaviour.
7. Test on Linux, Windows and macOS, including filesystem permission differences.
8. Review all exception paths and secret lifetime handling.
9. Replace the disabled service only after a threat model and key-custody architecture are reviewed.
10. Obtain an independent cryptographic and implementation audit before considering production use.

## References

- [X-Wing: general-purpose hybrid post-quantum KEM — current Internet-Draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 202 — SHA-3 and SHAKE](https://csrc.nist.gov/pubs/fips/202/final)
- [RFC 7748 — X25519](https://www.rfc-editor.org/rfc/rfc7748)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [NIST SP 800-132 — Password-Based Key Derivation](https://csrc.nist.gov/pubs/sp/800/132/final)

---

Made by the maker of [EnsoTrade](https://ensotrade.tech).  
**Om Soni** · [LinkedIn](https://www.linkedin.com/in/om-soni-b78532313/)
