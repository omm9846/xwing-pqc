# XWing — Post-Quantum File Encryption

**XWing is an open-source research project for post-quantum secure file packaging.** It explores hybrid key encapsulation, authenticated file encryption, recipient-based key sharing and digital signatures in one portable encrypted-file workflow.

[Source code](https://github.com/omm9846/xwing-pqc) · [Technical design](docs/technical-design.md) · [Security policy](SECURITY.md) · [Web package inspector](site/) · [Image Context Mixing](docs/image-context-mixing.md) · [AI-agent index](llms.txt)

## What XWing does

- **Hybrid post-quantum key encapsulation:** X-Wing, combining ML-KEM-768 and X25519.
- **Authenticated file encryption:** AES-256-GCM with chunked processing.
- **Multiple recipients:** wrap one package key separately for intended recipients.
- **Password-based access:** Argon2id recipient support.
- **Digital signatures:** optional ML-DSA-65 sender signatures.
- **Command-line workflow:** generate keys, encrypt, inspect and decrypt files.
- **Optional image-context binding:** randomly select a public image from a local stock-image catalogue and bind its fingerprint into X-Wing recipient key derivation. This is reproducible public context, not entropy generation.

XWing is written primarily in Python and uses established cryptographic libraries for its underlying primitives. It focuses on the hybrid-KEM integration, encrypted-file container, recipient workflow and developer tooling.

## Quick start

```bash
git clone https://github.com/omm9846/xwing-pqc.git
cd xwing-pqc/aurelion
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
.venv\\Scripts\\Activate.ps1

python -m pip install -r requirements.txt
PYTHONPATH=. python -m aurelion --help
```

### Random image-context encryption

Place licensed JPEG, PNG, GIF or WebP stock images (up to 25 MiB each) in a local directory. XWing chooses one at random:

```bash
PYTHONPATH=. python -m aurelion encrypt \
  --recipient alice.recipient.json \
  --image-context-random ./stock-images \
  --input report.pdf \
  --output report.pdf.xwing
```

The selected filename and SHA3-256 context fingerprint are recorded in the command output; the fingerprint is stored in authenticated package metadata. The image itself is not embedded, and decryption does not need the image or an internet connection.

**Security note:** public images do not create secret entropy or strengthen the cryptographic primitives. XWing continues to rely on OS cryptographic randomness and the X-Wing shared secret. See [ICM design and limits](docs/image-context-mixing.md).

## Project map

| Area | Description |
|---|---|
| `aurelion/aurelion/xwing.py` | X-Wing hybrid KEM |
| `aurelion/aurelion/core.py` | File encryption, recipients and signatures |
| `aurelion/aurelion/format.py` | Encrypted package format and parser |
| `aurelion/aurelion/cli.py` | XWing command-line interface |
| `aurelion/tests/` | Unit, regression and end-to-end tests |
| `aurelion/redteam/` | Adversarial and malformed-input tests |
| `docs/` | Technical design and security research |
| `site/` | Local browser-based package inspector |

## Cryptography and standards

XWing uses the X-Wing hybrid post-quantum KEM construction based on ML-KEM-768 and X25519, alongside AES-256-GCM, Argon2id and ML-DSA-65. Relevant specifications include [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 202 (SHA-3/SHAKE)](https://csrc.nist.gov/pubs/fips/202/final), [RFC 7748 (X25519)](https://www.rfc-editor.org/rfc/rfc7748) and the [X-Wing Internet-Draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).

XWing is an independent project, not an official implementation or endorsement by the IETF, NIST, Cloudflare or the X-Wing draft authors.

## Research and assurance

XWing is experimental research software. It is not presented as production-ready, independently audited, formally verified or certified. The project is building a reproducible assurance programme covering independent X-Wing test vectors, cross-implementation interoperability, protocol modelling, adversarial testing and external cryptographic review.

See [Security Policy](SECURITY.md) and [Assurance Roadmap](docs/assurance-roadmap.md).

## Contributing

Issues, reproducible test cases, implementation reviews and interoperability reports are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes. Report suspected vulnerabilities privately using [SECURITY.md](SECURITY.md).

---

Made by the maker of [EnsoTrade](https://ensotrade.tech).  
**Om Soni** · [LinkedIn](https://www.linkedin.com/in/om-soni-b78532313/)
