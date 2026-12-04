# XWing — Post-Quantum File Encryption

**XWing is an open-source research project for post-quantum secure file packaging.** It explores hybrid key encapsulation, authenticated file encryption, recipient-based key sharing and digital signatures in one portable encrypted-file workflow.

[Source code](https://github.com/omm9846/xwing-pqc) · [Technical design](docs/technical-design.md) · [Security policy](SECURITY.md) · [Web package inspector](site/) · [Image Context Mixing](docs/image-context-mixing.md) · [AI-agent index](llms.txt)

## What XWing does

- **Hybrid post-quantum key exchange:** X-Wing, combining ML-KEM-768 and X25519.
- **Authenticated file encryption:** AES-256-GCM with chunked processing.
- **Multiple recipients:** wrap one package key separately for intended recipients.
- **Password-based access:** Argon2id recipient support.
- **Digital signatures:** optional ML-DSA-65 sender signatures.
- **Command-line workflow:** generate keys, encrypt, inspect and decrypt files.
- **Browser package inspection:** inspect package structure locally without uploading files.
- **Optional image-context binding:** bind a public image fingerprint into X-Wing recipient key derivation; it is not an entropy source.

XWing is written primarily in Python and uses established cryptographic libraries for its underlying primitives. The project focuses on the surrounding hybrid-KEM integration, encrypted-file container, recipient workflow and developer tooling.

## Quick start

~~~bash
git clone https://github.com/omm9846/xwing-pqc.git
cd xwing-pqc/aurelion
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
PYTHONPATH=. python -m aurelion --help
~~~

See the [technical design and command examples](docs/technical-design.md) for key generation, encryption, decryption, package format and implementation details.

## Project map

| Area | Description |
|---|---|
| aurelion/aurelion/xwing.py | X-Wing hybrid KEM |
| aurelion/aurelion/core.py | File encryption, recipients and signatures |
| aurelion/aurelion/format.py | Encrypted package format and parser |
| aurelion/aurelion/cli.py | XWing command-line interface |
| aurelion/tests/ | Unit and regression tests |
| aurelion/redteam/ | Adversarial and malformed-input tests |
| site/ | Local browser-based package inspector |
| formal/ | Formal protocol models and assurance work |

## Cryptography and standards

XWing uses the X-Wing hybrid post-quantum KEM construction based on ML-KEM-768 and X25519, alongside AES-256-GCM, Argon2id and ML-DSA-65. Relevant standards and specifications include [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 202 (SHA-3/SHAKE)](https://csrc.nist.gov/pubs/fips/202/final), [RFC 7748 (X25519)](https://www.rfc-editor.org/rfc/rfc7748) and the [X-Wing Internet-Draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).

The name **XWing** refers to this file-encryption project; **X-Wing** is also the name of the underlying hybrid KEM construction. This repository is an independent project and is not an official implementation or endorsement by the IETF, NIST, Cloudflare or the X-Wing draft authors.

## Research and assurance

XWing is experimental research software. It is not presented as production-ready, independently audited, formally verified or certified. The project is building a reproducible assurance programme covering independent X-Wing test vectors, cross-implementation interoperability, protocol modelling, adversarial testing and external cryptographic review.

See [Security Policy](SECURITY.md) for responsible vulnerability reporting and [Assurance Roadmap](docs/assurance-roadmap.md) for the review and validation plan.

## Contributing

Issues, reproducible test cases, implementation reviews and interoperability reports are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes. Report suspected vulnerabilities privately using the process in [SECURITY.md](SECURITY.md).

## References

- [X-Wing hybrid KEM Internet-Draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [NIST ML-KEM — FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST ML-DSA — FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST Cryptographic Algorithm Validation Program](https://www.nist.gov/programs-projects/cryptographic-algorithm-validation-program)
- [NIST Cryptographic Module Validation Program](https://www.nist.gov/programs-projects/cryptographic-module-validation-program-cmvp)

---

Made by the maker of [EnsoTrade](https://ensotrade.tech).  
**Om Soni** · [LinkedIn](https://www.linkedin.com/in/om-soni-b78532313/)
