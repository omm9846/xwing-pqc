# XWing — Open-Source Post-Quantum File Encryption (X-Wing KEM, ML-KEM-768, ML-DSA-65)

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](.python-version)
[![Security CI](https://github.com/omm9846/xwing-pqc/actions/workflows/security.yml/badge.svg)](https://github.com/omm9846/xwing-pqc/actions/workflows/security.yml)

**XWing is an open-source post-quantum cryptography (PQC) file-encryption tool.** It packages a file into one container that only intended recipients can open, using the **X-Wing hybrid KEM** (ML-KEM-768 + X25519), **AES-256-GCM** authenticated encryption, optional **ML-DSA-65** signatures, and **Argon2id** passphrase recipients.

## What it does

- Encrypts any file into a single `.xwing` package with a fresh random 256-bit data key.
- Wraps that key for each recipient: an **X-Wing public key** (hybrid post-quantum KEM) or an **Argon2id passphrase**.
- Optionally signs the package with **ML-DSA-65** (Dilithium); signatures are verified before plaintext is written.
- Encrypts in authenticated chunks and binds format metadata to prevent tampering.
- Ships a CLI, a red-team harness, and a local browser inspector.

### Optional image context ("ICM")

XWing can bind a **public image** to a package as reproducible, authenticated key-derivation context (`--image-context IMAGE` or `--image-context-random DIRECTORY`). The image is hashed with SHA3-256 and the fingerprint is mixed into X-Wing key wrapping. Images can come from any local catalogue; a test helper demonstrates fetching licence-filtered public images. See [docs/image-context-mixing.md](docs/image-context-mixing.md).

XWing is designed for **quantum-safe file encryption**, **post-quantum secure file sharing**, and **hybrid post-quantum cryptography** built on **NIST FIPS 203 (ML-KEM)** and **NIST FIPS 204 (ML-DSA)**.

## Keywords

`post-quantum cryptography` · `quantum-safe encryption` · `quantum-resistant` · `PQC` · `X-Wing KEM` · `ML-KEM-768` · `Kyber` · `ML-DSA-65` · `Dilithium` · `X25519` · `hybrid KEM` · `AES-256-GCM` · `Argon2id` · `file encryption` · `image context mixing` · `end-to-end encryption` · `NIST FIPS 203` · `NIST FIPS 204` · `cryptography` · `cybersecurity` · `privacy` · `open source`

## Quick start

```bash
git clone https://github.com/omm9846/xwing-pqc.git
cd xwing-pqc
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt

python -m xwing keygen --out alice.id.json --public alice.pub.json
python -m xwing sign-keygen --out release.id.json --public release.pub.json
python -m xwing encrypt -r alice.pub.json --sign release.id.json -i file.zip -o file.zip.xwing
python -m xwing inspect -i file.zip.xwing
python -m xwing decrypt -i file.zip.xwing -I alice.id.json --verify release.pub.json --require-signature -o file.zip
```

Keep identity files private, as you would any private key.

## Verify

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python -m redteam.hammer
PYTHONPATH=. python -m redteam.mathematical
```

## FAQ

**What cryptography does XWing use?** The X-Wing hybrid KEM (ML-KEM-768 + X25519), AES-256-GCM encryption, optional ML-DSA-65 signatures, and Argon2id passphrase recipients.

**Does XWing work with Kyber, ML-KEM, Dilithium, or ML-DSA?** Yes. It uses ML-KEM-768 (the standardized successor to Kyber) and ML-DSA-65 (the standardized successor to Dilithium).

**Can it encrypt large files?** Yes, files are processed in authenticated chunks.

**How does image context work?** An image is hashed with SHA3-256 and its fingerprint is bound into X-Wing key wrapping and authenticated metadata. Decryption reads the fingerprint from the package, so the original image is not needed.

**Is there a web demo?** A static local inspector is provided under `site/`.

## Security

See [SECURITY.md](SECURITY.md) to report vulnerabilities privately.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

---

Made by the maker of [EnsoTrade](https://ensotrade.tech).  
**Om Soni** · [LinkedIn](https://www.linkedin.com/in/om-soni-b78532313/)
