# XWing — Open-Source Post-Quantum File Encryption (X-Wing KEM, ML-KEM-768, ML-DSA-65)

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](.python-version)
[![Security CI](https://github.com/omm9846/xwing-pqc/actions/workflows/security.yml/badge.svg)](https://github.com/omm9846/xwing-pqc/actions/workflows/security.yml)

**XWing is an open-source post-quantum cryptography (PQC) file-encryption prototype.** It packages a file into one container that only intended recipients can open, using the **X-Wing hybrid KEM** (ML-KEM-768 + X25519), **AES-256-GCM** authenticated encryption, optional **ML-DSA-65** signatures, and **Argon2id** passphrase recipients.

> [!WARNING]
> **Research software — not production-ready.** XWing has not had an independent cryptographic audit, formal verification, FIPS 140-3 validation, or a complete interoperability review. Do not use it for production secrets, regulated data, or safety-critical systems. Passing tests does not prove cryptographic security.

## What it does

- Encrypts any file into a single `.xwing` package with a fresh random 256-bit data key.
- Wraps that key for each recipient: an **X-Wing public key** (hybrid post-quantum KEM) or an **Argon2id passphrase**.
- Optionally signs the package with **ML-DSA-65** (Dilithium); signatures are verified before plaintext is written.
- Encrypts in authenticated chunks and binds format metadata to prevent tampering.
- Ships a CLI, a red-team harness, and a local browser inspector. The HTTP demo is intentionally disabled.

### Optional image context ("ICM")

XWing can bind a **public image** to a package as reproducible, authenticated key-derivation context (`--image-context IMAGE` or `--image-context-random DIRECTORY`). The image is hashed with SHA3-256 and the fingerprint is mixed into X-Wing key wrapping. This is **not** entropy, **not** a security upgrade, and it never fetches remote URLs during encryption or decryption. See [docs/image-context-mixing.md](docs/image-context-mixing.md).

XWing is designed for **quantum-safe file encryption**, **post-quantum secure file sharing**, and research into **hybrid post-quantum cryptography** built on **NIST FIPS 203 (ML-KEM)** and **NIST FIPS 204 (ML-DSA)**.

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

Identity files contain raw key material. Treat them as private keys, keep them local, and never send them to a web service.

## Verify

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python -m redteam.hammer
PYTHONPATH=. python -m redteam.mathematical
```

## FAQ

**Is XWing quantum-safe?** Its key exchange uses the X-Wing hybrid KEM, combining ML-KEM-768 (post-quantum) with X25519 (classical). X25519 is not post-quantum; it is retained for defence in depth.

**Does XWing work with Kyber, ML-KEM, Dilithium, or ML-DSA?** Yes. It uses ML-KEM-768 (the standardized successor to Kyber) and ML-DSA-65 (the standardized successor to Dilithium).

**Is XWing production-ready?** No. It is experimental research software pending an independent audit and real key management.

**Can it encrypt large files?** Yes, files are processed in authenticated chunks, but the container format is still a prototype.

**Is there a web demo?** The HTTP service is deliberately disabled; a static local inspector is provided under `site/`.

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately as described there. This project is a **post-quantum cryptography research prototype**, not a certified or audited product.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

---

Made by the maker of [EnsoTrade](https://ensotrade.tech).  
**Om Soni** · [LinkedIn](https://www.linkedin.com/in/om-soni-b78532313/)
