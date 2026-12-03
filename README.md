# XWing

**XWing** is an experimental post-quantum file-packaging and recipient-delivery prototype.

It currently combines:
- AES-256-GCM for payload encryption;
- X-Wing (ML-KEM-768 + X25519) for recipient key encapsulation;
- ML-DSA-65 for optional package signatures;
- Argon2id for optional passphrase recipients.

> **Security status: research prototype.** XWing has not received an independent cryptographic audit, formal verification, or FIPS 140-3 validation. Do not use it to protect production secrets or safety-critical assets. The package format and key-management model may change.

## Name clarification

The product is named **XWing**. Its key-establishment component uses the separate X-Wing hybrid KEM construction. The shared name is intentional in this prototype, but may create search, standards, trademark, and product-confusion issues; it must not be represented as an official implementation or endorsement by the X-Wing authors or IETF.

## Development

The Python project is in `aurelion/`.

```bash
cd aurelion
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

The CLI is currently invoked as:

```bash
PYTHONPATH=. python -m aurelion --help
```

## Basic use

```bash
PYTHONPATH=. python -m aurelion keygen --out alice.id.json --public alice.pub.json
PYTHONPATH=. python -m aurelion sign-keygen --out release.id.json --public release.pub.json
PYTHONPATH=. python -m aurelion encrypt -r alice.pub.json --sign release.id.json -i release.zip -o release.zip.xwing
PYTHONPATH=. python -m aurelion inspect -i release.zip.xwing
PYTHONPATH=. python -m aurelion decrypt -i release.zip.xwing -I alice.id.json --verify release.pub.json --require-signature -o release.zip
```

Private identity JSON files contain raw seed material. Protect them as private keys: restrict filesystem permissions, encrypt backups, and never commit them to source control. The current implementation does not yet provide encrypted identity files or enterprise key custody.

For packages with multiple passphrase recipients, inspect the package and select the intended stanza with `--passphrase-recipient-id`.

## Security boundaries

- ML-based guard scoring is heuristic triage only. It is not authentication, malware detection assurance, or a replacement for cryptographic verification.
- Signature verification establishes possession of a signing key, not the human or organization identity behind it. Verify signer fingerprints through an independent trusted channel.
- X-Wing is a hybrid KEM; X25519 is not post-quantum. The post-quantum component is relied upon against a future cryptographically relevant quantum adversary.
- Archived ciphertext does not provide forward secrecy against later compromise of a recipient's long-term private key.
- Python-level memory handling cannot promise reliable zeroization.
- Do not expose the demo service to a network. The service endpoints are intentionally disabled pending a proper identity, key-custody, authorization, and deployment design.

## Red-team testing

Run the deterministic mutation campaign from the project directory:

```bash
PYTHONPATH=. python -m aurelion.redteam.hammer
```

A passing local test or mutation campaign is not proof of cryptographic security. Add independent test vectors, coverage-guided fuzzing, cross-implementation interoperability tests, and third-party review before any production claim.

## License

No license has been selected yet. All rights reserved by default until a license is added.
