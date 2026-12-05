# XWing

**XWing** is an experimental post-quantum file-packaging and recipient-delivery prototype.

It currently combines:
- AES-256-GCM for payload encryption;
- X-Wing (ML-KEM-768 + X25519) for recipient key encapsulation;
- ML-DSA-65 for optional package signatures;
- Argon2id for optional passphrase recipients.

> **Security status: research prototype.** XWing has not received an independent cryptographic audit, formal verification, or FIPS 140-3 validation. Do not use it to protect production secrets or safety-critical assets. The package format and key-management model may change.

### Security fixes

- X-Wing decapsulation is now deterministic with implicit rejection; malformed or non-canonical ciphertexts are rejected consistently. Independent test vectors have not been checked yet.
- Package signatures are verified before plaintext is written to disk; an invalid signature leaves no output file.
- Argon2id parameters are fixed, eliminating attacker-controlled memory/time/parallelism settings.
- The ML guard model is pinned and verified by SHA-256; the model path is fixed, and user-supplied model paths are not accepted.

> **Warning: do not send private seeds to any web service.** Identity JSON files contain raw seed material; keep all cryptographic operations local. The CLI is the only supported path for real keys and real data.

## Public research demo

A public research demo is deployed at https://xwing-beta.vercel.app. **All submissions are public**: anything you post to it, including plaintext, public keys, and the seeds accepted by `/decrypt`, must be treated as exposed. `/decrypt` accepting a seed is a demo-only convenience so the demo can be exercised without server-side key custody; it is not a supported key-management model. Never send a real private key to any web service.

The demo enforces a demo-grade in-memory sliding-window rate limit of 100 requests per 60 seconds per client IP. The limit is per serverless instance only: it is not shared across instances, resets on restart, and is no substitute for authentication, authorization, or an edge/WAF rate limit.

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

For packages with multiple passphrase recipients, inspect the package and select the intended stanza with `--passphrase-recipient-id`. Use `--passphrase-stdin` on decrypt to read the passphrase from standard input instead of putting it in shell history or a process argument.

## Security boundaries

- ML-based guard scoring is heuristic triage only. It is not authentication, malware detection assurance, or a replacement for cryptographic verification.
- Signature verification establishes possession of a signing key, not the human or organization identity behind it. Verify signer fingerprints through an independent trusted channel.
- X-Wing is a hybrid KEM; X25519 is not post-quantum. The post-quantum component is relied upon against a future cryptographically relevant quantum adversary.
- Archived ciphertext does not provide forward secrecy against later compromise of a recipient's long-term private key.
- Python-level memory handling cannot promise reliable zeroization.
- The web demo at https://xwing-beta.vercel.app is a public research prototype: all submissions are public, and it must not be used with real keys or sensitive files. The library's built-in `aurelion/service/app.py` remains disabled (all endpoints return 503) pending a proper identity, key-custody, authorization, and deployment design.

## Red-team testing

Run the deterministic mutation campaign from the project directory:

```bash
PYTHONPATH=. python -m redteam.hammer
```

A passing local test or mutation campaign is not proof of cryptographic security. Add independent test vectors, coverage-guided fuzzing, cross-implementation interoperability tests, and third-party review before any production claim.

## License

No license has been selected yet. All rights reserved by default until a license is added.
