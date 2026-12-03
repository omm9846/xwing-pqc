# Security policy

## Project status

This repository is an experimental cryptographic prototype. It has **not** undergone an independent cryptographic audit, formal verification, FIPS validation or a production penetration test. Do not rely on it to protect high-value, regulated, safety-critical or irreplaceable information.

## Reporting a vulnerability

Please do not publish exploit details or sensitive package/key material in a public issue. Contact the repository owner privately through GitHub to coordinate a responsible disclosure. Include:
- affected commit or version;
- reproducible steps and a minimal test case;
- expected versus actual behavior;
- whether any real data or keys may have been exposed.

Do not submit another person's private files, keys or personal information.

## Known security limitations

1. Private identity files contain plaintext seeds. POSIX files are created with mode 0600; Windows ACLs require separate protection. This is not encrypted key storage.
2. The demo Flask service creates deterministic recipient and signing keys from public names and has no authentication or tenant isolation. It is test-only and must not be deployed.
3. The optional ML guard uses synthetic training data. Its reported training-set performance is not a validated estimate of production error rates.
4. Python-managed objects cannot guarantee complete memory zeroization. Application-level constant-time behavior is not guaranteed.
5. Archived packages do not have forward secrecy against later compromise of a recipient's long-term private key.
6. Signer public-key verification does not establish the real-world identity of the signer unless the key is trusted through an independent identity process.
7. X-Wing is an Internet-Draft construction. This implementation requires interoperability tests against independent reference vectors and review of the exact draft revision.
8. A successful self-authored fuzzing or red-team run is not a security proof.

## Before production use

- Obtain an independent protocol and implementation audit.
- Test against published X-Wing and primitive test vectors.
- Add coverage-guided parser fuzzing and property-based tests.
- Review key generation, storage, backup, rotation and recovery.
- Replace the demo service keys with tenant-scoped KMS/HSM-backed key management and strong authentication.
- Define a versioned, algorithm-agile format and migration plan.
- Complete dependency, packaging, CI and reproducible-build reviews.
- Define data retention, incident response and customer support procedures.
