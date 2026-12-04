# Security Policy

## Current status

XWing is experimental research software. It has not received an independent cryptographic audit, formal verification, FIPS 140-3 validation, or a complete cross-implementation interoperability review. Do not use it to protect production secrets or safety-critical information.

The disabled HTTP service must not be deployed. The static web inspector only parses local package structure; it does not decrypt files or verify cryptographic authenticity.

## Reporting a vulnerability

Please do not publish exploit details in a public issue before maintainers have had a reasonable opportunity to investigate.

For a suspected security vulnerability, contact the maintainer privately through the contact information on the project's GitHub profile. Include:

- A concise description of the affected component and version/commit.
- Reproduction steps or a proof of concept that does not expose real secrets.
- Expected and observed behaviour.
- Any known impact and suggested mitigation.

Do not include private keys, production files, personal data or other sensitive material in the report.

## Scope

Security reports are especially relevant to:

- X-Wing key derivation, encapsulation and decapsulation.
- ML-KEM and X25519 input handling.
- ML-DSA signature creation and verification.
- AES-GCM nonce uniqueness, chunk authentication and key derivation.
- Header parsing, CBOR canonicalisation and resource limits.
- Recipient selection and key identifier handling.
- Temporary files, atomic output, file permissions and exception paths.
- Denial-of-service and memory-exhaustion behaviour.

## Disclosure

Please allow time for triage and a coordinated fix before public disclosure. No bounty or guaranteed response time is currently offered.
