# XWing Assurance Roadmap

This roadmap describes evidence the project intends to build. It is not a claim that any item is complete.

## 1. Reproducible implementation testing
- Run unit, regression, malformed-input and red-team mutation tests in GitHub Actions.
- Exercise complete CLI flows, including random image-context selection, encryption, package inspection and decryption.
- Retain test logs and release artifacts for reproducibility.
- Add coverage-guided fuzzing for the package parser and metadata decoder.

## 2. Protocol specification and vectors
- Freeze a versioned package-format and transcript specification.
- Specify exact domain-separation strings, canonical metadata encoding, nonce construction, chunk AAD, key commitment and signature coverage.
- Publish deterministic test vectors for package creation, key derivation and failure cases.
- Compare X-Wing behavior against independent vectors and implementations when authoritative vectors are available.

## 3. Interoperability
- Build or identify a second independent implementation.
- Exchange packages in both directions and verify identical parsing, recipient selection, decryption and signature behavior.
- Test malformed, truncated, reordered, tampered and unknown-extension packages.
- Record exact dependency versions, draft revisions and platform details.

## 4. Formal analysis
- Model the protocol's intended confidentiality, recipient isolation, integrity and signature-authentication properties using a protocol-analysis tool such as Tamarin or ProVerif.
- State assumptions explicitly, including KEM security, CSPRNG quality, endpoint integrity and key authentication.
- Treat a protocol model as evidence about the model—not proof that the Python implementation is correct.
- Consider implementation-level verification only after the protocol and format are stable.

## 5. Independent review
- Commission an independent cryptographic design and implementation review by qualified specialists.
- Publish the scope, reviewer identity, commit or release reviewed, findings, remediation status and limitations where permitted.
- Do not describe internal tests, automated scans or community feedback as an independent audit.

## 6. Standards and certification pathway
- Distinguish algorithm validation from cryptographic-module validation.
- Determine whether a future deployment can use an appropriately validated cryptographic module and whether the complete module boundary, operational environment and approved-mode requirements can be met.
- Do not claim FIPS validation, certification or regulatory approval unless the exact module and configuration have completed the applicable formal process.
- Reassess the X-Wing specification's standards status before making compliance claims.

## Current status

XWing remains experimental research software. GitHub Actions results demonstrate only that the configured tests passed on the tested runner and commit. They do not establish cryptographic security, formal verification, interoperability, certification or production readiness.
