# Contributing to XWing

Contributions are welcome, especially reproducible tests, interoperability work, documentation improvements and careful security review.

## Before changing cryptographic code

- Read the current X-Wing Internet-Draft and the relevant NIST standards.
- Do not modify the X-Wing combiner, seed expansion, key sizes, nonce construction, key derivation labels or signature coverage based only on intuition.
- Add independent known-answer or interoperability tests before changing primitive composition.
- Explain the security rationale and compatibility impact in the pull request.
- Treat any change to the package format as a versioned protocol change.

## Development

The Python project is under `aurelion/`.

```bash
cd aurelion
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python -m redteam.hammer
```

CI runs the unit/regression suite and deterministic red-team mutation campaign.

## Pull requests

Please include:

1. The problem being solved.
2. A concise explanation of the implementation.
3. Tests, including negative and malformed-input cases.
4. Security and compatibility considerations.
5. Any new dependency and its licence.
6. Reproducible benchmark details if performance is claimed.

Do not submit private keys, generated identity files, encrypted user data, secrets, or untrusted serialized model files.

## Responsible disclosure

For suspected vulnerabilities, follow [SECURITY.md](SECURITY.md) rather than opening a public issue with exploit details.
