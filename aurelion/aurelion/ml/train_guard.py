import os
import random
import tempfile
from pathlib import Path

from .. import Recipient, SignKeyPair, encrypt, format as fmt, keys
from .guard import RETRAINED_MODEL_PATH, Guard


def _make_recipients(rng, identities, passphrases):
    count = 1 if rng.random() < 0.7 else 2
    recipients = [
        Recipient.from_public_bytes(identities[i % len(identities)].public_bytes())
        for i in range(count)
    ]
    if rng.random() < 0.12:
        recipients.append(Recipient.from_passphrase(passphrases[rng.randrange(len(passphrases))]))
    return recipients


def _mutate(data, rng):
    mutation = rng.randrange(8)
    result = bytearray(data)
    if not result:
        return bytes(result)
    if mutation == 0:
        result[rng.randrange(len(result))] ^= 1 << rng.randrange(8)
    elif mutation == 1:
        return bytes(result[: rng.randrange(len(result))])
    elif mutation == 2:
        return bytes(result + os.urandom(rng.randrange(1, 64)))
    elif mutation == 3:
        result[0] ^= 0xFF
    elif mutation == 4:
        result[14:46] = os.urandom(32)
    elif mutation == 5:
        result[-44:-40] = ((1 << 32) - 1).to_bytes(4, "big")
    elif mutation == 6:
        result[-32:] = os.urandom(32)
    elif len(result) > 100:
        offset = rng.randrange(8, len(result) - 8)
        result[offset : offset + 8] = os.urandom(8)
    return bytes(result)


def build_dataset(root, samples=200):
    rng = random.Random(42)
    identities = [keys.KeyPair.from_seed_bytes(bytes([i]) * 32) for i in range(1, 9)]
    signers = [SignKeyPair.from_seed_bytes(bytes([i]) * 32) for i in range(1, 4)]
    passphrases = ["alpha", "bravo", "charlie", "delta"]
    legitimate = []
    hostile = []
    for index in range(samples):
        source = root / f"legit-{index}.bin"
        size = rng.choice([0, 1, 37, 900, 5000, 20000, 70000])
        source.write_bytes(os.urandom(size))
        package = root / f"legit-{index}.aurelion"
        recipients = _make_recipients(rng, identities, passphrases)
        signer = signers[index % len(signers)] if rng.random() < 0.3 else None
        encrypt(
            source,
            package,
            recipients,
            signer=signer,
            aad={"name": f"artifact-{index}", "tier": "training"},
            chunk_size=rng.choice([4096, 8192, 65536, 262144]),
        )
        legitimate.append(package)
        hostile_payload = _mutate(package.read_bytes(), rng)
        hostile_path = root / f"hostile-{index}.aurelion"
        hostile_path.write_bytes(hostile_payload)
        hostile.append(hostile_path)
    for index in range(40):
        path = root / f"noise-{index}.bin"
        path.write_bytes(os.urandom(rng.randrange(1, 4096)))
        hostile.append(path)
    return legitimate, hostile


def train(output=None, samples=200):
    if output is None:
        output = RETRAINED_MODEL_PATH
    with tempfile.TemporaryDirectory(prefix="aurelion-train-") as directory:
        root = Path(directory)
        legitimate, hostile = build_dataset(root, samples=samples)
        paths = legitimate + hostile
        labels = [0] * len(legitimate) + [1] * len(hostile)
        model = Guard.train(paths, labels, output=output)
        benign_results = [model.score(path) for path in legitimate]
        hostile_results = [model.score(path) for path in hostile]
        return {
            "legitimate_samples": len(legitimate),
            "hostile_samples": len(hostile),
            "benign_false_positive_rate": round(
                sum(item["rejected"] for item in benign_results) / len(benign_results), 4
            ),
            "hostile_detection_rate": round(
                sum(item["rejected"] for item in hostile_results) / len(hostile_results), 4
            ),
            "threshold": model.threshold,
            "model": os.fspath(output),
        }


if __name__ == "__main__":
    import json

    print(json.dumps(train(), indent=2, sort_keys=True))
