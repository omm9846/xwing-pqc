import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import joblib
import numpy as np

from aurelion import KeyPair, Recipient, encrypt
from aurelion.cli import build_parser, main
from aurelion.ml import guard as guard_module
from aurelion.ml.guard import (
    DEFAULT_MODEL_PATH,
    FEATURE_NAMES,
    RETRAINED_MODEL_PATH,
    Guard,
)


def _dump(bundle):
    buffer = io.BytesIO()
    joblib.dump(bundle, buffer)
    return buffer.getvalue()


def _real_bundle():
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler

    matrix = np.vstack(
        [
            np.zeros(len(FEATURE_NAMES)),
            np.ones(len(FEATURE_NAMES)),
            np.full(len(FEATURE_NAMES), 2.0),
            np.full(len(FEATURE_NAMES), 3.0),
        ]
    )
    labels = np.asarray([0, 1, 0, 1])
    scaler = StandardScaler().fit(matrix)
    isolation = IsolationForest(n_estimators=5, random_state=0).fit(scaler.transform(matrix))
    classifier = RandomForestClassifier(n_estimators=5, random_state=0).fit(matrix, labels)
    return {
        "scaler": scaler,
        "isolation": isolation,
        "classifier": classifier,
        "threshold": 0.5,
        "feature_names": list(FEATURE_NAMES),
    }


class _BytesModelPath:
    def __init__(self, data):
        self.data = data
        self.reads = 0

    def read_bytes(self):
        self.reads += 1
        return self.data


class Round2GuardTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def test_pinned_model_read_once_and_deserialized_from_bytesio(self):
        data = _dump(_real_bundle())
        fake_path = _BytesModelPath(data)
        seen = []
        real_load = joblib.load

        def capture_load(source):
            seen.append(source)
            return real_load(source)

        with patch.object(guard_module, "DEFAULT_MODEL_PATH", fake_path), patch.object(
            guard_module, "MODEL_SHA256", hashlib.sha256(data).hexdigest()
        ), patch.object(guard_module.joblib, "load", capture_load):
            guard = Guard()

        self.assertEqual(fake_path.reads, 1)
        self.assertEqual(len(seen), 1)
        self.assertIsInstance(seen[0], io.BytesIO)
        self.assertEqual(seen[0].getvalue(), data)
        self.assertEqual(guard.feature_names, list(FEATURE_NAMES))

    def test_digest_mismatch_rejects_before_deserialization(self):
        fake_path = _BytesModelPath(_dump(_real_bundle()))
        loader = MagicMock()
        with patch.object(guard_module, "DEFAULT_MODEL_PATH", fake_path), patch.object(
            guard_module, "MODEL_SHA256", "0" * 64
        ), patch.object(guard_module.joblib, "load", loader):
            with self.assertRaisesRegex(ValueError, "integrity check failed"):
                Guard()
        loader.assert_not_called()

    def test_malicious_bundle_with_object_estimators_rejected(self):
        bundle = _real_bundle()
        for key in ("scaler", "isolation", "classifier"):
            malicious = dict(bundle)
            malicious[key] = object()
            with self.assertRaisesRegex(ValueError, key):
                Guard(bundle=malicious)

    def test_guard_train_accepts_real_sklearn_estimators(self):
        paths = [self.write(f"sample-{index}.bin", os.urandom(16)) for index in range(6)]
        guard = Guard.train(paths, [0, 0, 0, 1, 1, 1])
        self.assertIsInstance(guard.score(paths[0])["risk"], float)

    def test_guard_train_refuses_pinned_model_path(self):
        path = self.write("sample.bin", os.urandom(16))
        original = DEFAULT_MODEL_PATH.read_bytes()
        for output in (DEFAULT_MODEL_PATH, os.fspath(DEFAULT_MODEL_PATH)):
            with self.assertRaisesRegex(ValueError, "MODEL_SHA256"):
                Guard.train([path], [0], output=output)
        self.assertEqual(DEFAULT_MODEL_PATH.read_bytes(), original)

    def test_retrained_model_is_default_output(self):
        arguments = build_parser().parse_args(["guard-train"])
        self.assertEqual(arguments.out, RETRAINED_MODEL_PATH)
        self.assertNotEqual(RETRAINED_MODEL_PATH, DEFAULT_MODEL_PATH)
        with patch("aurelion.ml.train_guard.train", return_value={"ok": True}) as fake_train:
            with contextlib.redirect_stdout(io.StringIO()):
                status = main(["guard-train", "--samples", "1"])
        self.assertEqual(status, 0)
        self.assertEqual(fake_train.call_args.kwargs["output"], RETRAINED_MODEL_PATH)

    def test_conflicting_passphrase_flags_rejected_for_encrypt_and_decrypt(self):
        source = self.write("plain.bin", b"passphrase conflict payload")
        for command in (
            ["encrypt", "-i", os.fspath(source), "-o", os.fspath(self.directory / "out.aurelion"), "-p", "secret", "--passphrase-stdin"],
            ["decrypt", "-i", os.fspath(source), "-o", os.fspath(self.directory / "out.bin"), "-p", "secret", "--passphrase-stdin"],
            ["decrypt", "-i", os.fspath(source), "-o", os.fspath(self.directory / "out.bin"), "-p", "", "--passphrase-stdin"],
        ):
            stderr = io.StringIO()
            with patch("sys.stdin", io.StringIO("stdin secret\n")), contextlib.redirect_stderr(stderr):
                status = main(command)
            self.assertEqual(status, 1, command)
            self.assertIn("cannot be combined with -p/--passphrase", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())
            self.assertNotIn("command-line passphrases", stderr.getvalue())

    def test_stdin_passphrase_strips_exactly_one_newline(self):
        from aurelion.cli import _passphrase_from_stdin

        for raw, expected in [
            ("secret\n", "secret"),
            ("secret\n\n", "secret\n"),
            ("secret\r\n", "secret"),
            ("secret", "secret"),
        ]:
            with patch("sys.stdin", io.StringIO(raw)):
                self.assertEqual(_passphrase_from_stdin(), expected)

        source = self.write("secret.bin", b"one trailing newline is the passphrase")
        package = self.directory / "secret.aurelion"
        with patch("sys.stdin", io.StringIO("pw\n\n")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                main(["encrypt", "-i", os.fspath(source), "-o", os.fspath(package), "--passphrase-stdin"]),
                0,
            )
        output = self.directory / "secret.out"
        with patch("sys.stdin", io.StringIO("pw\n\n")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                main(["decrypt", "-i", os.fspath(package), "-o", os.fspath(output), "--passphrase-stdin"]),
                0,
            )
        self.assertEqual(output.read_bytes(), source.read_bytes())
        with patch("sys.stdin", io.StringIO("pw\n")), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                main(["decrypt", "-i", os.fspath(package), "-o", os.fspath(self.directory / "wrong.out"), "--passphrase-stdin"]),
                5,
            )

    def test_decrypt_guard_risk_flag_is_advisory_only(self):
        identity = KeyPair.generate()
        identity_file = self.directory / "alice.id.json"
        identity.save(os.fspath(identity_file), os.fspath(self.directory / "alice.pub.json"))
        source = self.write("guarded.bin", b"guard advisory payload")
        package = self.directory / "guarded.aurelion"
        encrypt(source, package, [Recipient.from_public_bytes(identity.public_bytes())])
        output = self.directory / "guarded.out"

        flagged = {
            "path": os.fspath(package),
            "risk": 0.99,
            "threshold": 0.5,
            "risk_flagged": True,
            "rejected": False,
            "reasons": ["structure within learned profile"],
        }
        stdout = io.StringIO()
        with patch.object(Guard, "score", return_value=flagged), contextlib.redirect_stdout(stdout):
            status = main(
                ["decrypt", "-i", os.fspath(package), "-o", os.fspath(output), "-I", os.fspath(identity_file), "--guard"]
            )
        self.assertEqual(status, 0)
        self.assertEqual(output.read_bytes(), source.read_bytes())
        self.assertTrue(json.loads(stdout.getvalue())["guard_risk_flagged"])

        rejected = dict(flagged, rejected=True, reasons=["bad magic"])
        stderr = io.StringIO()
        with patch.object(Guard, "score", return_value=rejected), contextlib.redirect_stderr(stderr):
            status = main(
                ["decrypt", "-i", os.fspath(package), "-o", os.fspath(self.directory / "blocked.out"), "-I", os.fspath(identity_file), "--guard"]
            )
        self.assertEqual(status, 1)
        self.assertIn("guard rejected package: bad magic", stderr.getvalue())
        self.assertFalse((self.directory / "blocked.out").exists())


if __name__ == "__main__":
    unittest.main()
