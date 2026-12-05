import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from aurelion.cli import build_parser, main
from aurelion.ml.guard import FEATURE_NAMES, Guard


class GuardCliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def test_garbage_rejected_even_with_low_heuristic_risk(self):
        path = self.write("garbage.bin", b"\x00\x01not-a-package")
        guard = Guard()
        low_risk = (
            patch.object(guard.classifier, "predict_proba", return_value=np.array([[0.0, 0.0]])),
            patch.object(guard.isolation, "score_samples", return_value=np.array([1.0])),
        )
        with low_risk[0], low_risk[1]:
            result = guard.score(path)
        self.assertFalse(result["risk_flagged"])
        self.assertTrue(result["rejected"])

    def test_score_reports_risk_flagged_and_rejected(self):
        result = Guard().score(self.write("garbage.bin", b"short garbage"))
        self.assertIn("risk_flagged", result)
        self.assertIn("rejected", result)
        self.assertIsInstance(result["risk_flagged"], bool)
        self.assertIsInstance(result["rejected"], bool)

    def test_bundle_with_wrong_feature_names_is_rejected(self):
        bundle = {
            "scaler": object(),
            "isolation": object(),
            "classifier": object(),
            "threshold": 0.5,
            "feature_names": FEATURE_NAMES[:-1],
        }
        with self.assertRaisesRegex(ValueError, "feature_names"):
            Guard(bundle=bundle)

    def test_guard_scan_has_no_model_option(self):
        self.assertNotIn("--model", build_parser().format_help())
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                build_parser().parse_args(["guard-scan", "-i", "x", "--model", "evil.joblib"])

    def test_invalid_passphrase_recipient_id_is_clean_error(self):
        source = self.write("plain.bin", b"secret")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            status = main(
                [
                    "decrypt",
                    "-i",
                    os.fspath(source),
                    "-o",
                    os.fspath(self.directory / "out.bin"),
                    "--passphrase-recipient-id",
                    "zz",
                ]
            )
        self.assertEqual(status, 1)
        self.assertIn("passphrase recipient id must be exactly 32 hex characters", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_passphrase_stdin_round_trip(self):
        source = self.write("secret.bin", b"stdin passphrase payload")
        package = self.directory / "secret.aurelion"
        output = self.directory / "secret.out"
        with patch("sys.stdin", io.StringIO("correct horse\n")), contextlib.redirect_stdout(io.StringIO()):
            status = main(
                [
                    "encrypt",
                    "-i",
                    os.fspath(source),
                    "-o",
                    os.fspath(package),
                    "--passphrase-stdin",
                ]
            )
        self.assertEqual(status, 0)
        with patch("sys.stdin", io.StringIO("correct horse\n")), contextlib.redirect_stdout(io.StringIO()):
            status = main(
                [
                    "decrypt",
                    "-i",
                    os.fspath(package),
                    "-o",
                    os.fspath(output),
                    "--passphrase-stdin",
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(output.read_bytes(), b"stdin passphrase payload")


if __name__ == "__main__":
    unittest.main()
