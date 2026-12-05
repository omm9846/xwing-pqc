import hashlib
import hmac
import io
import math
import os
from pathlib import Path

import joblib
import numpy as np

from .. import format as fmt

FEATURE_NAMES = [
    "log_file_size",
    "header_end_bytes",
    "aad_size",
    "aad_entries",
    "stanza_count",
    "xwing_stanzas",
    "passphrase_stanzas",
    "duplicate_key_ids",
    "kem_ct_len",
    "wrapped_dek_len",
    "log_chunk_size",
    "log_payload_len",
    "log_chunk_count",
    "flags",
    "version",
    "suite",
    "log_argon2_memory",
    "argon2_time",
    "argon2_parallelism",
    "signed",
    "trailing_bytes",
    "commitment_bytes",
    "printable_ratio",
    "sample_entropy",
    "zero_byte_ratio",
    "parse_failed",
    "magic_ok",
    "payload_density",
]

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "guard.joblib"
RETRAINED_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "guard.retrained.joblib"
MODEL_SHA256 = "fe39d7825e7c8b6986170778f7cea0f408fe18b14fe252724457d4fa2b381ce9"
BUNDLE_KEYS = ("scaler", "isolation", "classifier", "threshold", "feature_names")
ESTIMATOR_METHODS = {
    "scaler": "transform",
    "isolation": "score_samples",
    "classifier": "predict_proba",
}


def _entropy(sample):
    if not sample:
        return 0.0
    counts = np.bincount(np.frombuffer(sample, dtype=np.uint8), minlength=256)
    probabilities = counts[counts > 0] / len(sample)
    return float(-np.sum(probabilities * np.log2(probabilities)))


def extract_features(path):
    values = [0.0] * len(FEATURE_NAMES)
    try:
        size = os.path.getsize(os.fspath(path))
        values[0] = math.log2(size + 1)
        with open(os.fspath(path), "rb") as handle:
            sample = handle.read(4096)
        if sample:
            values[22] = sum(32 <= byte <= 126 for byte in sample) / len(sample)
            values[23] = _entropy(sample)
            values[24] = sample.count(0) / len(sample)
        values[26] = 1.0 if sample[:8] == fmt.MAGIC else 0.0
        header = None
        try:
            with open(os.fspath(path), "rb") as handle:
                header = fmt.parse_header(handle)
        except Exception:
            values[25] = 1.0
        if header is not None:
            values[1] = min(float(header.header_end), float(fmt.MAX_HEADER_SIZE))
            values[2] = float(sum(len(str(key)) + len(str(value)) for key, value in header.aad.items()))
            values[3] = float(len(header.aad))
            values[4] = float(len(header.stanzas))
            values[5] = float(sum(stanza.kind == fmt.STANZA_XWING for stanza in header.stanzas))
            values[6] = float(sum(stanza.kind == fmt.STANZA_PASSPHRASE for stanza in header.stanzas))
            ids = [stanza.key_id for stanza in header.stanzas]
            values[7] = float(len(ids) - len(set(ids)))
            xwing = [stanza for stanza in header.stanzas if stanza.kind == fmt.STANZA_XWING]
            argon = [stanza for stanza in header.stanzas if stanza.kind == fmt.STANZA_PASSPHRASE]
            values[8] = float(len(xwing[0].kem_ct)) if xwing else 0.0
            values[9] = float(len(header.stanzas[0].wrapped_dek))
            values[10] = math.log2(header.chunk_size)
            values[11] = math.log2(header.payload_len + 1)
            chunk_count = 1 if header.payload_len == 0 else (header.payload_len + header.chunk_size - 1) // header.chunk_size
            values[12] = math.log2(chunk_count)
            values[13] = float(header.flags)
            values[14] = float(header.suite_id)
            values[16] = math.log2(argon[0].memory_cost) if argon else 0.0
            values[17] = float(argon[0].time_cost) if argon else 0.0
            values[18] = float(argon[0].parallelism) if argon else 0.0
            values[19] = 1.0 if header.signed else 0.0
            trailer = fmt.trailer_length(3309) if header.signed else 0
            expected = header.header_end + fmt.ciphertext_length(header.payload_len, header.chunk_size) + trailer
            values[20] = float(abs(size - expected))
            values[21] = float(sum(header.commitment) != 0)
            values[27] = float(header.payload_len / size) if size else 0.0
    except Exception:
        values[25] = 1.0
    return np.asarray([values], dtype=np.float64)


def _validate_estimator(name, estimator, method):
    from sklearn.base import BaseEstimator

    if not isinstance(estimator, BaseEstimator):
        raise ValueError("guard model bundle: " + name + " must be a sklearn estimator")
    if not any(cls.__module__.startswith("sklearn.") for cls in type(estimator).__mro__):
        raise ValueError("guard model bundle: " + name + " must come from a sklearn module")
    if not callable(getattr(type(estimator), method, None)):
        raise ValueError("guard model bundle: " + name + " must provide " + method + "()")


def _validate_bundle(bundle):
    if not isinstance(bundle, dict):
        raise ValueError("guard model bundle must be a dict")
    missing = [key for key in BUNDLE_KEYS if key not in bundle]
    if missing:
        raise ValueError("guard model bundle is missing keys: " + ", ".join(missing))
    if list(bundle["feature_names"]) != FEATURE_NAMES:
        raise ValueError("guard model feature_names do not match FEATURE_NAMES")
    for name, method in ESTIMATOR_METHODS.items():
        _validate_estimator(name, bundle[name], method)


class Guard:
    def __init__(self, bundle=None):
        if bundle is None:
            data = DEFAULT_MODEL_PATH.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if not hmac.compare_digest(digest, MODEL_SHA256):
                raise ValueError("guard model integrity check failed: SHA-256 mismatch")
            bundle = joblib.load(io.BytesIO(data))
        _validate_bundle(bundle)
        self.scaler = bundle["scaler"]
        self.isolation = bundle["isolation"]
        self.classifier = bundle["classifier"]
        self.threshold = float(bundle["threshold"])
        self.feature_names = list(bundle["feature_names"])

    @classmethod
    def train(cls, paths, labels, output=None):
        if output is not None and Path(output).resolve() == DEFAULT_MODEL_PATH.resolve():
            raise ValueError(
                "refusing to overwrite the pinned guard model; retrain to another path "
                "and update MODEL_SHA256 explicitly to replace it"
            )
        from sklearn.ensemble import IsolationForest, RandomForestClassifier
        from sklearn.preprocessing import StandardScaler

        matrix = np.vstack([extract_features(path) for path in paths])
        labels = np.asarray(labels, dtype=np.int64)
        scaler = StandardScaler()
        scaled = scaler.fit_transform(matrix)
        isolation = IsolationForest(
            n_estimators=200, contamination=0.01, random_state=42, n_jobs=1
        )
        isolation.fit(scaled[labels == 0])
        classifier = RandomForestClassifier(
            n_estimators=400,
            max_depth=12,
            min_samples_leaf=2,
            random_state=42,
            class_weight="balanced_subsample",
            n_jobs=1,
        )
        classifier.fit(matrix, labels)
        isolation_raw = -isolation.score_samples(scaled)
        supervised = classifier.predict_proba(matrix)[:, 1]
        risks = 0.8 * supervised + 0.2 * np.clip(isolation_raw, 0.0, 1.0)
        benign = risks[labels == 0]
        hostile = risks[labels == 1]
        candidates = np.linspace(0.05, 0.95, 181)
        eligible = [
            candidate
            for candidate in candidates
            if float((benign >= candidate).mean()) <= 0.02
        ]
        if eligible:
            threshold = float(
                max(eligible, key=lambda candidate: float((hostile >= candidate).mean()))
            )
        else:
            threshold = 0.95
        bundle = {
            "scaler": scaler,
            "isolation": isolation,
            "classifier": classifier,
            "threshold": threshold,
            "feature_names": FEATURE_NAMES,
        }
        if output is not None:
            destination = Path(output)
            destination.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(bundle, destination)
        return cls(bundle=bundle)

    def score(self, path):
        """Heuristic triage only, not a security gate: hard structural failures
        reject unconditionally; the ML risk is an advisory (risk_flagged) signal.
        """
        features = extract_features(path)
        scaled = self.scaler.transform(features)
        isolation_raw = float(self.isolation.score_samples(scaled)[0])
        isolation_risk = float(np.clip(-isolation_raw, 0.0, 1.0))
        supervised_risk = float(self.classifier.predict_proba(features)[0][1])
        risk = 0.8 * supervised_risk + 0.2 * isolation_risk
        reasons = []
        names = dict(zip(FEATURE_NAMES, features[0]))
        if names["parse_failed"]:
            reasons.append("header did not parse")
        if names["duplicate_key_ids"]:
            reasons.append("duplicate recipient ids")
        if names["trailing_bytes"]:
            reasons.append("unexpected trailing bytes")
        if names["magic_ok"] == 0:
            reasons.append("bad magic")
        structural_failures = bool(
            names["parse_failed"]
            or names["magic_ok"] == 0
            or names["trailing_bytes"] != 0
            or names["duplicate_key_ids"] > 0
        )
        if not reasons:
            reasons.append("structure within learned profile")
        return {
            "path": os.fspath(path),
            "risk": round(risk, 4),
            "threshold": self.threshold,
            "risk_flagged": bool(risk >= self.threshold),
            "rejected": structural_failures,
            "reasons": reasons,
        }
