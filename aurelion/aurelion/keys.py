import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

from . import format as fmt
from .xwing import XWingPrivateKey, XWingPublicKey

IDENTITY_TYPE = "aurelion/xwing-identity-v1"
RECIPIENT_TYPE = "aurelion/xwing-recipient-v1"
SIGN_IDENTITY_TYPE = "aurelion/mldsa65-signing-v1"
SIGNER_TYPE = "aurelion/mldsa65-signer-v1"


def _encode(data):
    return base64.b64encode(data).decode("ascii")


def _decode(text):
    try:
        return base64.b64decode(text, validate=True)
    except Exception as error:
        raise ValueError("invalid base64 field") from error


def key_id(public_bytes):
    return hashlib.sha256(public_bytes).digest()[: fmt.KEY_ID_SIZE]


def signer_key_id(public_bytes):
    return hashlib.sha256(public_bytes).digest()[: fmt.SIGNER_KEY_ID_SIZE]


def _write_json(path, payload, mode=0o600):
    target = os.fspath(path)
    # Private identity files contain raw key seeds. Create them atomically with
    # owner-only permissions on POSIX systems; Windows ACLs still need separate
    # deployment hardening.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(target, flags, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, sort_keys=True, indent=2)
            handle.write("\n")
    except BaseException:
        try:
            os.unlink(target)
        except OSError:
            pass
        raise


def _read_json(path):
    with open(os.fspath(path), "r", encoding="utf-8") as handle:
        return json.load(handle)


class KeyPair:
    def __init__(self, private):
        self._private = private

    @classmethod
    def generate(cls):
        return cls(XWingPrivateKey.generate())

    @classmethod
    def from_seed_bytes(cls, seed):
        return cls(XWingPrivateKey.from_seed_bytes(seed))

    def seed(self):
        return self._private.seed()

    def private(self):
        return self._private

    def public_bytes(self):
        return self._private.public_bytes()

    def public_key(self):
        return self._private.public_key()

    def key_id(self):
        return key_id(self.public_bytes())

    def save(self, identity_path, public_path):
        identity_target = os.path.abspath(os.fspath(identity_path))
        public_target = os.path.abspath(os.fspath(public_path))
        if identity_target == public_target:
            raise ValueError("private identity and public key paths must differ")
        if os.path.lexists(identity_target) or os.path.lexists(public_target):
            raise FileExistsError("refusing to overwrite an existing key file")

        public_bytes = self.public_bytes()
        _write_json(
            identity_target,
            {
                "type": IDENTITY_TYPE,
                "seed": _encode(self.seed()),
                "public": _encode(public_bytes),
            },
        )
        try:
            _write_json(
                public_target,
                {
                    "type": RECIPIENT_TYPE,
                    "suite": fmt.SUITE_XWING_AES256GCM,
                    "public": _encode(public_bytes),
                },
                mode=0o644,
            )
        except BaseException:
            # Do not leave a newly-created private identity behind when its
            # corresponding public-key file could not be created.
            try:
                os.unlink(identity_target)
            except OSError:
                pass
            raise


class SignKeyPair:
    def __init__(self, private):
        self._private = private

    @classmethod
    def generate(cls):
        return cls(MLDSA65PrivateKey.generate())

    @classmethod
    def from_seed_bytes(cls, seed):
        return cls(MLDSA65PrivateKey.from_seed_bytes(seed))

    def seed(self):
        return self._private.private_bytes_raw()

    def public_bytes(self):
        return self._private.public_key().public_bytes_raw()

    def public_key(self):
        return self._private.public_key()

    def sign(self, message):
        return self._private.sign(message)

    def key_id(self):
        return signer_key_id(self.public_bytes())

    def save(self, identity_path, public_path):
        identity_target = os.path.abspath(os.fspath(identity_path))
        public_target = os.path.abspath(os.fspath(public_path))
        if identity_target == public_target:
            raise ValueError("private signing identity and public key paths must differ")
        if os.path.lexists(identity_target) or os.path.lexists(public_target):
            raise FileExistsError("refusing to overwrite an existing key file")

        public_bytes = self.public_bytes()
        _write_json(
            identity_target,
            {
                "type": SIGN_IDENTITY_TYPE,
                "seed": _encode(self.seed()),
                "public": _encode(public_bytes),
            },
        )
        try:
            _write_json(
                public_target,
                {"type": SIGNER_TYPE, "public": _encode(public_bytes)},
                mode=0o644,
            )
        except BaseException:
            try:
                os.unlink(identity_target)
            except OSError:
                pass
            raise


def load_identity(path):
    data = _read_json(path)
    if data.get("type") != IDENTITY_TYPE:
        raise ValueError("not a aurelion X-Wing identity")
    seed = _decode(data["seed"])
    expected = _decode(data["public"])
    pair = KeyPair.from_seed_bytes(seed)
    if pair.public_bytes() != expected:
        raise ValueError("identity public key does not match seed")
    return pair


def load_recipient(path):
    data = _read_json(path)
    if data.get("type") != RECIPIENT_TYPE:
        raise ValueError("not a aurelion X-Wing recipient")
    if data.get("suite") != fmt.SUITE_XWING_AES256GCM:
        raise ValueError("unsupported recipient suite")
    return XWingPublicKey(_decode(data["public"]))


def load_sign_identity(path):
    data = _read_json(path)
    if data.get("type") != SIGN_IDENTITY_TYPE:
        raise ValueError("not a aurelion ML-DSA-65 signing identity")
    seed = _decode(data["seed"])
    expected = _decode(data["public"])
    pair = SignKeyPair.from_seed_bytes(seed)
    if pair.public_bytes() != expected:
        raise ValueError("signing public key does not match seed")
    return pair


def load_signer_public(path):
    data = _read_json(path)
    if data.get("type") != SIGNER_TYPE:
        raise ValueError("not a aurelion ML-DSA-65 signer public key")
    return MLDSA65PublicKey.from_public_bytes(_decode(data["public"]))
