import hashlib
import os

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 1216
CIPHERTEXT_SIZE = 1120
SHARED_SECRET_SIZE = 32
MLKEM_PUBLIC_SIZE = 1184
MLKEM_CIPHERTEXT_SIZE = 1088
X25519_SIZE = 32
LABEL = bytes.fromhex("5c2e2f2f5e5c")


def _combiner(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + LABEL).digest()


def _is_zero(value):
    return not any(value)


def _expand_seed(seed):
    expanded = hashlib.shake_256(seed).digest(96)
    kem_sk = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    x_sk = X25519PrivateKey.from_private_bytes(expanded[64:96])
    return kem_sk, x_sk


class XWingPrivateKey:
    def __init__(self, seed, kem_sk=None, x_sk=None):
        if len(seed) != SEED_SIZE:
            raise ValueError("X-Wing seed must be 32 bytes")
        self._seed = bytes(seed)
        if kem_sk is None or x_sk is None:
            kem_sk, x_sk = _expand_seed(self._seed)
        self._kem_sk = kem_sk
        self._x_sk = x_sk

    @classmethod
    def generate(cls):
        return cls(os.urandom(SEED_SIZE))

    @classmethod
    def from_seed_bytes(cls, seed):
        return cls(seed)

    def seed(self):
        return self._seed

    def public_bytes(self):
        pk_m = self._kem_sk.public_key().public_bytes_raw()
        pk_x = self._x_sk.public_key().public_bytes_raw()
        return pk_m + pk_x

    def public_key(self):
        return XWingPublicKey(self.public_bytes())

    def decapsulate(self, ciphertext):
        if len(ciphertext) != CIPHERTEXT_SIZE:
            raise ValueError("X-Wing ciphertext must be 1120 bytes")
        ct_m = ciphertext[:MLKEM_CIPHERTEXT_SIZE]
        ct_x = ciphertext[MLKEM_CIPHERTEXT_SIZE:]
        # ML-KEM decapsulation implements its specified implicit-rejection
        # behaviour in the cryptographic backend. Do not replace backend
        # failures with fresh random secrets: that would make this KEM
        # decapsulation non-deterministic and hide invalid input.
        ss_m = self._kem_sk.decapsulate(ct_m)

        # cryptography rejects an all-zero X25519 shared secret by raising
        # ValueError. Propagate that failure (RFC 7748 permits this check)
        # rather than inventing a random replacement secret.
        ss_x = self._x_sk.exchange(X25519PublicKey.from_public_bytes(ct_x))
        pk_x = self._x_sk.public_key().public_bytes_raw()
        return _combiner(ss_m, ss_x, ct_x, pk_x)


class XWingPublicKey:
    def __init__(self, public_bytes):
        if len(public_bytes) != PUBLIC_KEY_SIZE:
            raise ValueError("X-Wing public key must be 1216 bytes")
        self._pk = bytes(public_bytes)

    def public_bytes(self):
        return self._pk

    def encapsulate(self):
        pk_m = self._pk[:MLKEM_PUBLIC_SIZE]
        pk_x = self._pk[MLKEM_PUBLIC_SIZE:]
        ephemeral = X25519PrivateKey.generate()
        ct_x = ephemeral.public_key().public_bytes_raw()
        ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk_x))
        if _is_zero(ss_x):
            raise ValueError("invalid X-Wing public key")
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
        return _combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x
