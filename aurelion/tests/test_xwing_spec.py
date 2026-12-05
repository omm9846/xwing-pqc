import os
import unittest

from aurelion.xwing import (
    CIPHERTEXT_SIZE,
    LABEL,
    MLKEM_CIPHERTEXT_SIZE,
    MLKEM_PUBLIC_SIZE,
    X25519_SIZE,
    XWingPrivateKey,
    XWingPublicKey,
)


class XWingSpecTests(unittest.TestCase):
    def test_low_order_ct_x_decapsulation_is_deterministic(self):
        private = XWingPrivateKey.generate()
        ct_m = os.urandom(MLKEM_CIPHERTEXT_SIZE)
        ciphertext = ct_m + bytes(X25519_SIZE)
        first = private.decapsulate(ciphertext)
        second = private.decapsulate(ciphertext)
        self.assertEqual(len(first), 32)
        self.assertEqual(first, second)

    def test_encapsulate_rejects_all_zero_x25519_public_key(self):
        pk_m = XWingPrivateKey.generate().public_bytes()[:MLKEM_PUBLIC_SIZE]
        public = XWingPublicKey(pk_m + bytes(X25519_SIZE))
        with self.assertRaises(ValueError):
            public.encapsulate()

    def test_random_ciphertext_decapsulation_is_deterministic(self):
        private = XWingPrivateKey.generate()
        ciphertext = os.urandom(CIPHERTEXT_SIZE)
        first = private.decapsulate(ciphertext)
        second = private.decapsulate(ciphertext)
        self.assertEqual(len(first), 32)
        self.assertEqual(first, second)

    def test_round_trip(self):
        private = XWingPrivateKey.generate()
        shared, ciphertext = private.public_key().encapsulate()
        self.assertEqual(len(shared), 32)
        self.assertEqual(len(ciphertext), CIPHERTEXT_SIZE)
        self.assertEqual(private.decapsulate(ciphertext), shared)

    def test_label(self):
        self.assertEqual(LABEL, bytes.fromhex("5c2e2f2f5e5c"))


if __name__ == "__main__":
    unittest.main()
