import tempfile
import unittest
from pathlib import Path

from aurelion import AAD
from aurelion import format as fmt


class FormatBoundsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def parse_with_params(self, memory_cost, time_cost, parallelism):
        stanza = fmt.Stanza(
            kind=fmt.STANZA_PASSPHRASE,
            key_id=b"K" * fmt.KEY_ID_SIZE,
            wrap_nonce=bytes(fmt.NONCE_SIZE),
            wrapped_dek=bytes(48),
            salt=bytes(16),
            memory_cost=memory_cost,
            time_cost=time_cost,
            parallelism=parallelism,
        )
        prefix = fmt.build_prefix(
            b"M" * 32,
            bytes(fmt.COMMITMENT_SIZE),
            0,
            AAD(),
            [stanza],
            fmt.DEFAULT_CHUNK_SIZE,
            0,
        )
        path = self.directory / "crafted.aurelion"
        path.write_bytes(fmt.finish_header(prefix, bytes(fmt.MAC_SIZE)))
        with open(path, "rb") as handle:
            return fmt.parse_header(handle)

    def test_max_budget_params_rejected(self):
        with self.assertRaises(fmt.FormatError):
            self.parse_with_params(262144, 2, 4)

    def test_honest_params_accepted(self):
        header = self.parse_with_params(65536, 3, 1)
        stanza = header.stanzas[0]
        self.assertEqual(stanza.memory_cost, 65536)
        self.assertEqual(stanza.time_cost, 3)
        self.assertEqual(stanza.parallelism, 1)

    def test_weaker_memory_rejected(self):
        with self.assertRaises(fmt.FormatError):
            self.parse_with_params(8192, 3, 1)

    def test_high_time_within_old_budget_rejected(self):
        with self.assertRaises(fmt.FormatError):
            self.parse_with_params(52428, 10, 1)


if __name__ == "__main__":
    unittest.main()
