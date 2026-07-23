from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from backend.ai_credentials import WindowsCredentialStore


@unittest.skipUnless(os.name == "nt", "Windows DPAPI only")
class WindowsCredentialStoreTests(unittest.TestCase):
    def test_round_trip_is_encrypted_and_clearable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "credential.bin"
            store = WindowsCredentialStore(path)
            key = "test-api-key-123456789"
            store.save(key)
            self.assertTrue(store.has_key())
            self.assertNotIn(key.encode("utf-8"), path.read_bytes())
            self.assertEqual(key, store.load())
            store.clear()
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
