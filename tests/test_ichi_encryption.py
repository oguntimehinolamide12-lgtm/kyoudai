"""Ichi at-rest encryption via the vault: custody, migration, locked mode."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd import ichi as ichi_mod  # noqa: E402
from harnessd.ichi import IchiStore  # noqa: E402


class TestIchiEncryption(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._env = os.environ.copy()
        os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None)
        self._no_keyring = mock.patch.object(
            ichi_mod, "get_passphrase_from_keyring", return_value=None)
        self._no_keyring.start()

    def tearDown(self):
        self._no_keyring.stop()
        os.environ.clear()
        os.environ.update(self._env)

    def test_encrypted_roundtrip(self):
        os.environ["KYOUDAI_VAULT_PASSPHRASE"] = "brain-pass"
        store = IchiStore(self.tmp)
        store.remember("the zebra protocol is amber", kind="fact")
        raw = (Path(self.tmp) / "ichi.json").read_text(encoding="utf-8")
        self.assertNotIn("zebra", raw)
        self.assertIn('"encrypted": true', raw)
        self.assertEqual(store.custody(), "vault")
        self.assertEqual(store.stats()["custody"], "vault")
        again = IchiStore(self.tmp)
        hits = again.recall("zebra protocol")
        self.assertTrue(hits and hits[0]["entry"]["text"].startswith("the zebra"))

    def test_locked_without_passphrase(self):
        os.environ["KYOUDAI_VAULT_PASSPHRASE"] = "brain-pass"
        IchiStore(self.tmp).remember("locked away fact", kind="fact")
        os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None)
        locked = IchiStore(self.tmp)
        self.assertEqual(locked.custody(), "locked")
        self.assertEqual(locked.recall("locked away"), [])
        self.assertEqual(locked.list_entries(), [])
        with self.assertRaises(RuntimeError):
            locked.remember("must not persist", kind="fact")

    def test_plaintext_migrates_to_vault_on_writable_store(self):
        plain = IchiStore(self.tmp)
        self.assertEqual(plain.custody(), "plaintext")
        plain.remember("plain one about amber", kind="fact")
        self.assertIn("amber", (Path(self.tmp) / "ichi.json").read_text(encoding="utf-8"))
        os.environ["KYOUDAI_VAULT_PASSPHRASE"] = "brain-pass"
        enc = IchiStore(self.tmp)
        enc.remember("second encrypted entry", kind="fact")
        raw = (Path(self.tmp) / "ichi.json").read_text(encoding="utf-8")
        self.assertNotIn("amber", raw)
        self.assertNotIn("second encrypted", raw)
        hits = enc.recall("amber")
        self.assertTrue(hits and "plain one" in hits[0]["entry"]["text"])


if __name__ == "__main__":
    unittest.main()
