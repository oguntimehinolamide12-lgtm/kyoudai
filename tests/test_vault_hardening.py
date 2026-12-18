"""Vault hardening: PBKDF2 iteration upgrade with transparent
re-encryption migration, and passphrase env scrubbing."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.vault import SecretsVault, get_configured_passphrase  # noqa: E402


class TestVaultIterationsMigration(unittest.TestCase):
    def test_legacy_200k_file_upgrades_on_write(self):
        tmp = Path(tempfile.mkdtemp())
        path = tmp / "vault.json"
        # Build a legacy-style file: derive+encrypt at 200k, no
        # "iterations" field (pre-hardening format).
        legacy = SecretsVault(path, "pw-test")
        legacy.ITERATIONS = 200_000
        # _save writes current class value; force legacy header out.
        salt, entries = legacy._load_for_write()
        entries["old"] = legacy._encrypt_entry(salt, "old", "legacy-value",
                                               iterations=200_000)
        payload = json.dumps({"salt": __import__("harnessd.vault", fromlist=["x"])._b64e(salt),
                              "entries": entries})
        path.write_text(payload, encoding="utf-8")

        v2 = SecretsVault(path, "pw-test")
        self.assertEqual(v2.get("old"), "legacy-value")  # legacy read works
        v2.set("new", "fresh-value")  # triggers migration + current iters
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("iterations"), 600_000)
        v3 = SecretsVault(path, "pw-test")
        self.assertEqual(v3.get("old"), "legacy-value")
        self.assertEqual(v3.get("new"), "fresh-value")

    def test_wrong_passphrase_still_rejected(self):
        tmp = Path(tempfile.mkdtemp())
        path = tmp / "vault.json"
        SecretsVault(path, "right").set("k", "v")
        with self.assertRaises(Exception):
            SecretsVault(path, "wrong").get("k")


class TestPassphraseScrub(unittest.TestCase):
    def test_prime_scrubs_env_and_caches(self):
        from harnessd.vault import prime_passphrase_cache
        saved = os.environ.get("KYOUDAI_VAULT_PASSPHRASE")
        os.environ["KYOUDAI_VAULT_PASSPHRASE"] = "scrub-me-123"
        try:
            self.assertEqual(prime_passphrase_cache(), "scrub-me-123")
            self.assertNotIn("KYOUDAI_VAULT_PASSPHRASE", os.environ)
            # Primed cache serves subsequent reads without env.
            self.assertEqual(get_configured_passphrase(), "scrub-me-123")
        finally:
            if saved is None:
                os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None)
            else:
                os.environ["KYOUDAI_VAULT_PASSPHRASE"] = saved
            # Unprime so other tests re-read their own env.
            from harnessd import vault as _v
            _v._PASSPHRASE_CACHE["value"] = None
            _v._PASSPHRASE_CACHE["primed"] = False


if __name__ == "__main__":
    unittest.main()
