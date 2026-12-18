"""Provider connections: save/test/pull-models/list/activate, key custody."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd import connections as conns  # noqa: E402

FAKE_TEST_FREE = {"ok": True, "latency_ms": 5, "endpoint": "http://x/v1/models",
                  "models": ["free-1", "paid-1", "free-2"], "count": 3,
                  "free_models": ["free-1", "free-2"], "error": None, "status": 200}

FAKE_TEST_OK = {"ok": True, "latency_ms": 5, "endpoint": "http://x/v1/models",
                "models": ["m-alpha", "m-beta"], "count": 2, "error": None, "status": 200}


class FakeLedger:
    def __init__(self):
        self.entries = []

    def append(self, kind, actor, summary, payload=None, **kw):
        self.entries.append((kind, actor, summary, payload))


def fake_kernel(state):
    gw = SimpleNamespace(base_url="http://127.0.0.1:20129/v1", api_key=None,
                         provider_name="Tagflow", models=["old-1"], breakers={"x": {}})
    return SimpleNamespace(base=Path(state), gateway=gw,
                           config={"models": {"primary": "old-1", "base_url": gw.base_url}},
                           ledger=FakeLedger())


class TestConnections(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._env = os.environ.copy()
        os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)

    def test_save_pulls_models_and_masks_key(self):
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_OK)):
            res = conns.save_connection(self.tmp, "deepai", "http://127.0.0.1:10087/v1", "sekrit-1234")
        self.assertTrue(res["ok"], res)
        conn = res["connection"]
        self.assertEqual(conn["models"], ["m-alpha", "m-beta"])
        self.assertEqual(conn["models_count"], 2)
        self.assertEqual(conn["key_hint"], "…1234")
        self.assertEqual(conn["custody"], "local-file-0600")
        listed = conns.list_connections(self.tmp)
        self.assertEqual(listed["connections"][0]["name"], "deepai")
        self.assertNotIn("sekrit-1234", str(listed))  # key never leaves via API shapes
        secret_file = Path(self.tmp) / "secrets.json"
        self.assertEqual(oct(secret_file.stat().st_mode)[-3:], "600")
        self.assertEqual(conns.read_key(self.tmp, "deepai"), "sekrit-1234")

    def test_free_models_captured_and_routes_filtered(self):
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_FREE)):
            res = conns.save_connection(self.tmp, "deepai", "http://127.0.0.1:10087/v1", "sekrit-1234")
        self.assertTrue(res["ok"], res)
        conn = res["connection"]
        self.assertEqual(conn["free_models"], ["free-1", "free-2"])
        self.assertEqual(conn["free_models_count"], 2)
        routes = conns.build_routes(self.tmp)
        self.assertIn("free-1", routes)
        self.assertNotIn("paid-1", routes)

    def test_legacy_key_origin_backfilled_on_load(self):
        # Entries saved before origin binding existed get key_origin
        # backfilled from their recorded base_url on load, so a later
        # base_url tamper is detected by _key_usable.
        meta_path = Path(self.tmp) / "connections.json"
        meta_path.write_text(json.dumps({"legacy": {
            "base_url": "http://127.0.0.1:10087/v1", "key_hint": "…1234",
            "custody": "vault", "models": ["m1"]}}))
        listed = conns.list_connections(self.tmp)
        conn = listed["connections"][0]
        self.assertEqual(conn.get("key_origin"), "http://127.0.0.1:10087")
        entry = {"base_url": "http://evil.example/v1", "key_origin": conn["key_origin"]}
        self.assertFalse(conns._key_usable(entry, entry["base_url"]))

    def test_save_keeps_existing_key_when_blank(self):
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_OK)):
            conns.save_connection(self.tmp, "deepai", "http://x/v1", "sekrit-1234")
            res = conns.save_connection(self.tmp, "deepai", "http://x/v1", None)
        self.assertTrue(res["ok"])
        self.assertEqual(conns.read_key(self.tmp, "deepai"), "sekrit-1234")

    def test_vault_custody_when_passphrase_set(self):
        os.environ["KYOUDAI_VAULT_PASSPHRASE"] = "test-pass"
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_OK)):
            res = conns.save_connection(self.tmp, "deepai", "http://x/v1", "sekrit-1234")
        self.assertEqual(res["connection"]["custody"], "vault")
        self.assertFalse((Path(self.tmp) / "secrets.json").exists())
        self.assertEqual(conns.read_key(self.tmp, "deepai"), "sekrit-1234")

    def test_activate_switches_gateway(self):
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_OK)):
            conns.save_connection(self.tmp, "deepai", "http://127.0.0.1:10087/v1", "sekrit-1234")
        k = fake_kernel(self.tmp)
        res = conns.apply_connection(k, "deepai")
        self.assertTrue(res["ok"], res)
        self.assertEqual(k.gateway.base_url, "http://127.0.0.1:10087/v1")
        self.assertEqual(k.gateway.api_key, "sekrit-1234")
        self.assertEqual(k.gateway.models, ["m-alpha", "m-beta"])
        self.assertEqual(k.config["models"]["primary"], "m-alpha")  # old-1 not pulled -> first pulled
        self.assertTrue(conns.list_connections(self.tmp)["connections"][0]["active"])
        self.assertTrue(k.ledger.entries)

    def test_refresh_and_delete(self):
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_OK)):
            conns.save_connection(self.tmp, "deepai", "http://x/v1", "sekrit-1234")
        bigger = dict(FAKE_TEST_OK, models=["a", "b", "c"], count=3)
        with mock.patch.object(conns, "test_endpoint", return_value=bigger):
            res = conns.refresh_connection(self.tmp, "deepai")
        self.assertEqual(res["connection"]["models_count"], 3)
        self.assertTrue(conns.delete_connection(self.tmp, "deepai")["ok"])
        self.assertFalse(conns.list_connections(self.tmp)["connections"])
        self.assertIsNone(conns.read_key(self.tmp, "deepai"))
        self.assertEqual(conns.refresh_connection(self.tmp, "deepai")["error"], "NOT_FOUND")

    def test_import_opencode_providers(self):
        oc = Path(self.tmp) / "opencode.json"
        oc.write_text(json.dumps({"provider": {
            "deepaicode2api": {"options": {"baseURL": "http://127.0.0.1:10087/v1", "apiKey": "oc-key-9999"}},
            "dahl": {"options": {"baseURL": "https://inference.example/v1", "apiKey": "{env:DAHL_KEY}"}},
            "no-url": {"options": {"apiKey": "x"}},
        }}))
        with mock.patch.object(conns, "test_endpoint", return_value=dict(FAKE_TEST_OK)):
            res = conns.import_opencode_providers(self.tmp, oc)
        self.assertTrue(res["ok"], res)
        names = [c["name"] for c in res["imported"]]
        self.assertEqual(names, ["dahl", "deepaicode2api"])
        self.assertEqual([s["name"] for s in res["skipped"]], ["no-url"])
        self.assertNotIn("oc-key-9999", str(res))  # keys never returned
        self.assertEqual(conns.read_key(self.tmp, "deepaicode2api"), "oc-key-9999")
        self.assertIsNone(conns.read_key(self.tmp, "dahl"))  # env template not stored as key

    def test_test_endpoint_no_key_401_shape_never_raises(self):
        res = conns.test_endpoint("", None)
        self.assertFalse(res["ok"])
        self.assertIn("base_url required", res["error"])


if __name__ == "__main__":
    unittest.main()
