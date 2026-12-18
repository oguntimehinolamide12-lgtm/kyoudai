"""Webhook triggers + connector packs: HMAC, idempotency, registry
schema/drift latch, persistence. Hermetic (temp dirs, injected
secret resolver, no network)."""
import hashlib
import hmac
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.triggers import (  # noqa: E402
    DELIVERY_TTL_MS,
    KNOWN_PERMISSIONS,
    ConnectorRegistry,
    TriggerRegistry,
    verify_hmac,
)

SECRET = b"s3cr3t-hook-key"
SECRETS = {"hook-secret": SECRET}


def sign(secret, body, prefixed=True):
    digest = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return ("sha256=" + digest) if prefixed else digest


def good_headers(body, delivery=None, event=None, header="X-Hub-Signature-256"):
    headers = {header: sign(SECRET, body)}
    if delivery is not None:
        headers["X-GitHub-Delivery"] = delivery
    if event is not None:
        headers["X-GitHub-Event"] = event
    return headers


def resolver(ref):
    return SECRETS.get(ref)


class TestVerifyHmac(unittest.TestCase):
    def test_good_hex_and_prefixed_forms(self):
        body = b'{"zen":"ok"}'
        self.assertTrue(verify_hmac(SECRET, body, sign(SECRET, body, prefixed=False)))
        self.assertTrue(verify_hmac(SECRET, body, sign(SECRET, body, prefixed=True)))
        # Prefix and hex case are insignificant.
        self.assertTrue(verify_hmac(SECRET, body, sign(SECRET, body).upper()))
        self.assertTrue(verify_hmac(SECRET, body, "  " + sign(SECRET, body) + " "))

    def test_bad_signature_and_wrong_secret(self):
        body = b"payload"
        self.assertFalse(verify_hmac(SECRET, body, sign(b"other-key", body)))
        self.assertFalse(verify_hmac(SECRET, b"tampered", sign(SECRET, body)))
        self.assertFalse(verify_hmac(SECRET, body, "sha256=" + "0" * 64))
        self.assertFalse(verify_hmac(SECRET, body, "not-hex-at-all"))

    def test_missing_or_malformed_never_raises(self):
        body = b"payload"
        for bad_sig in (None, "", "   ", "sha256=", 123, object()):
            self.assertFalse(verify_hmac(SECRET, body, bad_sig))
        self.assertFalse(verify_hmac(None, body, sign(SECRET, body)))
        self.assertFalse(verify_hmac(None, body, sign(b"", body)))  # None != empty key
        self.assertFalse(verify_hmac(object(), body, sign(SECRET, body)))
        self.assertFalse(verify_hmac(SECRET, body, "sha256=sn☃wman"))


class TriggerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.reg = TriggerRegistry(self.tmp, secret_resolver=resolver)

    def make(self, template="deploy {payload}", ref="hook-secret", name="hook"):
        return self.reg.create(name, template, ref)


class TestTriggerRegistry(TriggerBase):
    def test_create_fields_and_no_secret_stored(self):
        trig = self.make()
        self.assertEqual(trig["kind"], "webhook")
        self.assertEqual(trig["name"], "hook")
        self.assertEqual(trig["secret_ref"], "hook-secret")
        self.assertEqual(trig["goal_template"], "deploy {payload}")
        self.assertTrue(trig["enabled"])
        self.assertTrue(trig["id"])
        # token_urlsafe(18) -> 24 chars, unique per trigger.
        self.assertEqual(len(trig["path_token"]), 24)
        other = self.make(name="hook-2")
        self.assertNotEqual(trig["path_token"], other["path_token"])
        self.assertNotEqual(trig["id"], other["id"])
        # The secret itself is never persisted; only its ref name is.
        on_disk = (Path(self.tmp) / "triggers.json").read_text(encoding="utf-8")
        self.assertNotIn(SECRET.decode(), on_disk)
        data = json.loads(on_disk)
        self.assertEqual(data["seen_deliveries"], {})
        self.assertEqual(data["triggers"][0]["secret_ref"], "hook-secret")

    def test_create_rejects_blank_fields(self):
        for args in (("", "goal", "ref"), ("n", "", "ref"), ("n", "goal", ""), ("n", "goal", None)):
            with self.assertRaises(ValueError):
                self.reg.create(*args)

    def test_happy_path_substitutes_payload_and_event(self):
        trig = self.make("event={event} ship it: {payload}")
        body = b"release 1.2.3"
        res = self.reg.handle_webhook(
            trig["path_token"], body, good_headers(body, delivery="d-1", event="push"))
        self.assertTrue(res["ok"], res)
        self.assertFalse(res["duplicate"])
        self.assertEqual(res["trigger_id"], trig["id"])
        self.assertEqual(res["goal"], "event=push ship it: release 1.2.3")
        self.assertEqual(res["task_goal"], res["goal"])

    def test_payload_capped_at_4000_and_bad_utf8_replaced(self):
        trig = self.make("P:{payload}")
        body = b"x" * 5000
        res = self.reg.handle_webhook(trig["path_token"], body,
                                      good_headers(body, delivery="cap-1"))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["goal"], "P:" + "x" * 4000)

        trig2 = self.make("P:{payload}", name="hook-2")
        body2 = b"hi \xff\xfe there"
        res2 = self.reg.handle_webhook(trig2["path_token"], body2,
                                       good_headers(body2, delivery="cap-2"))
        self.assertTrue(res2["ok"], res2)
        self.assertIn("hi ", res2["goal"])
        self.assertIn("\ufffd", res2["goal"])

    def test_duplicate_delivery_is_idempotent(self):
        trig = self.make()
        body = b"first"
        headers = good_headers(body, delivery="dup-1")
        first = self.reg.handle_webhook(trig["path_token"], body, headers)
        self.assertTrue(first["ok"])
        self.assertFalse(first["duplicate"])
        self.assertIsNotNone(first["goal"])

        second = self.reg.handle_webhook(trig["path_token"], body, headers)
        self.assertTrue(second["ok"], second)
        self.assertTrue(second["duplicate"])
        self.assertIsNone(second["goal"])
        self.assertIsNone(second["task_goal"])
        self.assertEqual(second["trigger_id"], trig["id"])

        # Same delivery id, different (validly signed) body: still a dup.
        body2 = b"second-fire-attempt"
        third = self.reg.handle_webhook(
            trig["path_token"], body2, good_headers(body2, delivery="dup-1"))
        self.assertTrue(third["duplicate"])
        self.assertIsNone(third["goal"])

    def test_delivery_id_header_variants_and_case_insensitive(self):
        trig = self.make()
        for i, (key, value) in enumerate([
                ("X-Delivery-Id", "v-1"), ("X-GitHub-Delivery", "v-2"),
                ("Idempotency-Key", "v-3"), ("x-delivery-id", "v-4")]):
            body = f"b{i}".encode()
            headers = {"x-hub-signature-256": sign(SECRET, body), key: value}
            res = self.reg.handle_webhook(trig["path_token"], body, headers)
            self.assertTrue(res["ok"], (key, res))
            again = self.reg.handle_webhook(trig["path_token"], body, headers)
            self.assertTrue(again["duplicate"], (key, again))

    def test_no_delivery_id_fires_every_time(self):
        trig = self.make()
        body = b"again"
        for _ in range(2):
            res = self.reg.handle_webhook(trig["path_token"], body, good_headers(body))
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["duplicate"])

    def test_bad_signature_refused_and_not_recorded_as_seen(self):
        trig = self.make()
        body = b"please fire"
        bad = {"X-Hub-Signature-256": sign(b"forger", body), "X-Delivery-Id": "retry-1"}
        res = self.reg.handle_webhook(trig["path_token"], body, bad)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res["error"], "BAD_SIGNATURE")
        self.assertIsNone(res["goal"])

        # Missing signature header at all: also refused, still not seen.
        res_missing = self.reg.handle_webhook(
            trig["path_token"], body, {"X-Delivery-Id": "retry-1"})
        self.assertFalse(res_missing["ok"])

        # The valid retry with the same delivery id must still fire.
        good = self.reg.handle_webhook(
            trig["path_token"], body, good_headers(body, delivery="retry-1"))
        self.assertTrue(good["ok"], good)
        self.assertFalse(good["duplicate"])

    def test_unknown_token(self):
        res = self.reg.handle_webhook("no-such-token", b"x", good_headers(b"x"))
        self.assertEqual(res, {"ok": False, "error": "NOT_FOUND"})
        # Non-ASCII tokens must not raise in the constant-time compare.
        res2 = self.reg.handle_webhook("tökèn-☃", b"x", good_headers(b"x"))
        self.assertEqual(res2, {"ok": False, "error": "NOT_FOUND"})

    def test_missing_secret_resolver_refuses(self):
        # No resolver injected at all (second instance over the same dir).
        trig = self.make()
        bare = TriggerRegistry(self.tmp)
        body = b"data"
        res = bare.handle_webhook(trig["path_token"], body,
                                  good_headers(body, delivery="no-secret-1"))
        self.assertFalse(res["ok"], res)
        self.assertEqual(res["error"], "SECRET_UNAVAILABLE")

        # Resolver present but the ref is unknown there -> also refuse,
        # and the delivery is not recorded (fixing the ref then fires).
        orphan = self.reg.create("orphan", "go {payload}", "missing-ref")
        res2 = self.reg.handle_webhook(orphan["path_token"], body,
                                       good_headers(body, delivery="no-secret-2"))
        self.assertFalse(res2["ok"], res2)
        self.assertEqual(res2["error"], "SECRET_UNAVAILABLE")
        SECRETS["missing-ref"] = SECRET
        try:
            res3 = self.reg.handle_webhook(orphan["path_token"], body,
                                           good_headers(body, delivery="no-secret-2"))
            self.assertTrue(res3["ok"], res3)
            self.assertFalse(res3["duplicate"])
        finally:
            del SECRETS["missing-ref"]

    def test_disabled_trigger_refuses(self):
        trig = self.make()
        updated = self.reg.set_enabled(trig["id"], False)
        back = self.reg.set_enabled(trig["id"], True)
        self.assertTrue(back["enabled"], back)
        self.reg.set_enabled(trig["id"], False)
        body = b"wake up"
        res = self.reg.handle_webhook(trig["path_token"], body,
                                      good_headers(body, delivery="dis-1"))
        self.assertFalse(res["ok"], res)
        self.assertEqual(res["error"], "DISABLED")
        self.assertFalse(self.reg.list()[0]["enabled"])
        self.assertIs(updated["enabled"], False)

    def test_set_enabled_and_delete_unknown_id(self):
        self.assertEqual(self.reg.set_enabled("nope", True),
                         {"ok": False, "error": "NOT_FOUND"})
        self.assertEqual(self.reg.delete("nope"),
                         {"ok": False, "error": "NOT_FOUND"})

    def test_delivery_pruned_after_ttl(self):
        trig = self.make()
        body = b"ttl"
        t0 = 1_700_000_000_000
        first = self.reg.handle_webhook(trig["path_token"], body,
                                        good_headers(body, delivery="ttl-1"), now_ms=t0)
        self.assertTrue(first["ok"])
        dup = self.reg.handle_webhook(trig["path_token"], body,
                                      good_headers(body, delivery="ttl-1"),
                                      now_ms=t0 + DELIVERY_TTL_MS - 1)
        self.assertTrue(dup["duplicate"])
        later = self.reg.handle_webhook(trig["path_token"], body,
                                        good_headers(body, delivery="ttl-1"),
                                        now_ms=t0 + DELIVERY_TTL_MS + 1)
        self.assertTrue(later["ok"], later)
        self.assertFalse(later["duplicate"])  # pruned -> fires again

    def test_persistence_across_instances(self):
        trig = self.make()
        body = b"persist-me"
        first = self.reg.handle_webhook(trig["path_token"], body,
                                        good_headers(body, delivery="persist-1"))
        self.assertTrue(first["ok"])

        reg2 = TriggerRegistry(self.tmp, secret_resolver=resolver)
        listed = reg2.list()
        self.assertEqual([t["id"] for t in listed], [trig["id"]])
        self.assertEqual(listed[0]["path_token"], trig["path_token"])

        # Seen-delivery state carries over: duplicate across instances.
        dup = reg2.handle_webhook(trig["path_token"], body,
                                  good_headers(body, delivery="persist-1"))
        self.assertTrue(dup["duplicate"], dup)

        # Mutations via reg2 are visible to a third instance.
        self.assertTrue(reg2.delete(trig["id"])["ok"])
        reg3 = TriggerRegistry(self.tmp, secret_resolver=resolver)
        self.assertEqual(reg3.list(), [])

    def test_corrupt_file_raises_value_error(self):
        self.make()
        (Path(self.tmp) / "triggers.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            TriggerRegistry(self.tmp, secret_resolver=resolver)


def manifest(name="pack-a", **overrides):
    m = {
        "name": name,
        "version": "1.2.3",
        "entry": "main.py",
        "permissions": ["tasks:create", "files:read"],
        "description": "demo pack",
    }
    m.update(overrides)
    return m


class TestConnectorRegistry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.reg = ConnectorRegistry(self.tmp)
        self.content = b"pack-a original contents"
        self.content_hash = hashlib.sha256(self.content).hexdigest()

    def test_register_list_get_and_persistence(self):
        rec = self.reg.register_pack(manifest(), self.content_hash)
        self.assertEqual(rec["status"], "registered")
        self.assertEqual(rec["content_hash"], self.content_hash)
        self.assertEqual(rec["manifest"]["permissions"], ["tasks:create", "files:read"])
        self.assertTrue((Path(self.tmp) / "connectors" / "pack-a.json").is_file())

        reg2 = ConnectorRegistry(self.tmp)
        packs = reg2.list_packs()
        self.assertEqual([p["manifest"]["name"] for p in packs], ["pack-a"])
        got = reg2.get_pack("pack-a")
        self.assertEqual(got["content_hash"], self.content_hash)
        self.assertEqual(got["status"], "registered")
        self.assertIsNone(reg2.get_pack("no-such-pack"))
        self.assertIsNone(reg2.get_pack("../triggers"))  # never escapes connectors/

    def test_register_rejects_bad_permissions(self):
        with self.assertRaises(ValueError):
            self.reg.register_pack(manifest(permissions=["tasks:create", "root:shell"]),
                                   self.content_hash)
        with self.assertRaises(ValueError):
            self.reg.register_pack(manifest(permissions="tasks:create"),
                                   self.content_hash)
        # Every known permission is accepted; manifest stored verbatim.
        rec = self.reg.register_pack(
            manifest(permissions=sorted(KNOWN_PERMISSIONS)), self.content_hash)
        self.assertEqual(sorted(rec["manifest"]["permissions"]),
                         sorted(KNOWN_PERMISSIONS))

    def test_register_rejects_traversal_and_absolute_entry(self):
        for bad_entry in ("../evil.py", "pack/../../evil.py", "/abs/main.py",
                          "..\\evil.py", "C:\\evil.py", "", "."):
            with self.assertRaises(ValueError, msg=bad_entry):
                self.reg.register_pack(manifest(entry=bad_entry), self.content_hash)
        # A nested relative entry is fine.
        rec = self.reg.register_pack(manifest(entry="pack/main.py"), self.content_hash)
        self.assertEqual(rec["manifest"]["entry"], "pack/main.py")

    def test_register_rejects_bad_hash_and_missing_fields(self):
        for bad_hash in ("xyz", "a" * 63, "g" * 64, "", None, 42):
            with self.assertRaises(ValueError, msg=repr(bad_hash)):
                self.reg.register_pack(manifest(), bad_hash)
        for field in ("name", "version", "entry"):
            m = manifest()
            del m[field]
            with self.assertRaises(ValueError, msg=field):
                self.reg.register_pack(m, self.content_hash)
        with self.assertRaises(ValueError):
            self.reg.register_pack(manifest(name="../escape"), self.content_hash)
        with self.assertRaises(ValueError):
            self.reg.register_pack("not-a-dict", self.content_hash)
        with self.assertRaises(ValueError):
            self.reg.register_pack(manifest(description=42), self.content_hash)

    def test_register_optional_fields(self):
        # permissions/description are optional in the schema.
        m = {"name": "minimal", "version": "0.1", "entry": "run.py"}
        rec = self.reg.register_pack(m, self.content_hash, publisher_key_id="pub-9")
        self.assertEqual(rec["manifest"], m)
        self.assertEqual(rec["publisher_key_id"], "pub-9")
        self.assertEqual(self.reg.get_pack("minimal")["publisher_key_id"], "pub-9")

    def test_verify_pack_match_and_drift_suspends(self):
        self.reg.register_pack(manifest(), self.content_hash)
        ok = self.reg.verify_pack("pack-a", self.content)
        self.assertTrue(ok["ok"], ok)
        self.assertTrue(ok["match"])
        self.assertFalse(ok["mismatch"])
        self.assertEqual(self.reg.get_pack("pack-a")["status"], "registered")

        drift = self.reg.verify_pack("pack-a", b"tampered contents")
        self.assertFalse(drift["ok"], drift)
        self.assertTrue(drift["mismatch"])
        self.assertEqual(drift["status"], "suspended")
        after = self.reg.get_pack("pack-a")
        self.assertEqual(after["status"], "suspended")
        self.assertIn("drift", after["suspend_reason"])

        # Latch semantics: even the original bytes do not un-suspend.
        again = self.reg.verify_pack("pack-a", self.content)
        self.assertTrue(again["match"])
        self.assertEqual(self.reg.get_pack("pack-a")["status"], "suspended")

    def test_verify_and_suspend_unknown_pack(self):
        res = self.reg.verify_pack("ghost", b"x")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "NOT_FOUND")
        self.assertEqual(self.reg.suspend("ghost", "reason"),
                         {"ok": False, "error": "NOT_FOUND"})

    def test_manual_suspend(self):
        self.reg.register_pack(manifest(), self.content_hash)
        rec = self.reg.suspend("pack-a", "publisher revoked key")
        self.assertEqual(rec["status"], "suspended")
        self.assertEqual(rec["suspend_reason"], "publisher revoked key")
        persisted = ConnectorRegistry(self.tmp).get_pack("pack-a")
        self.assertEqual(persisted["status"], "suspended")
        self.assertEqual(persisted["suspend_reason"], "publisher revoked key")

    def test_corrupt_pack_file_raises_value_error(self):
        self.reg.register_pack(manifest(), self.content_hash)
        (Path(self.tmp) / "connectors" / "pack-a.json").write_text(
            "[[[", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.reg.get_pack("pack-a")
        with self.assertRaises(ValueError):
            self.reg.list_packs()


if __name__ == "__main__":
    unittest.main()
