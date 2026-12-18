"""Integrity regressions: CAS read verification, self-update hash binding,
frozen-config snapshot lookup by hash, full-state backup + head compare."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.cas import Cas  # noqa: E402
from harnessd.kernel import Kernel  # noqa: E402
from harnessd.selfupdate import SelfUpdater  # noqa: E402


def _draft_id(res):
    if res.get("id"):
        return res["id"]
    arts = res.get("artifacts") or []
    return arts[0]["id"] if arts else res.get("draft_id")


class TestLedgerPerms(unittest.TestCase):
    def test_db_file_is_owner_only(self):
        import os as _os
        from harnessd.ledger import Ledger as _Ledger
        tmp = Path(tempfile.mkdtemp())
        db = tmp / "kyoudai.db"
        lg = _Ledger(db)
        mode = _os.stat(db).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        lg.close()


class TestLedgerKeyedChain(unittest.TestCase):
    def test_rechain_with_plain_sha256_fails_after_cutover(self):
        # Entries sealed after the HMAC cutover cannot be forged by
        # rechaining with plain SHA-256 (the old unkeyed limit).
        import os as _os
        from harnessd.ledger import Ledger as _Ledger, entry_preimage as _pre
        from harnessd.protocol import sha256_hex as _sha256
        tmp = Path(tempfile.mkdtemp())
        db = tmp / "k.db"
        lg = _Ledger(db)
        lg.append("task.created", "kernel", "one", {"a": 1})
        lg.append("task.created", "kernel", "two", {"a": 2})
        ok, checked, _b, _h = lg.verify()
        self.assertTrue(ok)
        self.assertEqual(checked, 2)
        key_mode = _os.stat(str(db) + ".key").st_mode & 0o777
        self.assertEqual(key_mode, 0o600)
        # Attacker rechains the whole DB with plain SHA-256:
        with lg.lock:
            rows = lg.conn.execute(
                "SELECT seq,kind,task_id,step_id,actor,summary,payload_json,"
                "config_hash,model,ts_ms FROM ledger_entries ORDER BY seq").fetchall()
            prev = "0" * 64
            import json as _json
            for r in rows:
                h = _sha256(_pre(prev, r["kind"], r["task_id"], r["step_id"],
                                   r["actor"], r["summary"],
                                   _json.loads(r["payload_json"] or "{}"),
                                   r["config_hash"], r["model"], r["ts_ms"]))
                lg.conn.execute(
                    "UPDATE ledger_entries SET prev_hash=?,hash=? WHERE seq=?",
                    (prev, h, r["seq"]))
                prev = h
        ok2, _c2, broken2, _h2 = lg.verify()
        self.assertFalse(ok2)
        self.assertIsNotNone(broken2)
        lg.close()

    def test_null_config_hash_entries_verify(self):
        # Regression (live chain break seq 6994): append hashed
        # config_hash=None but stored ""; verify must recompute the
        # same value the append hashed (normalized ""), and legacy
        # None-hashed rows verify via the tolerance path.
        from harnessd.ledger import Ledger as _Ledger
        tmp = Path(tempfile.mkdtemp())
        lg = _Ledger(tmp / "k.db")
        lg.append("model.usage", "kernel", "m 1 tokens (chat answer)",
                  {"model": "m", "tokens": 1}, task_id=None, config_hash=None)
        ok, checked, broken, _h = lg.verify()
        self.assertTrue(ok, broken)
        self.assertEqual(checked, 1)
        lg.close()

    def test_legacy_entries_keep_verifying_after_upgrade(self):
        # A pre-cutover plain-SHA256 entry stays valid; only new
        # entries are keyed.
        from harnessd.ledger import Ledger as _Ledger, entry_preimage as _pre
        from harnessd.protocol import sha256_hex as _sha256
        tmp = Path(tempfile.mkdtemp())
        db = tmp / "k.db"
        lg = _Ledger(db)
        # Simulate a legacy DB: drop cutover, write plain entry by hand.
        with lg.lock:
            lg.conn.execute("DELETE FROM meta WHERE key='hmac_from_seq'")
        lg._mac_key = None
        lg._hmac_from = 10 ** 9
        lg.append("legacy", "kernel", "old entry", {"a": 1})
        lg.close()
        # Reopen: init reseals cutover at max+1, legacy seq stays plain.
        lg2 = _Ledger(db)
        lg2.append("new", "kernel", "new entry", {"a": 2})
        ok, checked, broken, _h = lg2.verify()
        self.assertTrue(ok, broken)
        self.assertEqual(checked, 2)
        lg2.close()


class TestCasIntegrity(unittest.TestCase):
    def test_corrupt_blob_raises_missing_returns_none(self):
        tmp = Path(tempfile.mkdtemp())
        cas = Cas(tmp / "cas")
        h = cas.put(b"good bytes")
        self.assertEqual(cas.get(h), b"good bytes")
        (tmp / "cas" / h).write_bytes(b"evil bytes")
        with self.assertRaises(ValueError):
            cas.get(h)
        self.assertIsNone(cas.get("0" * 64))


class TestSelfUpdateBinding(unittest.TestCase):
    def _updater(self, tmp):
        return SelfUpdater(Path(tmp), cas=Cas(Path(tmp) / "cas"),
                           ledger_sink=lambda *a: None,
                           judge_fn=lambda summary: {"verdict": "accept"})

    def test_forged_eval_without_hash_refused(self):
        tmp = tempfile.mkdtemp()
        su = self._updater(tmp)
        res = su.propose("patch", "src/x.py", b"new content\n", author="dev", tier="B")
        did = _draft_id(res)
        self.assertTrue(did, res)
        # Forge: hand-write a passing eval with no cas_hash binding.
        draft_path = Path(tmp) / "selfupdate" / "drafts" / f"{did}.json"
        rec = json.loads(draft_path.read_text())
        rec["eval"] = {"verdict": "pass"}
        draft_path.write_text(json.dumps(rec))
        out = su.apply(did, approve=True, approver="owner")
        self.assertFalse(out.get("ok"), out)
        self.assertIn("EVAL_NOT_BOUND", str(out.get("error", {}).get("code", "")) + json.dumps(out))

    def test_corrupt_cas_artefact_refused(self):
        tmp = tempfile.mkdtemp()
        su = self._updater(tmp)
        cas = Cas(Path(tmp) / "cas")
        res = su.propose("patch", "src/x.py", b"honest content\n", author="dev", tier="B")
        did = _draft_id(res)
        ev = su.shadow_eval(did)
        self.assertEqual(ev.get("verdict"), "pass", ev)
        # Corrupt the CAS blob bytes (filename hash no longer matches).
        draft = json.loads((Path(tmp) / "selfupdate" / "drafts" / f"{did}.json").read_text())
        blob = Path(tmp) / "cas" / draft["cas_hash"]
        blob.write_bytes(b"tampered bytes")
        out = su.apply(did, approve=True, approver="owner")
        self.assertFalse(out.get("ok"), out)


def _config():
    return {
        "models": {"primary": "m1", "fallback": ["m2"], "base_url": "http://127.0.0.1:9/v1",
                   "timeouts_s": {}},
        "limits": {"max_steps": 5, "budget_tokens": 80000, "parallel_tasks": 1,
                   "step_timeout_s": 30, "tool_timeout_s": 10},
        "sandbox": {"tier": 1, "network": "none"},
        "judge": {"enabled": True, "model": "m2", "max_reject_rounds": 1},
        "supervisor": {"enabled": True, "soft_cap_ratio": 0.6},
        "tiers": {"grant_tier": 1},
        "privacy": {"enabled": False, "allowed_models": ["m2"]},
        "doctor": {"browser_url": "http://127.0.0.1:7613"},
    }


class _Final:
    def turn(self, ctx):
        return {"tool": "final", "args": {"text": "done"}}


class TestSnapshotAndBackup(unittest.TestCase):
    def test_snapshot_lookup_by_config_hash(self):
        tmp = Path(tempfile.mkdtemp())
        ws = tmp / "ws"
        ws.mkdir()
        (ws / "a.txt").write_text("x\n")
        k = Kernel(tmp / "state", _config())
        k.pilot_factory = lambda rt: _Final()
        t1 = k.create_task("Finish one please in one short sentence", ws, pilot="fake")
        k.tasks[t1]["thread"].join(10)
        t2 = k.create_task("Finish two please in one short sentence", ws, pilot="fake")
        k.tasks[t2]["thread"].join(10)
        chash = k.get_task(t2)["config_hash"]
        self.assertTrue(chash)
        snap = k._snapshot_json(t2, chash)
        self.assertIsNotNone(snap, "snapshot lookup by config_hash missed shared-config task")
        self.assertEqual(json.loads(snap)["models"]["primary"], "m1")

    def test_backup_includes_state_files_and_head_compare(self):
        tmp = Path(tempfile.mkdtemp())
        ws = tmp / "ws"
        ws.mkdir()
        (ws / "a.txt").write_text("x\n")
        state = tmp / "state"
        k = Kernel(state, _config())
        (state / "vault.json").write_text("{}")
        (state / "ichi.json").write_text("{}")
        (state / "connections.json").write_text("{}")
        b = k.backup()
        manifest = json.loads((Path(b["dir"]) / "manifest.json").read_text())
        for rel in ("vault.json", "ichi.json", "connections.json", "kyoudai.db"):
            self.assertIn(rel, manifest["files"], manifest["files"].keys())
        self.assertTrue(k.verify_backup(b["dir"])["ok"])
        # Tamper the manifest head: rechained DB must now fail verification.
        manifest["ledger_head"] = "deadbeef" * 8
        (Path(b["dir"]) / "manifest.json").write_text(json.dumps(manifest))
        res = k.verify_backup(b["dir"])
        self.assertFalse(res["ok"], res)
        self.assertFalse(res["chain"].get("head_match"), res)


if __name__ == "__main__":
    unittest.main()
