"""Attachments (hashed/redacted TEXT artifacts, image metadata only)
and ledger analytics (measured or unavailable, never fabricated)."""
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.analytics import failure_clusters, percentile, summarize  # noqa: E402
from harnessd.attachments import AttachmentStore  # noqa: E402


def fake_cas(calls):
    def put(data):
        calls.append(bytes(data))
        return hashlib.sha256(data).hexdigest()
    return put


def png_bytes(width=7, height=3):
    ihdr = struct.pack(">II", width, height) + b"\x08\x02\x00\x00\x00"
    return (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + b"IHDR"
            + ihdr + b"\x00\x00\x00\x00")


def jpeg_bytes(width=29, height=17):
    app0_body = b"JFIF\x00" + b"\x00" * 9
    app0 = b"\xff\xe0" + struct.pack(">H", len(app0_body) + 2) + app0_body
    sof_body = b"\x08" + struct.pack(">HH", height, width) + b"\x01\x01\x11\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof_body) + 2) + sof_body
    return b"\xff\xd8" + app0 + sof0 + b"\xff\xd9"


def gif_bytes(width=11, height=5):
    return b"GIF89a" + struct.pack("<HH", width, height) + b"\xf0\x00\x00"


class TestAttachments(unittest.TestCase):
    def setUp(self):
        self.cas_calls = []
        self.ledger = []
        self.store = AttachmentStore(
            fake_cas(self.cas_calls),
            ledger_sink=lambda kind, name, payload: self.ledger.append((kind, name, payload)),
        )

    def test_text_redacts_secrets_and_caps_preview(self):
        text = (
            "password=hunter2 api_key: abc123secret Bearer tok12345 "
            "mail bob@example.com card 4111 1111 1111 1111 " + "x" * 2500
        )
        rec = self.store.ingest("notes/../../secret-notes.txt", text.encode())
        self.assertEqual(rec["name"], "secret-notes.txt")
        self.assertEqual(rec["kind"], "text")
        self.assertEqual(rec["size"], len(text.encode()))
        self.assertEqual(rec["sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(rec["id"], rec["sha256"][:16])
        self.assertEqual(rec["cas_hash"], rec["sha256"])
        self.assertIsNone(rec["image_info"])
        for secret in ("hunter2", "abc123secret", "tok12345", "bob@example.com", "4111"):
            self.assertNotIn(secret, rec["text_preview"])
        self.assertIn("[REDACTED]", rec["text_preview"])
        self.assertEqual(len(rec["text_preview"]), 2000)
        self.assertTrue(rec["truncated_preview"])
        self.assertEqual(self.store.get_text(rec["id"]), rec["text_preview"])
        self.assertEqual(len(self.cas_calls), 1)

    def test_short_text_preview_not_truncated(self):
        rec = self.store.ingest("a.txt", b"hello world")
        self.assertEqual(rec["text_preview"], "hello world")
        self.assertFalse(rec["truncated_preview"])

    def test_ledger_sink_called_with_minimal_payload(self):
        rec = self.store.ingest("report.txt", b"quarterly numbers")
        self.assertEqual(len(self.ledger), 1)
        kind, name, payload = self.ledger[0]
        self.assertEqual(kind, "attachment.ingested")
        self.assertEqual(name, "report.txt")
        self.assertEqual(payload, {"sha256": rec["sha256"], "size": rec["size"], "kind": "text"})

    def test_png_minimal_header_parses_dims_and_no_text(self):
        rec = self.store.ingest("pic.png", png_bytes(7, 3), content_type="image/png")
        self.assertEqual(rec["kind"], "image")
        self.assertEqual(rec["image_info"], {"format": "PNG", "width": 7, "height": 3})
        self.assertIsNone(rec["text_preview"])
        self.assertIsNone(self.store.get_text(rec["id"]))
        self.assertFalse(rec["truncated_preview"])

    def test_jpeg_and_gif_headers_parse_dims(self):
        j = self.store.ingest("photo.jpg", jpeg_bytes(29, 17))
        self.assertEqual(j["kind"], "image")
        self.assertEqual(j["image_info"], {"format": "JPEG", "width": 29, "height": 17})
        g = self.store.ingest("anim.gif", gif_bytes(11, 5))
        self.assertEqual(g["image_info"], {"format": "GIF", "width": 11, "height": 5})

    def test_image_magic_wins_over_text_claim(self):
        # PNG bytes claimed as text must still never become a text preview.
        rec = self.store.ingest("sneaky.txt", png_bytes(2, 2), content_type="text/plain")
        self.assertEqual(rec["kind"], "image")
        self.assertIsNone(rec["text_preview"])

    def test_binary_kind_has_no_preview(self):
        rec = self.store.ingest("blob.bin", b"\x00\x01\x02\xff\xfe\x80")
        self.assertEqual(rec["kind"], "binary")
        self.assertIsNone(rec["text_preview"])
        self.assertIsNone(rec["image_info"])

    def test_oversize_and_empty_rejected_before_cas(self):
        store = AttachmentStore(fake_cas(self.cas_calls), max_bytes=8)
        with self.assertRaises(ValueError):
            store.ingest("big.txt", b"123456789")
        with self.assertRaises(ValueError):
            store.ingest("empty.txt", b"")
        self.assertEqual(self.cas_calls, [])
        self.assertEqual(store.list(), [])

    def test_ingest_path_inside_root_and_escape_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            inside = root / "note.txt"
            inside.write_bytes(b"hello from inside")
            outside = Path(td) / "outside.txt"
            outside.write_bytes(b"must not be read")

            rec = self.store.ingest_path(inside, root=root)
            self.assertEqual(rec["name"], "note.txt")
            self.assertEqual(rec["text_preview"], "hello from inside")

            with self.assertRaises(ValueError):
                self.store.ingest_path(outside, root=root)
            with self.assertRaises(ValueError):
                self.store.ingest_path("../outside.txt", root=root)

    def test_ingest_path_size_cap_enforced(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.txt"
            p.write_bytes(b"y" * 100)
            store = AttachmentStore(fake_cas(self.cas_calls), max_bytes=10)
            with self.assertRaises(ValueError):
                store.ingest_path(p)

    def test_list_returns_copies(self):
        rec = self.store.ingest("a.txt", b"one")
        self.store.ingest("b.txt", b"two")
        listed = self.store.list()
        self.assertEqual([r["name"] for r in listed], ["a.txt", "b.txt"])
        listed[0]["name"] = "mutated"
        self.assertEqual(self.store.list()[0]["name"], "a.txt")
        self.assertEqual(self.store.get(rec["id"])["name"], "a.txt")
        self.assertIsNone(self.store.get("nope"))


def entry(kind, ts_ms=1000, payload=None, model=None, summary="", task_id=None):
    return {"kind": kind, "ts_ms": ts_ms, "payload": payload or {},
            "model": model, "summary": summary, "task_id": task_id}


class TestAnalytics(unittest.TestCase):
    def test_empty_entries_unavailable_zeros(self):
        s = summarize([])
        self.assertEqual(s["tokens"],
                         {"total": 0, "by_model": {}, "entries_count": 0, "unavailable": True})
        self.assertEqual(s["latency"],
                         {"n": 0, "p50_ms": 0, "p95_ms": 0, "max_ms": 0, "unavailable": True})
        self.assertEqual(s["failures"]["total_failures"], 0)
        self.assertEqual(s["failures"]["by_error_class"], {})
        self.assertEqual(s["failures"]["clusters"], [])
        self.assertTrue(s["failures"]["unavailable"])
        self.assertEqual(s["tasks"]["created"], 0)
        self.assertTrue(s["tasks"]["unavailable"])
        self.assertEqual(s["judge"],
                         {"accept": 0, "reject": 0, "skipped": 0, "error": 0, "unavailable": True})
        self.assertEqual(s["window"]["span_ms"], 0)
        self.assertIsNone(s["window"]["from_ms"])

    def test_token_sums_by_model_with_usage_fallback(self):
        entries = [
            entry("model.usage", 1000, {"tokens": 100, "model": "m-a"}, model="m-a"),
            entry("model.usage", 1100, {"model": "m-a", "usage": {"total_tokens": 50}}, model="m-a"),
            entry("model.usage", 1200, {"tokens": 30, "model": "m-b"}, model="m-b"),
            entry("model.usage", 1300, {"model": "m-b"}, model="m-b"),  # no numeric tokens: ignored
            entry("tool.result", 1400, {"status": "ok"}),
        ]
        t = summarize(entries)["tokens"]
        self.assertEqual(t["total"], 180)
        self.assertEqual(t["by_model"], {"m-a": 150, "m-b": 30})
        self.assertEqual(t["entries_count"], 3)
        self.assertFalse(t["unavailable"])

    def test_latency_percentiles_nearest_rank_known_values(self):
        entries = [entry("tool.result", 1000 + i, {"latency_ms": v})
                   for i, v in enumerate([10, 20, 30, 40, 50, 60, 70, 80, 90, 100])]
        entries.append(entry("step", 2000, {"step": {"latency_ms": None}}))  # excluded
        entries.append(entry("step", 2100, {"latency_ms": None}))            # excluded
        lat = summarize(entries)["latency"]
        self.assertEqual(lat["n"], 10)
        self.assertEqual(lat["p50_ms"], 50)   # rank ceil(0.50*10)=5
        self.assertEqual(lat["p95_ms"], 100)  # rank ceil(0.95*10)=10
        self.assertEqual(lat["max_ms"], 100)
        self.assertFalse(lat["unavailable"])
        self.assertEqual(percentile([10, 20, 30, 40], 50), 20)
        self.assertEqual(percentile([], 95), 0)

    def test_failure_clustering_groups_similar_summaries(self):
        entries = [
            entry("tool.result", 1000, {"status": "error", "error_class": "timeout"},
                  summary="Tool failed at /tmp/alpha/run.py line 42 after 5000 ms"),
            entry("tool.result", 1100, {"status": "error", "error_class": "timeout"},
                  summary="tool failed at /var/beta/other.py line 99 after 3000 ms"),
            entry("tool.result", 1200, {"status": "ok"}, summary="fine"),
            entry("task.failed", 1300, {}, summary="cancelled by user", task_id="t-9"),
            entry("pilot.turn", 1400, {"detail": "bad"}, summary="parse error NO_TOOL"),
        ]
        s = summarize(entries)
        f = s["failures"]
        self.assertEqual(f["total_failures"], 4)
        self.assertEqual(f["by_error_class"].get("timeout"), 2)
        self.assertEqual(sum(f["by_error_class"].values()), 4)
        clusters = failure_clusters(entries)
        top = clusters[0]
        self.assertEqual(top["count"], 2)
        self.assertEqual(top["sample"],
                         "Tool failed at /tmp/alpha/run.py line 42 after 5000 ms")
        self.assertNotIn("42", top["fingerprint"])
        self.assertNotIn("/tmp/", top["fingerprint"])
        self.assertEqual(f["clusters"], clusters)
        self.assertFalse(f["unavailable"])

    def test_failure_clusters_limit(self):
        entries = [entry("task.failed", 1000 + i, {}, summary=f"boom {i} thing")
                   for i in range(5)]
        entries.append(entry("task.failed", 2000, {}, summary="completely different crash"))
        self.assertEqual(len(failure_clusters(entries, limit=1)), 1)
        self.assertEqual(failure_clusters(entries, limit=1)[0]["count"], 5)

    def test_judge_counts(self):
        entries = [
            entry("judge.verdict", 1000, {"verdict": "accept"}),
            entry("judge.verdict", 1100, {"verdict": "reject"}),
            entry("judge.verdict", 1200, {"verdict": "skipped"}),
            entry("judge.unavailable", 1300, {}),
            entry("judge.verdict", 1400, {"verdict": "accept"}),
        ]
        j = summarize(entries)["judge"]
        self.assertEqual(j, {"accept": 2, "reject": 1, "skipped": 1, "error": 1,
                             "unavailable": False})

    def test_task_counts_distinct_ids_and_status_split(self):
        entries = [
            entry("task.created", 1000, {}, task_id="t1"),
            entry("task.created", 1001, {}, task_id="t1"),  # dup: distinct count stays 1
            entry("task.created", 1002, {}, task_id="t2"),
            entry("task.created", 1003, {}, task_id="t3"),
            entry("task.created", 1004, {}, task_id="t4"),
            entry("task.done", 2000, {"status": "done"}, task_id="t1"),
            entry("task.done", 2001, {"status": "awaiting_gate"}, task_id="t2"),
            entry("task.failed", 2002, {"status": "paused"}, task_id="t3"),
            entry("task.failed", 2003, {"status": "failed"}, task_id="t4"),
        ]
        t = summarize(entries)["tasks"]
        self.assertEqual(t["created"], 4)
        self.assertEqual(t["done"], 1)
        self.assertEqual(t["awaiting_gate"], 1)
        self.assertEqual(t["paused"], 1)
        self.assertEqual(t["failed"], 1)
        self.assertFalse(t["unavailable"])

    def test_window_from_entry_timestamps_and_now(self):
        entries = [entry("task.created", 1000, {}, task_id="t1"),
                   entry("task.done", 3000, {"status": "done"}, task_id="t1")]
        w = summarize(entries)["window"]
        self.assertEqual(w, {"from_ms": 1000, "to_ms": 3000, "span_ms": 2000})
        w2 = summarize(entries, now_ms=5000)["window"]
        self.assertEqual(w2, {"from_ms": 1000, "to_ms": 5000, "span_ms": 4000})


if __name__ == "__main__":
    unittest.main()
