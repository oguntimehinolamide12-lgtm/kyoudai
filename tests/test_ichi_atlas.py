"""Hermetic tests for harnessd.ichi (IchiStore) and harnessd.atlas."""

import json
import os
import tempfile
import unittest
from pathlib import Path

try:
    from harnessd.atlas import atlas_summary, build_atlas
    from harnessd.ichi import IchiStore
except ImportError:  # pragma: no cover - fallback for non-package layouts
    import importlib.util

    _base = Path(__file__).resolve().parents[1] / "harnessd"

    def _load(name):
        spec = importlib.util.spec_from_file_location(name, _base / (name + ".py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    _ichi = _load("ichi")
    _atlas = _load("atlas")
    IchiStore = _ichi.IchiStore
    build_atlas = _atlas.build_atlas
    atlas_summary = _atlas.atlas_summary


class IchiTestCase(unittest.TestCase):
    def setUp(self):
        # Hermetic plaintext tests: ambient vault passphrase (e.g. exported
        # in the dev shell for the live daemon) must not encrypt the store.
        self._saved_pw = os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None)
        self.addCleanup(self._restore_pw)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name) / "state"
        self.store = IchiStore(self.state)

    def _restore_pw(self):
        if self._saved_pw is not None:
            os.environ["KYOUDAI_VAULT_PASSPHRASE"] = self._saved_pw

    def read_disk(self):
        return json.loads((self.state / "ichi.json").read_text(encoding="utf-8"))


class TestRememberGetList(IchiTestCase):
    def test_remember_get_roundtrip_and_shape(self):
        entry = self.store.remember(
            "Alice prefers dark mode", kind="preference",
            tags=["ui", "theme"], entities=["Alice"], source="user",
            pinned=True,
        )
        self.assertTrue(entry["id"])
        self.assertEqual(entry["text"], "Alice prefers dark mode")
        self.assertEqual(entry["kind"], "preference")
        self.assertEqual(entry["tags"], ["ui", "theme"])
        self.assertEqual(entry["entities"], ["Alice"])
        self.assertEqual(entry["source"], "user")
        self.assertTrue(entry["pinned"])
        self.assertEqual(entry["redactions"], 0)
        self.assertGreater(entry["created_ms"], 0)
        self.assertEqual(entry["created_ms"], entry["updated_ms"])
        self.assertEqual(self.store.get(entry["id"]), entry)
        self.assertIsNone(self.store.get("no-such-id"))

    def test_list_filter_by_kind_and_tag(self):
        a = self.store.remember("first fact", kind="fact", tags=["alpha"])
        b = self.store.remember("second note", kind="note", tags=["beta"])
        c = self.store.remember("third fact", kind="fact", tags=["Beta", "gamma"])
        self.assertEqual(
            [e["id"] for e in self.store.list_entries(kind="fact")],
            [a["id"], c["id"]],
        )
        # tag filter is case-insensitive
        self.assertEqual(
            [e["id"] for e in self.store.list_entries(tag="beta")],
            [b["id"], c["id"]],
        )
        self.assertEqual(self.store.list_entries(kind="outcome"), [])
        self.assertEqual(len(self.store.list_entries()), 3)

    def test_returned_entries_are_copies(self):
        entry = self.store.remember("mutable check", tags=["x"])
        entry["text"] = "tampered"
        entry["tags"].append("y")
        stored = self.store.get(entry["id"])
        self.assertEqual(stored["text"], "mutable check")
        self.assertEqual(stored["tags"], ["x"])

    def test_invalid_kind_and_empty_text_raise(self):
        with self.assertRaises(ValueError):
            self.store.remember("oops", kind="bogus")
        with self.assertRaises(ValueError):
            self.store.remember("   ")
        self.assertEqual(self.store.list_entries(), [])

    def test_distinct_ids_for_identical_text(self):
        a = self.store.remember("same text")
        b = self.store.remember("same text")
        self.assertNotEqual(a["id"], b["id"])


class TestEntityAutoExtract(IchiTestCase):
    def test_capitalized_code_and_paths(self):
        entry = self.store.remember(
            "Alice Chen reviewed `ichi_store` in harnessd/ichi.py and NASA notes"
        )
        for expected in ("Alice Chen", "ichi_store", "harnessd/ichi.py", "NASA"):
            self.assertIn(expected, entry["entities"], entry["entities"])

    def test_sentence_starter_is_not_an_entity(self):
        entry = self.store.remember("The deploy finished in Paris")
        self.assertNotIn("The", entry["entities"])
        self.assertIn("Paris", entry["entities"])

    def test_explicit_entities_win_and_empty_means_none(self):
        entry = self.store.remember("Alice went home", entities=["Bob"])
        self.assertEqual(entry["entities"], ["Bob"])
        entry = self.store.remember("Alice went home", entities=[])
        self.assertEqual(entry["entities"], [])


class TestRedaction(IchiTestCase):
    def test_sk_secret_redacted_on_write_and_disk(self):
        secret = "sk-test1234567890abcdef"
        entry = self.store.remember("deploy key is %s ok" % secret)
        self.assertNotIn(secret, entry["text"])
        self.assertNotIn("sk-", entry["text"])
        self.assertIn("[REDACTED]", entry["text"])
        self.assertEqual(entry["redactions"], 1)
        self.assertNotIn("REDACTED", entry["entities"])
        on_disk = (self.state / "ichi.json").read_text(encoding="utf-8")
        self.assertNotIn(secret, on_disk)

    def test_bearer_and_api_key_redacted(self):
        entry = self.store.remember(
            "used Bearer abcdef123456 and api_key=supersecretvalue42 today"
        )
        self.assertNotIn("abcdef123456", entry["text"])
        self.assertNotIn("supersecretvalue42", entry["text"])
        self.assertNotIn("api_key", entry["text"])
        self.assertEqual(entry["redactions"], 2)

    def test_no_false_positive_on_plain_text(self):
        entry = self.store.remember("the quick brown fox jumps over")
        self.assertEqual(entry["redactions"], 0)
        self.assertEqual(entry["text"], "the quick brown fox jumps over")


class TestLinks(IchiTestCase):
    def test_link_dedupe_sums_weight_capped(self):
        a = self.store.remember("node alpha")
        b = self.store.remember("node beta")
        first = self.store.link(a["id"], b["id"], "supports", weight=1.0)
        self.assertEqual(first["weight"], 1.0)
        second = self.store.link(a["id"], b["id"], "supports", weight=2.5)
        self.assertEqual(second["weight"], 3.5)
        links = self.store.list_links()
        self.assertEqual(len(links), 1)
        self.assertEqual(
            links[0],
            {"from": a["id"], "to": b["id"], "relation": "supports",
             "weight": 3.5},
        )
        # different relation is a different edge
        self.store.link(a["id"], b["id"], "contradicts", weight=1.0)
        # reverse direction is a different edge
        self.store.link(b["id"], a["id"], "supports", weight=1.0)
        self.assertEqual(len(self.store.list_links()), 3)
        # weight is capped
        for _ in range(20):
            capped = self.store.link(a["id"], b["id"], "supports", weight=5.0)
        self.assertEqual(capped["weight"], 10.0)

    def test_link_unknown_id_raises(self):
        a = self.store.remember("only node")
        with self.assertRaises(KeyError):
            self.store.link(a["id"], "missing", "related")
        with self.assertRaises(KeyError):
            self.store.link("missing", a["id"], "related")
        self.assertEqual(self.store.list_links(), [])

    def test_forget_cascades_links(self):
        a = self.store.remember("node alpha")
        b = self.store.remember("node beta")
        c = self.store.remember("node gamma")
        self.store.link(a["id"], b["id"], "related")
        self.store.link(c["id"], a["id"], "related")
        keep = self.store.link(b["id"], c["id"], "related")
        self.assertTrue(self.store.forget(a["id"]))
        self.assertIsNone(self.store.get(a["id"]))
        self.assertEqual(self.store.list_links(), [keep])
        self.assertFalse(self.store.forget(a["id"]))

    def test_pin(self):
        entry = self.store.remember("pin me")
        self.assertFalse(entry["pinned"])
        pinned = self.store.pin(entry["id"], True)
        self.assertTrue(pinned["pinned"])
        self.assertTrue(self.store.get(entry["id"])["pinned"])
        self.assertFalse(self.store.pin(entry["id"], False)["pinned"])
        self.assertIsNone(self.store.pin("missing", True))


class TestRecall(IchiTestCase):
    def test_token_match_ranking_and_limit(self):
        self.store.remember("cats are small animals")
        self.store.remember("dogs are loyal animals cats")
        self.store.remember("quantum computing lecture notes")
        hits = self.store.recall("cats animals")
        ids = [h["entry"]["id"] for h in hits]
        self.assertEqual(len(hits), 2)
        self.assertNotIn(
            self.store.list_entries()[-1]["id"], ids)
        scores = [h["score"] for h in hits]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(len(self.store.recall("cats animals", limit=1)), 1)

    def test_no_match_and_empty_store(self):
        self.assertEqual(self.store.recall("anything"), [])
        self.store.remember("some fact about bridges")
        self.assertEqual(self.store.recall("xylophone zebra"), [])

    def test_pinned_boost_beats_newer_unpinned(self):
        old = self.store.remember("deploy checklist for fridays", pinned=True)
        new = self.store.remember("deploy checklist updated version")
        hits = self.store.recall("deploy checklist")
        self.assertEqual(hits[0]["entry"]["id"], old["id"])
        self.assertEqual(hits[1]["entry"]["id"], new["id"])

    def test_entity_match_beats_recency(self):
        old = self.store.remember(
            "ZebraCorp shipped quietly", entities=["ZebraCorp"])
        new = self.store.remember("ZebraCorp shipped loudly", entities=[])
        # Both contain the token; the entity-tagged (older) entry wins.
        hits = self.store.recall("ZebraCorp shipped")
        self.assertEqual(hits[0]["entry"]["id"], old["id"])
        self.assertEqual(hits[1]["entry"]["id"], new["id"])

    def test_tag_match_beats_plain_token_match(self):
        old = self.store.remember("gardening notes inside", tags=["orchid"])
        new = self.store.remember("orchid orchid orchid flowers")
        hits = self.store.recall("orchid")
        self.assertEqual(hits[0]["entry"]["id"], old["id"])

    def test_empty_query_pinned_first_then_recent(self):
        a = self.store.remember("first entry")
        b = self.store.remember("second entry")
        c = self.store.remember("third entry", pinned=True)
        hits = self.store.recall("")
        self.assertEqual(
            [h["entry"]["id"] for h in hits], [c["id"], b["id"], a["id"]])
        for hit in hits:
            self.assertIn("score", hit)
            self.assertIn("entry", hit)


class TestPersistenceAndStats(IchiTestCase):
    def test_persistence_across_instances(self):
        a = self.store.remember("durable fact", kind="fact", tags=["keep"])
        b = self.store.remember("linked fact", kind="note")
        self.store.link(a["id"], b["id"], "related", weight=2.0)
        self.store.pin(b["id"], True)

        reopened = IchiStore(self.state)
        self.assertEqual(reopened.get(a["id"]), self.store.get(a["id"]))
        self.assertEqual(
            [e["id"] for e in reopened.list_entries()],
            [a["id"], b["id"]],
        )
        links = reopened.list_links()
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["weight"], 2.0)
        self.assertTrue(reopened.get(b["id"])["pinned"])

        disk = self.read_disk()
        self.assertEqual(set(disk), {"entries", "links"})
        self.assertEqual(len(disk["entries"]), 2)
        self.assertEqual(len(disk["links"]), 1)

    def test_stats_from_disk(self):
        stats = self.store.stats()
        self.assertEqual(stats["entries"], 0)
        self.assertEqual(stats["links"], 0)
        self.assertEqual(stats["kinds"], {})
        self.assertEqual(stats["last_updated_ms"], 0)
        self.assertIn(stats.get("custody"), ("plaintext", "vault"))
        a = self.store.remember("fact one", kind="fact")
        b = self.store.remember("fact two", kind="fact")
        self.store.remember("note one", kind="note")
        self.store.link(a["id"], b["id"], "related")
        stats = IchiStore(self.state).stats()
        self.assertEqual(stats["entries"], 3)
        self.assertEqual(stats["links"], 1)
        self.assertEqual(stats["kinds"], {"fact": 2, "note": 1})
        self.assertGreater(stats["last_updated_ms"], 0)
        self.assertEqual(
            stats["last_updated_ms"],
            max(e["updated_ms"] for e in self.store.list_entries()),
        )

    def test_missing_state_dir_is_created(self):
        deep = Path(self._tmp.name) / "deep" / "nested"
        store = IchiStore(deep)
        store.remember("hello durability")
        self.assertTrue((deep / "ichi.json").is_file())


class TestAtlas(IchiTestCase):
    def test_empty_store_atlas_and_summary(self):
        atlas = build_atlas(self.store)
        self.assertEqual(atlas["nodes"], [])
        self.assertEqual(atlas["edges"], [])
        self.assertIsInstance(atlas["generated_ms"], int)
        self.assertEqual(
            atlas_summary(atlas),
            {"nodes": 0, "edges": 0, "by_type": {}},
        )

    def test_atlas_from_ichi_and_entity_edges(self):
        a = self.store.remember(
            "Alice Chen owns the roadmap", kind="fact")
        b = self.store.remember(
            "Bob reviewed the roadmap and Alice Chen approved",
            kind="outcome", entities=["Alice Chen", "Bob"],
        )
        # repeated entity across entries must dedupe to one node
        self.store.link(a["id"], b["id"], "precedes")

        atlas = build_atlas(self.store)
        by_id = {n["id"]: n for n in atlas["nodes"]}

        self.assertEqual(by_id[a["id"]]["type"], "memory")
        self.assertEqual(by_id[a["id"]]["kind"], "fact")
        self.assertEqual(by_id[a["id"]]["label"], a["text"])
        self.assertEqual(by_id[b["id"]]["kind"], "outcome")

        self.assertIn("entity:Alice Chen", by_id)
        self.assertEqual(by_id["entity:Alice Chen"]["label"], "Alice Chen")
        self.assertEqual(by_id["entity:Alice Chen"]["type"], "entity")
        self.assertIn("entity:Bob", by_id)
        entity_nodes = [n for n in atlas["nodes"] if n["type"] == "entity"]
        alice_mentions = [
            n["id"] for n in entity_nodes if n["id"] == "entity:Alice Chen"]
        self.assertEqual(len(alice_mentions), 1)

        edges = {(e["source"], e["target"], e["relation"]) for e in atlas["edges"]}
        self.assertIn((a["id"], b["id"], "precedes"), edges)
        self.assertIn((a["id"], "entity:Alice Chen", "mentions"), edges)
        self.assertIn((b["id"], "entity:Alice Chen", "mentions"), edges)
        self.assertIn((b["id"], "entity:Bob", "mentions"), edges)

        # deterministic ordering
        self.assertEqual(
            [n["id"] for n in atlas["nodes"]],
            sorted(n["id"] for n in atlas["nodes"]),
        )
        edge_keys = [(e["source"], e["target"], e["relation"])
                     for e in atlas["edges"]]
        self.assertEqual(edge_keys, sorted(edge_keys))
        self.assertEqual(len(edge_keys), len(set(edge_keys)))

        summary = atlas_summary(atlas)
        self.assertEqual(summary["nodes"], len(atlas["nodes"]))
        self.assertEqual(summary["edges"], len(atlas["edges"]))
        self.assertEqual(summary["by_type"]["memory"], 2)
        self.assertEqual(summary["by_type"]["entity"], 2)

    def test_atlas_memory_node_keys_and_label_truncation(self):
        long_text = "word " * 40 + "tail"
        entry = self.store.remember(long_text.strip(), entities=[])
        atlas = build_atlas(self.store)
        node = atlas["nodes"][0]
        self.assertEqual(set(node), {"id", "label", "kind", "type",
                                     "tags", "text", "source"})
        self.assertLessEqual(len(node["label"]), 80)
        self.assertTrue(node["label"].startswith("word word"))

    def test_atlas_with_repo_symbols(self):
        entry = self.store.remember("Atlas entry", entities=[])
        repo_graphs = {
            "symbols": [
                {"name": "build_atlas", "kind": "function",
                 "file": "harnessd/atlas.py", "line": 10},
                {"name": "build_atlas", "kind": "function",
                 "file": "harnessd/atlas.py", "line": 10},
            ],
            "truncated": False,
        }
        atlas = build_atlas(self.store, repo_graphs=repo_graphs)
        by_id = {n["id"]: n for n in atlas["nodes"]}
        self.assertIn(entry["id"], by_id)
        symbol_id = "symbol:harnessd/atlas.py:build_atlas"
        self.assertIn(symbol_id, by_id)
        self.assertEqual(
            by_id[symbol_id],
            {"id": symbol_id, "label": "build_atlas", "type": "symbol"},
        )
        summary = atlas_summary(atlas)
        self.assertEqual(summary["by_type"], {"memory": 1, "symbol": 1})
        # repo symbols add no edges per the Atlas contract
        self.assertEqual(atlas["edges"], [])

        # intel.symbol_graph + intel.call_graph shapes dedupe by file+name
        mixed = build_atlas(
            self.store,
            repo_graphs=[
                repo_graphs,
                {"edges": [{"caller": "build_atlas", "callee": "helper",
                            "file": "harnessd/atlas.py", "line": 12}]},
            ],
        )
        mixed_symbols = [n for n in mixed["nodes"] if n["type"] == "symbol"]
        self.assertEqual(
            {n["id"] for n in mixed_symbols},
            {symbol_id, "symbol:harnessd/atlas.py:helper"},
        )

    def test_atlas_summary_counts(self):
        self.store.remember("one Alice", entities=["Alice"])
        self.store.remember("two", entities=[])
        atlas = build_atlas(IchiStore(self.state))
        summary = atlas_summary(atlas)
        self.assertEqual(summary["nodes"], 3)
        self.assertEqual(summary["edges"], 1)
        self.assertEqual(summary["by_type"], {"entity": 1, "memory": 2})


if __name__ == "__main__":
    unittest.main()
