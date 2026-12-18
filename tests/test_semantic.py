"""Tests for harnessd.semantic using tempfile repository trees."""

import json
import math
import tempfile
import unittest
from pathlib import Path

try:
    from harnessd import semantic
    from harnessd.semantic import SemanticIndex, cosine, embed, hybrid
except ImportError:  # pragma: no cover - fallback for non-package layouts
    import importlib.util

    _semantic_path = Path(__file__).resolve().parents[1] / "harnessd" / "semantic.py"
    _spec = importlib.util.spec_from_file_location("semantic", _semantic_path)
    semantic = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(semantic)
    SemanticIndex = semantic.SemanticIndex
    cosine = semantic.cosine
    embed = semantic.embed
    hybrid = semantic.hybrid


DB_CODE = '''\
"""Database connection retry handling."""

import time


def retry_connect():
    return database_connection_retry()


def database_connection_retry():
    for attempt in range(5):
        try:
            conn = open_database_connection()
            return conn
        except Exception:
            wait_with_backoff(attempt)
    raise ConnectionError("database connection retry failed")


def open_database_connection():
    return connect_to_database()


# The database connection retry logic opens a database connection,
# waits after a database connection failure, and will retry the
# database connection with backoff. Reconnect attempts use a fresh
# database connection when a connection drops.
'''

RENDERER_CODE = '''\
"""Canvas window rendering."""


def draw_canvas():
    renderer = CanvasRenderer()
    renderer.draw_shapes()
    return renderer


class CanvasRenderer:
    def draw_shapes(self):
        # The renderer draws canvas shapes and fills pixels to present
        # frames on a window. The drawing routine rasterises polygons
        # and shades regions of the canvas before the frame reaches
        # the display.
        polygons = build_polygons()
        shade_regions(polygons)
'''

MIXER_CODE = '''\
"""Waveform audio mixing."""


def mix_waveform(samples):
    mixer = WaveformMixer()
    mixer.blend(samples)
    return mixer


class WaveformMixer:
    def blend(self, samples):
        # The mixer blends waveform samples and balances loudness
        # across tone bands. Envelope shaping smooths peaks before
        # the mixed waveform leaves the audio buffer.
        envelope = shape_envelope(samples)
        return apply_envelope(samples, envelope)
'''


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write(self, rel, content=""):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def write_code_fixture(self):
        self.write("db.py", DB_CODE)
        self.write("renderer.py", RENDERER_CODE)
        self.write("mixer.py", MIXER_CODE)


class TestEmbedAndCosine(unittest.TestCase):
    def test_embed_determinism(self):
        first = embed("database connection retry logic")
        second = embed("database connection retry logic")
        self.assertEqual(first, second)
        self.assertTrue(first)

    def test_embed_dim_bounds_and_unit_norm(self):
        vector = embed("database connection retryConnect retry_connect data", dim=64)
        self.assertTrue(vector)
        for slot in vector:
            self.assertIsInstance(slot, int)
            self.assertGreaterEqual(slot, 0)
            self.assertLess(slot, 64)
        norm = math.sqrt(sum(value * value for value in vector.values()))
        self.assertAlmostEqual(norm, 1.0, places=6)

    def test_embed_empty_text(self):
        self.assertEqual(embed(""), {})
        self.assertEqual(embed("   \n\t  "), {})
        self.assertEqual(embed(None), {})

    def test_embed_invalid_dim(self):
        with self.assertRaises(ValueError):
            embed("database", dim=0)

    def test_cosine_identical_is_one(self):
        vector = embed("database connection retry")
        self.assertAlmostEqual(cosine(vector, vector), 1.0, places=6)
        self.assertAlmostEqual(cosine(vector, dict(vector)), 1.0, places=6)

    def test_cosine_orthogonal_is_zero(self):
        self.assertEqual(cosine({0: 1.0}, {1: 1.0}), 0.0)
        self.assertEqual(cosine({}, {1: 1.0}), 0.0)
        self.assertEqual(cosine({1: 1.0}, {}), 0.0)
        # Disjoint vocabularies are near-orthogonal under feature hashing.
        left = embed("alpha beta gamma delta")
        right = embed("zebra quokka xylophone wombat")
        self.assertLess(abs(cosine(left, right)), 0.25)

    def test_honest_label_not_transformer(self):
        # The module must present itself as feature-hashed, not learned.
        self.assertIn("feature-hashed", semantic.__doc__)
        self.assertIn("no transformer embeddings", semantic.__doc__)


class TestSemanticIndex(TreeTestCase):
    def test_stats_and_search_shape(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        stats = index.stats()
        self.assertEqual(stats["files_indexed"], 3)
        self.assertEqual(stats["dim"], 512)
        self.assertGreater(stats["total_vector_terms"], 0)
        self.assertGreaterEqual(stats["built_ms"], 0)

        results = index.search("database connection retry")
        self.assertTrue(results)
        for hit in results:
            self.assertEqual(set(hit), {"path", "score", "preview"})
            self.assertIsInstance(hit["score"], float)
            self.assertEqual(hit["score"], round(hit["score"], 4))

    def test_typo_tolerance_ranks_db_file_first(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        results = index.search("databse conection")
        self.assertTrue(results)
        self.assertEqual(results[0]["path"], "db.py")

    def test_identifier_search_camel_finds_snake(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        results = index.search("retryConnect")
        self.assertTrue(results)
        self.assertEqual(results[0]["path"], "db.py")

    def test_search_abstains_on_unrelated_query(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        self.assertEqual(index.search_abstain("banana smoothie recipe"), [])

    def test_search_abstain_returns_confident_hit(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        results = index.search_abstain("database connection retry")
        self.assertTrue(results)
        self.assertEqual(results[0]["path"], "db.py")

    def test_search_min_score_and_limit(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        self.assertEqual(index.search("database connection retry", limit=0), [])
        self.assertEqual(index.search("database connection retry", min_score=2.0), [])
        limited = index.search("database connection retry", limit=1)
        self.assertEqual(len(limited), 1)
        self.assertEqual(index.search(""), [])

    def test_hybrid_fusion_ordering_and_sources(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        # Lexical (intel-style) hits rank the renderer first, db second;
        # the semantic ranking ranks db first, so fusion puts db first.
        lexical_hits = [
            {"path": "renderer.py", "score": 0.9, "snippet": "canvas"},
            {"path": "db.py", "score": 0.1, "snippet": "database"},
        ]
        results = index.hybrid("database connection retry", lexical_hits)
        self.assertTrue(results)
        self.assertEqual(results[0]["path"], "db.py")
        self.assertEqual(set(results[0]), {"path", "score", "sources"})
        self.assertEqual(set(results[0]["sources"]), {"semantic", "lexical"})
        scores = [hit["score"] for hit in results]
        self.assertEqual(scores, sorted(scores, reverse=True))
        by_path = {hit["path"]: hit for hit in results}
        self.assertIn("lexical", by_path["renderer.py"]["sources"])

    def test_hybrid_accepts_plain_path_list_and_module_wrapper(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        results = index.hybrid("database connection retry", ["mixer.py", "db.py"])
        self.assertEqual(results[0]["path"], "db.py")
        via_module = hybrid(index, "database connection retry", ["db.py"])
        self.assertEqual(via_module[0]["path"], "db.py")

    def test_binary_and_oversize_files_skipped(self):
        self.write_code_fixture()
        self.write(
            "notes.png",
            b"\x89PNG\r\n\x1a\n database connection retry " * 20,
        )
        self.write("blob.txt", b"\xff\xfe\x00database connection retry " * 10)
        self.write("big.py", "database connection retry " * 200)
        index = SemanticIndex(self.root, max_file_bytes=1000).build()
        paths = {entry["path"] for entry in index.entries}
        self.assertEqual(paths, {"db.py", "renderer.py", "mixer.py"})
        self.assertEqual(index.stats()["files_indexed"], 3)
        found = {hit["path"] for hit in index.search("database connection retry")}
        self.assertNotIn("notes.png", found)
        self.assertNotIn("blob.txt", found)
        self.assertNotIn("big.py", found)

    def test_excluded_directories_skipped(self):
        self.write_code_fixture()
        self.write("archive/old_db.py", DB_CODE)
        self.write(".git/hooks/db.py", DB_CODE)
        self.write("node_modules/pkg/db.py", DB_CODE)
        self.write("__pycache__/db.py", DB_CODE)
        index = SemanticIndex(self.root).build()
        paths = {entry["path"] for entry in index.entries}
        self.assertEqual(paths, {"db.py", "renderer.py", "mixer.py"})

    def test_max_files_cap(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root, max_files=2).build()
        self.assertEqual(index.stats()["files_indexed"], 2)

    def test_save_load_roundtrip(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        target = self.root / "index.json"
        index.save(target)

        saved = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(saved["version"], 1)
        self.assertEqual(saved["dim"], 512)
        self.assertIn("db.py", saved["files"])
        self.assertIn("vector", saved["files"]["db.py"])
        self.assertIn("preview", saved["files"]["db.py"])

        loaded = SemanticIndex(self.root)
        returned = loaded.load(target)
        self.assertIs(returned, loaded)
        self.assertEqual(loaded.stats()["files_indexed"], 3)
        results = loaded.search("databse conection")
        self.assertTrue(results)
        self.assertEqual(results[0]["path"], "db.py")

    def test_class_level_load_constructs_index(self):
        self.write_code_fixture()
        index = SemanticIndex(self.root).build()
        target = self.root / "index.json"
        index.save(target)
        loaded = SemanticIndex.load(target)
        self.assertEqual(loaded.stats()["files_indexed"], 3)


class TestEmptyRoot(TreeTestCase):
    def test_empty_root_stats_and_search(self):
        index = SemanticIndex(self.root).build()
        stats = index.stats()
        self.assertEqual(stats["files_indexed"], 0)
        self.assertEqual(stats["dim"], 512)
        self.assertEqual(stats["total_vector_terms"], 0)
        self.assertGreaterEqual(stats["built_ms"], 0)
        self.assertEqual(index.search("database connection retry"), [])
        self.assertEqual(index.search_abstain("database connection retry"), [])


if __name__ == "__main__":
    unittest.main()
