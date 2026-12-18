"""Tests for harnessd.intel using tempfile repository trees."""

import tempfile
import unittest
from pathlib import Path

try:
    from harnessd import intel
    from harnessd.intel import (
        EXCLUDE_DIRS,
        affected_tests,
        callers_of,
        callees_of,
        call_graph,
        context_pack,
        fingerprint_error,
        flaky_scan,
        hybrid_search,
        is_secret_path,
        repo_map,
        symbol_graph,
        symbol_refs,
        symbol_search,
    )
except ImportError:  # pragma: no cover - fallback for non-package layouts
    import importlib.util

    _intel_path = Path(__file__).resolve().parents[1] / "harnessd" / "intel.py"
    _spec = importlib.util.spec_from_file_location("intel", _intel_path)
    intel = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(intel)
    EXCLUDE_DIRS = intel.EXCLUDE_DIRS
    affected_tests = intel.affected_tests
    callers_of = intel.callers_of
    callees_of = intel.callees_of
    call_graph = intel.call_graph
    context_pack = intel.context_pack
    fingerprint_error = intel.fingerprint_error
    flaky_scan = intel.flaky_scan
    hybrid_search = intel.hybrid_search
    is_secret_path = intel.is_secret_path
    repo_map = intel.repo_map
    symbol_graph = intel.symbol_graph
    symbol_refs = intel.symbol_refs
    symbol_search = intel.symbol_search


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

    def write_many(self, files):
        for rel, content in files.items():
            self.write(rel, content)


class TestSecretPathAndIterFiles(TreeTestCase):
    def test_exclude_dirs_exact(self):
        self.assertEqual(
            EXCLUDE_DIRS,
            {".git", "node_modules", "target", "__pycache__", "data", "cas", "archive"},
        )

    def test_is_secret_path_positives(self):
        for name in [
            ".env",
            ".env.local",
            ".env.production",
            "config.pem",
            "server.key",
            "id_rsa",
            "id_rsa.pub",
            "credentials",
            "credentials.json",
            "app_secret.txt",
            "mysecretfile.py",
            ".netrc",
            "deep/path/.env",
            "deep/path/cert.pem",
        ]:
            self.assertTrue(is_secret_path(name), name)

    def test_is_secret_path_negatives(self):
        for name in ["config.py", "env.py", "keyboard.py", "public.pem.txt", "main.py", "handler.go"]:
            self.assertFalse(is_secret_path(name), name)
        # Documented substring/startswith semantics:
        self.assertTrue(is_secret_path("credentials_helper.py"))
        self.assertTrue(is_secret_path("secrets.py"))

    def test_iter_files_sorted_and_skips_excluded_and_secrets(self):
        self.write_many(
            {
                "b.py": "b = 1\n",
                "a.py": "a = 1\n",
                "src/z.py": "z = 1\n",
                "src/a.py": "a = 1\n",
                ".git/config": "git",
                "node_modules/pkg/index.js": "module.exports = {};",
                "target/debug/app.rs": "fn main() {}",
                "__pycache__/mod.cpython-312.pyc": "x",
                "data/blob.bin": "x",
                "cas/object": "x",
                "archive/old.py": "x = 1\n",
                ".env": "TOKEN=1",
                "src/.env.local": "TOKEN=2",
                "certs/server.pem": "pem",
                "keys/id_rsa": "key",
                "keys/app.key": "key",
                "credentials.json": "{}",
                "config_secret.py": "s = 1\n",
                ".netrc": "machine x",
            }
        )
        pairs = list(intel._iter_files(self.root))
        rels = [rel for _full, rel in pairs]
        self.assertEqual(rels, ["a.py", "b.py", "src/a.py", "src/z.py"])
        self.assertEqual(rels, sorted(rels))
        for full, rel in pairs:
            self.assertTrue(Path(full).is_file())
            self.assertEqual(Path(full).name, Path(rel).name)

    def test_iter_files_missing_root_yields_nothing(self):
        self.assertEqual(list(intel._iter_files(self.root / "does-not-exist")), [])


class TestRepoMap(TreeTestCase):
    def test_repo_map_basic(self):
        self.write("a.py", "one\ntwo\nthree\n")
        self.write("b.txt", "single")
        self.write("empty.py", "")
        self.write(".git/ignored", "x")
        result = repo_map(self.root)
        self.assertEqual(result["root"], str(self.root))
        self.assertFalse(result["truncated"])
        by_path = {entry["path"]: entry for entry in result["files"]}
        self.assertEqual(by_path["a.py"]["lines"], 3)
        self.assertEqual(by_path["a.py"]["bytes"], len("one\ntwo\nthree\n"))
        self.assertEqual(by_path["b.txt"]["lines"], 1)
        self.assertEqual(by_path["empty.py"]["lines"], 0)
        self.assertEqual(by_path["empty.py"]["bytes"], 0)
        self.assertIn("a.py", result["text"])
        self.assertLessEqual(len(result["text"]), 6000)

    def test_repo_map_max_files_truncated_and_text_capped(self):
        for index in range(30):
            self.write(f"dir_with_long_name_{index:02d}/file_number_{index:02d}.py", "x = 1\n" * 3)
        result = repo_map(self.root, max_files=5)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["files"]), 5)
        self.assertLessEqual(len(result["text"]), 6000)

        # Force the 6000-char text cap with long paths.
        for index in range(60):
            self.write("d" * 40 + f"_{index:02d}/" + "f" * 40 + f"_{index:02d}.py", "x=1\n")
        capped = repo_map(self.root, max_files=400)
        self.assertLessEqual(len(capped["text"]), 6000)
        self.assertFalse(capped["truncated"])


class TestHybridSearch(TreeTestCase):
    def test_empty_query(self):
        self.write("a.py", "needle = 1\n")
        self.assertEqual(hybrid_search(self.root, ""), [])
        self.assertEqual(hybrid_search(self.root, "   "), [])

    def test_rrf_filename_and_content_fusion_order(self):
        # login.py matches by filename (rank 1) and content (rank 2);
        # other.py matches content only (rank 1 by count).
        # RRF: login.py = 1/61 + 1/62 > other.py = 1/61, so RRF puts
        # the fused hit first.
        self.write("src/login.py", "def login_user():\n    return authenticate()\n")
        self.write("src/other.py", "login login login talk\n")
        self.write("src/auth.py", "nothing relevant here\n")
        results = hybrid_search(self.root, "login")
        paths = [r["path"] for r in results]
        self.assertEqual(paths[0], "src/login.py")
        self.assertEqual(paths[1], "src/other.py")
        self.assertNotIn("src/auth.py", paths)
        scores = [r["score"] for r in results]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertAlmostEqual(results[0]["score"], 1 / 61 + 1 / 62)
        self.assertAlmostEqual(results[1]["score"], 1 / 61)

    def test_snippet_first_matching_line_capped_160(self):
        self.write("a.py", "first line has needle here\nsecond needle line\n")
        self.write("b.py", "needle " + "y" * 400 + "\nno match after\n")
        results = hybrid_search(self.root, "needle")
        by_path = {r["path"]: r for r in results}
        self.assertEqual(by_path["a.py"]["snippet"], "first line has needle here")
        self.assertLessEqual(len(by_path["b.py"]["snippet"]), 160)
        self.assertTrue(by_path["b.py"]["snippet"].startswith("needle"))

    def test_k_limits_results_and_no_match(self):
        self.write("a.py", "needle\n")
        self.write("b.py", "needle\n")
        self.write("c.py", "needle\n")
        self.assertEqual(len(hybrid_search(self.root, "needle", k=2)), 2)
        self.assertEqual(hybrid_search(self.root, "zzzznope"), [])


class TestContextPack(TreeTestCase):
    def test_abstains_without_long_terms(self):
        self.write("a.py", "value = authentication_token\n")
        result = context_pack(self.root, "fix it ok")
        self.assertTrue(result["abstain"])
        self.assertTrue(result["reason"])
        self.assertEqual(result["files"], [])
        self.assertEqual(result["text"], "")

    def test_abstains_without_hits(self):
        self.write("a.py", "value = 1\n")
        result = context_pack(self.root, "xylophone zebra juggling")
        self.assertTrue(result["abstain"])
        self.assertTrue(result["reason"])
        self.assertEqual(result["files"], [])

    def test_context_pack_success_and_budget(self):
        self.write("auth.py", "def authentication_handler():\n    check_login()\n")
        self.write("other.py", "unrelated content here\n")
        result = context_pack(self.root, "authentication handling for login")
        self.assertFalse(result["abstain"])
        self.assertEqual([f["path"] for f in result["files"]], ["auth.py"])
        self.assertIn("auth.py", result["text"])
        self.assertIn("authentication", result["text"].lower())

        small = context_pack(self.root, "authentication handling", max_chars=120)
        self.assertFalse(small["abstain"])
        self.assertLessEqual(len(small["text"]), 120)
        self.assertLessEqual(len(small["files"]), 1)

    def test_terms_deduped_and_short_terms_ignored(self):
        self.write("mod.py", "tokenrefresh refreshlogic tokenrefresh\n")
        # "tokenrefresh" repeated and "a" too short; still finds the file.
        result = context_pack(self.root, "a a tokenrefresh tokenrefresh")
        self.assertFalse(result["abstain"])
        self.assertEqual([f["path"] for f in result["files"]], ["mod.py"])


PY_SYMBOLS = '''\
import os


async def fetch_data(url):
    return url


def helper():
    pass


class Client:
    def method(self):
        pass
'''

JS_SYMBOLS = """\
export function greet(name) {
  return name;
}

const arrowThing = () => {
  return 1;
};

export async function loadData() {
  return null;
}

export class Widget {
  render() {
    return "";
  }
}
"""

GO_SYMBOLS = """\
package main

type Server struct{}

func PlainHelper() {}

func (s *Server) Serve() {}

func (s Server) shutdown() {}
"""

RUST_SYMBOLS = """\
pub struct Config {
    pub port: u16,
}

pub fn run() {
    helper();
}

fn private_fn() {}
"""


def write_polyglot_tree(case: TreeTestCase):
    case.write_many(
        {
            "src/app.py": PY_SYMBOLS,
            "src/app.js": JS_SYMBOLS,
            "src/main.go": GO_SYMBOLS,
            "src/lib.rs": RUST_SYMBOLS,
        }
    )


class TestSymbolGraph(TreeTestCase):
    def test_python_symbols(self):
        self.write("m.py", PY_SYMBOLS)
        result = symbol_graph(self.root)
        self.assertFalse(result["truncated"])
        by_name = {s["name"]: s for s in result["symbols"]}
        self.assertEqual(by_name["fetch_data"]["kind"], "function")
        self.assertEqual(by_name["fetch_data"]["line"], 4)
        self.assertEqual(by_name["helper"]["kind"], "function")
        self.assertEqual(by_name["Client"]["kind"], "class")
        self.assertEqual(by_name["Client"]["line"], 12)
        self.assertEqual(by_name["method"]["kind"], "function")
        for symbol in result["symbols"]:
            self.assertEqual(symbol["file"], "m.py")

    def test_js_symbols(self):
        self.write("app.js", JS_SYMBOLS)
        self.write("widget.tsx", "export const Panel = () => <div />;\n")
        by_name = {s["name"]: s for s in symbol_graph(self.root)["symbols"]}
        self.assertEqual(by_name["greet"]["kind"], "function")
        self.assertEqual(by_name["greet"]["line"], 1)
        self.assertEqual(by_name["arrowThing"]["kind"], "function")
        self.assertEqual(by_name["loadData"]["kind"], "function")
        self.assertEqual(by_name["Widget"]["kind"], "class")
        self.assertEqual(by_name["Panel"]["file"], "widget.tsx")

    def test_go_symbols_including_receiver_methods(self):
        self.write("main.go", GO_SYMBOLS)
        by_name = {s["name"]: s for s in symbol_graph(self.root)["symbols"]}
        self.assertEqual(by_name["PlainHelper"]["kind"], "function")
        self.assertEqual(by_name["Serve"]["kind"], "function")
        self.assertEqual(by_name["Serve"]["line"], 7)
        self.assertEqual(by_name["shutdown"]["kind"], "function")
        self.assertEqual(by_name["shutdown"]["line"], 9)

    def test_rust_symbols(self):
        self.write("lib.rs", RUST_SYMBOLS)
        by_name = {s["name"]: s for s in symbol_graph(self.root)["symbols"]}
        self.assertEqual(by_name["Config"]["kind"], "struct")
        self.assertEqual(by_name["Config"]["line"], 1)
        self.assertEqual(by_name["run"]["kind"], "function")
        self.assertEqual(by_name["private_fn"]["kind"], "function")

    def test_polyglot_graph_and_max_files_truncation(self):
        write_polyglot_tree(self)
        result = symbol_graph(self.root)
        names = {s["name"] for s in result["symbols"]}
        self.assertTrue(
            {"fetch_data", "greet", "Serve", "Config"} <= names,
            names,
        )
        limited = symbol_graph(self.root, max_files=2)
        self.assertTrue(limited["truncated"])
        files_seen = {s["file"] for s in limited["symbols"]}
        self.assertEqual(files_seen, {"src/app.js", "src/app.py"})

    def test_symbol_cap_2000(self):
        body = "".join(f"def func_{i}():\n    pass\n\n\n" for i in range(2005))
        self.write("big.py", body)
        result = symbol_graph(self.root)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["symbols"]), 2000)

    def test_big_file_skipped_by_symbol_graph(self):
        self.write("big.py", "def huge_func():\n    pass\n" + "# padding line here\n" * 30000)
        self.write("small.py", "def small_func():\n    pass\n")
        names = {s["name"] for s in symbol_graph(self.root)["symbols"]}
        self.assertNotIn("huge_func", names)
        self.assertIn("small_func", names)


class TestSymbolSearch(TreeTestCase):
    def test_exact_then_prefix_then_contains_case_insensitive(self):
        self.write(
            "m.py",
            "def Parser():\n    pass\n\n\n"
            "def parser_config():\n    pass\n\n\n"
            "def myparser_helper():\n    pass\n\n\n"
            "def unrelated():\n    pass\n",
        )
        results = symbol_search(self.root, "PARSER")
        names = [s["name"] for s in results]
        self.assertEqual(names[0], "Parser")  # exact (case-insensitive)
        self.assertEqual(names[1], "parser_config")  # startswith
        self.assertEqual(names[2], "myparser_helper")  # contains
        self.assertNotIn("unrelated", names)

    def test_prefix_beats_contains_and_k_limit(self):
        self.write(
            "m.py",
            "def prealpha():\n    pass\n\n\n"
            "def xpre():\n    pass\n\n\n"
            "def prebeta():\n    pass\n",
        )
        results = symbol_search(self.root, "pre")
        self.assertEqual([s["name"] for s in results[:2]], ["prealpha", "prebeta"])
        self.assertEqual(results[-1]["name"], "xpre")
        self.assertEqual(len(symbol_search(self.root, "pre", k=1)), 1)
        self.assertEqual(symbol_search(self.root, ""), [])
        self.assertEqual(symbol_search(self.root, "nomatchxyz"), [])


PY_CALLS = '''\
def inner():
    pass


def outer():
    inner()
    obj.method()
    return inner()


def other():
    inner()


class Service:
    def run(self):
        helper()


def helper():
    pass
'''

JS_CALLS = """\
function innerFn() {}

function outerFn() {
  innerFn();
  obj.methodFn();
}

const arrowCaller = () => {
  helperFn();
};

class Service {
  run() {
    targetFn();
  }
}
"""

GO_CALLS = """\
package main

func Inner() {}

func Outer() {
\tInner()
\tsvc.Method()
}

type Server struct{}

func (s *Server) Serve() {
\thandle()
}
"""

RUST_CALLS = """\
fn inner() {}

fn outer() {
    inner();
    helper();
}

struct Server;

impl Server {
    fn run(&self) {
        target();
    }
}
"""


def write_call_tree(case: TreeTestCase):
    case.write_many(
        {
            "a.py": PY_CALLS,
            "b.js": JS_CALLS,
            "c.go": GO_CALLS,
            "d.rs": RUST_CALLS,
        }
    )


class TestCallGraph(TreeTestCase):
    @staticmethod
    def edge_set(graph):
        return {
            (e["caller"], e["callee"], e["file"]) for e in graph["edges"]
        }

    def test_python_indentation_scopes(self):
        self.write("a.py", PY_CALLS)
        graph = call_graph(self.root)
        self.assertFalse(graph["truncated"])
        edges = self.edge_set(graph)
        self.assertIn(("outer", "inner", "a.py"), edges)
        self.assertIn(("outer", "method", "a.py"), edges)
        self.assertIn(("other", "inner", "a.py"), edges)
        self.assertIn(("Service.run", "helper", "a.py"), edges)
        # The def lines themselves must not become self-calls.
        self.assertNotIn(("outer", "outer", "a.py"), edges)
        self.assertNotIn(("inner", "inner", "a.py"), edges)
        outer_edges = [e for e in graph["edges"] if e["caller"] == "outer"]
        self.assertTrue(all(e["line"] >= 6 for e in outer_edges))

    def test_js_brace_scopes(self):
        self.write("b.js", JS_CALLS)
        edges = self.edge_set(call_graph(self.root))
        self.assertIn(("outerFn", "innerFn", "b.js"), edges)
        self.assertIn(("outerFn", "methodFn", "b.js"), edges)
        self.assertIn(("arrowCaller", "helperFn", "b.js"), edges)
        self.assertIn(("Service.run", "targetFn", "b.js"), edges)
        self.assertNotIn(("outerFn", "outerFn", "b.js"), edges)

    def test_go_func_scopes(self):
        self.write("c.go", GO_CALLS)
        edges = self.edge_set(call_graph(self.root))
        self.assertIn(("Outer", "Inner", "c.go"), edges)
        self.assertIn(("Outer", "Method", "c.go"), edges)
        self.assertIn(("Server.Serve", "handle", "c.go"), edges)

    def test_rust_fn_scopes(self):
        self.write("d.rs", RUST_CALLS)
        edges = self.edge_set(call_graph(self.root))
        self.assertIn(("outer", "inner", "d.rs"), edges)
        self.assertIn(("outer", "helper", "d.rs"), edges)
        self.assertIn(("run", "target", "d.rs"), edges)

    def test_js_go_rust_tricky_scopes(self):
        self.write(
            "x.js",
            "function withDefaults(options = {}) {\n"
            "  helper();\n"
            "}\n",
        )
        self.write(
            "y.go",
            "package main\n\n"
            "func WithStruct(cfg struct{ X int }) {\n"
            "\tBar()\n"
            "}\n",
        )
        self.write(
            "z.rs",
            "trait T {\n"
            "    fn decl();\n"
            "    fn provided() {\n"
            "        helper();\n"
            "    }\n"
            "}\n",
        )
        edges = self.edge_set(call_graph(self.root))
        self.assertIn(("withDefaults", "helper", "x.js"), edges)
        self.assertIn(("WithStruct", "Bar", "y.go"), edges)
        self.assertIn(("provided", "helper", "z.rs"), edges)

    def test_def_lines_and_top_level_calls_excluded(self):
        self.write(
            "mod.py",
            "top_level()\n"
            "def f(x=default_call()):\n"
            "    inside()\n"
            "class D(Base()):\n"
            "    attr = after_class()\n",
        )
        self.write("one.js", "function a() { b(); }\n")
        edges = {
            (e["caller"], e["callee"], e["file"], e["line"])
            for e in call_graph(self.root)["edges"]
        }
        self.assertEqual(edges, {("f", "inside", "mod.py", 3)})

    def test_python_keywords_and_builtins_not_edges(self):
        self.write(
            "kw.py",
            "def f(items):\n"
            "    if len(items):\n"
            "        print(min(items))\n"
            "    for i in range(len(items)):\n"
            "        value = int(str(i))\n"
            "    while max(items) > sum(items):\n"
            "        break\n"
            "    return list(dict(set(), abs(-1), zip(items, enumerate(items)), isinstance(items, list)))\n",
        )
        self.assertEqual(call_graph(self.root)["edges"], [])

    def test_js_keywords_and_settimeout_not_edges(self):
        self.write(
            "kw.js",
            "function f() {\n"
            "    if (ready) { go(); }\n"
            "    setTimeout(later, 1);\n"
            "    while (waiting) { poll(); }\n"
            "}\n",
        )
        edges = self.edge_set(call_graph(self.root))
        self.assertIn(("f", "go", "kw.js"), edges)
        self.assertIn(("f", "poll", "kw.js"), edges)
        self.assertNotIn(("f", "setTimeout", "kw.js"), edges)
        self.assertEqual(len(edges), 2)

    def test_callers_and_callees_last_segment_matching(self):
        write_call_tree(self)
        self.assertEqual(callers_of(self.root, "inner"), ["other", "outer"])
        self.assertEqual(callers_of(self.root, "svc.Method"), ["Outer"])
        self.assertEqual(callers_of(self.root, "Method"), ["Outer"])
        self.assertEqual(callers_of(self.root, "obj.method"), ["outer"])
        self.assertIn("inner", callees_of(self.root, "outer"))
        self.assertIn("method", callees_of(self.root, "outer"))
        self.assertIn("Method", callees_of(self.root, "Outer"))
        self.assertEqual(callees_of(self.root, "no_such_fn"), [])
        self.assertEqual(callers_of(self.root, ""), [])

    def test_call_graph_max_files_truncation(self):
        write_call_tree(self)
        graph = call_graph(self.root, max_files=2)
        self.assertTrue(graph["truncated"])
        self.assertEqual({e["file"] for e in graph["edges"]}, {"a.py", "b.js"})


class TestFingerprintError(unittest.TestCase):
    def test_stability_across_paths_numbers_quotes_timestamps_long_tokens(self):
        text1 = (
            'File "/home/alice/project/app.py", line 42, in run\n'
            "ValueError: bad value 12345 for id abcdef0123456789abcdef0123456789 "
            "at 2024-01-15T10:30:00 hex 0xdeadbeef user 'alice'\n"
        )
        text2 = (
            'File "/opt/other/checkout/app.py", line 99, in run\n'
            "ValueError: bad value 777 for id 00112233445566778899aabbccddeeff "
            "at 2025-12-31T23:59:59 hex 0x1234abcd user 'bob'\n"
        )
        fp1 = fingerprint_error(text1)
        fp2 = fingerprint_error(text2)
        self.assertEqual(fp1["fingerprint"], fp2["fingerprint"])
        self.assertEqual(len(fp1["fingerprint"]), 16)

    def test_different_errors_differ(self):
        fp1 = fingerprint_error("ValueError: bad frobnicate input")
        fp2 = fingerprint_error("ValueError: wrong paddling input")
        self.assertNotEqual(fp1["fingerprint"], fp2["fingerprint"])

    def test_only_first_six_lines_matter(self):
        head = "\n".join(f"trace line {i} with detail" for i in range(6))
        text1 = head + "\nfirst tail version alpha\n"
        text2 = head + "\ncompletely different tail beta gamma\n"
        self.assertEqual(
            fingerprint_error(text1)["fingerprint"],
            fingerprint_error(text2)["fingerprint"],
        )

    def test_categories_and_priority(self):
        cases = [
            ("SyntaxError: invalid syntax", "syntax"),
            ("IndentationError: unexpected indent", "syntax"),
            # syntax beats import
            ("SyntaxError: invalid syntax (while importing)", "syntax"),
            ("ModuleNotFoundError: No module named 'requests'", "import"),
            ("ImportError: cannot find module", "import"),
            ("AssertionError: assert 1 == 2", "test"),
            ("FAILED tests/test_app.py::test_login - AssertionError", "test"),
            ("ConnectionError: connection refused", "network"),
            ("TimeoutError: request timed out", "network"),
            # test beats network when an assertion is present
            ("AssertionError: connection timeout mismatch", "test"),
            ("TypeError: unsupported operand type(s)", "type"),
            ("AttributeError: 'X' object has no attribute 'go'", "type"),
            ("Something entirely unexpected happened", "other"),
            ("", "other"),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(fingerprint_error(text)["category"], expected)


class TestFlakyScan(TreeTestCase):
    def test_markers_in_test_files_only(self):
        self.write_many(
            {
                "tests/test_a.py": (
                    "import pytest\n"
                    "@pytest.mark.skip(reason='slow')\n"
                    "def test_one():\n"
                    "    pass\n"
                    "@pytest.mark.xfail(reason='bug 12')\n"
                    "def test_two():\n"
                    "    pass\n"
                ),
                "tests/test_b.py": (
                    "import unittest\n"
                    "@unittest.skip('broken')\n"
                    "def test_three():\n"
                    "    pass\n"
                    "code = unittest.skip\n"
                    "# TODO FLAKY investigate this\n"
                ),
                "tests/test_c.js": (
                    "test('x', flaky(() => {}));\n"
                    "// quarantine: intermittent on CI\n"
                ),
                "tests/test_d.py": (
                    "from flaky import flaky\n"
                    "@flaky(max_runs=3)\n"
                    "def test_four():\n"
                    "    pass\n"
                ),
                "src/prod.py": (
                    "@pytest.mark.skip(reason='not a test file')\n"
                    "# TODO FLAKY also not counted\n"
                    "quarantine = True\n"
                ),
                "src/app.py": "value = 1\n",
            }
        )
        result = flaky_scan(self.root)
        entries = result["quarantined"]
        self.assertEqual(result["count"], len(entries))
        self.assertEqual(result["count"], 8)

        by_file = {}
        for entry in entries:
            by_file.setdefault(entry["file"], []).append(entry)
        self.assertNotIn("src/prod.py", by_file)
        self.assertEqual(
            [e["marker"] for e in by_file["tests/test_a.py"]],
            ["pytest.mark.skip", "pytest.mark.xfail"],
        )
        self.assertEqual(by_file["tests/test_a.py"][0]["line"], 2)
        self.assertIn("pytest.mark.skip", by_file["tests/test_a.py"][0]["context"])
        self.assertEqual(
            [e["marker"] for e in by_file["tests/test_b.py"]],
            ["@unittest.skip", "unittest.skip", "TODO FLAKY"],
        )
        self.assertEqual(
            [e["marker"] for e in by_file["tests/test_c.js"]],
            ["flaky(", "quarantine"],
        )
        self.assertEqual(
            [e["marker"] for e in by_file["tests/test_d.py"]], ["@flaky"]
        )
        # Sorted by file then line.
        keys = [(e["file"], e["line"]) for e in entries]
        self.assertEqual(keys, sorted(keys))

    def test_cap_500(self):
        body = "".join("# TODO FLAKY case %d\n" % i for i in range(505))
        self.write("tests/test_many.py", body)
        result = flaky_scan(self.root)
        self.assertEqual(result["count"], 500)
        self.assertEqual(len(result["quarantined"]), 500)

    def test_context_truncated_to_120(self):
        long_line = "quarantine " + "x" * 200
        self.write("test_long.py", "   " + long_line + "   \n")
        result = flaky_scan(self.root)
        self.assertEqual(result["count"], 1)
        ctx = result["quarantined"][0]["context"]
        self.assertEqual(ctx, long_line[:120])
        self.assertEqual(len(ctx), 120)

    def test_no_matches(self):
        self.write("tests/test_ok.py", "def test_ok():\n    assert True\n")
        result = flaky_scan(self.root)
        self.assertEqual(result, {"quarantined": [], "count": 0})


class TestAffectedTests(TreeTestCase):
    def setUp(self):
        super().setUp()
        self.write_many(
            {
                "src/auth.py": "def login():\n    pass\n",
                "src/util.py": "def util():\n    pass\n",
                "src/main.go": "package main\n",
                "src/widget.ts": "export const w = 1;\n",
                "src/orphan.py": "x = 1\n",
                "tests/test_auth.py": "def test_login():\n    pass\n",
                "tests/test_util.py": "def test_util():\n    pass\n",
                "src/util_test.py": "def test_util_same_dir():\n    pass\n",
                "src/main_test.go": "package main\n",
                "src/widget.test.ts": "test('w', () => {});\n",
                "tests/widget.spec.ts": "test('w', () => {});\n",
            }
        )

    def test_python_tests_dir_heuristic(self):
        result = affected_tests(["src/auth.py"], self.root)
        self.assertEqual(result["src/auth.py"], ["tests/test_auth.py"])

    def test_python_multiple_existing_candidates_existing_only(self):
        result = affected_tests(["src/util.py"], self.root)
        self.assertEqual(
            set(result["src/util.py"]),
            {"tests/test_util.py", "src/util_test.py"},
        )
        for candidate in result["src/util.py"]:
            self.assertTrue((self.root / candidate).is_file())

    def test_no_existing_candidates(self):
        result = affected_tests(["src/orphan.py"], self.root)
        self.assertEqual(result["src/orphan.py"], [])

    def test_go_and_js_heuristics(self):
        result = affected_tests(["src/main.go", "src/widget.ts"], self.root)
        self.assertEqual(result["src/main.go"], ["src/main_test.go"])
        self.assertEqual(
            set(result["src/widget.ts"]),
            {"src/widget.test.ts", "tests/widget.spec.ts"},
        )

    def test_changed_test_file_excludes_itself(self):
        result = affected_tests(["tests/test_auth.py"], self.root)
        self.assertNotIn("tests/test_auth.py", result["tests/test_auth.py"])
        self.assertEqual(result["tests/test_auth.py"], [])

    def test_absolute_changed_path(self):
        absolute = str(self.root / "src/auth.py")
        result = affected_tests([absolute], self.root)
        self.assertEqual(result[absolute], ["tests/test_auth.py"])

    def test_every_changed_path_is_a_key(self):
        result = affected_tests(["src/auth.py", "src/orphan.py"], self.root)
        self.assertEqual(set(result), {"src/auth.py", "src/orphan.py"})


class TestSymbolRefs(TreeTestCase):
    def test_word_boundary_counts_over_source_files(self):
        self.write(
            "a.py",
            "def compute():\n"
            "    return compute_helper()\n"
            "\n\n"
            "result = compute()\n"
            "again = compute\n"
            "compute_value = 1\n"
            "mycompute = 2\n",
        )
        self.write("b.js", "compute();\nconst x = compute;\n")
        # Non-source files are ignored even with many mentions.
        self.write("notes.txt", "compute compute compute compute\n")
        result = symbol_refs(self.root, "compute")
        self.assertEqual(result["symbol"], "compute")
        # a.py: def line (1) + compute() call (1) + bare compute (1) = 3;
        # compute_helper/compute_value/mycompute are not whole-word hits.
        # b.js: 2 mentions.
        self.assertEqual(result["refs"], 5)
        self.assertEqual(result["files"], ["a.py", "b.js"])

    def test_qualified_name_uses_last_segment(self):
        self.write("a.py", "def method():\n    pass\n\n\nobj.method()\n")
        result = symbol_refs(self.root, "obj.method")
        self.assertEqual(result["symbol"], "method")
        self.assertEqual(result["refs"], 2)
        self.assertEqual(result["files"], ["a.py"])

    def test_no_mentions_and_empty_name(self):
        self.write("a.py", "x = 1\n")
        self.assertEqual(
            symbol_refs(self.root, "missing"),
            {"symbol": "missing", "refs": 0, "files": []},
        )
        self.assertEqual(symbol_refs(self.root, "")["refs"], 0)


class TestMissingRoot(TreeTestCase):
    def test_missing_root_is_graceful(self):
        missing = self.root / "nope"
        self.assertEqual(repo_map(missing)["files"], [])
        self.assertEqual(hybrid_search(missing, "needle"), [])
        self.assertTrue(context_pack(missing, "searchable goal")["abstain"])
        self.assertEqual(symbol_graph(missing), {"symbols": [], "truncated": False})
        self.assertEqual(call_graph(missing), {"edges": [], "truncated": False})
        self.assertEqual(flaky_scan(missing), {"quarantined": [], "count": 0})
        self.assertEqual(
            symbol_refs(missing, "thing"),
            {"symbol": "thing", "refs": 0, "files": []},
        )


if __name__ == "__main__":
    unittest.main()
