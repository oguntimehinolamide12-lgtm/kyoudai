"""BrowserProxyPilot: text-only perception, redaction, epoch refs, lease."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.browser_pilot import BrowserProxyPilot, redact_text  # noqa: E402


def fake_fetch(path):
    if path.startswith("/api/search?"):
        return {"results": [
            {"title": "Example password= hunter2", "url": "https://example.com/a",
             "snippet": "write me at bob@example.com please"},
            {"title": "Second", "url": "https://example.com/b", "snippet": "plain"},
        ]}
    if path.startswith("/api/read?"):
        return {"url": "https://example.com/a", "title": "Example",
                "text": "hello password= hunter2 and Bearer abc123def",
                "framable": True,
                "links": [{"url": "https://example.com/b", "text": "next"}],
                "observation": {"headings": ["Hi"], "interactive": [
                    {"kind": "input", "label": "custname", "type": "text",
                     "ref": "e1", "name": "custname", "form": 0},
                    {"kind": "button", "label": "Send", "type": "submit",
                     "ref": "e2", "name": "op", "form": 0},
                ], "counts": {}}}
    raise AssertionError(f"unexpected fetch path {path}")


class TestBrowserPilot(unittest.TestCase):
    def setUp(self):
        self.pilot = BrowserProxyPilot(fetch_json=fake_fetch, cursor_post=lambda p: None)

    def test_search_mints_epoch_refs_and_redacts(self):
        out = self.pilot.search("example query")
        self.assertEqual(len(out["results"]), 2)
        ref = out["results"][0]["ref"]
        self.assertTrue(ref.startswith(out["epoch"] + ":"))
        self.assertNotIn("hunter2", out["results"][0]["title"])
        self.assertNotIn("bob@example.com", out["results"][0]["snippet"])
        self.assertEqual(out["results"][0]["url"], "https://example.com/a")

    def test_read_is_text_only_and_redacted(self):
        page = self.pilot.read("https://example.com/a")
        self.assertNotIn("hunter2", page["text"])
        self.assertNotIn("abc123def", page["text"])
        self.assertIn("[REDACTED]", page["text"])
        # No pixel/screenshot surface anywhere in the payload shape.
        self.assertNotIn("screenshot", str(page).lower())
        self.assertEqual(page["observation"]["partiality"], "complete")
        self.assertEqual(len(page["links"]), 1)

    def test_open_ref_and_unknown_ref_fails_closed(self):
        out = self.pilot.search("example query")
        page = self.pilot.open_ref(out["results"][1]["ref"])
        self.assertIsNotNone(page)
        res = self.pilot.dispatch("browser_open", {"ref": "deadbeef:9"})
        self.assertEqual(res["error"]["code"], "REF_NOT_FOUND")

    def test_lease_takeover_blocks_dispatch(self):
        self.pilot.takeover("user")
        res = self.pilot.dispatch("browser_search", {"query": "x"})
        self.assertEqual(res["error"]["code"], "LEASE_HELD")

    def test_search_timeout_plumbing(self):
        seen = []

        def fetch_t(path, timeout=None):
            seen.append(timeout)
            if path.startswith("/api/search?"):
                return {"results": [{"title": "T", "url": "https://example.com/x",
                                     "snippet": "s"}]}
            return fake_fetch(path)

        pilot = BrowserProxyPilot(fetch_json=fetch_t, cursor_post=lambda p: None)
        pilot.dispatch("browser_search", {"query": "x", "timeout_s": 8})
        self.assertIn(8, seen)
        pilot.dispatch("browser_search", {"query": "x"})  # no timeout_s: kwarg omitted (fetcher default applies)
        self.assertIsNone(seen[-1])

    def test_redact_text(self):
        self.assertNotIn("s3cret", redact_text("api_key: s3cret"))

    def _pilot_with_post(self, post):
        return BrowserProxyPilot(fetch_json=fake_fetch,
                                 cursor_post=lambda p: None, post_json=post)

    def test_fill_dispatch_posts_server_ref(self):
        calls = []

        def fake_post(path, payload):
            calls.append((path, payload))
            return {"ok": True, "ref": payload["ref"], "name": "custname",
                    "type": "text"}

        pilot = self._pilot_with_post(fake_post)
        page = pilot.read("https://example.com/a")
        field = [e for e in page["observation"]["interactive"]
                 if e.get("name") == "custname"][0]
        self.assertTrue(field["ref"].startswith(page["epoch"] + ":e1"))
        res = pilot.dispatch("browser_fill",
                             {"ref": field["ref"], "value": "Kyoudai"})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(calls, [("/api/fill", {
            "url": "https://example.com/a", "ref": "e1", "value": "Kyoudai"})])

    def test_click_submit_returns_new_page(self):
        def fake_post(path, payload):
            self.assertEqual(path, "/api/click")
            self.assertEqual(payload, {"url": "https://example.com/a", "ref": "e2"})
            return {"url": "https://example.com/done", "title": "Done",
                    "text": "order received custname=Kyoudai", "framable": True,
                    "links": [], "observation": {"headings": [], "interactive": [],
                                                 "counts": {}}}

        pilot = self._pilot_with_post(fake_post)
        page = pilot.read("https://example.com/a")
        btn = [e for e in page["observation"]["interactive"]
               if e.get("name") == "op"][0]
        res = pilot.dispatch("browser_click", {"ref": btn["ref"]})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["url"], "https://example.com/done")
        self.assertIn("custname=Kyoudai", res["text"])

    def test_fill_unknown_ref_fails_closed(self):
        pilot = self._pilot_with_post(lambda p, pl: {})
        pilot.read("https://example.com/a")
        res = pilot.dispatch("browser_fill",
                             {"ref": "deadbeef:e9", "value": "x"})
        self.assertEqual(res["error"]["code"], "REF_NOT_FOUND")

    def test_server_permission_denied_maps_through(self):
        def fake_post(path, payload):
            return {"error": {"code": "PERMISSION_DENIED",
                              "message": "password fields are never filled"}}

        pilot = self._pilot_with_post(fake_post)
        page = pilot.read("https://example.com/a")
        field = page["observation"]["interactive"][0]
        res = pilot.dispatch("browser_fill",
                             {"ref": field["ref"], "value": "x"})
        self.assertEqual(res["error"]["code"], "PERMISSION_DENIED")


class TestServerFormParsing(unittest.TestCase):
    def _parser(self, html):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "kbrowser", Path(__file__).resolve().parent.parent / "browser" / "server.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        parser = mod._PageParser("https://example.com/form")
        parser.feed(html)
        parser.close()
        return mod, parser

    def test_forms_fields_and_denies(self):
        mod, parser = self._parser(
            "<html><head><title>T</title></head><body>"
            "<form action='/submit' method='post'>"
            "<input type='text' name='custname'>"
            "<input type='password' name='pw'>"
            "<input type='checkbox' name='veg' value='yes' checked>"
            "<select name='size'><option value='s'>Small</option>"
            "<option value='l' selected>Large</option></select>"
            "<textarea name='notes'>hi there</textarea>"
            "<button type='submit' name='op' value='go'>Send</button>"
            "</form></body></html>")
        parser.result()
        self.assertEqual(len(parser.forms), 1)
        self.assertEqual(parser.forms[0]["method"], "post")
        by_name = {f["name"]: f for f in parser.fields}
        self.assertEqual(by_name["custname"]["form"], 0)
        self.assertEqual(by_name["size"]["value"], "l")
        self.assertEqual(by_name["notes"]["value"], "hi there")
        self.assertTrue(by_name["veg"]["checked"])
        self.assertIsNotNone(mod._field_denied(by_name["pw"]))
        self.assertIsNone(mod._field_denied(by_name["custname"]))


if __name__ == "__main__":
    unittest.main()
