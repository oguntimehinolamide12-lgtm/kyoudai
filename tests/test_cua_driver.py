"""CuaDriver adapter: hermetic fake-transport tests (stdlib only).

The sample tree below mirrors the real ``get_window_state``
markdown format verified live from cua-driver 0.43.2
(``[N] role "name" [actions=[...]]`` rows, ``snapshot_id`` header,
``element_token`` = ``<snapshot_id>:N``).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.cua_driver import CuaDriver  # noqa: E402

SAMPLE_MD = (
    'window_id=10725 pid=844 elements=6 walk_ms=12 snapshot_id=s0000002a\n'
    'element_token for row [N] = s0000002a:N (row [1] is "s0000002a:1")\n'
    '\n'
    '- [0] frame "Notes - Untitled" [actions=[doDefault,showContextMenu]]\n'
    '  - [1] panel "" [actions=[doDefault,showContextMenu]]\n'
    '    - [2] push button "Save" [actions=[doDefault]]\n'
    '    - [3] entry "Title" [actions=[doDefault]]\n'
    '    - [4] document web "" [actions=[doDefault]]\n'
    '    - [5] check box "Autosave" [actions=[doDefault]]\n'
)


class FakeTransport:
    """Records calls; returns canned payloads or raises."""

    def __init__(self, payloads=None, exc=None):
        self.calls = []
        self.payloads = payloads or {}
        self.exc = exc

    def __call__(self, name, args):
        self.calls.append((name, dict(args)))
        if self.exc is not None:
            raise self.exc
        payload = self.payloads.get(name)
        if payload is None:
            return {"ok": True}
        if callable(payload):
            return payload(name, args)
        return payload

    def clear(self):
        self.calls.clear()

    def names(self):
        return [n for n, _a in self.calls]


def window_state_payload():
    return {
        "snapshot_id": "s0000002a",
        "window_title": "Notes - Untitled",
        "pid": 844,
        "window_id": 10725,
        "tree_markdown": SAMPLE_MD,
    }


def make_driver(payloads=None, exc=None, **kw):
    transport = FakeTransport(payloads, exc=exc)
    driver = CuaDriver(binary="/nonexistent/cua-driver", transport=transport,
                       **kw)
    return driver, transport


class TestProbe(unittest.TestCase):
    def test_probe_shape_missing_binary_never_raises(self):
        driver = CuaDriver(binary="/nonexistent/cua-driver-xyz")
        out = driver.probe()
        for key in ("installed", "version", "daemon_running",
                    "tools_count", "mcp_available", "error"):
            self.assertIn(key, out)
        self.assertFalse(out["installed"])
        self.assertIsNone(out["version"])
        self.assertFalse(out["daemon_running"])
        self.assertIsNotNone(out["error"])

    def test_binary_resolution_default(self):
        default = Path.home() / ".local/share/cua-driver/cua-driver"
        driver = CuaDriver()
        if default.is_file():
            self.assertEqual(driver.binary, str(default))
        explicit = CuaDriver(binary="/somewhere/else/cua-driver")
        self.assertEqual(explicit.binary, "/somewhere/else/cua-driver")


class TestObserve(unittest.TestCase):
    def test_observe_parses_markdown_into_refs(self):
        driver, transport = make_driver({"get_window_state": window_state_payload()})
        out = driver.observe(844)
        self.assertTrue(out["ok"])
        self.assertEqual(out["status"], "ok")
        self.assertIsNone(out["error"])
        self.assertEqual(out["epoch"], 1)
        self.assertEqual(out["source"], "cua-driver")
        elements = out["elements"]
        self.assertEqual(len(elements), 6)
        by_ref = {e["ref"]: e for e in elements}
        self.assertEqual(by_ref["1:2"]["role"], "push button")
        self.assertEqual(by_ref["1:2"]["name"], "Save")
        # Raw driver tokens never leave the adapter (would bypass
        # geofence/lease/ledger): elements carry refs only.
        self.assertNotIn("token", by_ref["1:2"])
        self.assertEqual(by_ref["1:4"]["role"], "document web")
        self.assertEqual(by_ref["1:4"]["name"], "")
        self.assertEqual(by_ref["1:0"]["name"], "Notes - Untitled")
        # No coordinates / frames / screenshots anywhere in the payload.
        for el in elements:
            for coord_key in ("x", "y", "frame", "bounds"):
                self.assertNotIn(coord_key, el)
        self.assertNotIn("screenshot", str(out).lower())
        # Driver asked tree-only, token-addressable.
        name, args = transport.calls[0]
        self.assertEqual(name, "get_window_state")
        self.assertEqual(args["pid"], 844)
        self.assertFalse(args["include_screenshot"])
        self.assertEqual(args["tree_format"], "markdown")

    def test_observe_parses_mcp_text_content_shape(self):
        payload = {"content": [{"type": "text", "text": SAMPLE_MD}]}
        driver, _t = make_driver({"get_window_state": payload})
        out = driver.observe({"pid": 844, "window_id": 10725,
                              "title": "Notes - Untitled"})
        self.assertTrue(out["ok"])
        self.assertNotIn("token", out["elements"][2])
        self.assertEqual(out["elements"][2]["name"], "Save")

    def test_observe_caps_elements_at_500(self):
        lines = ['- [0] frame "Big" [actions=[doDefault]]']
        for i in range(1, 700):
            lines.append(f'  - [{i}] push button "B{i}" [actions=[doDefault]]')
        md = "snapshot_id=s00000abc\n" + "\n".join(lines)
        payload = {"snapshot_id": "s00000abc", "window_title": "Big",
                   "tree_markdown": md}
        driver, _t = make_driver({"get_window_state": payload})
        out = driver.observe(844)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["elements"]), 500)

    def test_observe_requires_pid(self):
        driver, transport = make_driver()
        out = driver.observe()
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"]["code"], "SCHEMA_ERROR")
        self.assertEqual(transport.calls, [])

    def test_second_observe_stales_prior_refs(self):
        driver, transport = make_driver({"get_window_state": window_state_payload()})
        first = driver.observe(844)
        stale_ref = first["elements"][2]["ref"]
        second = driver.observe(844)
        self.assertEqual(second["epoch"], 2)
        transport.clear()
        out = driver.act(stale_ref, "click")
        self.assertEqual(out["error"]["code"], "REF_NOT_FOUND")
        self.assertEqual(transport.calls, [])


class TestAct(unittest.TestCase):
    def _observed(self, **kw):
        driver, transport = make_driver(
            {"get_window_state": window_state_payload()}, **kw)
        out = driver.observe(844)
        self.assertTrue(out["ok"])
        transport.clear()
        refs = {e["name"]: e["ref"] for e in out["elements"]}
        return driver, transport, refs, out

    def test_click_resolves_token_without_coordinates(self):
        driver, transport, refs, _out = self._observed()
        res = driver.act(refs["Save"], "click")
        self.assertTrue(res["ok"])
        self.assertEqual(len(transport.calls), 1)
        name, args = transport.calls[0]
        self.assertEqual(name, "click")
        self.assertEqual(args["element_token"], "s0000002a:2")
        self.assertNotIn("x", args)
        self.assertNotIn("y", args)

    def test_set_value_by_token(self):
        driver, transport, refs, _out = self._observed()
        res = driver.act(refs["Title"], "set_value", "hello notes")
        self.assertTrue(res["ok"])
        name, args = transport.calls[0]
        self.assertEqual(name, "set_value")
        self.assertEqual(args["element_token"], "s0000002a:3")
        self.assertEqual(args["value"], "hello notes")

    def test_focus_uses_bring_to_front(self):
        driver, transport, refs, _out = self._observed()
        res = driver.act(refs["Save"], "focus")
        self.assertTrue(res["ok"])
        name, args = transport.calls[0]
        self.assertEqual(name, "bring_to_front")
        self.assertEqual(args["pid"], 844)
        self.assertEqual(args["window_id"], 10725)

    def test_geofence_deny_blocks_dispatch(self):
        driver, transport, refs, _out = self._observed(geofence=["Banking"])
        res = driver.act(refs["Save"], "click")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["code"], "GEOFENCE_DENIED")
        self.assertEqual(transport.calls, [])  # spy: NOT dispatched

    def test_geofence_allow_dispatches(self):
        driver, transport, refs, _out = self._observed(geofence=["notes"])
        res = driver.act(refs["Save"], "click")
        self.assertTrue(res["ok"])
        self.assertEqual(transport.names(), ["click"])

    def test_lease_deny_blocks_dispatch(self):
        driver, transport, refs, _out = self._observed(
            lease_check=lambda: False)
        res = driver.act(refs["Save"], "click")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["code"], "LEASE_DENIED")
        self.assertEqual(transport.calls, [])

    def test_coordinate_args_rejected(self):
        driver, transport, refs, _out = self._observed()
        for call in (
            lambda: driver.act(refs["Save"], "click", {"x": 10, "y": 20}),
            lambda: driver.act(refs["Save"], "click", x=10, y=20),
            lambda: driver.act((10, 20), "click"),
        ):
            res = call()
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"]["code"], "SCHEMA_ERROR")
        self.assertEqual(transport.calls, [])

    def test_raw_driver_token_is_not_a_ref(self):
        driver, transport, _refs, _out = self._observed()
        res = driver.act("s0000002a:2", "click")
        self.assertEqual(res["error"]["code"], "REF_NOT_FOUND")
        self.assertEqual(transport.calls, [])

    def test_unknown_ref_and_unknown_verb(self):
        driver, transport, refs, _out = self._observed()
        res = driver.act("999:1", "click")
        self.assertEqual(res["error"]["code"], "REF_NOT_FOUND")
        res = driver.act(refs["Save"], "drag")
        self.assertEqual(res["error"]["code"], "SCHEMA_ERROR")
        res = driver.act(refs["Title"], "set_value")
        self.assertEqual(res["error"]["code"], "SCHEMA_ERROR")
        self.assertEqual(transport.calls, [])


class TestPassthroughsAndFailures(unittest.TestCase):
    def test_list_windows_sanitizes_coordinates(self):
        payload = {"windows": [{
            "pid": 844, "window_id": 10725, "title": "Notes - Untitled",
            "app_name": "Notes", "is_on_screen": True, "z_index": 3,
            "bounds": {"x": 0, "y": 0, "width": 800, "height": 600},
            "x": 0, "y": 0, "width": 800, "height": 600}]}
        driver, _t = make_driver({"list_windows": payload})
        out = driver.list_windows()
        self.assertTrue(out["ok"])
        win = out["windows"][0]
        self.assertEqual(win["title"], "Notes - Untitled")
        for key in ("bounds", "x", "y", "width", "height"):
            self.assertNotIn(key, win)

    def test_list_apps_sanitizes(self):
        payload = {"apps": [{"name": "Notes", "pid": 844, "running": True,
                             "launch_path": "/usr/bin/notes",
                             "windows": [{"pid": 844, "window_id": 1,
                                          "title": "T",
                                          "bounds": {"x": 1, "y": 2}}]}]}
        driver, _t = make_driver({"list_apps": payload})
        out = driver.list_apps()
        self.assertTrue(out["ok"])
        self.assertEqual(out["apps"][0]["name"], "Notes")
        self.assertNotIn("launch_path", out["apps"][0])
        self.assertNotIn("bounds", out["apps"][0]["windows"][0])

    def test_transport_exception_becomes_error_envelope(self):
        driver, _t = make_driver(exc=RuntimeError("boom"))
        out = driver.observe(844)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], "error")
        self.assertEqual(out["error"]["code"], "CUA_TRANSPORT_ERROR")
        self.assertIn("boom", out["error"]["message"])
        out = driver.list_windows()
        self.assertEqual(out["error"]["code"], "CUA_TRANSPORT_ERROR")

    def test_cursor_state_strips_coordinates_and_needs_session(self):
        payload = {"theme": "cua.default", "visible": True,
                   "position": {"x": 10, "y": 20}}
        driver, transport = make_driver(
            {"get_agent_cursor_state": payload, "start_session": {}})
        res = driver.cursor_state()
        self.assertEqual(res["error"]["code"], "SCHEMA_ERROR")
        self.assertTrue(driver.start_session()["ok"])
        transport.clear()
        res = driver.cursor_state()
        self.assertTrue(res["ok"])
        self.assertNotIn("position", str(res["cursor"]))
        self.assertNotIn("10", str(res["cursor"].get("position", "")))
        self.assertEqual(transport.calls[0][0], "get_agent_cursor_state")

    def test_session_lease_guard(self):
        driver, transport = make_driver(lease_check=lambda: False)
        res = driver.start_session()
        self.assertEqual(res["error"]["code"], "LEASE_DENIED")
        self.assertEqual(transport.calls, [])


if __name__ == "__main__":
    unittest.main()
