"""Hermetic tests for the platform modules: cron, desktop, phone,
providers, voice and dap.

Everything external is mocked at the module seams the implementations
expose (``shutil.which`` / ``subprocess.run`` through their modules,
``desktop._pyatspi`` or a fake ``pyatspi`` in ``sys.modules``,
``urllib.request.urlopen`` in providers, ``dap._find_debugpy``), so no
real desktop, adb device, network, STT backend or debugger is touched.
"""
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.error
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd import cron, dap, desktop, phone, providers, voice  # noqa: E402


def _completed(cmd, stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(
        cmd, returncode, stdout=stdout, stderr=stderr)


# --------------------------------------------------------------------------
# cron
# --------------------------------------------------------------------------

class TestCron(unittest.TestCase):
    def test_every_minute(self):
        expr = cron.parse_cron("* * * * *")
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 1, 0, 0)),
            datetime(2024, 1, 1, 0, 1))

    def test_step_minutes(self):
        expr = cron.CronExpr("*/15 * * * *")
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 1, 0, 7)),
            datetime(2024, 1, 1, 0, 15))
        # strictly after: an exact match is not returned
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 1, 0, 15)),
            datetime(2024, 1, 1, 0, 30))
        # seconds are truncated before stepping
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 1, 0, 15, 30)),
            datetime(2024, 1, 1, 0, 30))

    def test_weekday_range_skips_weekend(self):
        # 2024-01-05 is a Friday; next weekday 09:00 is Monday 2024-01-08.
        expr = cron.parse_cron("0 9 * * 1-5")
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 5, 10, 0)),
            datetime(2024, 1, 8, 9, 0))
        self.assertTrue(expr.matches(datetime(2024, 1, 8, 9, 0)))   # Mon
        self.assertFalse(expr.matches(datetime(2024, 1, 6, 9, 0)))  # Sat

    def test_weekend_and_dow_seven_is_sunday(self):
        self.assertEqual(cron.parse_cron("0 0 * * 7").dow, {0})
        self.assertEqual(cron.parse_cron("0 0 * * 5-7").dow, {5, 6, 0})
        expr = cron.parse_cron("0 10 * * 6,0")
        self.assertEqual(  # Fri 2024-01-05 -> Sat 2024-01-06
            expr.next_after(datetime(2024, 1, 5, 11, 0)),
            datetime(2024, 1, 6, 10, 0))
        self.assertEqual(  # Sat exactly -> Sun 2024-01-07
            expr.next_after(datetime(2024, 1, 6, 10, 0)),
            datetime(2024, 1, 7, 10, 0))
        sunday = cron.parse_cron("0 10 * * 7")
        self.assertEqual(
            sunday.next_after(datetime(2024, 1, 6, 10, 0)),
            datetime(2024, 1, 7, 10, 0))

    def test_month_boundary(self):
        expr = cron.parse_cron("0 0 1 * *")
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 31, 12, 0)),
            datetime(2024, 2, 1, 0, 0))
        # day 31 does not fire in February
        expr31 = cron.parse_cron("59 23 31 * *")
        self.assertEqual(
            expr31.next_after(datetime(2024, 1, 31, 23, 59)),
            datetime(2024, 3, 31, 23, 59))

    def test_leap_day(self):
        expr = cron.parse_cron("0 12 29 2 *")
        self.assertEqual(
            expr.next_after(datetime(2023, 3, 1, 0, 0)),
            datetime(2024, 2, 29, 12, 0))

    def test_impossible_date_returns_none(self):
        expr = cron.parse_cron("0 0 30 2 *")  # Feb 30 never happens
        self.assertIsNone(expr.next_after(datetime(2024, 1, 1, 0, 0)))

    def test_dom_dow_or_semantics(self):
        # Both dom and dow restricted -> either may match (Vixie OR).
        expr = cron.parse_cron("0 9 13 * 5")
        self.assertTrue(expr.matches(datetime(2024, 9, 13, 9, 0)))   # Fri 13th
        self.assertTrue(expr.matches(datetime(2024, 9, 20, 9, 0)))   # Fri, not 13th
        self.assertTrue(expr.matches(datetime(2024, 10, 13, 9, 0)))  # 13th, Sunday
        self.assertFalse(expr.matches(datetime(2024, 9, 14, 9, 0)))  # Sat 14th
        self.assertEqual(
            expr.next_after(datetime(2024, 9, 13, 10, 0)),
            datetime(2024, 9, 20, 9, 0))  # next Friday beats next 13th

    def test_lists_and_range_steps(self):
        expr = cron.parse_cron("0,30 9-17/2 * * *")
        self.assertTrue(expr.matches(datetime(2024, 1, 2, 11, 30)))
        self.assertFalse(expr.matches(datetime(2024, 1, 2, 10, 0)))
        self.assertFalse(expr.matches(datetime(2024, 1, 2, 11, 15)))
        self.assertEqual(
            expr.next_after(datetime(2024, 1, 2, 11, 30)),
            datetime(2024, 1, 2, 13, 0))

    def test_next_fire_helper(self):
        self.assertEqual(
            cron.next_fire("0 9 * * *", after=datetime(2024, 1, 1, 10, 0)),
            datetime(2024, 1, 2, 9, 0))
        self.assertIsInstance(cron.parse_cron("* * * * *"), cron.CronExpr)

    def test_invalid_expressions_raise_value_error(self):
        invalid = [
            "", "* * * *", "* * * * * *",
            "60 * * * *", "* 24 * * *", "* * 0 * *", "* * 32 * *",
            "* * * 0 *", "* * * 13 *", "* * * * 8",
            "*/0 * * * *", "*/-1 * * * *", "5/0 * * * *",
            "5-2 * * * *", "a * * * *", "* * * * mon",
            "1,,2 * * * *", "1- * * * *", "*/x * * * *",
            "1/2/3 * * * *", "-1 * * * *", None,
        ]
        for bad in invalid:
            with self.subTest(expr=bad):
                with self.assertRaises(ValueError):
                    cron.parse_cron(bad)


# --------------------------------------------------------------------------
# desktop: probe / window_list / observe
# --------------------------------------------------------------------------

def _gdbus_absent(cmd, capture_output=True, text=True, timeout=None):
    return _completed(cmd, stdout="", stderr="no a11y bus", returncode=1)


WMCTRL_L = (
    "0x03a00003  0 Terminal - ~/project\n"
    "0x02c00005 -1 Settings\n"
    "0x03400007  1 A Title With Spaces\n"
)


class _DesktopTestCase(unittest.TestCase):
    """Base: pyatspi absent (module attr + sys.modules), clean env,
    no tools, gdbus finds no a11y bus."""

    def setUp(self):
        self._patchers = []

        def start(patcher):
            self._patchers.append(patcher)
            return patcher.start()

        start(mock.patch.object(desktop, "pyatspi", None))
        start(mock.patch.dict(sys.modules, {"pyatspi": None}))
        start(mock.patch.dict(os.environ, {}, clear=True))
        self.mock_which = start(
            mock.patch("harnessd.desktop.shutil.which", return_value=None))
        self.mock_run = start(mock.patch(
            "harnessd.desktop.subprocess.run", side_effect=_gdbus_absent))

    def tearDown(self):
        for patcher in reversed(self._patchers):
            patcher.stop()

    def set_which(self, mapping):
        self.mock_which.side_effect = lambda name: mapping.get(name)

    def set_env(self, **env):
        os.environ.clear()
        os.environ.update(env)


class TestDesktopProbe(_DesktopTestCase):
    def test_unavailable_with_reasons(self):
        result = desktop.probe()
        self.assertEqual(result["mode"], "unavailable")
        self.assertFalse(result["atspi"])
        self.assertEqual(result["atspi_how"], "none")
        self.assertEqual(result["display_server"], "none")
        self.assertEqual(result["tools"], {"wmctrl": False, "xdotool": False})
        self.assertTrue(result["degraded"])
        self.assertTrue(any("AT-SPI" in r for r in result["degraded"]), result)
        self.assertTrue(any("display" in r for r in result["degraded"]), result)
        self.assertTrue(any("wmctrl" in r for r in result["degraded"]), result)

    def test_wayland_env(self):
        self.set_env(WAYLAND_DISPLAY="wayland-1")
        result = desktop.probe()
        self.assertEqual(result["display_server"], "wayland")
        self.assertEqual(result["mode"], "unavailable")

    def test_window_metadata_mode_on_x11_with_tool(self):
        self.set_env(DISPLAY=":0")
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        result = desktop.probe()
        self.assertEqual(result["mode"], "window-metadata")
        self.assertEqual(
            result["degraded"], ["AT-SPI unavailable; window metadata only"])
        self.assertEqual(result["display_server"], "x11")
        self.assertEqual(result["tools"], {"wmctrl": True, "xdotool": False})

    def test_atspi_via_a11y_bus(self):
        def run(cmd, capture_output=True, text=True, timeout=None):
            self.assertEqual(timeout, 3)
            return _completed(
                cmd, stdout='(variant <"unix:path=/run/user/1000/at-spi/bus">)')

        self.mock_run.side_effect = run
        result = desktop.probe()
        self.assertTrue(result["atspi"])
        self.assertEqual(result["atspi_how"], "a11y-bus")
        self.assertEqual(result["mode"], "atspi")
        self.assertEqual(result["degraded"], [])

    def test_atspi_via_patched_pyatspi_helper(self):
        with mock.patch.object(
                desktop, "_pyatspi", return_value=object()):
            result = desktop.probe()
        self.assertTrue(result["atspi"])
        self.assertEqual(result["atspi_how"], "pyatspi")
        self.assertEqual(result["mode"], "atspi")
        self.assertEqual(result["degraded"], [])

    def test_probe_never_raises_when_subprocess_raises(self):
        self.mock_run.side_effect = OSError("gdbus boom")
        result = desktop.probe()
        self.assertFalse(result["atspi"])
        self.assertEqual(result["atspi_how"], "none")
        self.assertEqual(result["mode"], "unavailable")
        self.assertTrue(result["degraded"])

    def test_probe_never_raises_when_pyatspi_helper_raises(self):
        with mock.patch.object(
                desktop, "_pyatspi", side_effect=RuntimeError("boom")):
            result = desktop.probe()
        self.assertFalse(result["atspi"])
        self.assertEqual(result["mode"], "unavailable")


class TestWindowList(_DesktopTestCase):
    def test_wmctrl_listing_parsed(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        seen = {}

        def run(cmd, capture_output=True, text=True, timeout=None):
            seen["timeout"] = timeout
            self.assertEqual(cmd, ["wmctrl", "-l"])
            return _completed(cmd, stdout=WMCTRL_L)

        self.mock_run.side_effect = run
        result = desktop.window_list()
        self.assertEqual(seen["timeout"], 5)
        self.assertEqual(result["source"], "wmctrl")
        self.assertIsNone(result["error"])
        self.assertEqual(result["windows"], [
            {"id": "0x03a00003", "title": "Terminal - ~/project", "desktop": 0},
            {"id": "0x02c00005", "title": "Settings", "desktop": -1},
            {"id": "0x03400007", "title": "A Title With Spaces", "desktop": 1},
        ])

    def test_xdotool_fallback_parsed(self):
        self.set_which({"xdotool": "/usr/bin/xdotool"})
        titles = {"1024": "Editor", "2048": "Browser"}

        def run(cmd, capture_output=True, text=True, timeout=None):
            self.assertEqual(timeout, 5)
            if cmd[:2] == ["xdotool", "search"]:
                self.assertEqual(
                    cmd, ["xdotool", "search", "--onlyvisible", "--name", "."])
                return _completed(cmd, stdout="1024\n2048\n")
            if cmd[:2] == ["xdotool", "getwindowname"]:
                return _completed(cmd, stdout=titles[cmd[2]] + "\n")
            raise AssertionError(f"unexpected cmd {cmd!r}")

        self.mock_run.side_effect = run
        result = desktop.window_list()
        self.assertEqual(result["source"], "xdotool")
        self.assertIsNone(result["error"])
        self.assertEqual(result["windows"], [
            {"id": "1024", "title": "Editor", "desktop": None},
            {"id": "2048", "title": "Browser", "desktop": None},
        ])

    def test_wmctrl_failure_falls_back_to_xdotool(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl",
                        "xdotool": "/usr/bin/xdotool"})

        def run(cmd, capture_output=True, text=True, timeout=None):
            if cmd == ["wmctrl", "-l"]:
                return _completed(cmd, stderr="nope", returncode=1)
            if cmd[:2] == ["xdotool", "search"]:
                return _completed(cmd, stdout="42\n")
            return _completed(cmd, stdout="Answer\n")

        self.mock_run.side_effect = run
        result = desktop.window_list()
        self.assertEqual(result["source"], "xdotool")
        self.assertEqual(
            result["windows"],
            [{"id": "42", "title": "Answer", "desktop": None}])

    def test_xdotool_results_capped_at_50(self):
        self.set_which({"xdotool": "/usr/bin/xdotool"})
        ids = "\n".join(str(i) for i in range(60)) + "\n"

        def run(cmd, capture_output=True, text=True, timeout=None):
            if cmd[:2] == ["xdotool", "search"]:
                return _completed(cmd, stdout=ids)
            return _completed(cmd, stdout=f"W{cmd[2]}\n")

        self.mock_run.side_effect = run
        result = desktop.window_list()
        self.assertEqual(len(result["windows"]), 50)
        self.assertEqual(result["windows"][0]["id"], "0")
        self.assertEqual(result["windows"][-1]["id"], "49")

    def test_no_tools_reports_none_source_and_error(self):
        result = desktop.window_list()
        self.assertEqual(result["source"], "none")
        self.assertEqual(result["windows"], [])
        self.assertIsNotNone(result["error"])
        self.assertIn("wmctrl", result["error"])

    def test_window_list_never_raises_when_subprocess_raises(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl",
                        "xdotool": "/usr/bin/xdotool"})

        def run(cmd, capture_output=True, text=True, timeout=None):
            raise OSError("tool exploded")

        self.mock_run.side_effect = run
        result = desktop.window_list()
        self.assertEqual(result["source"], "none")
        self.assertEqual(result["windows"], [])
        self.assertIsNotNone(result["error"])


class TestObserve(_DesktopTestCase):
    def test_observe_shape(self):
        self.set_env(DISPLAY=":0")
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})

        def run(cmd, capture_output=True, text=True, timeout=None):
            if cmd == ["wmctrl", "-l"]:
                return _completed(cmd, stdout=WMCTRL_L)
            return _gdbus_absent(
                cmd, capture_output=capture_output, text=text, timeout=timeout)

        self.mock_run.side_effect = run
        payload = desktop.observe()
        self.assertEqual(set(payload), {"probe", "windows"})
        self.assertEqual(set(payload["probe"]), {
            "atspi", "atspi_how", "display_server", "tools",
            "degraded", "mode"})
        self.assertEqual(payload["probe"]["mode"], "window-metadata")
        self.assertEqual(set(payload["windows"]), {"windows", "source", "error"})
        self.assertEqual(payload["windows"]["source"], "wmctrl")
        self.assertEqual(len(payload["windows"]["windows"]), 3)
        for window in payload["windows"]["windows"]:
            self.assertEqual(set(window), {"id", "title", "desktop"})

    def test_observe_shape_when_unavailable(self):
        payload = desktop.observe()
        self.assertEqual(set(payload), {"probe", "windows"})
        self.assertEqual(payload["probe"]["mode"], "unavailable")
        self.assertEqual(payload["windows"]["source"], "none")
        self.assertIsNotNone(payload["windows"]["error"])


# --------------------------------------------------------------------------
# desktop: geofence / act / adapters
# --------------------------------------------------------------------------

WINDOWS = [
    {"id": "0x03a00003", "title": "Terminal - ~/project", "desktop": 0},
    {"id": "0x02c00005", "title": "Settings", "desktop": -1},
    {"id": "0x03400007", "title": "A Title With Spaces", "desktop": 1},
]


class _ActTestCase(unittest.TestCase):
    """Base: window_list canned, subprocess succeeds, no tools present."""

    def setUp(self):
        self._patchers = []

        def start(patcher):
            self._patchers.append(patcher)
            return patcher.start()

        self.mock_which = start(
            mock.patch("harnessd.desktop.shutil.which", return_value=None))

        def run(cmd, capture_output=True, text=True, timeout=None):
            return _completed(cmd)

        self.mock_run = start(mock.patch(
            "harnessd.desktop.subprocess.run", side_effect=run))
        self.mock_window_list = start(mock.patch.object(
            desktop, "window_list",
            return_value={
                "windows": list(WINDOWS), "source": "wmctrl", "error": None,
            }))

    def tearDown(self):
        for patcher in reversed(self._patchers):
            patcher.stop()

    def set_which(self, mapping):
        self.mock_which.side_effect = lambda name: mapping.get(name)

    def run_argvs(self):
        return [call.args[0] for call in self.mock_run.call_args_list]


class TestGeofenceAllows(_ActTestCase):
    def test_allow_on_case_insensitive_substring(self):
        self.assertTrue(
            desktop.geofence_allows("Terminal - ~/project", ["terminal"]))
        self.assertTrue(
            desktop.geofence_allows("Terminal - ~/project", ["PROJECT"]))
        self.assertTrue(desktop.geofence_allows(
            "Terminal - ~/project", ["browser", "term", "editor"]))
        self.assertTrue(desktop.geofence_allows("Terminal", "term"))

    def test_deny_when_no_substring_matches(self):
        self.assertFalse(desktop.geofence_allows(
            "Terminal - ~/project", ["browser", "editor"]))
        self.assertFalse(desktop.geofence_allows("", ["terminal"]))
        self.assertFalse(desktop.geofence_allows(None, ["terminal"]))

    def test_empty_or_none_geofence_allows_all(self):
        self.assertTrue(desktop.geofence_allows("Anything", []))
        self.assertTrue(desktop.geofence_allows("Anything", None))
        self.assertTrue(desktop.geofence_allows("", []))
        self.assertTrue(desktop.geofence_allows(None, None))
        self.assertTrue(desktop.geofence_allows("Anything", ""))


class TestAct(_ActTestCase):
    def test_focus_window_via_wmctrl(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        result = desktop.act("focus_window", "settings")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["action"], "focus_window")
        self.assertIsNone(result["error"])
        self.assertEqual(result["window"], WINDOWS[1])
        self.mock_window_list.assert_called_once_with()
        self.assertEqual(
            self.run_argvs()[-1], ["wmctrl", "-i", "-a", "0x02c00005"])

    def test_focus_case_insensitive_with_geofence_allow(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        result = desktop.act(
            "focus_window", "TERMINAL", geofence=["term"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["window"], WINDOWS[0])
        self.assertEqual(
            self.run_argvs()[-1], ["wmctrl", "-i", "-a", "0x03a00003"])

    def test_focus_with_empty_geofence_allows(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        result = desktop.act("focus_window", "settings", geofence=[])
        self.assertTrue(result["ok"], result)

    def test_window_not_found(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        result = desktop.act("focus_window", "no such window")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "window not found")
        self.assertIsNone(result["window"])
        self.mock_run.assert_not_called()

    def test_geofence_deny_does_not_focus(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})
        result = desktop.act(
            "focus_window", "settings", geofence=["terminal"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "geofence deny: Settings")
        self.mock_run.assert_not_called()

    def test_unknown_action_lists_no_windows(self):
        result = desktop.act("launch", "settings")
        self.assertFalse(result["ok"])
        self.assertEqual(result["action"], "launch")
        self.assertEqual(result["error"], "unknown action")
        self.assertIsNone(result["window"])
        self.mock_window_list.assert_not_called()
        self.mock_run.assert_not_called()

    def test_xdotool_fallback_when_wmctrl_absent(self):
        self.set_which({"xdotool": "/usr/bin/xdotool"})
        result = desktop.act("focus_window", "title with spaces")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["window"], WINDOWS[2])
        self.assertEqual(
            self.run_argvs()[-1],
            ["xdotool", "windowactivate", "0x03400007"])

    def test_act_never_raises_when_focus_subprocess_raises(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})

        def run(cmd, capture_output=True, text=True, timeout=None):
            raise OSError("wmctrl boom")

        self.mock_run.side_effect = run
        result = desktop.act("focus_window", "settings")
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"], result)

    def test_act_focus_failure_rc_reported(self):
        self.set_which({"wmctrl": "/usr/bin/wmctrl"})

        def run(cmd, capture_output=True, text=True, timeout=None):
            return _completed(cmd, stderr="cannot focus", returncode=1)

        self.mock_run.side_effect = run
        result = desktop.act("focus_window", "settings")
        self.assertFalse(result["ok"])
        self.assertIn("cannot focus", result["error"])

    def test_act_never_raises_when_window_list_raises(self):
        self.mock_window_list.side_effect = OSError("listing boom")
        result = desktop.act("focus_window", "settings")
        self.assertFalse(result["ok"])
        self.assertEqual(result["action"], "focus_window")
        self.assertTrue(result["error"], result)
        self.assertIsNone(result["window"])


class TestProbeAdapters(_ActTestCase):
    def test_app_adapters_constant(self):
        self.assertEqual(desktop.APP_ADAPTERS, {
            "terminal": {"open_cmd": ["gnome-terminal"], "kind": "shell"},
            "editor": {"open_cmd": ["gedit"], "kind": "gui"},
            "file-manager": {"open_cmd": ["xdg-open"], "kind": "gui"},
        })

    def test_probe_adapters_shape_with_which_mocked(self):
        self.set_which({
            "gnome-terminal": "/usr/bin/gnome-terminal",
            "xdg-open": "/usr/bin/xdg-open",
        })
        result = desktop.probe_adapters()
        self.assertEqual(result, {
            "terminal": {
                "kind": "shell", "available": True,
                "open_cmd": ["gnome-terminal"]},
            "editor": {
                "kind": "gui", "available": False, "open_cmd": ["gedit"]},
            "file-manager": {
                "kind": "gui", "available": True, "open_cmd": ["xdg-open"]},
        })

    def test_probe_adapters_all_unavailable_when_no_tools(self):
        result = desktop.probe_adapters()
        self.assertEqual(set(result), {"terminal", "editor", "file-manager"})
        for adapter in result.values():
            self.assertEqual(set(adapter), {"kind", "available", "open_cmd"})
            self.assertFalse(adapter["available"])

    def test_probe_adapters_never_raises_when_which_raises(self):
        def boom(name):
            raise OSError("which boom")

        self.mock_which.side_effect = boom
        result = desktop.probe_adapters()
        self.assertEqual(set(result), {"terminal", "editor", "file-manager"})
        for adapter in result.values():
            self.assertFalse(adapter["available"])

    def test_probe_adapters_returns_open_cmd_copies(self):
        result = desktop.probe_adapters()
        result["terminal"]["open_cmd"].append("mutated")
        self.assertEqual(
            desktop.APP_ADAPTERS["terminal"]["open_cmd"], ["gnome-terminal"])


# --------------------------------------------------------------------------
# desktop: AT-SPI elements
# --------------------------------------------------------------------------

class FakeAcc:
    """Method-style accessible: getName()/getRoleName(), iteration over
    children AND the childCount/getChildAt index protocol."""

    def __init__(self, name, role="push button", children=(), action_count=0):
        self._name = name
        self._role = role
        self._children = list(children)
        self._action_count = action_count
        self.grab_focus_calls = 0
        self.do_action_calls = []

    def getName(self):
        return self._name

    def getRoleName(self):
        return self._role

    def __iter__(self):
        return iter(self._children)

    @property
    def childCount(self):
        return len(self._children)

    def getChildAt(self, index):
        return self._children[index]

    def grabFocus(self):
        self.grab_focus_calls += 1
        return True

    def getActionCount(self):
        return self._action_count

    def doAction(self, index):
        self.do_action_calls.append(index)
        return True


class AttrAcc:
    """Attribute-style accessible: plain ``name``/``role`` attributes and
    childCount/getChildAt only (no ``__iter__``, no getters)."""

    def __init__(self, name, role="label", children=(), action_count=0):
        self.name = name
        self.role = role
        self._children = list(children)
        self.childCount = len(self._children)
        self._action_count = action_count
        self.grab_focus_calls = 0
        self.do_action_calls = []

    def getChildAt(self, index):
        return self._children[index]

    def grabFocus(self):
        self.grab_focus_calls += 1
        return True

    def getActionCount(self):
        return self._action_count

    def doAction(self, index):
        self.do_action_calls.append(index)
        return True


class BadAcc:
    """Accessible whose name access always raises (subtree must be
    skipped, including the matching leaf below it)."""

    def __init__(self, name, children=()):
        self._name = name
        self._children = list(children)

    def getName(self):
        raise RuntimeError("name boom")

    def getRoleName(self):
        return "panel"

    def __iter__(self):
        return iter(self._children)

    @property
    def childCount(self):
        return len(self._children)

    def getChildAt(self, index):
        return self._children[index]


class BadChildrenAcc:
    """Accessible with a fine name but failing child enumeration."""

    def getName(self):
        return "Bad Panel"

    def getRoleName(self):
        return "panel"

    def __iter__(self):
        raise RuntimeError("iteration boom")

    @property
    def childCount(self):
        raise RuntimeError("childCount boom")


class RaisingGrabAcc(FakeAcc):
    def grabFocus(self):
        raise RuntimeError("grab boom")


def make_fake_pyatspi(root):
    module = types.ModuleType("pyatspi")

    class Registry:
        @staticmethod
        def getDesktop(index):
            if index != 0:
                raise AssertionError(f"expected desktop 0, got {index!r}")
            return root

    module.Registry = Registry
    return module


def build_tree():
    save = FakeAcc("Save Document", role="push button", action_count=1)
    open_button = FakeAcc(
        "Open Settings", role="push button", action_count=1)
    cancel = FakeAcc("Cancel", role="push button", action_count=0)
    panel = FakeAcc("Main Panel", role="panel", children=[save, open_button])
    terminal_window = FakeAcc(
        "Terminal - ~/project", role="frame", children=[panel])
    settings_window = FakeAcc(
        "Settings", role="frame", children=[cancel])
    app = FakeAcc(
        "TerminalApp", role="application",
        children=[terminal_window, settings_window])
    root = FakeAcc("", role="desktop", children=[app])
    return {
        "root": root, "app": app, "panel": panel,
        "terminal_window": terminal_window,
        "settings_window": settings_window,
        "save": save, "open_button": open_button, "cancel": cancel,
    }


class _AtspiTestCase(unittest.TestCase):
    """Base: fake pyatspi injected via sys.modules with a sample tree."""

    def setUp(self):
        self.tree = build_tree()
        self.fake_pyatspi = make_fake_pyatspi(self.tree["root"])
        self._patchers = []

        def start(patcher):
            self._patchers.append(patcher)
            return patcher.start()

        start(mock.patch.object(desktop, "pyatspi", None))
        start(mock.patch.dict(
            sys.modules, {"pyatspi": self.fake_pyatspi}))

    def tearDown(self):
        for patcher in reversed(self._patchers):
            patcher.stop()


class TestFindElements(_AtspiTestCase):
    def test_match_case_insensitive_with_window_attribution(self):
        result = desktop.find_elements("save")
        self.assertEqual(result["source"], "pyatspi")
        self.assertIsNone(result["error"])
        # Window is the nearest frame ancestor, not the panel parent.
        self.assertEqual(result["elements"], [{
            "name": "Save Document",
            "role": "push button",
            "window": "Terminal - ~/project",
        }])

    def test_window_attribution_for_second_window(self):
        result = desktop.find_elements("CANCEL")
        self.assertEqual(result["elements"], [{
            "name": "Cancel",
            "role": "push button",
            "window": "Settings",
        }])

    def test_no_match_is_empty_success(self):
        result = desktop.find_elements("no such element xyz")
        self.assertEqual(
            result, {"elements": [], "source": "pyatspi", "error": None})

    def test_max_results_limits_and_preserves_order(self):
        result = desktop.find_elements("settings", max_results=1)
        self.assertEqual(
            [el["name"] for el in result["elements"]], ["Open Settings"])
        result = desktop.find_elements("settings")
        self.assertEqual(
            [el["name"] for el in result["elements"]],
            ["Open Settings", "Settings"])
        # A frame's own window attribution is itself.
        self.assertEqual(result["elements"][1]["window"], "Settings")

    def test_attribute_style_index_only_protocol(self):
        leaf = AttrAcc("Index Leaf", role="label")
        window = AttrAcc("Index Window", role="frame", children=[leaf])
        root = AttrAcc("", role="desktop", children=[window])
        fake = make_fake_pyatspi(root)
        with mock.patch.dict(sys.modules, {"pyatspi": fake}):
            result = desktop.find_elements("index leaf")
        self.assertEqual(result["source"], "pyatspi")
        self.assertEqual(result["elements"], [{
            "name": "Index Leaf", "role": "label", "window": "Index Window",
        }])

    def test_failing_subtrees_are_skipped_not_fatal(self):
        hidden_leaf = FakeAcc("Hidden Leaf", role="label")
        bad_name = BadAcc("Bad", children=[hidden_leaf])
        good_leaf = FakeAcc("Good Leaf", role="label")
        window = FakeAcc(
            "Mixed Window", role="frame",
            children=[bad_name, BadChildrenAcc(), good_leaf])
        root = FakeAcc("", role="desktop", children=[window])
        fake = make_fake_pyatspi(root)
        with mock.patch.dict(sys.modules, {"pyatspi": fake}):
            hidden = desktop.find_elements("hidden leaf")  # must not raise
            found = desktop.find_elements("leaf")
        self.assertEqual(hidden["elements"], [])  # bad subtree skipped
        self.assertEqual(
            [el["name"] for el in found["elements"]], ["Good Leaf"])
        self.assertEqual(found["elements"][0]["window"], "Mixed Window")

    def test_depth_cap(self):
        node = FakeAcc("Deep Leaf", role="label")
        for i in range(15):
            node = FakeAcc(f"Panel{i}", role="panel", children=[node])
        root = FakeAcc("", role="desktop", children=[node])
        fake = make_fake_pyatspi(root)
        with mock.patch.dict(sys.modules, {"pyatspi": fake}):
            result = desktop.find_elements("deep leaf")
        self.assertEqual(result["elements"], [])

    def test_absent_via_sys_modules(self):
        with mock.patch.dict(sys.modules, {"pyatspi": None}):
            result = desktop.find_elements("Save")
        self.assertEqual(result, {
            "elements": [],
            "source": "unavailable",
            "error": "pyatspi not available",
        })

    def test_absent_via_patched_pyatspi_helper(self):
        with mock.patch.object(desktop, "_pyatspi", return_value=None):
            result = desktop.find_elements("Save")
        self.assertEqual(result, {
            "elements": [],
            "source": "unavailable",
            "error": "pyatspi not available",
        })

    def test_present_via_patched_pyatspi_helper(self):
        with mock.patch.dict(sys.modules, {"pyatspi": None}), \
                mock.patch.object(
                    desktop, "_pyatspi", return_value=self.fake_pyatspi):
            result = desktop.find_elements("save")
        self.assertEqual(result["source"], "pyatspi")
        self.assertEqual(len(result["elements"]), 1)


class TestActElement(_AtspiTestCase):
    def test_focus_calls_grab_focus(self):
        result = desktop.act_element("focus", "Save Document")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["action"], "focus")
        self.assertIsNone(result["error"])
        self.assertEqual(result["element"], {
            "name": "Save Document",
            "role": "push button",
            "window": "Terminal - ~/project",
        })
        self.assertEqual(self.tree["save"].grab_focus_calls, 1)
        self.assertEqual(self.tree["save"].do_action_calls, [])

    def test_activate_calls_do_action_zero(self):
        result = desktop.act_element("activate", "Open Settings")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["element"]["window"], "Terminal - ~/project")
        self.assertEqual(self.tree["open_button"].do_action_calls, [0])
        self.assertEqual(self.tree["open_button"].grab_focus_calls, 0)

    def test_click_is_alias_for_activate(self):
        result = desktop.act_element("click", "Save Document")
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.tree["save"].do_action_calls, [0])
        self.assertEqual(self.tree["save"].grab_focus_calls, 0)

    def test_activate_without_actions_errors_and_does_not_call(self):
        result = desktop.act_element("activate", "Cancel")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "element has no actions")
        self.assertEqual(result["element"]["name"], "Cancel")
        self.assertEqual(self.tree["cancel"].do_action_calls, [])

    def test_geofence_deny_makes_no_actuation_call(self):
        for action in ("focus", "activate", "click"):
            result = desktop.act_element(
                action, "Save Document", geofence=["browser"])
            self.assertFalse(result["ok"], result)
            self.assertEqual(
                result["error"], "geofence deny: Terminal - ~/project")
            self.assertEqual(result["element"]["name"], "Save Document")
        self.assertEqual(self.tree["save"].grab_focus_calls, 0)
        self.assertEqual(self.tree["save"].do_action_calls, [])

    def test_geofence_allow_on_case_insensitive_window_match(self):
        result = desktop.act_element(
            "focus", "Save Document", geofence=["TERMINAL"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.tree["save"].grab_focus_calls, 1)

    def test_not_found(self):
        result = desktop.act_element("focus", "no such element xyz")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "element not found")
        self.assertIsNone(result["element"])
        self.assertEqual(self.tree["save"].grab_focus_calls, 0)

    def test_unknown_action(self):
        result = desktop.act_element("explode", "Save Document")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "unknown action")
        self.assertIsNone(result["element"])
        self.assertEqual(self.tree["save"].grab_focus_calls, 0)
        self.assertEqual(self.tree["save"].do_action_calls, [])

    def test_grab_focus_failure_reported_not_raised(self):
        rascal = RaisingGrabAcc(
            "Rascal Button", role="push button", action_count=1)
        window = FakeAcc(
            "Rascal Window", role="frame", children=[rascal])
        root = FakeAcc("", role="desktop", children=[window])
        fake = make_fake_pyatspi(root)
        with mock.patch.dict(sys.modules, {"pyatspi": fake}):
            result = desktop.act_element("focus", "Rascal Button")
        self.assertFalse(result["ok"])
        self.assertIn("grab boom", result["error"])
        self.assertEqual(result["element"]["name"], "Rascal Button")

    def test_absent_shapes(self):
        with mock.patch.dict(sys.modules, {"pyatspi": None}):
            result = desktop.act_element("focus", "Save")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "pyatspi not available")
        self.assertIsNone(result["element"])
        with mock.patch.object(desktop, "_pyatspi", return_value=None):
            result = desktop.act_element("activate", "Save")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "pyatspi not available")
        self.assertIsNone(result["element"])


# --------------------------------------------------------------------------
# phone
# --------------------------------------------------------------------------

def _adb_completed(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(
        ["adb"], returncode, stdout=stdout, stderr=stderr)


class TestPhone(unittest.TestCase):
    def test_adb_path(self):
        with mock.patch("harnessd.phone.shutil.which",
                        return_value="/usr/bin/adb"):
            self.assertEqual(phone.adb_path(), "/usr/bin/adb")
        with mock.patch("harnessd.phone.shutil.which", return_value=None):
            self.assertIsNone(phone.adb_path())

    def test_probe_no_adb(self):
        with mock.patch("harnessd.phone.shutil.which", return_value=None), \
                mock.patch("harnessd.phone.subprocess.run") as mock_run:
            result = phone.probe()
        self.assertEqual(
            result, {"adb": False, "devices": [], "error": "adb not found"})
        mock_run.assert_not_called()

    def test_probe_devices_parse_including_unauthorized(self):
        stdout = (
            "List of devices attached\n"
            "emulator-5554\tdevice\n"
            "0a1b2c3d\tunauthorized\n"
            "9x8y7z\toffline\n"
            "\n"
        )
        with mock.patch("harnessd.phone.shutil.which",
                        return_value="/usr/bin/adb"), \
                mock.patch("harnessd.phone.subprocess.run",
                           return_value=_adb_completed(stdout=stdout)) as run:
            result = phone.probe()
        self.assertEqual(result["adb"], True)
        self.assertIsNone(result["error"])
        self.assertEqual(result["devices"], [
            {"serial": "emulator-5554", "state": "device"},
            {"serial": "0a1b2c3d", "state": "unauthorized"},
            {"serial": "9x8y7z", "state": "offline"},
        ])
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["adb", "devices"])
        self.assertEqual(kwargs.get("timeout"), 5)

    def test_probe_adb_failure_reported_never_raises(self):
        with mock.patch("harnessd.phone.adb_path", return_value="adb"), \
                mock.patch("harnessd.phone.subprocess.run",
                           side_effect=subprocess.TimeoutExpired(
                               ["adb", "devices"], 5)):
            result = phone.probe()
        self.assertEqual(result["adb"], True)
        self.assertEqual(result["devices"], [])
        self.assertTrue(result["error"])

    def test_within_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            self.assertTrue(phone._within(root, root / "a.txt"))
            self.assertTrue(phone._within(root, root))
            self.assertFalse(phone._within(root, Path(tmp) / "outside.txt"))
            # prefix-sibling trap: /ws2 is not inside /ws
            sibling = Path(tmp) / "ws2"
            sibling.mkdir()
            self.assertFalse(phone._within(root, sibling / "a.txt"))
            #dotdot escape after resolution
            self.assertFalse(phone._within(root, root / ".." / "x.txt"))

    def test_push_within_root_calls_adb_push(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / "hello.txt"
            local.write_text("hi")
            with mock.patch("harnessd.phone.subprocess.run",
                            return_value=_adb_completed()) as run:
                result = phone.push(str(local), "/sdcard/hello.txt", str(root))
            self.assertEqual(result, {"ok": True, "error": None})
            args, kwargs = run.call_args
            self.assertEqual(
                args[0], ["adb", "push", str(local), "/sdcard/hello.txt"])
            self.assertEqual(kwargs.get("timeout"), 30)

    def test_push_outside_root_refused_without_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            outside = Path(tmp) / "outside.txt"
            outside.write_text("secret")
            with mock.patch("harnessd.phone.subprocess.run") as run:
                result = phone.push(
                    str(outside), "/sdcard/outside.txt", str(root))
            self.assertEqual(
                result, {"ok": False, "error": "outside workspace root"})
            run.assert_not_called()

    def test_push_remote_dotdot_refused_without_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "hello.txt"
            local.write_text("hi")
            with mock.patch("harnessd.phone.subprocess.run") as run:
                result = phone.push(
                    str(local), "/sdcard/../hello.txt", str(tmp))
            self.assertEqual(
                result, {"ok": False, "error": "outside workspace root"})
            run.assert_not_called()

    def test_pull_dotdot_refused_without_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out.txt"
            with mock.patch("harnessd.phone.subprocess.run") as run:
                result = phone.pull("/sdcard/../secret", str(dest), str(tmp))
            self.assertEqual(
                result, {"ok": False, "error": "outside workspace root"})
            run.assert_not_called()

    def test_pull_within_root_calls_adb_pull(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out.txt"
            with mock.patch("harnessd.phone.subprocess.run",
                            return_value=_adb_completed()) as run:
                result = phone.pull("/sdcard/out.txt", str(dest), str(tmp))
            self.assertEqual(result, {"ok": True, "error": None})
            args, kwargs = run.call_args
            self.assertEqual(
                args[0], ["adb", "pull", "/sdcard/out.txt", str(dest)])
            self.assertEqual(kwargs.get("timeout"), 30)

    def test_pull_outside_root_refused_without_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            dest = Path(tmp) / "outside.txt"
            with mock.patch("harnessd.phone.subprocess.run") as run:
                result = phone.pull("/sdcard/x", str(dest), str(root))
            self.assertEqual(result["ok"], False)
            self.assertEqual(result["error"], "outside workspace root")
            run.assert_not_called()

    def test_push_failure_reports_error_never_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "hello.txt"
            local.write_text("hi")
            with mock.patch(
                    "harnessd.phone.subprocess.run",
                    return_value=_adb_completed(
                        stderr="device offline", returncode=1)):
                result = phone.push(str(local), "/sdcard/hello.txt", str(tmp))
            self.assertEqual(result["ok"], False)
            self.assertIn("device offline", result["error"])


# --------------------------------------------------------------------------
# providers
# --------------------------------------------------------------------------

class FakeHTTPResponse:
    """Context-manager urlopen double."""

    def __init__(self, payload, status=200):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        self._payload = payload
        self.status = status

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestProviders(unittest.TestCase):
    def test_default_offline_providers(self):
        self.assertEqual(providers.default_offline_providers(), [{
            "name": "ollama",
            "base_url": "http://127.0.0.1:11434",
            "kind": "ollama",
        }])

    def test_ollama_parse(self):
        payload = {"models": [{"name": "llama3"}, {"name": "qwen2"}]}
        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                return_value=FakeHTTPResponse(payload)) as mock_open:
            results = providers.probe_offline([{
                "name": "ollama",
                "base_url": "http://127.0.0.1:11434",
                "kind": "ollama",
            }])
        self.assertEqual(results, [{
            "name": "ollama",
            "base_url": "http://127.0.0.1:11434",
            "reachable": True,
            "models": ["llama3", "qwen2"],
            "error": None,
        }])
        args, kwargs = mock_open.call_args
        self.assertEqual(args[0], "http://127.0.0.1:11434/api/tags")
        self.assertEqual(kwargs.get("timeout"), 2)

    def test_openai_compatible_parse_default_models_path(self):
        payload = {"data": [{"id": "gpt-4o"}, {"id": "gpt-4o-mini"}]}
        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                return_value=FakeHTTPResponse(payload)) as mock_open:
            results = providers.probe_offline([{
                "name": "local-openai",
                "base_url": "http://127.0.0.1:1234",
                "kind": "openai-compatible",
            }])
        self.assertEqual(results[0]["reachable"], True)
        self.assertEqual(results[0]["models"], ["gpt-4o", "gpt-4o-mini"])
        self.assertIsNone(results[0]["error"])
        args, _kwargs = mock_open.call_args
        self.assertEqual(args[0], "http://127.0.0.1:1234/v1/models")

    def test_custom_models_path(self):
        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                return_value=FakeHTTPResponse(
                    {"data": [{"id": "m9"}]})) as mock_open:
            results = providers.probe_offline([{
                "name": "custom",
                "base_url": "http://127.0.0.1:9999/",
                "kind": "openai-compatible",
                "models_path": "/custom/models",
            }])
        args, _kwargs = mock_open.call_args
        self.assertEqual(args[0], "http://127.0.0.1:9999/custom/models")
        self.assertEqual(results[0]["models"], ["m9"])

    def test_connection_error_reachable_false_with_error(self):
        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                side_effect=urllib.error.URLError("Connection refused")):
            results = providers.probe_offline(
                providers.default_offline_providers())
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["reachable"], False)
        self.assertEqual(results[0]["models"], [])
        self.assertTrue(results[0]["error"])
        self.assertIn("Connection refused", results[0]["error"])

    def test_malformed_json_reachable_false(self):
        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                return_value=FakeHTTPResponse(b"not json{")):
            results = providers.probe_offline([{
                "name": "ollama",
                "base_url": "http://127.0.0.1:11434",
                "kind": "ollama",
            }])
        self.assertEqual(results[0]["reachable"], False)
        self.assertEqual(results[0]["models"], [])
        self.assertTrue(results[0]["error"])

    def test_http_error_status_reachable_false(self):
        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                return_value=FakeHTTPResponse({"oops": True}, status=500)):
            results = providers.probe_offline([{
                "name": "ollama",
                "base_url": "http://127.0.0.1:11434",
                "kind": "ollama",
            }])
        self.assertEqual(results[0]["reachable"], False)
        self.assertIn("500", results[0]["error"])

    def test_one_bad_provider_does_not_block_others(self):
        def fake_open(url, timeout=2):
            if "11434" in url:
                raise urllib.error.URLError("Connection refused")
            return FakeHTTPResponse({"data": [{"id": "m1"}]})

        with mock.patch(
                "harnessd.providers.urllib.request.urlopen",
                side_effect=fake_open):
            results = providers.probe_offline([
                {"name": "ollama",
                 "base_url": "http://127.0.0.1:11434", "kind": "ollama"},
                {"name": "local-openai",
                 "base_url": "http://127.0.0.1:1234",
                 "kind": "openai-compatible"},
            ])
        self.assertEqual(results[0]["reachable"], False)
        self.assertTrue(results[0]["error"])
        self.assertEqual(results[1]["reachable"], True)
        self.assertEqual(results[1]["models"], ["m1"])

    def test_empty_roster(self):
        self.assertEqual(providers.probe_offline([]), [])
        self.assertEqual(providers.probe_offline(None), [])


# --------------------------------------------------------------------------
# voice
# --------------------------------------------------------------------------

_NO_BACKEND_ERROR = "no STT backend found (trial-gated per plan)"


def _which_side_effect(cli=None, cpp=None, debugpy=None):
    table = {"whisper": cli, "whisper-cli": cpp, "debugpy": debugpy}

    def fake_which(name, *args, **kwargs):
        return table.get(name)

    return fake_which


class TestVoiceProbe(unittest.TestCase):
    def test_probe_cli_only(self):
        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cli="/usr/bin/whisper")):
            out = voice.probe()
        self.assertEqual(out, {
            "whisper_cli": True, "whisper_cpp": False,
            "supported": True, "backend": "whisper", "error": None})

    def test_probe_cpp_only(self):
        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cpp="/usr/bin/whisper-cli")):
            out = voice.probe()
        self.assertEqual(out, {
            "whisper_cli": False, "whisper_cpp": True,
            "supported": True, "backend": "whisper-cpp", "error": None})

    def test_probe_both_prefers_whisper_cli(self):
        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(
                    cli="/usr/bin/whisper", cpp="/usr/bin/whisper-cli")):
            out = voice.probe()
        self.assertTrue(out["whisper_cli"])
        self.assertTrue(out["whisper_cpp"])
        self.assertTrue(out["supported"])
        self.assertEqual(out["backend"], "whisper")
        self.assertIsNone(out["error"])

    def test_probe_none(self):
        with mock.patch.object(
                voice.shutil, "which", side_effect=_which_side_effect()):
            out = voice.probe()
        self.assertEqual(out, {
            "whisper_cli": False, "whisper_cpp": False,
            "supported": False, "backend": None,
            "error": _NO_BACKEND_ERROR})


class TestVoiceTranscribe(unittest.TestCase):
    def test_unsupported_short_circuits_no_subprocess(self):
        with mock.patch.object(
                voice.shutil, "which", side_effect=_which_side_effect()), \
                mock.patch.object(voice.subprocess, "run") as run:
            out = voice.transcribe("clip.wav")
        self.assertEqual(
            out, {"ok": False, "text": None, "error": _NO_BACKEND_ERROR})
        run.assert_not_called()

    def test_outside_root_refused_no_subprocess(self):
        with tempfile.TemporaryDirectory() as root, \
                tempfile.TemporaryDirectory() as elsewhere:
            audio = str(Path(elsewhere) / "clip.wav")
            with mock.patch.object(
                    voice.shutil, "which",
                    side_effect=_which_side_effect(cli="/usr/bin/whisper")), \
                    mock.patch.object(voice.subprocess, "run") as run:
                out = voice.transcribe(audio, root=root)
            self.assertEqual(out, {
                "ok": False, "text": None, "error": "outside workspace root"})
            run.assert_not_called()

    def test_whisper_success_reads_txt_output(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), dict(kwargs)))
            outdir = Path(cmd[cmd.index("--output_dir") + 1])
            stem = Path(cmd[1]).stem
            (outdir / f"{stem}.txt").write_text(
                "hello voice\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as root:
            audio = Path(root) / "clip.wav"
            with mock.patch.object(
                    voice.shutil, "which",
                    side_effect=_which_side_effect(cli="/usr/bin/whisper")), \
                    mock.patch.object(
                        voice.subprocess, "run", side_effect=fake_run):
                out = voice.transcribe(str(audio), root=root)

        self.assertEqual(
            out, {"ok": True, "text": "hello voice", "error": None})
        self.assertEqual(len(calls), 1)
        cmd, kwargs = calls[0]
        self.assertEqual(cmd[0], "whisper")
        self.assertEqual(cmd[1], str(audio))
        self.assertEqual(cmd[cmd.index("--output_format") + 1], "txt")
        self.assertIn("--output_dir", cmd)
        self.assertEqual(kwargs.get("timeout"), 120)

    def test_whisper_glob_fallback(self):
        def fake_run(cmd, **kwargs):
            outdir = Path(cmd[cmd.index("--output_dir") + 1])
            (outdir / "some-other-name.txt").write_text(
                "globbed transcript\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cli="/usr/bin/whisper")), \
                mock.patch.object(
                    voice.subprocess, "run", side_effect=fake_run):
            out = voice.transcribe("clip.wav")
        self.assertEqual(
            out, {"ok": True, "text": "globbed transcript", "error": None})

    def test_whisper_cpp_stdout_path(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), dict(kwargs)))
            return subprocess.CompletedProcess(
                cmd, 0, stdout="cpp transcript\n", stderr="")

        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cpp="/usr/bin/whisper-cli")), \
                mock.patch.object(
                    voice.subprocess, "run", side_effect=fake_run):
            out = voice.transcribe("clip.wav")
        self.assertEqual(
            out, {"ok": True, "text": "cpp transcript", "error": None})
        self.assertEqual(len(calls), 1)
        cmd, kwargs = calls[0]
        self.assertEqual(cmd, ["whisper-cli", "-f", "clip.wav"])
        self.assertEqual(kwargs.get("timeout"), 120)

    def test_nonzero_exit_reports_stderr_tail(self):
        stderr = ("x" * 1000) + "\nTAILMARKER boom failure"

        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 2, stdout="", stderr=stderr)

        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cli="/usr/bin/whisper")), \
                mock.patch.object(
                    voice.subprocess, "run", side_effect=fake_run):
            out = voice.transcribe("clip.wav")
        self.assertFalse(out["ok"])
        self.assertIsNone(out["text"])
        self.assertIn("TAILMARKER boom failure", out["error"])
        self.assertIn("exit 2", out["error"])

    def test_nonzero_exit_cpp_reports_stderr(self):
        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="cpp boom")

        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cpp="/usr/bin/whisper-cli")), \
                mock.patch.object(
                    voice.subprocess, "run", side_effect=fake_run):
            out = voice.transcribe("clip.wav")
        self.assertFalse(out["ok"])
        self.assertIn("cpp boom", out["error"])

    def test_timeout_is_reported_not_raised(self):
        def fake_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 120))

        with mock.patch.object(
                voice.shutil, "which",
                side_effect=_which_side_effect(cli="/usr/bin/whisper")), \
                mock.patch.object(
                    voice.subprocess, "run", side_effect=fake_run):
            out = voice.transcribe("clip.wav")
        self.assertFalse(out["ok"])
        self.assertIn("timed out", out["error"])


# --------------------------------------------------------------------------
# dap
# --------------------------------------------------------------------------

class TestDapProbe(unittest.TestCase):
    def test_probe_present_via_find_debugpy(self):
        with mock.patch.object(
                dap, "_find_debugpy", return_value=object()), \
                mock.patch.object(
                    dap.shutil, "which", side_effect=_which_side_effect()):
            out = dap.probe()
        self.assertEqual(
            out, {"debugpy": True, "supported": True, "error": None})

    def test_probe_present_via_which_fallback(self):
        with mock.patch.object(dap, "_find_debugpy", return_value=None), \
                mock.patch.object(
                    dap.shutil, "which",
                    side_effect=_which_side_effect(debugpy="/usr/bin/debugpy")):
            out = dap.probe()
        self.assertEqual(
            out, {"debugpy": True, "supported": True, "error": None})

    def test_probe_absent(self):
        with mock.patch.object(dap, "_find_debugpy", return_value=None), \
                mock.patch.object(
                    dap.shutil, "which", side_effect=_which_side_effect()):
            out = dap.probe()
        self.assertEqual(out, {
            "debugpy": False, "supported": False,
            "error": "debugpy not installed"})

    def test_probe_absent_when_find_debugpy_raises(self):
        with mock.patch.object(
                dap, "_find_debugpy", side_effect=RuntimeError("boom")), \
                mock.patch.object(
                    dap.shutil, "which", side_effect=_which_side_effect()):
            out = dap.probe()
        self.assertFalse(out["supported"])
        self.assertEqual(out["error"], "debugpy not installed")


class TestDapLaunchConfig(unittest.TestCase):
    def test_shape_default_cwd(self):
        out = dap.launch_config("/tmp/app/main.py")
        self.assertEqual(out, {
            "version": "0.2.0",
            "configurations": [{
                "name": "Kyoudai attach",
                "type": "python",
                "request": "launch",
                "program": "/tmp/app/main.py",
                "cwd": None,
                "justMyCode": False,
                "console": "independent",
            }],
        })

    def test_shape_with_cwd(self):
        out = dap.launch_config("main.py", cwd="/tmp/app")
        self.assertEqual(out["configurations"][0]["program"], "main.py")
        self.assertEqual(out["configurations"][0]["cwd"], "/tmp/app")

    def test_empty_program_raises(self):
        for bad in ("", "   ", None, 42):
            with self.subTest(program=bad):
                with self.assertRaises(ValueError):
                    dap.launch_config(bad)


class TestDapSessionStatus(unittest.TestCase):
    def test_shape_supported(self):
        with mock.patch.object(
                dap, "_find_debugpy", return_value=object()), \
                mock.patch.object(
                    dap.shutil, "which", side_effect=_which_side_effect()):
            out = dap.session_status()
        self.assertEqual(out, {"active": False, "supported": True})

    def test_shape_unsupported(self):
        with mock.patch.object(dap, "_find_debugpy", return_value=None), \
                mock.patch.object(
                    dap.shutil, "which", side_effect=_which_side_effect()):
            out = dap.session_status()
        self.assertEqual(out, {"active": False, "supported": False})


if __name__ == "__main__":
    unittest.main()
