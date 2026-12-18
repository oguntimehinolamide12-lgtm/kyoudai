"""Markdown-first protocol: actions, judge verdicts, meeting lists/winner."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.prompt import (ProtocolError, extract_action, parse_md_action,
                             parse_md_list, parse_md_verdict, parse_md_winner,
                             render_md_action, render_md_result,
                             render_system_prompt)  # noqa: E402


class TestMdAction(unittest.TestCase):
    def test_fenced_write_body_preserved(self):
        text = ("```action\ntool: write\npath: src/a.py\n---\n"
                "x = {\"a\": 1}\n# braces and \"quotes\" survive\n```")
        a = extract_action(text)
        self.assertEqual(a["tool"], "write")
        self.assertEqual(a["args"]["path"], "src/a.py")
        self.assertEqual(a["args"]["content"], 'x = {"a": 1}\n# braces and "quotes" survive')

    def test_final_body(self):
        a = extract_action("```action\ntool: final\n---\nChanged src/a.py.\n```")
        self.assertEqual(a, {"tool": "final", "args": {"text": "Changed src/a.py."}})

    def test_bash_body_and_header_timeout_coerced(self):
        a = extract_action("```action\ntool: bash\ntimeout_s: 30\n---\npython3 -m unittest\n```")
        self.assertEqual(a["args"]["command"], "python3 -m unittest")
        self.assertEqual(a["args"]["timeout_s"], 30)

    def test_edit_multiline_continuation(self):
        text = ("```action\ntool: edit\npath: src/a.py\n"
                "old:\n  x = 1\n  y = 2\nnew:\n  x = 10\n  y = 20\n```")
        a = extract_action(text)
        self.assertEqual(a["args"]["old"], "x = 1\ny = 2")
        self.assertEqual(a["args"]["new"], "x = 10\ny = 20")

    def test_unfenced_tool_form(self):
        a = extract_action("tool: read\npath: README.md")
        self.assertEqual(a["args"], {"path": "README.md"})

    def test_json_fallback_still_works(self):
        a = extract_action('{"tool": "final", "args": {"text": "x"}}')
        self.assertEqual(a["args"]["text"], "x")

    def test_unknown_tool_rejected(self):
        with self.assertRaises(ProtocolError):
            parse_md_action("```action\ntool: bogus_open\n---\nx\n```")

    def test_missing_required_arg_rejected(self):
        with self.assertRaises(ProtocolError):
            parse_md_action("```action\ntool: write\n---\ncontent without path\n```")

    def test_render_roundtrip(self):
        orig = {"tool": "write", "args": {"path": "a/b.txt", "content": "line1\nline2"}}
        a = extract_action(render_md_action(orig))
        self.assertEqual(a["args"], orig["args"])

    def test_system_prompt_teaches_markdown_not_json(self):
        p = render_system_prompt("do a thing")
        self.assertIn("```md", p)
        self.assertIn("tool: write", p)
        self.assertNotIn('{"tool"', p)
        # Measured upstream trigger: this phrase makes DeepAI lanes return empty.
        self.assertNotIn("No prose outside the block", p)

    def test_bold_and_code_wrapped_headers_unwrapped(self):
        a = extract_action("```action\ntool: **read**\npath: `README.md`\n```")
        self.assertEqual(a["tool"], "read")
        self.assertEqual(a["args"]["path"], "README.md")

    def test_bare_bash_fence_is_bash_action(self):
        a = extract_action("```bash\npython3 -m unittest discover -s tests\n```")
        self.assertEqual(a["tool"], "bash")
        self.assertEqual(a["args"]["command"], "python3 -m unittest discover -s tests")

    def test_clean_final_text_strips_tables_and_fences(self):
        from harnessd.prompt import clean_final_text
        raw = "# Done\n| a | b |\n```code\n**bold** result in `ticks`\n"
        out = clean_final_text(raw)
        self.assertNotIn("|", out)
        self.assertNotIn("```", out)
        self.assertNotIn("**", out)
        self.assertIn("bold result in ticks", out)

    def test_render_md_result_shape(self):
        rendered = render_md_result({"status": "ok", "summary": "done", "next_actions": ["review"]})
        self.assertTrue(rendered.startswith("## Tool result"))
        self.assertIn("status: ok", rendered)
        self.assertIn("- review", rendered)


class TestMdJudgeMeeting(unittest.TestCase):
    def test_verdict_markdown(self):
        v, r = parse_md_verdict("verdict: accept\nreason: evidence backs the claim")
        self.assertEqual((v, r), ("accept", "evidence backs the claim"))

    def test_verdict_reject_with_heading(self):
        v, _r = parse_md_verdict("## Verdict\nverdict: reject\nreason: no tests ran")
        self.assertEqual(v, "reject")

    def test_verdict_json_fallback(self):
        v, r = parse_md_verdict('{"verdict": "reject", "reason": "missing"}')
        self.assertEqual((v, r), ("reject", "missing"))

    def test_verdict_garbage_raises(self):
        with self.assertRaises(ValueError):
            parse_md_verdict("looks fine to me, probably")

    def test_list_numbered_and_dash(self):
        self.assertEqual(parse_md_list("1. first\n2. second"), ["first", "second"])
        self.assertEqual(parse_md_list("- alpha\n- beta"), ["alpha", "beta"])

    def test_list_table_rows_and_emphasis(self):
        text = ("| # | critique |\n|---|---|\n"
                "| 1 | **scope** too broad |\n| 2 | misses `tests` |")
        self.assertEqual(parse_md_list(text), ["scope too broad", "misses tests"])

    def test_list_bold_items_unwrapped(self):
        self.assertEqual(parse_md_list("1. **first** point\n2. *second* point"),
                         ["first point", "second point"])

    def test_verdict_reason_emphasis_stripped(self):
        _v, r = parse_md_verdict("verdict: accept\nreason: **tests** passed via `pytest`")
        self.assertEqual(r, "tests passed via pytest")

    def test_list_json_fallback(self):
        self.assertEqual(parse_md_list('{"critiques": ["a", "b"]}'), ["a", "b"])

    def test_winner_markdown_and_json(self):
        w, r = parse_md_winner("winner: 2\nreason: safest")
        self.assertEqual((w, r), (2, "safest"))
        w2, _ = parse_md_winner('{"winner": 1, "reason": "x"}')
        self.assertEqual(w2, 1)
        with self.assertRaises(ValueError):
            parse_md_winner("the second one, obviously")


class TestPilotChain(unittest.TestCase):
    def test_empty_primary_falls_through_chain(self):
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages):
                if model == "bad-1":
                    raise GatewayError("BAD_RESPONSE", "empty content from bad-1")
                return ("```md\ntool: final\n---\nchain worked\n```", {"total_tokens": 7})

        pilot = TagflowPilot(Gw(), model="bad-1", fallbacks=["bad-1", "good-2"])
        action = pilot.turn(PilotContext("goal", [], {}))
        self.assertEqual(action["tool"], "final")
        self.assertEqual(action["_model"], "good-2")

    def test_breaker_open_lanes_skipped_without_counting(self):
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        calls = []

        class Gw:
            def chat(self, model, messages):
                calls.append(model)
                if model.startswith("open"):
                    raise GatewayError("BREAKER_OPEN", f"breaker open for {model}")
                if model == "dead":
                    raise GatewayError("PROVIDER_ERROR", "502")
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 1})

        pilot = TagflowPilot(Gw(), model="open-1",
                             fallbacks=["open-1", "open-2", "open-3", "open-4",
                                        "open-5", "dead", "good-9"],
                             )
        pilot.MAX_CHAIN = 2  # old behavior would stop after 2; breaker-open must not count
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_model"], "good-9")
        self.assertEqual(calls, ["open-1", "open-2", "open-3", "open-4",
                                 "open-5", "dead", "good-9"])

    def test_malformed_lane_does_not_kill_turn(self):
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages, timeout=None):
                if model == "bad":
                    raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 3})

        pilot = TagflowPilot(Gw(), model="bad", fallbacks=["bad", "good"])
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_model"], "good")

    def test_cross_lane_usage_accumulates(self):
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages, timeout=None):
                if model == "bad":
                    e = GatewayError("PROVIDER_ERROR", "502")
                    e.usage = {"total_tokens": 700, "prompt_tokens": 500,
                               "completion_tokens": 200}
                    raise e
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 10})

        pilot = TagflowPilot(Gw(), model="bad", fallbacks=["bad", "good"])
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_usage"]["total_tokens"], 710)

    def test_attempts_recorded_per_lane(self):
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages, timeout=None):
                if model == "bad":
                    e = GatewayError("PROVIDER_ERROR", "502")
                    e.usage = {"total_tokens": 50}
                    raise e
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 10})

        pilot = TagflowPilot(Gw(), model="bad", fallbacks=["bad", "good"])
        action = pilot.turn(PilotContext("g", [], {}))
        attempts = action["_attempts"]
        self.assertEqual([a["model"] for a in attempts], ["bad", "good"])
        self.assertEqual(attempts[0]["outcome"], "PROVIDER_ERROR")
        self.assertEqual(attempts[0]["tokens"], 50)
        self.assertEqual(attempts[1]["outcome"], "parse_ok")

    def test_parse_failure_falls_through_to_next_lane(self):
        # Bench TSK-1074: auto lane wrote the file, then returned
        # unparseable finals 3x and the task failed despite correct work.
        # Parse failure must fall through within the same turn.
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages, timeout=None):
                if model == "sloppy":
                    return ("I'll just do that now, no block here.", {"total_tokens": 40})
                return ("```md\ntool: final\n---\ndone properly\n```", {"total_tokens": 9})

        pilot = TagflowPilot(Gw(), model="sloppy", fallbacks=["sloppy", "tidy"])
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_model"], "tidy")
        self.assertEqual([a["outcome"] for a in action["_attempts"]],
                         ["parse_fail", "parse_ok"])
        self.assertEqual(action["_usage"]["total_tokens"], 49)  # both lanes billed

    def test_native_lane_returns_validated_action(self):
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            _native_cache = {}

            def native_tools_probe(self, model):
                return {"supported": model == "native-1"}

            def chat_native(self, model, messages, tools, timeout=None):
                names = [t["function"]["name"] for t in tools]
                assert "write" in names and "final" in names, names
                return ({"tool_calls": [{"function": {
                    "name": "write",
                    "arguments": '{"path": "a.py", "content": "x = 1\\n"}'}}]},
                    {"total_tokens": 12})

            def chat(self, model, messages, timeout=None):  # pragma: no cover
                raise AssertionError("prompt lane must not be used")

        pilot = TagflowPilot(Gw(), model="native-1", fallbacks=["native-1"],
                             native_enabled=True)
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["tool"], "write")
        self.assertEqual(action["args"]["path"], "a.py")
        self.assertTrue(action["_native"])
        self.assertEqual(action["_usage"]["total_tokens"], 12)

    def test_raced_lanes_first_success_wins(self):
        import threading as _th
        import time as _tm
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages, timeout=None):
                if model == "slow-1":
                    _tm.sleep(1.2)
                    return ("```md\ntool: final\n---\nslow\n```", {"total_tokens": 1})
                return ("```md\ntool: final\n---\nfast\n```", {"total_tokens": 1})

        pilot = TagflowPilot(Gw(), model="slow-1", fallbacks=["slow-1", "fast-2"],
                             race_lanes=2)
        t0 = _tm.time()
        action = pilot.turn(PilotContext("g", [], {}))
        elapsed = _tm.time() - t0
        self.assertEqual(action["_model"], "fast-2")
        self.assertTrue(action.get("_raced"))
        self.assertLess(elapsed, 1.0)  # did not wait for the slow lane
        # Control: without racing the slow primary wins the turn.
        pilot2 = TagflowPilot(Gw(), model="slow-1", fallbacks=["slow-1", "fast-2"])
        action2 = pilot2.turn(PilotContext("g", [], {}))
        self.assertEqual(action2["_model"], "slow-1")

    def test_effort_maps_to_max_tokens(self):
        from harnessd.pilots import PilotContext, TagflowPilot

        seen = []

        class Gw:
            def chat(self, model, messages, timeout=None, max_tokens=None):
                seen.append(max_tokens)
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 1})

        pilot = TagflowPilot(Gw(), model="m1", fallbacks=["m1"])
        pilot.turn(PilotContext("g", [], {"_effort": "low"}))
        pilot.turn(PilotContext("g", [], {"_effort": "max"}))
        pilot.turn(PilotContext("g", [], {}))  # default high
        self.assertEqual(seen, [1024, 8192, 4096])

    def test_rate_limited_lanes_do_not_exhaust_chain_walk(self):
        # Bench TSK-1130: Groq/Mistral/DeepAI all 429'd and the walk
        # stopped at MAX_CHAIN before reaching healthy later lanes.
        # RATE_LIMITED (like BREAKER_OPEN) must not count as an attempt.
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        calls = []

        class Gw:
            def chat(self, model, messages, timeout=None):
                calls.append(model)
                if model.startswith("quota"):
                    raise GatewayError("RATE_LIMITED", "429")
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 1})

        fallbacks = [f"quota-{i}" for i in range(7)] + ["good-9"]
        pilot = TagflowPilot(Gw(), model="quota-0", fallbacks=fallbacks)
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_model"], "good-9")
        self.assertEqual(calls[-1], "good-9")

    def test_raced_all_fail_falls_through_to_rest_of_chain(self):
        # If both raced lanes fail, the sequential walk must continue
        # with the remaining chain instead of failing the turn.
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def chat(self, model, messages, timeout=None):
                if model in ("dead-1", "dead-2"):
                    raise GatewayError("PROVIDER_ERROR", "502")
                return ("```md\ntool: final\n---\nthird lane\n```", {"total_tokens": 3})

        pilot = TagflowPilot(Gw(), model="dead-1",
                             fallbacks=["dead-1", "dead-2", "good-3"], race_lanes=2)
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_model"], "good-3")
        self.assertEqual(action["tool"], "final")

    def test_native_failure_falls_through_to_prompt_same_lane(self):
        # HIGH (ECC review): probe says native-capable but the real
        # native call fails; the prompt lane for the SAME model must
        # be tried in the same turn, not skipped to the next model.
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            _native_cache = {}

            def native_tools_probe(self, model, timeout=15):
                return {"supported": True}

            def chat_native(self, model, messages, tools, timeout=None):
                raise GatewayError("PROVIDER_ERROR", "HTTP 400 from m1")

            def chat(self, model, messages, timeout=None):
                return ("```md\ntool: final\n---\nprompt lane worked\n```",
                        {"total_tokens": 5})

        gw = Gw()
        pilot = TagflowPilot(gw, model="m1", fallbacks=["m1", "m2"],
                             native_enabled=True)
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["tool"], "final")
        self.assertEqual(action["_model"], "m1")  # same lane, prompt transport
        self.assertFalse(action.get("_native"))
        outcomes = [a["outcome"] for a in action["_attempts"]]
        self.assertIn("PROVIDER_ERROR", outcomes)
        self.assertIn("parse_ok", outcomes)
        # Verdict evicted: next turn must not retry native on this lane.
        cached = gw._native_cache.get("m1")
        self.assertIsNotNone(cached)
        supported = cached[0] if isinstance(cached, tuple) else cached
        self.assertFalse(supported)

    def test_native_disabled_uses_prompt_lane(self):
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            def native_tools_probe(self, model):
                raise AssertionError("probe must not run when disabled")

            def chat(self, model, messages, timeout=None):
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 2})

        pilot = TagflowPilot(Gw(), model="m1", fallbacks=["m1"])
        action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["tool"], "final")
        self.assertFalse(action.get("_native"))

    def test_sticky_lane_goes_first_on_next_turn(self):
        from harnessd.gateway import GatewayError
        from harnessd.pilots import PilotContext, TagflowPilot

        calls = []

        class Gw:
            def chat(self, model, messages):
                calls.append(model)
                if model == "bad-1":
                    raise GatewayError("BAD_RESPONSE", "empty")
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 1})

        pilot = TagflowPilot(Gw(), model="bad-1", fallbacks=["bad-1", "good-2"])
        pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(calls, ["bad-1", "good-2"])
        calls.clear()
        pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(calls, ["good-2"])  # sticky: no dead-lane tax


class _FakeResp:
    def __init__(self, body_bytes):
        self._body = body_bytes

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._body


class TestGatewayStreaming(unittest.TestCase):
    def test_sse_assembly(self):
        from harnessd.gateway import TagflowGateway
        raw = ('data: {"choices":[{"delta":{"content":"```md\\ntool: final\\n"}}]}\n\n'
               'data: {"choices":[{"delta":{"content":"---\\nhi\\n```"}}],'
               '"usage":{"total_tokens":42}}\n\n'
               'data: [DONE]\n')
        text, usage = TagflowGateway._parse_sse(raw)
        self.assertTrue(text.startswith("```md\ntool: final"))
        self.assertEqual(usage.get("total_tokens"), 42)

    def test_chat_streams_first_and_falls_back_when_empty(self):
        import json as _json
        import urllib.request as _urlreq
        from harnessd.gateway import TagflowGateway
        from unittest import mock

        calls = []

        def fake_urlopen(req, timeout=None):
            payload = _json.loads(req.data.decode())
            calls.append(bool(payload.get("stream")))
            if payload.get("stream"):
                return _FakeResp(b"data: [DONE]\n")
            return _FakeResp(_json.dumps(
                {"choices": [{"message": {"content": "fallback-ok"}}],
                 "usage": {"total_tokens": 3}}).encode())

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        with mock.patch.object(_urlreq, "urlopen", fake_urlopen):
            text, usage = gw.chat("m1", [{"role": "user", "content": "hi"}])
        self.assertEqual(text, "fallback-ok")
        self.assertEqual(calls, [True, False])
        self.assertFalse(usage["streamed"])

    def test_route_for_uses_provider_base_and_key(self):
        from harnessd.gateway import TagflowGateway
        gw = TagflowGateway("http://127.0.0.1:10087/v1", api_key="deepai-key",
                            routes={"auto": ("http://127.0.0.1:3001/v1", "free-key")})
        self.assertEqual(gw._route_for("glm-5.3-flash"),
                         ("http://127.0.0.1:10087/v1", "deepai-key"))
        self.assertEqual(gw._route_for("auto"),
                         ("http://127.0.0.1:3001/v1", "free-key"))

    def test_sse_list_content_coerced(self):
        from harnessd.gateway import TagflowGateway
        raw = ('data: {"choices":[{"delta":{"content":[{"type":"text","text":"hel"},'
               '{"type":"text","text":"lo"}]}}]}\n\ndata: [DONE]\n')
        text, _u = TagflowGateway._parse_sse(raw)
        self.assertEqual(text, "hello")

    def test_gateway_invalid_utf8_stream_falls_back(self):
        import json as _json
        import urllib.request as _urlreq
        from harnessd.gateway import TagflowGateway
        from unittest import mock

        def fake_urlopen(req, timeout=None):
            payload = _json.loads(req.data.decode())
            if payload.get("stream"):
                return _FakeResp(b"\xff\xfe\xfd garbage")
            return _FakeResp(_json.dumps(
                {"choices": [{"message": {"content": "recovered"}}],
                 "usage": {"total_tokens": 4}}).encode())

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        with mock.patch.object(_urlreq, "urlopen", fake_urlopen):
            text, _u = gw.chat("m1", [{"role": "user", "content": "hi"}])
        self.assertEqual(text, "recovered")

    def test_chat_max_tokens_cap_passed_to_payload(self):
        import json as _json
        import urllib.request as _urlreq
        from harnessd.gateway import TagflowGateway
        from unittest import mock

        seen = {}

        def fake_urlopen(req, timeout=None):
            seen.update(_json.loads(req.data.decode()))
            return _FakeResp(b"data: [DONE]\n")

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        with mock.patch.object(_urlreq, "urlopen", fake_urlopen):
            try:
                gw.chat("m1", [{"role": "user", "content": "hi"}], max_tokens=1024)
            except Exception:  # noqa: BLE001 - empty stream fallback also calls; last payload wins check below
                pass
        self.assertEqual(seen.get("max_tokens"), 1024)

    def test_native_tools_probe_detects_tool_calls(self):
        import json as _json
        import urllib.request as _urlreq
        from harnessd.gateway import TagflowGateway
        from unittest import mock

        def fake_urlopen(req, timeout=None):
            payload = _json.loads(req.data.decode())
            assert payload.get("tools"), payload
            assert payload["tools"][0]["function"]["name"] == "ping"
            return _FakeResp(_json.dumps({
                "choices": [{"message": {"tool_calls": [{"id": "c1"}]},
                             "finish_reason": "tool_calls"}]}).encode())

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        with mock.patch.object(_urlreq, "urlopen", fake_urlopen):
            res = gw.native_tools_probe("m1")
        self.assertTrue(res["supported"], res)
        self.assertIsNone(res["error"])

    def test_native_probe_respects_open_breaker(self):
        import urllib.request as _urlreq
        from harnessd.gateway import GatewayError, TagflowGateway
        from unittest import mock

        def boom(req, timeout=None):
            raise AssertionError("breaker-open lane must not be called")

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        for _ in range(3):
            gw._fail("m1")
        self.assertEqual(gw.breaker_state("m1")["state"], "open")
        with mock.patch.object(_urlreq, "urlopen", boom):
            res = gw.native_tools_probe("m1")
        self.assertFalse(res["supported"])
        self.assertEqual(res["error"], "BREAKER_OPEN")
        # chat_native also gates on the breaker.
        with mock.patch.object(_urlreq, "urlopen", boom):
            with self.assertRaises(GatewayError) as cm:
                gw.chat_native("m1", [], [])
        self.assertEqual(cm.exception.code, "BREAKER_OPEN")

    def test_chat_native_failure_trips_breaker(self):
        import urllib.error as _urlerr
        import urllib.request as _urlreq
        from harnessd.gateway import GatewayError, TagflowGateway
        from unittest import mock

        def down(req, timeout=None):
            raise _urlerr.URLError("connection refused")

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        with mock.patch.object(_urlreq, "urlopen", down):
            for _ in range(3):
                with self.assertRaises(GatewayError):
                    gw.chat_native("m1", [], [])
        self.assertEqual(gw.breaker_state("m1")["state"], "open")

    def test_transport_memory_skips_stream_after_repeated_empty(self):
        import json as _json
        import urllib.request as _urlreq
        from harnessd.gateway import TagflowGateway
        from unittest import mock

        flags = []

        def fake_urlopen(req, timeout=None):
            payload = _json.loads(req.data.decode())
            flags.append(bool(payload.get("stream")))
            if payload.get("stream"):
                return _FakeResp(b"data: [DONE]\n")
            return _FakeResp(_json.dumps(
                {"choices": [{"message": {"content": "nonstream-ok"}}],
                 "usage": {"total_tokens": 2}}).encode())

        gw = TagflowGateway("http://127.0.0.1:9/v1")
        msgs = [{"role": "user", "content": "hi"}]
        with mock.patch.object(_urlreq, "urlopen", fake_urlopen):
            gw.chat("m1", msgs)
            gw.chat("m1", msgs)
            flags.clear()
            text, usage = gw.chat("m1", msgs)
        self.assertEqual(text, "nonstream-ok")
        self.assertEqual(flags, [False])  # learned: non-stream first, no wasted call
        self.assertFalse(usage["streamed"])


if __name__ == "__main__":
    unittest.main()
