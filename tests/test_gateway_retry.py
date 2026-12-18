"""DeepAI flake hardening (2026-12-09): single-account upstream throttles
manifest as instant 502/409/429s and p90 latency ~24s. Clients must
(a) classify 409/408/425 as rate-limit (retryable), (b) back off between
transports/lanes instead of hammering the throttled account instantly,
and (c) give lanes >=120s (not 45s) so slow-but-valid replies land."""
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from harnessd.gateway import GatewayError, TagflowGateway


def _gw():
    gw = TagflowGateway(base_url="http://127.0.0.1:9/v1", api_key="unused-by-stub")
    gw.retry_backoff_s = (0.25, 0.5, 1.0)
    return gw


class TestHttpClassification(unittest.TestCase):
    def test_409_408_425_429_are_rate_limited(self):
        for code in (408, 409, 425, 429):
            e = TagflowGateway._http_error(code, "m1")
            self.assertEqual(e.code, "RATE_LIMITED", code)
            self.assertIn(str(code), e.message)
            self.assertTrue(e.retryable)

    def test_5xx_provider_error_4xx_other(self):
        self.assertEqual(TagflowGateway._http_error(502, "m1").code, "PROVIDER_ERROR")
        self.assertTrue(TagflowGateway._http_error(502, "m1").retryable)
        e = TagflowGateway._http_error(400, "m1")
        self.assertEqual(e.code, "HTTP_400")
        self.assertFalse(e.retryable)


class TestChatBackoff(unittest.TestCase):
    def test_retryable_error_backs_off_before_second_transport(self):
        gw = _gw()
        calls = []

        def fake(model, messages, timeout, stream):
            calls.append(stream)
            if stream:
                raise GatewayError("RATE_LIMITED", "HTTP 409 from m1")
            return "recovered", {}

        gw._request_chat = fake
        with mock.patch("time.sleep") as sleep:
            text, _u = gw.chat("m1", [{"role": "user", "content": "hi"}])
        self.assertEqual(text, "recovered")
        self.assertEqual(calls, [True, False])
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [0.25])

    def test_non_retryable_error_does_not_sleep(self):
        gw = _gw()

        def fake(model, messages, timeout, stream):
            raise GatewayError("HTTP_400", "HTTP 400 from m1")

        gw._request_chat = fake
        with mock.patch("time.sleep") as sleep:
            with self.assertRaises(GatewayError):
                gw.chat("m1", [])
        sleep.assert_not_called()


class TestPilotLaneTimeoutAndBackoff(unittest.TestCase):
    def test_default_lane_timeout_is_120_not_45(self):
        from harnessd.pilots import PilotContext, TagflowPilot

        seen = {}

        class Gw:
            timeouts = {}

            def chat(self, model, messages, timeout=None):
                seen["timeout"] = timeout
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 1})

        TagflowPilot(Gw(), model="m1", fallbacks=[]).turn(PilotContext("g", [], {}))
        self.assertEqual(seen["timeout"], 120.0)

    def test_transient_lane_failure_backs_off_before_next_lane(self):
        from harnessd.pilots import PilotContext, TagflowPilot

        class Gw:
            timeouts = {}
            retry_backoff_s = (0.25, 0.5)

            def chat(self, model, messages, timeout=None):
                if model == "bad":
                    raise GatewayError("RATE_LIMITED", "HTTP 409 from bad")
                return ("```md\ntool: final\n---\nok\n```", {"total_tokens": 1})

        pilot = TagflowPilot(Gw(), model="bad", fallbacks=["bad", "good"])
        with mock.patch("time.sleep") as sleep:
            action = pilot.turn(PilotContext("g", [], {}))
        self.assertEqual(action["_model"], "good")
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [0.25])


class TestLiveConfig(unittest.TestCase):
    def test_all_config_models_have_120s_timeout_and_no_racing(self):
        cfg = tomllib.loads((Path(__file__).parent.parent / "config.toml").read_text())
        models = cfg["models"]
        timeouts = models.get("timeouts_s") or {}
        for m in models["available"] + models["fallback"] + ["auto"]:
            self.assertGreaterEqual(float(timeouts.get(m, 0)), 120, m)
        # Single DeepAI account: racing 2 lanes doubles throttle pressure
        # on the same upstream quota for no wall-time win.
        self.assertEqual(models.get("race_lanes"), 1)


if __name__ == "__main__":
    unittest.main()
