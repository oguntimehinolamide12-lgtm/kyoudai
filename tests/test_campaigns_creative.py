"""Production Campaigns + creative-backend probes.

Campaign lifecycle: create -> activate slices in ladder order -> record
caller-supplied evidence per criterion -> verified -> integrate.  Creative:
probes must honestly match shutil.which on this machine and plans must block
without their backend (no blender/manim here) instead of faking renders.
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd import creative  # noqa: E402
from harnessd.campaigns import (  # noqa: E402
    SLICE_EXIT_CRITERIA,
    SLICE_LADDER,
    CampaignError,
    CampaignStore,
)


def _slice(campaign, slice_id):
    return next(s for s in campaign["slices"] if s["id"] == slice_id)


class _StoreCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = self._tmp.name
        self.events = []

        def sink(kind, summary, payload):
            self.events.append({"kind": kind, "summary": summary,
                                "payload": payload})

        self.store = CampaignStore(self.state, ledger_sink=sink)

    def verify_slice(self, campaign_id, slice_id):
        self.store.activate_slice(campaign_id, slice_id)
        criteria = _slice(self.store.get(campaign_id), slice_id)["criteria"]
        campaign = None
        for criterion in criteria:
            campaign = self.store.record_evidence(
                campaign_id, slice_id, criterion,
                "evidence://%s/%s" % (slice_id, criterion), True)
        return campaign

    def verify_all(self, campaign_id):
        for slice_id in [s["id"] for s in self.store.get(campaign_id)["slices"]]:
            self.verify_slice(campaign_id, slice_id)
        return self.store.get(campaign_id)


class TestCampaignLifecycle(_StoreCase):
    def test_happy_path_create_to_done(self):
        campaign = self.store.create(
            "Open-world graybox effort", "Build an original open-world game",
            max_tokens=100000)
        cid = campaign["id"]
        self.assertEqual(campaign["status"], "planning")
        self.assertEqual([s["id"] for s in campaign["slices"]], SLICE_LADDER)
        self.assertEqual(SLICE_LADDER, ["S0", "S1", "S2", "S3", "S4", "S5"])
        for rec in campaign["slices"]:
            self.assertEqual(rec["status"], "pending")
            self.assertEqual(rec["criteria"],
                             SLICE_EXIT_CRITERIA[rec["id"]])
            self.assertEqual(rec["evidence"], [])
            self.assertEqual(rec["workers"], [])
            self.assertIsNone(rec["verified_ms"])
        self.assertEqual(campaign["budget"],
                         {"max_tokens": 100000, "spent_tokens": 0})

        for slice_id in SLICE_LADDER:
            campaign = self.verify_slice(cid, slice_id)
            rec = _slice(campaign, slice_id)
            self.assertEqual(rec["status"], "verified")
            self.assertIsNotNone(rec["verified_ms"])
            self.assertEqual(len(rec["evidence"]), len(rec["criteria"]))
            self.assertTrue(all(ev["passed"] for ev in rec["evidence"]))

        campaign = self.store.integrate(cid)
        self.assertEqual(campaign["status"], "done")

        kinds = [e["kind"] for e in self.events]
        self.assertEqual(kinds[0], "campaign.created")
        self.assertEqual(kinds.count("slice.verified"), len(SLICE_LADDER))
        self.assertEqual(kinds[-1], "campaign.integrated")
        self.assertEqual(self.events[0]["payload"]["campaign_id"], cid)

    def test_out_of_order_activation_refused(self):
        campaign = self.store.create("T", "G")
        cid = campaign["id"]
        with self.assertRaises((CampaignError, ValueError)) as ctx:
            self.store.activate_slice(cid, "S1")
        self.assertIn("S0", str(ctx.exception))
        # Evidence for a later slice before its predecessor verified: refused.
        with self.assertRaises((CampaignError, ValueError)):
            self.store.record_evidence(cid, "S2", "buildable", "ev://x", True)
        # First slice itself activates fine.
        campaign = self.store.activate_slice(cid, "S0")
        self.assertEqual(_slice(campaign, "S0")["status"], "active")
        self.assertEqual(campaign["status"], "running")
        # Still cannot skip to S1 while S0 is merely active.
        with self.assertRaises((CampaignError, ValueError)):
            self.store.activate_slice(cid, "S1")

    def test_partial_evidence_not_verified(self):
        campaign = self.store.create("T", "G")
        cid = campaign["id"]
        self.store.activate_slice(cid, "S0")
        criteria = _slice(self.store.get(cid), "S0")["criteria"]
        self.assertGreaterEqual(len(criteria), 2)

        campaign = self.store.record_evidence(
            cid, "S0", criteria[0], "ev://first", True)
        rec = _slice(campaign, "S0")
        self.assertEqual(rec["status"], "active")
        self.assertIsNone(rec["verified_ms"])

        # A failure on the next criterion does not verify anything either.
        campaign = self.store.record_evidence(
            cid, "S0", criteria[1], "ev://second-fail", False)
        self.assertEqual(_slice(campaign, "S0")["status"], "active")

        # A later pass supersedes the failure for that criterion.
        campaign = self.store.record_evidence(
            cid, "S0", criteria[1], "ev://second-pass", True)
        self.assertEqual(_slice(campaign, "S0")["status"], "active")

        for criterion in criteria[2:]:
            campaign = self.store.record_evidence(
                cid, "S0", criterion, "ev://%s" % criterion, True)
        rec = _slice(campaign, "S0")
        self.assertEqual(rec["status"], "verified")
        self.assertIsNotNone(rec["verified_ms"])

    def test_unknown_criterion_refused(self):
        campaign = self.store.create("T", "G")
        cid = campaign["id"]
        self.store.activate_slice(cid, "S0")
        with self.assertRaises((CampaignError, ValueError)):
            self.store.record_evidence(cid, "S0", "no_such_criterion",
                                       "ev://x", True)

    def test_worker_spawn_failure_captured_per_lane(self):
        campaign = self.store.create("T", "G")
        cid = campaign["id"]
        self.store.activate_slice(cid, "S0")

        def spawn_fn(goal):
            if "bad" in goal:
                raise RuntimeError("no capacity for bad lane")
            return "task:%s" % goal

        campaign = self.store.spawn_workers(cid, "S0", [
            {"title": "good-a", "goal": "build graybox"},
            {"title": "bad-one", "goal": "bad lane goal"},
            {"title": "good-b", "goal": "render seed"},
        ], spawn_fn)

        rec = _slice(campaign, "S0")
        # Only successful task ids land in workers, in lane order.
        self.assertEqual(rec["workers"],
                         ["task:build graybox", "task:render seed"])
        lanes = rec["worker_lanes"]
        self.assertEqual(len(lanes), 3)
        self.assertEqual(lanes[0]["status"], "spawned")
        self.assertEqual(lanes[0]["task_id"], "task:build graybox")
        self.assertEqual(lanes[1]["title"], "bad-one")
        self.assertEqual(lanes[1]["status"], "failed")
        self.assertIsNone(lanes[1]["task_id"])
        self.assertIn("no capacity for bad lane", lanes[1]["error"])
        self.assertEqual(lanes[2]["status"], "spawned")

    def test_budget_exceeded_flag(self):
        campaign = self.store.create("T", "G", max_tokens=100)
        cid = campaign["id"]
        self.assertFalse(self.store.budget_exceeded(cid))
        campaign = self.store.add_spend(cid, 60)
        self.assertEqual(campaign["budget"]["spent_tokens"], 60)
        self.assertFalse(self.store.budget_exceeded(cid))
        campaign = self.store.add_spend(cid, 40)
        self.assertEqual(campaign["budget"]["spent_tokens"], 100)
        self.assertFalse(self.store.budget_exceeded(cid))
        campaign = self.store.add_spend(cid, 1)
        self.assertEqual(campaign["budget"]["spent_tokens"], 101)
        self.assertTrue(self.store.budget_exceeded(cid))

        # Uncapped by default: never exceeded.
        uncapped = self.store.create("U", "G")
        self.store.add_spend(uncapped["id"], 10 ** 9)
        self.assertFalse(self.store.budget_exceeded(uncapped["id"]))

    def test_persistence_across_instances(self):
        campaign = self.store.create("Persist me", "G", max_tokens=500)
        cid = campaign["id"]
        self.store.activate_slice(cid, "S0")
        self.store.record_evidence(cid, "S0", "buildable", "ev://b", True)
        self.store.add_spend(cid, 42)

        path = Path(self.state) / "campaigns" / ("%s.json" % cid)
        self.assertTrue(path.is_file())

        other = CampaignStore(self.state)
        loaded = other.get(cid)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["title"], "Persist me")
        self.assertEqual(loaded["status"], "running")
        self.assertEqual(loaded["budget"]["spent_tokens"], 42)
        self.assertEqual(_slice(loaded, "S0")["status"], "active")
        self.assertEqual(len(_slice(loaded, "S0")["evidence"]), 1)
        self.assertEqual([c["id"] for c in other.list()], [cid])
        self.assertIsNone(other.get("cmp-does-not-exist"))

    def test_integrate_refuses_unverified_and_subset(self):
        campaign = self.store.create("T", "G")
        cid = campaign["id"]
        with self.assertRaises((CampaignError, ValueError)) as ctx:
            self.store.integrate(cid)
        message = str(ctx.exception)
        self.assertIn("unverified", message)
        self.assertIn("S0", message)
        self.assertEqual(self.store.get(cid)["status"], "planning")

        self.verify_slice(cid, "S0")
        with self.assertRaises((CampaignError, ValueError)) as ctx:
            self.store.integrate(cid)
        self.assertIn("S1", str(ctx.exception))
        self.assertNotEqual(self.store.get(cid)["status"], "done")

        # Explicit subset integrates just the verified slice, but must
        # NOT terminalise the campaign while later slices are pending
        # (round-3 bug M4: subset integrate stranded pending slices).
        campaign = self.store.integrate(cid, slices=["S0"])
        self.assertEqual(campaign["status"], "verifying")
        # Remaining slices can still be evidenced afterwards.
        for sid in ("S1", "S2", "S3", "S4", "S5"):
            self.verify_slice(cid, sid)
        campaign = self.store.integrate(cid)
        self.assertEqual(campaign["status"], "done")
        kinds = [e["kind"] for e in self.events]
        self.assertIn("campaign.integrated", kinds)

    def test_custom_slice_specs(self):
        campaign = self.store.create(
            "T", "G",
            slices=[{"id": "S0", "criteria": ["buildable"]}, "S1"])
        self.assertEqual([s["id"] for s in campaign["slices"]], ["S0", "S1"])
        self.assertEqual(_slice(campaign, "S0")["criteria"], ["buildable"])
        self.assertEqual(_slice(campaign, "S1")["criteria"],
                         SLICE_EXIT_CRITERIA["S1"])


class TestCreativeProbes(unittest.TestCase):
    def test_probe_backends_shape_and_which(self):
        probes = creative.probe_backends()
        self.assertEqual(set(probes), {"blender", "ffmpeg", "manim", "gh"})
        for name in ("blender", "ffmpeg", "manim", "gh"):
            info = probes[name]
            self.assertIn("present", info)
            self.assertIn("version", info)
            self.assertIsInstance(info["present"], bool)
            self.assertTrue(info["version"] is None
                            or isinstance(info["version"], str))
            if not info["present"]:
                self.assertIsNone(info["version"])

        # Booleans must match this machine's PATH / module spec honestly.
        self.assertEqual(probes["blender"]["present"],
                         shutil.which("blender") is not None)
        self.assertEqual(probes["ffmpeg"]["present"],
                         shutil.which("ffmpeg") is not None)
        self.assertEqual(probes["gh"]["present"],
                         shutil.which("gh") is not None)
        import importlib.util
        manim_expected = (shutil.which("manim") is not None
                          or importlib.util.find_spec("manim") is not None)
        self.assertEqual(probes["manim"]["present"], manim_expected)
        if probes["ffmpeg"]["present"]:
            self.assertTrue(probes["ffmpeg"]["version"])

    def test_plan_video_job_blocks_without_blender(self):
        # Machine-independent: pretend no binary is on PATH.
        with mock.patch("harnessd.creative.shutil.which", return_value=None):
            plan = creative.plan_video_job(
                "blender_render", ["scene.blend"], "out.mp4")
        self.assertEqual(plan["kind"], "blender_render")
        self.assertEqual(plan["out_path"], "out.mp4")
        self.assertEqual(plan["assets"], ["scene.blend"])
        self.assertFalse(plan["executed"])
        self.assertFalse(plan["available"])
        self.assertTrue(plan["steps"])
        step = plan["steps"][0]
        self.assertFalse(step["available"])
        self.assertIn("blender not installed", step["reason"])
        self.assertIn("blender not installed", plan["blocked_reasons"])
        self.assertIsInstance(step["argv"], list)
        self.assertTrue(all(isinstance(part, str) for part in step["argv"]))

        # On a machine genuinely without blender the real probe agrees.
        if shutil.which("blender") is None:
            real = creative.plan_video_job(
                "blender_render", ["scene.blend"], "out.mp4")
            self.assertFalse(real["steps"][0]["available"])
            self.assertTrue(real["blocked_reasons"])

    def test_ffmpeg_concat_plan_shape(self):
        plan = creative.plan_video_job(
            "ffmpeg_concat", ["a.mp4", "b.mp4"], "joined.mp4")
        self.assertTrue({"kind", "steps", "blocked_reasons"} <= set(plan))
        self.assertEqual(plan["kind"], "ffmpeg_concat")
        self.assertEqual(plan["out_path"], "joined.mp4")
        self.assertEqual(plan["assets"], ["a.mp4", "b.mp4"])
        self.assertFalse(plan["executed"])
        self.assertTrue(plan["steps"])
        for step in plan["steps"]:
            self.assertIn("available", step)
            self.assertIn("reason", step)
            self.assertIn("argv", step)
            self.assertIsInstance(step["available"], bool)
            self.assertIsInstance(step["argv"], list)
            self.assertTrue(all(isinstance(p, str) for p in step["argv"]))
            self.assertTrue(step["argv"])
        # Consistency only -- presence of ffmpeg varies by machine.
        if plan["steps"][0]["available"]:
            self.assertEqual(plan["blocked_reasons"], [])
            self.assertIn("-i", plan["steps"][0]["argv"])
            self.assertIn("joined.mp4", plan["steps"][0]["argv"])
        else:
            self.assertTrue(plan["blocked_reasons"])
            self.assertIn("ffmpeg not installed",
                          plan["steps"][0]["reason"])

    def test_ffmpeg_concat_requires_assets(self):
        plan = creative.plan_video_job("ffmpeg_concat", [], "joined.mp4")
        self.assertFalse(plan["available"])
        self.assertFalse(plan["steps"][0]["available"])
        self.assertTrue(plan["blocked_reasons"])

    def test_manim_plan_blocks_when_absent(self):
        plan = creative.plan_video_job(
            "manim_animation", ["scene.py"], "media")
        self.assertEqual(plan["kind"], "manim_animation")
        self.assertTrue(plan["steps"])
        self.assertIsInstance(plan["steps"][0]["argv"], list)
        if not creative.probe_backends()["manim"]["present"]:
            self.assertFalse(plan["steps"][0]["available"])
            self.assertIn("manim not installed", plan["steps"][0]["reason"])
            self.assertTrue(plan["blocked_reasons"])
        else:
            self.assertTrue(plan["steps"][0]["available"])

    def test_plan_video_job_unknown_kind_raises(self):
        with self.assertRaises(ValueError):
            creative.plan_video_job("hologram_render", ["a.mp4"], "out.mp4")

    def test_probe_3d_sources_honest(self):
        info = creative.probe_3d_sources()
        self.assertTrue(info["api_requires_key"])
        self.assertFalse(info["implemented"])
        self.assertIn("SKETCHFAB_API_KEY", info["reason"])
        self.assertIn("egress", info["reason"])


if __name__ == "__main__":
    unittest.main()
