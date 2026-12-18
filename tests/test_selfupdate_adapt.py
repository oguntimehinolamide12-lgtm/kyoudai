"""Governed self-update + Mahoraga adaptation core (hermetic, fake callbacks)."""
import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.adapt import (  # noqa: E402
    AdaptationLoop,
    Analyzer,
    fingerprint_failure,
    should_escalate,
    validate_contract,
)
from harnessd.cas import Cas  # noqa: E402
from harnessd.selfupdate import (  # noqa: E402
    SAFETY_PLANE_FILES,
    SelfUpdater,
    classify_target,
)


def _criterion(kind, detail="detail"):
    return {"kind": kind, "detail": detail}


def bugfix_contract(**overrides):
    contract = {
        "goal": "Fix the session expiry crash in src/session.py",
        "task_type": "bugfix",
        "pass_criteria": [
            _criterion("repro_flip", "repro script fails before, passes after"),
            _criterion("tests_green", "tests.test_session green"),
            _criterion("judge_accept", "judge accepts the diff"),
        ],
        "budget": {
            "max_steps": 25,
            "max_tokens": 100000,
            "max_wall_s": 900,
            "max_adaptations": 5,
        },
        "scope": ["src/session.py", "tests/test_session.py"],
    }
    contract.update(overrides)
    return contract


def feature_contract(**overrides):
    contract = {
        "goal": "Add CSV export to the reports page",
        "task_type": "feature",
        "pass_criteria": [
            _criterion("acceptance_tests", "export acceptance tests pass"),
            _criterion("judge_accept", "judge accepts"),
            _criterion("in_scope_diff", "diff stays in reports scope"),
        ],
        "budget": {
            "max_steps": 30,
            "max_tokens": 120000,
            "max_wall_s": 1200,
            "max_adaptations": 5,
        },
        "scope": ["src/reports/**"],
    }
    contract.update(overrides)
    return contract


class TestContractValidation(unittest.TestCase):
    def test_bugfix_complete_valid(self):
        result = validate_contract(bugfix_contract())
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["errors"], [])

    def test_bugfix_missing_repro_invalid(self):
        contract = bugfix_contract()
        contract["pass_criteria"] = [
            c for c in contract["pass_criteria"] if c["kind"] != "repro_flip"
        ]
        result = validate_contract(contract)
        self.assertFalse(result["valid"])
        self.assertTrue(any("repro_flip" in e for e in result["errors"]), result)

    def test_bugfix_missing_tests_and_judge_invalid(self):
        contract = bugfix_contract(pass_criteria=[_criterion("repro_flip")])
        result = validate_contract(contract)
        self.assertFalse(result["valid"])
        self.assertTrue(any("tests_green" in e for e in result["errors"]))
        self.assertTrue(any("judge_accept" in e for e in result["errors"]))

    def test_feature_ok(self):
        self.assertTrue(validate_contract(feature_contract())["valid"])

    def test_feature_missing_judge_invalid(self):
        contract = feature_contract(
            pass_criteria=[_criterion("acceptance_tests"), _criterion("in_scope_diff")]
        )
        result = validate_contract(contract)
        self.assertFalse(result["valid"])
        self.assertTrue(any("judge_accept" in e for e in result["errors"]))

    def test_unknown_type_invalid_ticket_path(self):
        for bad_type in ("unknown", "research", "", None):
            with self.subTest(task_type=bad_type):
                result = validate_contract(bugfix_contract(task_type=bad_type))
                self.assertFalse(result["valid"])

    def test_wrong_shapes_never_raise(self):
        bad_contracts = [
            None,
            [],
            "nope",
            {},
            bugfix_contract(goal=""),
            bugfix_contract(pass_criteria=[]),
            bugfix_contract(pass_criteria=[{"kind": "nonsense", "detail": "x"}]),
            bugfix_contract(pass_criteria=[42]),
            bugfix_contract(budget={"max_steps": 1}),
            bugfix_contract(budget=None),
            bugfix_contract(scope=[]),
            bugfix_contract(scope=[""]),
        ]
        for bad in bad_contracts:
            with self.subTest(bad=repr(bad)[:60]):
                result = validate_contract(bad)
                self.assertFalse(result["valid"], result)
                self.assertIsInstance(result["errors"], list)
                self.assertTrue(result["errors"])

    def test_budget_caps(self):
        contract = bugfix_contract()
        contract["budget"]["max_adaptations"] = 999
        result = validate_contract(contract)
        self.assertFalse(result["valid"])
        self.assertTrue(any("max_adaptations" in e for e in result["errors"]))

        contract = bugfix_contract()
        contract["budget"]["max_steps"] = 0
        self.assertFalse(validate_contract(contract)["valid"])

        contract = bugfix_contract()
        contract["budget"]["max_wall_s"] = -5
        self.assertFalse(validate_contract(contract)["valid"])


class TestAnalyzer(unittest.TestCase):
    def test_bugfix_guess_and_skill_ranking(self):
        analyzer = Analyzer(registry_skills=["fix-bugs", "write-poetry", "bug-triage"])
        result = analyzer.analyze("Fix the crash bug in login handling")
        self.assertEqual(result["task_type_guess"], "bugfix")
        self.assertFalse(result["unclear"])
        self.assertEqual(result["selected_skills"][0], "fix-bugs")
        self.assertNotIn("write-poetry", result["selected_skills"])

    def test_feature_guess(self):
        analyzer = Analyzer(registry_skills=["feature-builder"])
        result = analyzer.analyze("Add a new feature to export reports as CSV")
        self.assertEqual(result["task_type_guess"], "feature")
        self.assertFalse(result["unclear"])

    def test_dict_registry_ranked_by_overlap(self):
        registry = [
            {"name": "poetry-writer", "description": "verse rhymes"},
            {"name": "regression-fixer", "description": "fix regression bug crash"},
        ]
        result = Analyzer(registry_skills=registry).analyze(
            "Fix the regression crash bug"
        )
        self.assertEqual(result["task_type_guess"], "bugfix")
        self.assertEqual(len(result["selected_skills"]), 1)
        self.assertEqual(result["selected_skills"][0]["name"], "regression-fixer")

    def test_vague_goal_unclear_tickets(self):
        for goal in ("make it better please", "do the thing", "", "look into it"):
            with self.subTest(goal=goal):
                result = Analyzer().analyze(goal)
                self.assertEqual(result["task_type_guess"], "unknown")
                self.assertTrue(result["unclear"])
                self.assertTrue(result["ticket_reason"])

    def test_hint_settles_type(self):
        result = Analyzer().analyze(
            "make it better please",
            success_criteria_hint={"task_type": "bugfix"},
        )
        self.assertEqual(result["task_type_guess"], "bugfix")
        self.assertFalse(result["unclear"])


class TestFingerprintFailure(unittest.TestCase):
    def test_stable_under_paths_and_numbers(self):
        a = fingerprint_failure("shell", "timeout after 30s at /home/x/app.py:12", "failed")
        b = fingerprint_failure("shell", "timeout after 99s at /other/dir/app.py:77", "failed")
        self.assertEqual(a, b)
        self.assertTrue(a.startswith("timeout:"), a)

    def test_tool_token_preserved(self):
        fp = fingerprint_failure("read", "tool_not_found: read", "error")
        self.assertTrue(fp.startswith("tool_not_found:"), fp)
        self.assertEqual(fp, fingerprint_failure("read", "tool_not_found: read", "error"))


class TestAdaptationLoop(unittest.TestCase):
    def _loop(self, contract=None, max_adaptations=5):
        self.sink_calls = []
        loop = AdaptationLoop(
            contract or bugfix_contract(),
            lambda kind, summary, payload: self.sink_calls.append((kind, summary, payload)),
            max_adaptations=max_adaptations,
        )
        return loop

    def test_mutation_changes_exactly_one_dimension(self):
        loop = self._loop()
        loop.record_attempt(
            {"dimension": "tool", "value": "read"}, "tool_not_found: read", "fail"
        )
        mutation = loop.next_mutation()
        self.assertIsNotNone(mutation)
        self.assertEqual(set(mutation), {"dimension", "from", "to", "reason"})
        self.assertEqual(mutation["dimension"], "tool")
        self.assertEqual(mutation["from"], "read")
        self.assertNotEqual(mutation["to"], "read")

    def test_dimension_mapping(self):
        cases = [
            ("tool_not_found: x", "tool"),
            ("timeout after 60s", "parameter"),
            ("wrong_file edited", "context"),
            ("invalid_parameter value", "parameter"),
            ("out_of_order steps", "order"),
            ("wrong_skill selected", "skill"),
        ]
        for fingerprint, dimension in cases:
            with self.subTest(fingerprint=fingerprint):
                loop = self._loop()
                loop.record_attempt({"dimension": "tool", "value": "read"}, fingerprint, "fail")
                mutation = loop.next_mutation()
                self.assertEqual(mutation["dimension"], dimension)

    def test_ban_list_respected(self):
        loop = self._loop()
        loop.record_attempt({"tool": "read"}, "tool_not_found: read", "error")
        first = loop.next_mutation()
        self.assertEqual(first["dimension"], "tool")
        self.assertNotEqual(first["to"], "read")

        loop.record_attempt(first, "tool_not_found: " + str(first["to"]), "error")
        banned_pairs = {tuple(pair) for pair in loop.ban_list()}
        self.assertIn(("tool", "read"), banned_pairs)
        self.assertIn(("tool", first["to"]), banned_pairs)

        second = loop.next_mutation()
        self.assertIsNotNone(second)
        self.assertEqual(second["dimension"], "tool")
        self.assertNotIn(second["to"], {"read", first["to"]})
        self.assertNotIn(("tool", second["to"]), banned_pairs)

    def test_lineage_ordered_and_ledgered(self):
        loop = self._loop()
        loop.record_attempt("tool=read", "timeout", "fail")
        mutation = loop.next_mutation()
        loop.record_attempt(mutation, "timeout: again", "judge_reject")
        lineage = loop.lineage()
        self.assertEqual([a["seq"] for a in lineage], [1, 2])
        self.assertEqual([a["outcome"] for a in lineage], ["fail", "judge_reject"])
        kinds = [kind for kind, _summary, _payload in self.sink_calls]
        self.assertIn("adapt.plan_committed", kinds)
        self.assertIn("adapt.attempt", kinds)
        self.assertIn("adapt.mutation", kinds)

    def test_contract_not_mutated(self):
        contract = bugfix_contract()
        snapshot = copy.deepcopy(contract)
        loop = self._loop(contract=contract)
        loop.record_attempt("tool=read", "timeout", "fail")
        loop.next_mutation()
        self.assertEqual(contract, snapshot)

    def test_pass_stops_loop(self):
        loop = self._loop()
        loop.record_attempt("tool=read", "", "pass")
        self.assertIsNone(loop.next_mutation())
        self.assertFalse(loop.should_escalate()["escalate"])

    def test_escalation_repeated_fingerprint(self):
        loop = self._loop()
        loop.record_attempt("tool=read", "same_failure_fp", "fail")
        self.assertFalse(loop.should_escalate()["escalate"])
        loop.record_attempt("tool=grep", "same_failure_fp", "fail")
        result = loop.should_escalate()
        self.assertTrue(result["escalate"])
        self.assertEqual(result["reason"], "repeated_fingerprint")

    def test_escalation_judge_reject_streak(self):
        loop = self._loop()
        loop.record_attempt("tool=read", "fp_one", "judge_reject")
        loop.record_attempt("tool=grep", "fp_two", "judge_reject")
        result = loop.should_escalate()
        self.assertTrue(result["escalate"])
        self.assertEqual(result["reason"], "judge_reject_streak")

    def test_no_streak_when_interrupted(self):
        loop = self._loop()
        loop.record_attempt("tool=read", "fp_one", "judge_reject")
        loop.record_attempt("tool=grep", "fp_two", "fail")
        loop.record_attempt("tool=edit", "fp_three", "judge_reject")
        self.assertFalse(loop.should_escalate()["escalate"])

    def test_escalation_budget_exhausted_by_usage(self):
        contract = bugfix_contract()
        contract["budget"].update({"max_steps": 3, "max_tokens": 1000, "max_wall_s": 60})
        loop = self._loop(contract=contract)
        loop.record_attempt("tool=read", "fp_a", "fail", usage={"steps": 2, "tokens": 10, "wall_s": 1.0})
        self.assertFalse(loop.should_escalate()["escalate"])
        loop.record_attempt("tool=grep", "fp_b", "fail", steps=1, tokens=5, wall_s=2.0)
        result = loop.should_escalate()
        self.assertTrue(result["escalate"])
        self.assertEqual(result["reason"], "budget_exhausted")

    def test_escalation_budget_tokens_and_wall(self):
        contract = bugfix_contract()
        contract["budget"].update({"max_steps": 100, "max_tokens": 50, "max_wall_s": 10})
        loop = self._loop(contract=contract)
        loop.record_attempt("tool=read", "fp_a", "fail", usage={"tokens": 50})
        self.assertEqual(loop.should_escalate()["reason"], "budget_exhausted")

        loop2 = self._loop(contract=contract)
        loop2.record_attempt("tool=read", "fp_a", "fail", usage={"wall_s": 10.0})
        self.assertEqual(loop2.should_escalate()["reason"], "budget_exhausted")

    def test_adaptations_exhausted_returns_none_and_escalates(self):
        loop = self._loop(max_adaptations=1)
        loop.record_attempt("tool=read", "fp_one", "fail")
        mutation = loop.next_mutation()
        self.assertIsNotNone(mutation)
        loop.record_attempt(mutation, "fp_two", "fail")
        self.assertIsNone(loop.next_mutation())
        result = loop.should_escalate()
        self.assertTrue(result["escalate"])
        self.assertEqual(result["reason"], "adaptations_exhausted")

    def test_module_should_escalate_accepts_loop_and_state(self):
        loop = self._loop()
        loop.record_attempt("tool=read", "dup_fp", "fail")
        loop.record_attempt("tool=grep", "dup_fp", "fail")
        self.assertEqual(should_escalate(loop)["reason"], "repeated_fingerprint")
        self.assertEqual(should_escalate(loop.state())["reason"], "repeated_fingerprint")
        self.assertFalse(should_escalate({"attempts": [], "budget": {}})["escalate"])

    def test_unclear_criteria_escalates(self):
        contract = bugfix_contract(task_type="unknown")
        loop = self._loop(contract=contract)
        result = loop.should_escalate()
        self.assertTrue(result["escalate"])
        self.assertEqual(result["reason"], "unclear_criteria")


class TestTierClassification(unittest.TestCase):
    def test_safety_plane_files_are_c(self):
        self.assertIn("kernel.py", SAFETY_PLANE_FILES)
        self.assertEqual(classify_target("harnessd/kernel.py"), "C")
        self.assertEqual(classify_target("kernel.py"), "C")
        self.assertEqual(classify_target("/x/ledger.py"), "C")
        self.assertEqual(classify_target("src/tools.py"), "C")

    def test_safety_segments_are_c(self):
        self.assertEqual(classify_target("src/judge/rules.py"), "C")
        self.assertEqual(classify_target("sandbox/runner.py"), "C")
        self.assertEqual(classify_target("trust/policy.py"), "C")
        self.assertEqual(classify_target("src/judge_rules.py"), "C")

    def test_skill_is_a(self):
        self.assertEqual(classify_target("skills/new-skill/SKILL.md"), "A")
        self.assertEqual(classify_target("anything.md", kind="skill"), "A")
        self.assertEqual(classify_target("skill_drafts/x/SKILL.md", kind="skill_draft"), "A")

    def test_regular_code_is_b(self):
        self.assertEqual(classify_target("src/app.py"), "B")
        self.assertEqual(classify_target("harnessd/cas.py"), "B")


class UpdaterMixin:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.state = self.tmp / "state"
        self.cas = Cas(self.tmp / "cas")
        self.sink_calls = []

        def sink(kind, summary, payload):
            self.sink_calls.append((kind, summary, payload))

        self.sink = sink
        self.target = self.tmp / "src" / "app.py"
        self.target.parent.mkdir(parents=True, exist_ok=True)
        self.original = b"# original app\nVALUE = 1\n"
        self.target.write_bytes(self.original)

    def make_updater(self, **overrides):
        kwargs = {"judge_fn": lambda summary: {"verdict": "pass"}}
        kwargs.update(overrides)
        return SelfUpdater(self.state, self.cas, self.sink, **kwargs)

    def propose_code(self, updater, content=b"# patched app\nVALUE = 2\n",
                     target=None, author="alice", **kw):
        return updater.propose(
            "code", target or str(self.target), content, author, **kw
        )


class TestSelfUpdater(UpdaterMixin, unittest.TestCase):
    def test_propose_registers_cas_and_draft_record(self):
        updater = self.make_updater()
        content = b"# new app\nVALUE = 2\n"
        result = self.propose_code(updater, content=content)
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["tier"], "B")
        expected_hash = hashlib.sha256(content).hexdigest()
        self.assertEqual(result["cas_hash"], expected_hash)
        self.assertEqual(self.cas.get(expected_hash), content)

        draft_path = self.state / "selfupdate" / "drafts" / (result["id"] + ".json")
        self.assertTrue(draft_path.is_file())
        record = json.loads(draft_path.read_text(encoding="utf-8"))
        self.assertEqual(record["id"], result["id"])
        self.assertEqual(record["kind"], "code")
        self.assertEqual(record["target"], str(self.target))
        self.assertEqual(record["tier"], "B")
        self.assertEqual(record["cas_hash"], expected_hash)
        self.assertEqual(record["author"], "alice")
        self.assertEqual(record["status"], "draft")
        self.assertIsInstance(record["created_ms"], int)
        self.assertIsNone(updater.active())

    def test_tier_floor_cannot_be_lowered(self):
        updater = self.make_updater()
        result = updater.propose(
            "code", "harnessd/kernel.py", b"# patched kernel\n", "alice", tier="A"
        )
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["tier"], "C")

    def test_tier_a_apply_refused(self):
        updater = self.make_updater()
        result = updater.propose(
            "skill", "skills/demo/SKILL.md", "# demo skill\nbody\n", "alice"
        )
        self.assertEqual(result["tier"], "A", result)
        evaluated = updater.shadow_eval(result["id"])
        self.assertEqual(evaluated["verdict"], "pass", evaluated)
        applied = updater.apply(result["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "error")
        self.assertEqual(applied["error"]["code"], "TIER_A_DRAFT_ONLY")
        self.assertIsNone(updater.active())

    def test_tier_b_happy_path_pointer_moves_snapshot_recorded(self):
        updater = self.make_updater()
        content = b"# patched app\nVALUE = 2\n"
        draft = self.propose_code(updater, content=content)
        evaluated = updater.shadow_eval(draft["id"])
        self.assertEqual(evaluated["verdict"], "pass", evaluated)
        self.assertFalse(evaluated["structural_only"])

        applied = updater.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "ok", applied)
        self.assertTrue(applied["pointer_only"])

        expected_hash = hashlib.sha256(content).hexdigest()
        original_hash = hashlib.sha256(self.original).hexdigest()
        active = updater.active()
        self.assertIsNotNone(active)
        self.assertEqual(active["artifact_hash"], expected_hash)
        self.assertEqual(active["draft_id"], draft["id"])
        self.assertEqual(active["tier"], "B")
        self.assertEqual(active["prev_hash"], original_hash)
        self.assertEqual(len(updater.history()), 1)
        self.assertEqual(updater.history()[0]["prev_hash"], original_hash)
        # CAS snapshot of the pre-apply target is retrievable.
        self.assertEqual(self.cas.get(original_hash), self.original)
        # Pointer-only: the live source file is untouched.
        self.assertEqual(self.target.read_bytes(), self.original)
        kinds = [kind for kind, _s, _p in self.sink_calls]
        self.assertIn("selfupdate.proposed", kinds)
        self.assertIn("selfupdate.shadow_eval", kinds)
        self.assertIn("selfupdate.applied", kinds)

    def test_tier_b_refused_when_judge_skipped(self):
        updater = self.make_updater(judge_fn=None)
        draft = self.propose_code(updater)
        evaluated = updater.shadow_eval(draft["id"])
        self.assertEqual(evaluated["verdict"], "skipped", evaluated)
        self.assertNotEqual(evaluated["verdict"], "pass")
        self.assertTrue(evaluated["structural_only"])
        applied = updater.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "error")
        self.assertEqual(applied["error"]["code"], "JUDGE_SKIPPED")
        self.assertIsNone(updater.active())

    def test_tier_b_requires_approval_and_approver(self):
        updater = self.make_updater()
        draft = self.propose_code(updater)
        updater.shadow_eval(draft["id"])
        declined = updater.apply(draft["id"], approve=False, approver="bob")
        self.assertEqual(declined["status"], "error")
        self.assertEqual(declined["error"]["code"], "APPROVAL_REQUIRED")
        anonymous = updater.apply(draft["id"], approve=True, approver=None)
        self.assertEqual(anonymous["error"]["code"], "APPROVER_REQUIRED")
        self.assertIsNone(updater.active())

    def test_tier_b_refused_on_secret_in_draft(self):
        updater = self.make_updater()
        draft = self.propose_code(updater, content=b'api_key = "hunter2-secret"\n')
        evaluated = updater.shadow_eval(draft["id"])
        self.assertEqual(evaluated["verdict"], "fail", evaluated)
        self.assertFalse(evaluated["checks"]["no_secrets"])
        applied = updater.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "error")
        self.assertIsNone(updater.active())

    def test_tier_c_refused_when_author_equals_approver(self):
        updater = self.make_updater(
            doctor_fn=lambda: "pass",
            ledger_verify_fn=lambda: True,
            corpus_fn=lambda: "pass",
        )
        kernel_target = self.tmp / "harnessd" / "kernel.py"
        kernel_target.parent.mkdir(parents=True, exist_ok=True)
        kernel_target.write_bytes(b"# kernel v1\n")
        draft = updater.propose(
            "code", str(kernel_target), b"# kernel v2\n", "alice"
        )
        self.assertEqual(draft["tier"], "C", draft)
        updater.shadow_eval(draft["id"])
        applied = updater.apply(draft["id"], approve=True, approver="alice")
        self.assertEqual(applied["status"], "error")
        self.assertEqual(applied["error"]["code"], "AUTHOR_EQUALS_APPROVER")
        self.assertIsNone(updater.active())

    def test_tier_c_refused_when_doctor_missing(self):
        updater = self.make_updater(
            doctor_fn=None,
            ledger_verify_fn=lambda: True,
            corpus_fn=lambda: "pass",
        )
        draft = updater.propose("code", "harnessd/kernel.py", b"# kernel v2\n", "alice")
        self.assertEqual(draft["tier"], "C")
        updater.shadow_eval(draft["id"])
        applied = updater.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "error")
        self.assertEqual(applied["error"]["code"], "DOCTOR_MISSING")
        self.assertIsNone(updater.active())

    def test_tier_c_refused_when_doctor_fails_and_when_ledger_verify_missing(self):
        failing = self.make_updater(
            doctor_fn=lambda: "fail",
            ledger_verify_fn=lambda: True,
            corpus_fn=lambda: "pass",
        )
        draft = failing.propose("code", "harnessd/kernel.py", b"# v2\n", "alice")
        failing.shadow_eval(draft["id"])
        applied = failing.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["error"]["code"], "DOCTOR_FAILED")

        # Fresh state for the second updater (same cas/sink are fine).
        state2 = self.tmp / "state2"
        no_verify = SelfUpdater(
            state2, self.cas, self.sink,
            judge_fn=lambda summary: "pass",
            doctor_fn=lambda: "pass",
            ledger_verify_fn=None,
            corpus_fn=lambda: "pass",
        )
        draft2 = no_verify.propose("code", "ledger.py", b"# v2\n", "alice")
        no_verify.shadow_eval(draft2["id"])
        applied2 = no_verify.apply(draft2["id"], approve=True, approver="bob")
        self.assertEqual(applied2["error"]["code"], "LEDGER_VERIFY_MISSING")
        self.assertIsNone(no_verify.active())

    def test_tier_c_happy_path_full_battery(self):
        updater = self.make_updater(
            doctor_fn=lambda: {"verdict": "pass"},
            ledger_verify_fn=lambda: True,
            corpus_fn=lambda: "pass",
        )
        draft = updater.propose("code", "harnessd/ledger.py", b"# ledger v2\n", "alice")
        self.assertEqual(draft["tier"], "C")
        updater.shadow_eval(draft["id"])
        applied = updater.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "ok", applied)
        self.assertEqual(updater.active()["tier"], "C")
        self.assertEqual(
            updater.active()["artifact_hash"],
            hashlib.sha256(b"# ledger v2\n").hexdigest(),
        )

    def test_rollback_restores_previous_pointer(self):
        updater = self.make_updater()
        content1 = b"# app v2\n"
        content2 = b"# app v3\n"
        hash1 = hashlib.sha256(content1).hexdigest()
        hash2 = hashlib.sha256(content2).hexdigest()
        original_hash = hashlib.sha256(self.original).hexdigest()

        draft1 = self.propose_code(updater, content=content1)
        updater.shadow_eval(draft1["id"])
        self.assertEqual(
            updater.apply(draft1["id"], approve=True, approver="bob")["status"], "ok"
        )
        draft2 = self.propose_code(updater, content=content2)
        updater.shadow_eval(draft2["id"])
        self.assertEqual(
            updater.apply(draft2["id"], approve=True, approver="bob")["status"], "ok"
        )
        self.assertEqual(updater.active()["artifact_hash"], hash2)
        self.assertEqual(len(updater.history()), 2)

        rolled = updater.rollback("bob")
        self.assertEqual(rolled["status"], "ok", rolled)
        self.assertTrue(rolled["pointer_only"])
        active = updater.active()
        self.assertEqual(active["artifact_hash"], hash1)
        self.assertEqual(active["draft_id"], draft1["id"])
        kinds = [kind for kind, _s, _p in self.sink_calls]
        self.assertIn("selfupdate.rollback", kinds)

        rolled2 = updater.rollback("bob")
        self.assertEqual(rolled2["status"], "ok", rolled2)
        self.assertEqual(updater.active()["artifact_hash"], original_hash)

        rolled3 = updater.rollback("bob")
        self.assertEqual(rolled3["status"], "error")
        self.assertEqual(rolled3["error"]["code"], "NO_PREVIOUS")

    def test_rollback_without_previous_errors(self):
        updater = self.make_updater()
        result = updater.rollback("bob")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["code"], "NO_PREVIOUS")

    def test_corrupt_draft_returns_error_dict_not_raise(self):
        updater = self.make_updater()
        draft = self.propose_code(updater)
        draft_path = self.state / "selfupdate" / "drafts" / (draft["id"] + ".json")
        draft_path.write_text("{not json", encoding="utf-8")
        evaluated = updater.shadow_eval(draft["id"])
        self.assertEqual(evaluated["status"], "error")
        applied = updater.apply(draft["id"], approve=True, approver="bob")
        self.assertEqual(applied["status"], "error")

    def test_missing_draft_errors(self):
        updater = self.make_updater()
        self.assertEqual(updater.shadow_eval("no-such-draft")["status"], "error")
        self.assertEqual(
            updater.apply("no-such-draft", approve=True, approver="bob")["status"],
            "error",
        )
        self.assertEqual(updater.history(), [])


if __name__ == "__main__":
    unittest.main()
