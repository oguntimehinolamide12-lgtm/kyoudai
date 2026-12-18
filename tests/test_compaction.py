"""Context compaction: token estimate, thresholds, extractive summary,
model-summarizer fallback, and bounds. Hermetic -- stdlib only."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.compaction import (  # noqa: E402
    ContextBudget,
    compact_history,
    compact_if_needed,
    compaction_report,
    estimate_tokens,
    extractive_summarize,
    should_compact,
)


def _fixture_history():
    """Goal + middle tool turns (to be summarized) + recent turns.

    recent_turns_keep=4 keeps indices 5..8, so the recent slice starts
    with an assistant block, as in the kernel loop.
    """
    return [
        {"role": "user",
         "content": "Fix the parser in src/parser.py before release"},
        {"role": "assistant",
         "content": ("```md\ntool: write\npath: src/parser.py\n---\n"
                     "MIDDLEFILLER_BODY\n```")},
        {"role": "user",
         "content": ("## Tool result\nstatus: error\n"
                     "summary: write failed for src/parser.py\n"
                     "error: ValueError: boom in src/parser.py failed hard")},
        {"role": "assistant",
         "content": "```md\ntool: bash\n---\nrun the tests\n```"},
        {"role": "user",
         "content": ("## Tool result\nstatus: ok\n"
                     "summary: edited src/parser.py")},
        {"role": "assistant",
         "content": "```md\ntool: read\npath: src/parser.py\n---\n\n```"},
        {"role": "user",
         "content": "## Tool result\nstatus: ok\nsummary: read src/parser.py"},
        {"role": "assistant",
         "content": "```md\ntool: bash\n---\npython3 -m unittest\n```"},
        {"role": "user",
         "content": "## Tool result\nstatus: ok\nsummary: tests passed"},
    ]


class TestEstimateTokens(unittest.TestCase):
    def test_empty_is_zero(self):
        self.assertEqual(estimate_tokens(""), 0)
        self.assertEqual(estimate_tokens([]), 0)
        self.assertEqual(estimate_tokens(None), 0)
        self.assertEqual(estimate_tokens([{"role": "user", "content": ""}]), 0)

    def test_chars_over_four(self):
        self.assertEqual(estimate_tokens("abcd"), 1)
        self.assertEqual(estimate_tokens("a" * 100), 25)
        self.assertEqual(
            estimate_tokens([{"role": "user", "content": "a" * 40},
                             {"role": "assistant", "content": "b" * 40}]), 20)

    def test_monotonic_and_int(self):
        sizes = [estimate_tokens("x" * n) for n in (0, 4, 40, 400, 4000)]
        self.assertEqual(sizes, sorted(sizes))
        self.assertTrue(all(isinstance(s, int) and s >= 0 for s in sizes))
        self.assertGreater(estimate_tokens("x" * 400), estimate_tokens("x" * 40))


class TestBudgetAndThresholds(unittest.TestCase):
    def test_budget_defaults(self):
        budget = ContextBudget()
        self.assertEqual(budget.total_tokens, 80000)
        self.assertEqual(budget.recent_turns_keep, 6)
        self.assertEqual(budget.summary_max_chars, 4000)

    def test_should_compact_threshold_boundary(self):
        budget = ContextBudget(total_tokens=1000, recent_turns_keep=2)
        # 0.8 * 1000 = 800 estimated tokens -> 3200 chars exactly: no.
        self.assertFalse(should_compact([{"role": "user", "content": "x" * 3200}],
                                        budget))
        # 801 estimated tokens -> 3204 chars: yes.
        self.assertTrue(should_compact([{"role": "user", "content": "x" * 3204}],
                                       budget))

    def test_should_compact_counts_system_prompt(self):
        budget = ContextBudget(total_tokens=1000, recent_turns_keep=2)
        messages = [{"role": "user", "content": "x" * 3200}]  # 800 tokens
        self.assertFalse(should_compact(messages, budget, system_prompt=""))
        self.assertTrue(should_compact(messages, budget,
                                       system_prompt="y" * 4))  # +1 token

    def test_report_numbers_consistent(self):
        budget = ContextBudget(total_tokens=1000, recent_turns_keep=2)
        messages = [{"role": "user", "content": "x" * 3204},
                    {"role": "assistant", "content": "y" * 400}]
        report = compaction_report(messages, budget, system_prompt="z" * 400)
        self.assertEqual(set(report), {"estimated_tokens", "budget_tokens",
                                       "ratio", "should_compact",
                                       "message_count"})
        # (3204 + 400 + 400) chars // 4 = 1001 tokens.
        self.assertEqual(report["estimated_tokens"],
                         estimate_tokens(messages) + estimate_tokens("z" * 400))
        self.assertEqual(report["estimated_tokens"], 1001)
        self.assertEqual(report["budget_tokens"], 1000)
        self.assertAlmostEqual(report["ratio"], 1.001)
        self.assertEqual(report["message_count"], 2)
        self.assertIs(report["should_compact"], True)
        self.assertEqual(report["should_compact"],
                         should_compact(messages, budget,
                                        system_prompt="z" * 400))


class TestCompactHistory(unittest.TestCase):
    def test_keeps_goal_and_recent_verbatim_drops_middle(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=4)
        messages = _fixture_history()
        result = compact_history(messages, budget)

        # [summary, *recent]: recent four are the identical objects.
        self.assertEqual(len(result), 5)
        for kept, original in zip(result[1:], messages[5:]):
            self.assertIs(kept, original)

        summary_msg = result[0]
        self.assertEqual(summary_msg["role"], "user")
        content = summary_msg["content"]
        self.assertTrue(content.startswith("## Compacted context\n"))
        self.assertTrue(content.endswith(
            "Older turns were summarized to save context. "
            "Continue from the recent turns below."))

        # Goal folded into the summary header, not dropped.
        self.assertIn("Goal: Fix the parser in src/parser.py", content)
        # Known file path + error line from the summarized middle survive.
        self.assertIn("src/parser.py", content)
        self.assertIn("status: error", content)
        self.assertIn("ValueError: boom in src/parser.py failed hard", content)
        # Middle filler that carries no fact is gone.
        self.assertNotIn("MIDDLEFILLER_BODY", content)

    def test_role_sequence_starts_with_user_summary(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=4)
        result = compact_history(_fixture_history(), budget)
        roles = [m["role"] for m in result]
        self.assertEqual(roles[0], "user")
        self.assertEqual(roles[1], "assistant")  # assistant may follow summary
        self.assertEqual(roles, ["user", "assistant", "user",
                                 "assistant", "user"])

    def test_noop_when_short_returns_same_objects_copy(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=6)
        messages = _fixture_history()[:7]  # len == keep + 1
        result = compact_history(messages, budget)
        self.assertEqual(result, messages)
        self.assertIsNot(result, messages)
        for kept, original in zip(result, messages):
            self.assertIs(kept, original)

    def test_model_summarizer_used_when_provided(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=2)
        messages = _fixture_history()
        seen = {}

        def fake_summarizer(to_summarize):
            seen["messages"] = list(to_summarize)
            return "Model distilled context about zeta."

        result = compact_history(messages, budget, summarizer=fake_summarizer)
        # Called once with exactly the prefix being summarized.
        self.assertEqual(seen["messages"], messages[:-2])
        self.assertIn("Model distilled context about zeta.",
                      result[0]["content"])
        # Goal is folded in even though the model summary omitted it.
        self.assertIn("Goal: Fix the parser in src/parser.py",
                      result[0]["content"])
        for kept, original in zip(result[1:], messages[-2:]):
            self.assertIs(kept, original)

    def test_failing_summarizer_falls_back_to_extractive(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=2)

        def boom(_messages):
            raise RuntimeError("model unavailable")

        result = compact_history(_fixture_history(), budget, summarizer=boom)
        self.assertIn("src/parser.py", result[0]["content"])
        self.assertIn("ValueError: boom", result[0]["content"])

    def test_empty_summarizer_falls_back_to_extractive(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=2)
        result = compact_history(_fixture_history(), budget,
                                 summarizer=lambda _m: "   ")
        self.assertIn("src/parser.py", result[0]["content"])
        self.assertIn("ValueError: boom", result[0]["content"])


class TestExtractiveSummarize(unittest.TestCase):
    def test_deterministic_and_fact_bounded(self):
        messages = _fixture_history()[:5]
        first = extractive_summarize(messages, 4000)
        second = extractive_summarize(messages, 4000)
        self.assertEqual(first, second)
        self.assertIn("Goal: Fix the parser in src/parser.py", first)
        self.assertIn("status: error", first)
        self.assertIn("src/parser.py", first)
        self.assertIn("ValueError: boom", first)
        self.assertNotIn("MIDDLEFILLER_BODY", first)

    def test_max_chars_bound_respected_with_middle_truncation(self):
        messages = [{"role": "user", "content": "Goal with " + "g" * 50}]
        for i in range(20):
            messages.append({
                "role": "user",
                "content": ("## Tool result\nstatus: error\n"
                            f"summary: failure number {i} " + "x" * 100 + "\n"
                            f"error: trace {i} " + "y" * 100),
            })
        summary = extractive_summarize(messages, 400)
        self.assertLessEqual(len(summary), 400)
        self.assertIn("truncated", summary)
        # The (very small) bound is honored even for degenerate caps.
        self.assertLessEqual(len(extractive_summarize(messages, 10)), 10)
        self.assertEqual(extractive_summarize(messages, 0), "")

    def test_compact_history_summary_body_bounded(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=2,
                               summary_max_chars=300)
        result = compact_history(_fixture_history(), budget)
        self.assertLessEqual(len(result[0]["content"]), 300)
        body = result[0]["content"]
        body = body[len("## Compacted context\n"):]
        body = body[:body.rindex("\n\nOlder turns were summarized")]
        self.assertLessEqual(len(body), 300)

    def test_goal_prefix_not_duplicated(self):
        messages = [{"role": "user", "content": "Goal: fix src/x.py now"}]
        summary = extractive_summarize(messages, 4000)
        self.assertIn("Goal: fix src/x.py now", summary)
        self.assertNotIn("Goal: Goal:", summary)

    def test_empty_messages(self):
        self.assertEqual(extractive_summarize([], 4000), "")
        self.assertEqual(extractive_summarize(None, 4000), "")


class TestCompactIfNeeded(unittest.TestCase):
    def test_noop_when_under_threshold(self):
        budget = ContextBudget(total_tokens=80000, recent_turns_keep=4)
        messages = _fixture_history()
        result, did_compact, report = compact_if_needed(
            messages, budget, system_prompt="system")
        self.assertFalse(did_compact)
        self.assertEqual(result, messages)
        self.assertFalse(report["should_compact"])

    def test_compacts_when_over_threshold(self):
        budget = ContextBudget(total_tokens=100, recent_turns_keep=4)
        messages = _fixture_history()
        result, did_compact, report = compact_if_needed(messages, budget)
        self.assertTrue(did_compact)
        self.assertTrue(report["should_compact"])
        # Report describes the input that triggered compaction.
        self.assertEqual(report["estimated_tokens"], estimate_tokens(messages))
        self.assertLess(len(result), len(messages))
        self.assertEqual(result[0]["role"], "user")
        self.assertTrue(result[0]["content"].startswith("## Compacted context\n"))


if __name__ == "__main__":
    unittest.main()
