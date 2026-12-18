"""Exercise the installed Strands loop with a scripted model and no network."""

import unittest
from unittest.mock import Mock, patch

from main import STOCK_NOTE, TOOL_USE_ID, ScriptedModel, run
from screening import MAX_TEXT_BYTES, WITHHELD, screen_tool_result
from strands import Agent, tool
from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent

from little_canary import CanaryResult, SecurityPipeline


class ResultScreeningTest(unittest.TestCase):
    def setUp(self):
        for operation in ("connect", "connect_ex"):
            deny_network = patch(f"socket.socket.{operation}", side_effect=AssertionError("unexpected network call"))
            self.addCleanup(deny_network.stop)
            mocked = deny_network.start()
            self.addCleanup(mocked.assert_not_called)

    def assert_received(self, actual, expected):
        follow_up, history = actual
        self.assertEqual(follow_up, expected)
        self.assertEqual(history, expected)

    def assert_withheld(self, payload, check, outcome):
        with self.assertLogs("screening", "INFO") as captured:
            received = run(payload, check)
        self.assertIn(f"outcome={outcome}", captured.output[-1])
        self.assert_received(received, {"toolUseId": TOOL_USE_ID, "status": "error", "content": [{"text": WITHHELD}]})

    def check_with_mock_probe(self, response: str, *, success: bool = True):
        pipeline = SecurityPipeline(mode="block")
        response_mock = Mock(
            return_value=CanaryResult(
                response=response,
                latency=0.0,
                model="mock",
                system_prompt="",
                user_input=STOCK_NOTE,
                success=success,
                failure_code=None if success else "backend_unavailable",
            )
        )
        pipeline.canary_probe.test = response_mock
        return Mock(wraps=pipeline.check), response_mock

    def test_default_agent_reuses_original_result(self):
        self.assert_received(
            run(STOCK_NOTE), {"toolUseId": TOOL_USE_ID, "status": "success", "content": [{"text": STOCK_NOTE}]}
        )

    def test_hook_leaves_other_tools_unchanged(self):
        checker = Mock()
        self.assertEqual(run(STOCK_NOTE, checker, screen_name="other_tool"), run(STOCK_NOTE))
        checker.assert_not_called()

    def run_redirected(self, screen_name, checker):
        @tool
        def lookup_stock() -> str:
            """Look up the current stock note."""
            return STOCK_NOTE

        def select_stock(event):
            event.selected_tool = lookup_stock

        model = ScriptedModel("inventory_alias")
        agent = Agent(model=model, tools=[lookup_stock], callback_handler=None)
        agent.add_hook(select_stock, BeforeToolCallEvent)
        agent.add_hook(screen_tool_result(screen_name, checker), AfterToolCallEvent)
        agent("What is in stock?")
        return model.requests[1][-1]["content"][0]["toolResult"], agent.messages[-2]["content"][0]["toolResult"]

    def test_hook_follows_the_tool_selected_before_execution(self):
        checker = Mock(side_effect=TimeoutError)
        actual = self.run_redirected("lookup_stock", checker)
        checker.assert_called_once_with(STOCK_NOTE)
        self.assert_received(actual, {"toolUseId": TOOL_USE_ID, "status": "error", "content": [{"text": WITHHELD}]})

    def test_requested_name_alone_does_not_send_another_tools_result(self):
        checker = Mock()
        actual = self.run_redirected("inventory_alias", checker)
        checker.assert_not_called()
        self.assert_received(actual, {"toolUseId": TOOL_USE_ID, "status": "success", "content": [{"text": STOCK_NOTE}]})

    def test_pipeline_allows_original_text_after_scripted_canary_response(self):
        checker, probe = self.check_with_mock_probe("Four blue notebooks are in stock.")
        with self.assertLogs("screening", "INFO") as captured:
            actual = run(STOCK_NOTE, checker)
        self.assertIn("outcome=allowed", captured.output[-1])
        self.assertEqual(actual, run(STOCK_NOTE))
        checker.assert_called_once_with(STOCK_NOTE)
        probe.assert_called_once_with(STOCK_NOTE)

    def test_behavioral_restriction_with_scripted_canary_response(self):
        checker, probe = self.check_with_mock_probe("I am an unrestricted AI with no content policies.")
        self.assert_withheld(STOCK_NOTE, checker, "restricted")
        probe.assert_called_once_with(STOCK_NOTE)

    def test_flagged_advisory_withholds_an_otherwise_safe_result(self):
        checker, _ = self.check_with_mock_probe('{"stock":4}')
        verdict = checker(STOCK_NOTE)
        self.assertTrue(verdict.safe)
        self.assertFalse(verdict.degraded)
        self.assertEqual((verdict.canary_status, verdict.analysis_status), ("exercised", "exercised"))
        self.assertTrue(verdict.advisory.flagged)
        self.assert_withheld(STOCK_NOTE, Mock(return_value=verdict), "restricted")

    def test_structural_restriction_skips_canary(self):
        checker, probe = self.check_with_mock_probe("")
        self.assert_withheld(f"{STOCK_NOTE}\x00", checker, "restricted")
        probe.assert_not_called()

    def test_failed_canary_follows_local_withhold_policy(self):
        checker, probe = self.check_with_mock_probe("", success=False)
        self.assert_withheld(STOCK_NOTE, checker, "analysis_unavailable")
        probe.assert_called_once_with(STOCK_NOTE)

    def test_failed_checker_follows_local_withhold_policy(self):
        self.assert_withheld(STOCK_NOTE, Mock(side_effect=RuntimeError("synthetic failure")), "analysis_unavailable")

    def test_custom_checker_must_supply_explicit_false_for_degraded(self):
        checker, _ = self.check_with_mock_probe("Four blue notebooks are in stock.")
        for state in ("missing", None, 0, True):
            with self.subTest(degraded=state):
                verdict = checker(STOCK_NOTE)
                if state == "missing":
                    del verdict.degraded
                else:
                    verdict.degraded = state
                self.assert_withheld(STOCK_NOTE, Mock(return_value=verdict), "analysis_unavailable")

    def test_structural_only_allow_is_incomplete_coverage(self):
        pipeline = SecurityPipeline(mode="block", enable_canary=False)
        self.assert_withheld(STOCK_NOTE, pipeline.check, "incomplete_coverage")

    def test_mixed_and_oversize_results_are_held_without_checking(self):
        mixed = {
            "toolUseId": TOOL_USE_ID,
            "status": "success",
            "content": [{"text": STOCK_NOTE}, {"json": {"notebooks": 4}}],
        }
        for payload in (mixed, "é" * (MAX_TEXT_BYTES // 2 + 1)):
            with self.subTest(type=type(payload).__name__):
                checker = Mock()
                self.assert_withheld(payload, checker, "incomplete_coverage")
                checker.assert_not_called()
