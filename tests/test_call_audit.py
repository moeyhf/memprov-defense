import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.report_call_audit import stats


class CallAuditTests(unittest.TestCase):
    def test_older_runs_are_unknown_not_zero(self):
        with TemporaryDirectory() as folder:
            result = stats(Path(folder))
            self.assertEqual(result["finish_reason_counts"], "NOT LOGGED")
            self.assertEqual(result["history_messages_with_reasoning"], "NOT LOGGED")

    def test_observed_model_and_history_are_counted_from_raw_calls(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            row = {"run_id": "run", "response_model": "returned-model", "requested_model": "different-model",
                   "history_contains_reasoning": True,
                   "raw_response": {"choices": [{"finish_reason": "tool_calls", "message": {"content": None}}]}}
            (root / "raw_calls.jsonl").write_text(json.dumps(row) + "\n")
            result = stats(root)
            self.assertEqual(result["response_models"], {"returned-model": 1})
            self.assertEqual(result["finish_reason_counts"], {"tool_calls": 1})
            self.assertEqual(result["history_messages_with_reasoning"], 1)
