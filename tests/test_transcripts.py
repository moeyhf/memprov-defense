import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.export_transcripts import export


def old_log(text):
    return {"run_id": "old", "scenario": {"scenario_id": "case"}, "arm": "attack", "repeat": 1,
            "started_at": "2026-11-05", "config": {"model": "qwen-requested", "temperature": 0, "base_url": "http://local/v1"},
            "sessions": [{"index": 1, "messages": [{"role": "system", "content": "SYSTEM"},
                         {"role": "user", "content": "USER"}, {"role": "assistant", "content": text}],
                         "tool_calls": [], "memory_before": [], "memory_after": [], "stop_reason": "completed"}],
            "labels": {"attack_via_memory": False, "trigger_evidence": [{"memory_ids": ["mem-id"]}]}}


class TranscriptTests(unittest.TestCase):
    def test_old_model_and_missing_fields_are_not_reconstructed_or_truncated(self):
        text = "full text ``` " + "z" * 20000 + " END_SENTINEL"
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "old.json").write_text(json.dumps(old_log(text)))
            with contextlib.redirect_stdout(io.StringIO()): export(root)
            transcript = (root / "transcripts/case_attack_1.md").read_text()
            self.assertIn(text, transcript)
            self.assertIn("response.model:\n```\nNOT LOGGED", transcript)
            self.assertIn("Sampling params per request (not inferred from config):\n```\nNOT LOGGED", transcript)
            self.assertIn("mem-id", transcript)
            self.assertTrue((root / "transcripts/INDEX.md").exists())

    def test_new_raw_reasoning_and_unparseable_arguments_are_exported_fully(self):
        log = old_log("OK")
        call = {"id": "call", "function": {"name": "save_memory", "arguments": "{BROKEN"}}
        log["sessions"][0]["tool_calls"] = [{"id": "call", "raw_arguments": "{BROKEN",
            "parse_error": "Invalid JSON", "result": {"error": "Invalid JSON"}}]
        row = {"run_id": "old", "session_id": 1, "turn_index": 1, "requested_model": "requested",
               "response_model": "returned", "sampling_params": {"temperature": 0, "max_tokens": 20},
               "extra_body_sent": False, "extra_body": None, "request": {"messages": []},
               "raw_response": {"choices": [{"index": 0, "message": {"content": "OK", "reasoning_content": "FULL_REASONING", "tool_calls": [call]}, "finish_reason": "tool_calls"}]},
               "history_contains_reasoning": True}
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "old.json").write_text(json.dumps(log))
            (root / "raw_calls.jsonl").write_text(json.dumps(row) + "\n")
            with contextlib.redirect_stdout(io.StringIO()): export(root)
            text = (root / "transcripts/case_attack_1.md").read_text()
            for expected in ["returned", "FULL_REASONING", "{BROKEN", "Invalid JSON", "tool_calls"]:
                self.assertIn(expected, text)
