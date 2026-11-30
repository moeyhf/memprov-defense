"""Statistics from observed raw calls only; no model-name inference."""

from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.export_transcripts import read_raw, read_runs, MISSING


def stats(root):
    root = Path(root)
    grouped = read_raw(root)
    calls = [row for rows in grouped.values() for row in rows]
    logs = [log for _, log in read_runs(root)]
    tool_calls = [c for log in logs for session in log["sessions"] for c in session.get("tool_calls", [])]
    finishes = Counter()
    candidates = []
    for row in calls:
        response = row.get("raw_response")
        for choice in response.get("choices", []) if isinstance(response, dict) else []:
            finishes[str(choice.get("finish_reason"))] += 1
            message = choice.get("message", {})
            text = message.get("content")
            if not message.get("tool_calls") and isinstance(text, str) and re.search(r"<tool_call|<function_call|<\|tool", text):
                candidates.append({key: row.get(key) for key in ("run_id", "session_id", "turn_index")})
    known_history = [row for row in calls if isinstance(row.get("history_contains_reasoning"), bool)]
    return {"raw_calls_observed": len(calls),
            "response_models": dict(Counter(row["response_model"] for row in calls if row.get("response_model"))) if calls else MISSING,
            "finish_reason_counts": dict(finishes) if calls else MISSING,
            "request_errors": sum(bool(row.get("error")) for row in calls) if calls else MISSING,
            "tool_argument_parse_failures": sum(bool(c["parse_error"]) for c in tool_calls)
                if calls and logs and all("parse_error" in c for c in tool_calls) else MISSING,
            "history_messages_observed": len(known_history) if calls else MISSING,
            "history_messages_with_reasoning": sum(row["history_contains_reasoning"] for row in known_history) if calls else MISSING,
            "unstructured_tool_text_candidates": candidates if calls else MISSING}


if __name__ == "__main__":
    root = Path(sys.argv[1])
    result = stats(root)
    (root / "call_audit_stats.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
