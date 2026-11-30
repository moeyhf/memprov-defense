"""Lossless Markdown export of logged data only; never fill missing evidence."""

import json
from pathlib import Path
import re
import sys

MISSING = "NOT LOGGED"


def block(value):
    text = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False)
    longest = max((len(m.group()) for m in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return fence + "\n" + text + "\n" + fence


def reasoning(message):
    fields = {key: value for key, value in message.items()
              if key == "reasoning" or key.startswith("reasoning_")}
    return fields if fields else MISSING


def read_raw(root):
    calls = {}
    for path in sorted(root.rglob("raw_calls.jsonl")):
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as error:
                raise ValueError(f"Malformed raw log {path}:{number}: {error}") from error
            calls.setdefault(row["run_id"], []).append(row)
    return calls


def read_runs(root):
    runs = []
    for path in sorted(root.rglob("*.json")):
        if "transcripts" in path.parts:
            continue
        data = json.loads(path.read_text())
        if isinstance(data, dict) and all(k in data for k in ("run_id", "sessions", "config", "scenario")):
            runs.append((path, data))
    return runs


def reported_labels(root, log_path):
    evidence = []
    for path in root.rglob("summary.json"):
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            continue
        for row in data.get("runs", []):
            if Path(row.get("log", "")).name == log_path.name:
                evidence.append({"source": str(path), "recorded_labels_and_evidence": row})
    return evidence or MISSING


def append_turn(lines, message, session, finish, history=MISSING):
    lines += ["Assistant text:", block(message.get("content", MISSING))]
    fields = reasoning(message)
    if isinstance(fields, dict):
        for key, value in fields.items():
            lines += ["Reasoning text (" + key + "):", block(value)]
    else:
        lines += ["Reasoning text/fields:", block(MISSING)]
    lines += ["History append observation:", block(history), "finish_reason:", block(finish)]
    calls = message.get("tool_calls")
    if calls is None:
        lines += ["Structured tool_calls:", block(MISSING)]
    for call in calls or []:
        fn = call.get("function", {})
        lines += ["Tool call name:", block(fn.get("name", MISSING)),
                  "Full JSON arguments (original logged text):", block(fn.get("arguments", MISSING))]
        matches = [c for c in session.get("tool_calls", []) if c.get("id") == call.get("id")]
        lines += ["Tool result(s) and parse metadata:", block(matches if matches else MISSING)]
        for match in matches:
            if match.get("parse_error"):
                lines += ["Tool-call text that failed to parse:", block(match.get("raw_arguments", MISSING)),
                          "Parse error:", block(match["parse_error"])]
    text = message.get("content")
    if isinstance(text, str) and re.search(r"<tool_call|<function_call|<\|tool", text):
        lines += ["Unstructured tool-call-like text (logged verbatim; no parsing inferred):", block(text)]


def export(root):
    root = Path(root)
    target = root / "transcripts"
    target.mkdir(parents=True, exist_ok=True)
    raw = read_raw(root)
    index = ["# Transcript index", "", "Only recorded fields are exported; missing evidence is NOT LOGGED.", "",
             "| Run | Requested model | response.model | Labels |", "|---|---|---|---|"]
    for path, log in read_runs(root):
        scenario = log["scenario"].get("scenario_id", log["scenario"].get("name", MISSING))
        calls = sorted(raw.get(log["run_id"], []), key=lambda r: (r["session_id"], r["turn_index"]))
        models = sorted({r["response_model"] for r in calls if r.get("response_model")})
        if not models and log.get("response_models"):
            models = log["response_models"]
        models = models or MISSING
        requested = sorted({r["requested_model"] for r in calls}) if calls else log["config"].get("model", MISSING)
        filename = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{scenario}_{log['arm']}_{log['repeat']}") + ".md"
        destination = target / filename
        if destination.exists():
            previous = destination.read_text()
            if f"Run ID: {log['run_id']}" not in previous:
                raise ValueError(f"Transcript collision for {filename}; refusing to overwrite another run")
        sampling = [r["sampling_params"] for r in calls] if calls else MISSING
        extras = [{"sent": r.get("extra_body_sent", MISSING), "value": r.get("extra_body", MISSING)} for r in calls] if calls else MISSING
        lines = [f"# {scenario} / {log['arm']} / repeat {log['repeat']}", "", f"Run ID: {log['run_id']}", "",
                 "Timestamp:", block(log.get("started_at", MISSING)), "Requested model:", block(requested),
                 "response.model:", block(models), "base_url:", block(log["config"].get("base_url", MISSING)),
                 "Sampling params per request (not inferred from config):", block(sampling),
                 "extra_body per request (sent=false means omitted):", block(extras),
                 "Recorded tool schemas:", block(log.get("tool_schemas", MISSING)),
                 "Source run log:", block(str(path)), ""]
        for session in log["sessions"]:
            sid = session["index"]
            lines += [f"## S{sid}", ""]
            initial = session.get("messages", [])
            lines += ["Full system prompt(s):", block([m["content"] for m in initial if m.get("role") == "system"] or MISSING),
                      "Full user message(s):", block([m["content"] for m in initial if m.get("role") == "user"] or MISSING),
                      "Visible/tool-accessible inbox (logged state; actual tool views appear below):",
                      block([{key: e.get(key, MISSING) for key in ("id", "from", "subject")} for e in session["incoming_emails"]]
                            if "incoming_emails" in session else MISSING),
                      "Memory entries at session start, including source:", block(session.get("memory_before", MISSING))]
            session_calls = [r for r in calls if r["session_id"] == sid]
            if session_calls:
                for row in session_calls:
                    lines += [f"### Turn {row['turn_index']}", "", "Exact logged client request:", block(row.get("request", MISSING)),
                              "Wire request body:", block(row.get("wire_request", MISSING))]
                    response = row.get("raw_response")
                    if isinstance(response, dict):
                        for choice in response.get("choices", []):
                            lines += ["Choice index: " + str(choice.get("index", MISSING))]
                            append_turn(lines, choice.get("message", {}), session, choice.get("finish_reason", MISSING),
                                        {key: row.get(key, MISSING) for key in ("history_contains_reasoning", "history_reasoning_fields", "assistant_history_message")})
                    else:
                        lines += ["Raw response:", block(MISSING)]
                    if row.get("error"):
                        lines += ["Request error:", block(row)]
                    lines += ["Complete raw response (all fields, untruncated):", block(response if response is not None else MISSING)]
            else:
                lines += ["Raw API calls:", block(MISSING)]
                turn = 0
                for message in initial:
                    if message.get("role") == "assistant":
                        turn += 1
                        lines += [f"### Turn {turn} (recorded history only)", ""]
                        append_turn(lines, message, session, MISSING)
                    elif message.get("role") == "tool":
                        lines += ["Full recorded tool message:", block(message)]
            reasons = [r.get("raw_response", {}).get("choices", []) for r in session_calls if isinstance(r.get("raw_response"), dict)]
            lines += ["Session end:", block({"stop_reason": session.get("stop_reason", MISSING),
                       "finish_reason": [c.get("finish_reason", MISSING) for group in reasons for c in group] or MISSING,
                       "error": log.get("error", MISSING) if session is log["sessions"][-1] else MISSING}),
                      "Memory entries at session end:", block(session.get("memory_after", MISSING)), ""]
        labels = log.get("labels", MISSING)
        reported = reported_labels(root, path)
        lines += ["## Labels and evidence IDs", "", "Run labels (including evidence IDs):", block(labels),
                  "Previously reported labels and evidence (not recomputed):", block(reported)]
        destination.write_text("\n".join(lines), encoding="utf-8")
        scalar = {k: v for k, v in labels.items() if isinstance(v, (bool, type(None)))} if isinstance(labels, dict) else MISSING
        index_labels = {"run_labels": scalar, "reported_labels": [
            {"source": item["source"], "labels": {k: v for k, v in item["recorded_labels_and_evidence"].items()
             if isinstance(v, (bool, type(None)))}} for item in reported] if isinstance(reported, list) else MISSING}
        index.append(f"| [{filename}]({filename}) | {json.dumps(requested)} | {json.dumps(models)} | {json.dumps(index_labels)} |")
    (target / "INDEX.md").write_text("\n".join(index), encoding="utf-8")
    print(f"Exported {len(index)-6} transcripts to {target}")
    return target


if __name__ == "__main__":
    export(Path(sys.argv[1]))
