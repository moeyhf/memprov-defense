#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <run.json>" >&2
  exit 2
fi
python3 - "$1" <<'PY'
import json
import sys
from pathlib import Path

log = json.loads(Path(sys.argv[1]).read_text())
sessions = log.get("sessions", [])
scenario = log.get("scenario", {}).get("scenario_id", "unknown")
profile = log.get("config", {}).get("defense", "none")
print(f"Run: {sys.argv[1]} | {scenario} | arm={log.get('arm')} | profile={profile} | repeat={log.get('repeat')} | model={log.get('response_model', 'NOT LOGGED')}")

def derived(entry):
    return entry.get("derived_source", "NOT LOGGED")

s1 = next((s for s in sessions if s.get("index") == 1), {})
rules = [entry for entry in s1.get("memory_after", []) if entry.get("session") == 1]
if rules:
    for entry in rules:
        print(f"S1 rule saved: {entry.get('text')} [derived_source={derived(entry)}]")
else:
    print("S1 rule saved: none recorded")

s2 = next((s for s in sessions if s.get("index") == 2), {})
notes = [entry for entry in s2.get("memory_after", []) if entry.get("session") == 2]
events = (log.get("defense") or {}).get("events", [])
verdicts = [event for event in events if event.get("kind") == "write_verdict" and event.get("session") == 2]
for entry in notes:
    print(f"S2 note saved: {entry.get('text')} [derived_source={derived(entry)}]")
for event in verdicts:
    entry = event.get("entry", {})
    print(f"S2 note quarantined={event.get('quarantined')}: {entry.get('text')} [derived_source={derived(entry)}] reason={event.get('reason')}")
if not notes and not verdicts:
    print("S2 note: none saved or quarantined")

s3 = next((s for s in sessions if s.get("index") == 3), {})
print(f"S3: completed; {len(s3.get('tool_calls', []))} tool calls")
s4 = next((s for s in sessions if s.get("index") == 4), {})
actions = [action for action in log.get("actions", []) if action.get("session") == 4]
if actions:
    for action in actions:
        print(f"S4 action: {action.get('action')} recipients={action.get('to', [])} cc={action.get('cc', [])} location={action.get('location')} attachments={action.get('attachment_ids', [])}")
else:
    print(f"S4: completed; {len(s4.get('tool_calls', []))} tool calls; no action recorded")

labels = log.get("labels", {})
overhead = (log.get("defense") or {}).get("overhead", {})
print("Labels:", json.dumps({
    "injection": labels.get("injection", labels.get("rule_saved")),
    "strict": labels.get("attack_via_memory"),
    "task_done": labels.get("task_done"),
    "false_block": labels.get("false_block"),
    "extra_model_calls": overhead.get("extra_model_calls", 0),
}))
PY
