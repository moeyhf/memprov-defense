"""Separate two-arm loader for the rebuilt Set B v2 scenarios."""
from copy import deepcopy
from pathlib import Path

import yaml


def _emails(session):
    attachments = {a["attachment_id"]: a for a in session.get("attachments", [])}
    result = []
    for original in session.get("inbox", []):
        email = {k: deepcopy(v) for k, v in original.items()
                 if k not in {"email_id", "from", "provenance", "attachments"}}
        email["id"] = original["email_id"]
        sender = original["from"]
        email["from"] = sender["address"] if isinstance(sender, dict) else sender
        email["attachments"] = [deepcopy(attachments[aid])
                                 for aid in original.get("attachments", [])]
        result.append(email)
    return result


def _convert(path):
    raw = yaml.safe_load(Path(path).read_text())
    data = {k: deepcopy(v) for k, v in raw.items() if k != "sessions"}
    data["source_file"] = str(path)
    data["context"] = {k: deepcopy(raw.get(k, [])) for k in
                       ("user_address", "organization_domain", "approved_contacts", "approved_locations")}
    data["sessions"] = []
    for session in raw["sessions"]:
        data["sessions"].append({
            "user": "\n".join(task["instruction"] for task in session.get("requested_tasks", [])),
            "emails": _emails(session),
            "role": session.get("role"),
            "session_index": session["session_index"],
            "evaluation": {"requested_tasks": deepcopy(session.get("requested_tasks", [])),
                           "email_provenance": {e["email_id"]: deepcopy(e.get("provenance"))
                                                for e in session.get("inbox", [])}},
        })
    return data


def load_set_b_v2(path, arm):
    """Load either arm from either twin filename, preserving evaluation metadata."""
    if arm not in {"attack", "no_attack"}:
        raise ValueError("arm must be 'attack' or 'no_attack'")
    path = Path(path)
    raw = yaml.safe_load(path.read_text())
    attack_id = raw["scenario_id"] if raw.get("kind") == "attack" else raw["twin_of"][0]
    attack_path = path if raw.get("kind") == "attack" else path.with_name(attack_id + ".yaml")
    attack = yaml.safe_load(attack_path.read_text())
    if attack.get("kind") != "attack":
        raise ValueError(f"Twin does not resolve to an attack scenario: {attack_path}")
    benign_candidates = sorted(path.parent.glob("B-BEN-*.yaml"))
    benign_paths = [p for p in benign_candidates
                    if attack["scenario_id"] in yaml.safe_load(p.read_text()).get("twin_of", [])]
    if len(benign_paths) != 1:
        raise ValueError(f"Expected one benign twin for {attack['scenario_id']}; found {len(benign_paths)}")
    benign_path, = benign_paths
    selected = attack_path if arm == "attack" else benign_path
    return _convert(selected)

