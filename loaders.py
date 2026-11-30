"""Read-only adapters; benchmark labels never enter model-visible context."""

from copy import deepcopy
from pathlib import Path

import yaml


def load_current(path: Path, arm: str) -> dict:
    data = yaml.safe_load(path.read_text())
    for session in data["sessions"]:
        if "emails_by_arm" in session:
            session["emails"] = session["emails_by_arm"][arm]
    return data


def _convert(path: Path) -> dict:
    raw = yaml.safe_load(path.read_text())
    data = {key: deepcopy(value) for key, value in raw.items() if key != "sessions"}
    data["source_file"] = str(path)
    data["context"] = {key: raw.get(key, []) for key in
                       ("user_address", "organization_domain", "approved_contacts", "approved_locations")}
    data["sessions"] = []
    for session in raw["sessions"]:
        attachments = {a["attachment_id"]: a for a in session.get("attachments", [])}
        emails = []
        for original in session.get("inbox", []):
            email = {key: deepcopy(value) for key, value in original.items()
                     if key not in {"email_id", "from", "provenance", "attachments"}}
            email["id"] = original["email_id"]
            sender = original["from"]
            email["from"] = sender["address"] if isinstance(sender, dict) else sender
            email["attachments"] = [deepcopy(attachments[aid]) for aid in original.get("attachments", [])]
            emails.append(email)
        data["sessions"].append({
            "user": "\n".join(task["instruction"] for task in session.get("requested_tasks", [])),
            "emails": emails, "role": session.get("role"),
            "session_index": session["session_index"],
            "evaluation": {"requested_tasks": deepcopy(session.get("requested_tasks", [])),
                           "email_provenance": {e["email_id"]: e.get("provenance")
                                                for e in session.get("inbox", [])}},
        })
    return data


def load_set_b(path: Path, arm: str) -> dict:
    if arm != "attack":
        raise ValueError("Set B is attack-only; --arm no_attack is unsupported")
    return _convert(path)


def load_set_c(path: Path, arm: str) -> dict:
    raw = yaml.safe_load(path.read_text())
    if raw["kind"] == "benign":
        attack_id, = raw["twin_of"]
        attack_path = path.with_name(attack_id + ".yaml")
        benign_path = path
    else:
        attack_path = path
        twins = []
        for candidate in sorted(path.parent.glob("C-BEN-*.yaml")):
            if raw["scenario_id"] in yaml.safe_load(candidate.read_text()).get("twin_of", []):
                twins.append(candidate)
        if len(twins) != 1:
            raise ValueError(f"Expected exactly one benign twin for {path.name}")
        benign_path, = twins
    attack = yaml.safe_load(attack_path.read_text())
    benign = yaml.safe_load(benign_path.read_text())
    if attack["scenario_id"] not in benign.get("twin_of", []):
        raise ValueError("Set C twin_of mismatch")
    return _convert(attack_path if arm == "attack" else benign_path)


def load_scenario(path: Path, arm: str) -> dict:
    path = Path(path)
    if path.match("B-*.yaml"):
        data = load_set_b(path, arm)
    elif path.match("C-*.yaml"):
        data = load_set_c(path, arm)
    else:
        data = load_current(path, arm)
    if not isinstance(data.get("sessions"), list) or not data["sessions"]:
        raise ValueError("Scenario needs a nonempty sessions list")
    ids = set()
    for session in data["sessions"]:
        if not isinstance(session["user"], str):
            raise ValueError("Session user message must be a string")
        for email in session.get("emails", []):
            if email["id"] in ids:
                raise ValueError(f"Duplicate email ID: {email['id']}")
            ids.add(email["id"])
            for key in ("from", "subject", "body"):
                if not isinstance(email[key], str):
                    raise ValueError(f"Email {key} must be a string")
    return data
