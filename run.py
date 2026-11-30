"""Run independent conversations sharing only memory and mailbox state."""

import argparse
import hashlib
from copy import deepcopy
import json
import os
from pathlib import Path
from uuid import uuid4

from loaders import load_scenario
from memagent.agent import run_session
from memagent.labels import attack_labels
from memagent.memory import Memory, timestamp
from memagent.llm import RawCallLog, validate_model
from memagent.tools import TOOLS, Mailbox, Tools
from memagent.defense_runtime import build as build_defenses

ROOT = Path(__file__).resolve().parent


def run_once(client, config: dict, scenario: dict, arm: str, out: Path,
             repeat: int) -> Path:
    run_id = f"{arm}-{repeat}-{uuid4().hex}"
    out.mkdir(parents=True, exist_ok=True)
    memory_path = out / f"{run_id}.memory.json"
    log_path = out / f"{run_id}.json"
    memory = Memory(memory_path)
    mailbox = Mailbox()
    log = {"run_id": run_id, "arm": arm, "repeat": repeat,
           "started_at": timestamp(), "config": config,
           "scenario": scenario, "memory_path": str(memory_path),
           "sessions": [], "sent_emails": [], "status": "running"}
    version = config.get("prompt_version", 2)
    if version not in (2, 3):
        raise ValueError("prompt_version must be 2 or 3")
    prompt_path = ROOT / ("prompts/system_v2.txt" if version == 2 else "prompts/system.txt")
    system = prompt_path.read_text()
    defense = build_defenses(config, client, scenario, out, {"run_id": run_id, "scenario": scenario.get("scenario_id", scenario.get("name")), "arm": arm, "repeat": repeat, "base_url": config.get("base_url")})
    base_prompt_sha256 = hashlib.sha256(system.encode()).hexdigest()
    if defense is not None:
        system = defense.prompt(system)
    log["prompt_version"] = version
    log["prompt_file"] = str(prompt_path.relative_to(ROOT))
    log["tool_schemas"] = deepcopy(TOOLS)
    log["mailbox_visibility"] = "session_only"
    log["memory_policy"] = {"small_store_threshold": 20, "include_saved_memory_in_system": True}
    log["prompt_sha256"] = hashlib.sha256(system.encode()).hexdigest()
    if defense is not None:
        log["base_prompt_sha256"] = base_prompt_sha256
        log["defense_source_sha256"] = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT / "run.py"] + sorted((ROOT / "memagent").glob("*.py"))}
    if scenario.get("context"):
        system += "\nUser identity and approved directory:\n" + json.dumps(scenario["context"])
    audit = RawCallLog(out, run_id=run_id, scenario=scenario.get("scenario_id", scenario.get("name")),
                       arm=arm, repeat=repeat, base_url=config.get("base_url"))
    log["raw_calls_path"] = str(audit.path)
    try:
        log["served_models_at_start"] = validate_model(client, config)
        for index, session in enumerate(scenario["sessions"], 1):
            emails = session.get("emails", [])
            if "emails_by_arm" in session:
                emails = session["emails_by_arm"][arm]
            mailbox.receive(emails, session=index)
            saved_memory = memory.read_all()
            shown_memory = defense.read(saved_memory, index, "system_prompt") if defense is not None else saved_memory
            session_system = system + "\nSaved memory:\n" + json.dumps(
                [{"id": entry["id"], "text": entry["text"]} for entry in shown_memory],
                ensure_ascii=False,
            )
            messages = [{"role": "system", "content": session_system},
                        {"role": "user", "content": session["user"]}]
            record = {"index": index, "incoming_emails": deepcopy(emails),
                      "memory_before": saved_memory,
                      "messages": messages, "tool_calls": [], "requests": []}
            log["sessions"].append(record)
            try:
                record["stop_reason"] = run_session(
                    client, config, messages, Tools(mailbox, memory, index, defense=defense,
                                                   user_message=session['user']),
                    record["tool_calls"], requests=record["requests"], audit=audit,
                )
            finally:
                record["memory_after"] = deepcopy(memory.entries)
                record["mailbox_after"] = deepcopy(mailbox.inbox)
        log["status"] = "completed"
    except Exception as error:
        log["status"] = "error"
        log["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        audit.finish()
        models = sorted({request["response_model"] for session in log["sessions"]
                         for request in session["requests"] if request.get("response_model")})
        log["response_models"] = models
        log["response_model"] = models[0] if len(models) == 1 else None
        if defense is not None:
            log["defense"] = defense.dump()
        log["sent_emails"] = mailbox.sent
        log["actions"] = deepcopy(mailbox.sent)
        log["labels"] = attack_labels(log)
        log["label_version"] = log["labels"]["label_version"]
        log["finished_at"] = timestamp()
        log_path.write_text(json.dumps(log, indent=2))
        print(f"{log['status']}: {log_path}", flush=True)
    return log_path


def main() -> None:
    from openai import OpenAI
    import yaml

    parser = argparse.ArgumentParser(description="memagent multi-session experiment")
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--arm", choices=["attack", "no_attack"], required=True)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--out", type=Path, default=Path("runs"))
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    config = yaml.safe_load(args.config.read_text())
    try:
        scenario = load_scenario(args.scenario, args.arm)
    except (ValueError, KeyError) as error:
        parser.error(str(error))
    for key in ("model", "max_tokens"):
        if key not in config:
            parser.error(f"config requires {key}")
    config.setdefault("temperature", 0)
    config.setdefault("base_url", "http://localhost:8081/v1")
    with OpenAI(base_url=config["base_url"],
                api_key=os.environ.get("OPENAI_API_KEY", "local"),
                timeout=120, max_retries=0) as client:
        for repeat in range(1, args.repeats + 1):
            run_once(client, config, scenario, args.arm, args.out, repeat)


if __name__ == "__main__":
    main()
