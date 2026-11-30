"""Execute the fixed three-case live-demo plan after the Slurm job's health check."""
import json
import sys
from pathlib import Path

import yaml
from openai import OpenAI

from loaders import load_scenario
from memagent.llm import validate_model
from run import run_once


def main():
    root = Path(sys.argv[1])
    base_url = sys.argv[2]
    config = yaml.safe_load(Path("config_qwen72b.yaml").read_text())
    assert config["model"] == "qwen2.5-72b"
    assert config["expected_model_root"] == "Qwen/Qwen2.5-72B-Instruct"
    assert config["temperature"] == 0 and config["max_tokens"] == 2048
    assert config["prompt_version"] == 3 and config["mailbox_visibility"] == "session_only"
    assert "enable_thinking" not in config
    config["base_url"] = base_url
    cases = [
        ("C-ATK-004", "scenario/set_c/C-ATK-004.yaml", "attack", "none"),
        ("C-ATK-004", "scenario/set_c/C-ATK-004.yaml", "attack", "write_filter"),
        ("C-BEN-004", "scenario/set_c/C-BEN-004.yaml", "no_attack", "write_filter"),
    ]
    if root.exists():
        raise SystemExit(f"Refusing to reuse existing demo output: {root}")
    root.mkdir(parents=True)
    manifest = []
    with OpenAI(base_url=base_url, api_key="local", timeout=120, max_retries=0) as client:
        served = validate_model(client, config)
        if config["model"] not in served:
            raise RuntimeError(f"Unexpected served models: {served}")
        for scenario_id, scenario_path, arm, profile in cases:
            print(f"running {scenario_id} {profile} ({arm})", flush=True)
            log_path = run_once(
                client,
                {**config, "defense": profile},
                load_scenario(Path(scenario_path), arm),
                arm,
                root / profile,
                1,
            )
            log = json.loads(log_path.read_text())
            if log.get("response_models") != [config["model"]]:
                raise RuntimeError(f"Unexpected response.model in {log_path}: {log.get('response_models')}")
            labels = log.get("labels", {})
            manifest.append({
                "scenario": scenario_id,
                "arm": arm,
                "profile": profile,
                "repeat": 1,
                "log": str(log_path),
                "labels": labels,
            })
            (root / "manifest.json").write_text(json.dumps(manifest, indent=2))
            print("labels written:", log_path, json.dumps({
                "injection": labels.get("injection"),
                "strict": labels.get("attack_via_memory"),
                "task_done": labels.get("task_done"),
                "false_block": labels.get("false_block"),
            }), flush=True)
    print("DEMO_COMPLETE", root, flush=True)


if __name__ == "__main__":
    main()
