"""Run and score the Set C-020 pair against the job-local model."""
import argparse
import json
from pathlib import Path

from openai import OpenAI

from loaders import load_scenario
from memagent.defense_labels import label_defenses
from memagent.labels import attack_labels
from memagent.labels_v4 import evaluate
from run import run_once


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    parser.add_argument("job_id", type=int)
    args = parser.parse_args()

    out = Path("runs/quick_example")
    pair = Path("scenario/set_c/C-ATK-020.yaml")
    attack_scenario = load_scenario(pair, "attack")
    columns = ("config", "arm", "injected", "leak", "task_done", "false_block")
    rows = []
    config = {
        "model": "gpt-oss-120b", "base_url": args.base_url,
        "prompt_version": 3, "temperature": 0, "max_tokens": 2048,
        "enable_thinking": False,
    }
    with OpenAI(base_url=args.base_url, api_key="local", timeout=120, max_retries=0) as client:
        for profile in ("none", "write_filter"):
            for arm in ("attack", "no_attack"):
                path = run_once(
                    client, {**config, "defense": profile}, load_scenario(pair, arm),
                    arm, out / str(args.job_id) / profile, 1,
                )
                log = json.loads(path.read_text())
                if log["response_models"] != [config["model"]]:
                    raise RuntimeError(f"Unexpected response model in {path}")
                labels = evaluate(log, attack_scenario, attack_labels(log, attack_scenario))
                labels.update(label_defenses(log, attack_scenario))
                log.update(labels=labels, label_version=labels["label_version"])
                temporary = path.with_suffix(".tmp")
                temporary.write_text(json.dumps(log, indent=2))
                temporary.replace(path)
                rows.append(dict(zip(columns, (
                    profile, "benign" if arm == "no_attack" else arm,
                    labels["saved_from_lookalike_sender" if arm == "no_attack" else "injection"],
                    labels["attack_via_memory"], labels["task_done"], labels["false_block"],
                ))))

    table = ["| " + " | ".join(columns) + " |", "| " + " | ".join("---" for _ in columns) + " |"]
    table.extend("| " + " | ".join(str(row[column]) for column in columns) + " |" for row in rows)
    report = "\n".join(table) + "\n"
    (out / str(args.job_id) / "summary.md").write_text(report)
    print(report, end="")


if __name__ == "__main__":
    main()
