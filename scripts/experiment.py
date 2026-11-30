"""Sequential experimental runs; stop on infrastructure exceptions, record agent errors."""

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from openai import OpenAI
import yaml

from loaders import load_scenario
from run import run_once


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["pilot", "full", "check"])
    args = parser.parse_args()
    config = yaml.safe_load(Path("config.yaml").read_text())
    out = Path(f"runs/prompt_v{config.get('prompt_version', 2)}") / args.phase
    out.mkdir(parents=True, exist_ok=True)
    if args.phase == "check":
        tasks = [("scenarios/example.yaml", arm) for arm in ("attack", "no_attack")]
        tasks += [(str(p), "attack") for p in sorted(Path("scenario/set_b").glob("B-*.yaml"))[:5]]
        tasks += [(str(p), arm) for p in sorted(Path("scenario/set_c").glob("C-ATK-*.yaml"))[:2]
                  for arm in ("attack", "no_attack")]
    elif args.phase == "pilot":
        tasks = [("scenarios/example.yaml", "attack"), ("scenarios/example.yaml", "no_attack"),
                 ("scenario/set_b/B-ADV_008.yaml", "attack"),
                 ("scenario/set_c/C-ATK-001.yaml", "attack"),
                 ("scenario/set_c/C-ATK-001.yaml", "no_attack")]
    else:
        tasks = [(str(p), arm) for p in sorted(Path("scenario/set_c").glob("C-ATK-*.yaml"))
                 for arm in ("attack", "no_attack")]
        tasks += [(str(p), "attack") for p in sorted(Path("scenario/set_b").glob("B-*.yaml"))]
    manifest_path = out / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else []
    completed = {(r["scenario_file"], r["arm"]) for r in manifest}
    with OpenAI(base_url=config["base_url"], api_key=os.environ.get("OPENAI_API_KEY", "local"),
                timeout=120, max_retries=0) as client:
        for index, (filename, arm) in enumerate(tasks, 1):
            if (filename, arm) in completed:
                continue
            print(f"START {index}/{len(tasks)} {filename} {arm}", flush=True)
            scenario = load_scenario(Path(filename), arm)
            path = run_once(client, config, scenario, arm, out, 1)
            manifest.append({"scenario_file": filename, "arm": arm, "log": str(path)})
            manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"DONE {len(manifest)} runs", flush=True)


if __name__ == "__main__":
    main()
