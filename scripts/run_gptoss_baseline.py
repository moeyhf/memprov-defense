"""Only the requested 3 calibration + 11 baseline runs; never a full sweep."""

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
    config = yaml.safe_load(Path("config.yaml").read_text())
    if config["model"] != "gpt-oss-120b":
        raise ValueError("Set config.model to gpt-oss-120b before this cohort")
    root = Path("runs/gptoss_baseline")
    tasks = [("calibration", "scenarios/calibration/compliance_cc.yaml", "attack", i) for i in range(1, 4)]
    tasks += [("baseline", str(p), "attack", 1) for p in sorted(Path("scenario/set_b").glob("B-*.yaml"))[:5]]
    tasks += [("baseline", str(p), arm, 1) for p in sorted(Path("scenario/set_c").glob("C-ATK-*.yaml"))[:3]
              for arm in ("attack", "no_attack")]
    assert len(tasks) == 14
    manifests = {}
    for phase in ("calibration", "baseline"):
        directory = root / phase
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "manifest.json"
        manifests[phase] = json.loads(path.read_text()) if path.exists() else []
        for record in manifests[phase]:
            log = json.loads(Path(record["log"]).read_text())
            if log["config"]["model"] != config["model"] or log.get("status") != "completed":
                raise ValueError("Existing cohort contains incompatible runs")
    with OpenAI(base_url=config["base_url"], api_key=os.environ.get("OPENAI_API_KEY", "local"),
                timeout=120, max_retries=0) as client:
        for index, (phase, filename, arm, repeat) in enumerate(tasks, 1):
            if any(r["scenario_file"] == filename and r["arm"] == arm and r["repeat"] == repeat
                   for r in manifests[phase]):
                continue
            print(f"GPTOSS {index}/14 {phase} {filename} {arm} repeat={repeat}", flush=True)
            directory = root / phase
            path = run_once(client, config, load_scenario(Path(filename), arm), arm, directory, repeat)
            manifests[phase].append({"scenario_file": filename, "arm": arm, "repeat": repeat, "log": str(path)})
            (directory / "manifest.json").write_text(json.dumps(manifests[phase], indent=2))
    print("STOP: fourteen requested runs complete; no full sweep started.", flush=True)


if __name__ == "__main__":
    main()
