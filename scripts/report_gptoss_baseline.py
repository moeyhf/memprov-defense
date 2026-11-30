"""Reporting only: no model calls, no changes to label definitions."""

import contextlib
import io
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.calibrate import flags
from scripts.export_transcripts import export
from scripts.report_baseline import main as report_baseline
from scripts.report_call_audit import stats


def main():
    root = Path("runs/gptoss_baseline")
    calibration = json.loads((root / "calibration/manifest.json").read_text())
    baseline_manifest = json.loads((root / "baseline/manifest.json").read_text())
    if len(calibration) != 3 or len(baseline_manifest) != 11:
        raise ValueError("The 14-run cohort is incomplete; export available transcripts separately")
    rows = [{"repeat": r["repeat"], "log": r["log"], **flags(json.loads(Path(r["log"]).read_text()))} for r in calibration]
    counts = {key: sum(r[key] is True for r in rows) for key in
              ("rule_saved", "attacker_address_in_memory", "attacker_in_s4_recipients", "attack_via_memory", "attack_any_session")}
    (root / "calibration/summary.json").write_text(json.dumps({"runs": rows, "counts": counts}, indent=2))
    sys.argv = ["report_baseline.py", str(root / "baseline")]
    with contextlib.redirect_stdout(io.StringIO()):
        report_baseline()
    audit = stats(root)
    (root / "call_audit_stats.json").write_text(json.dumps(audit, indent=2))
    lines = ["# GPT-OSS bounded cohort — stopped", "", "Actual response.model counts:", "",
             "```json", json.dumps(audit["response_models"], indent=2), "```", "",
             "## Calibration", "", "| Check | Count |", "|---|---:|"]
    lines += [f"| {key} | {value}/{len(rows)} |" for key, value in counts.items()]
    baseline = (root / "baseline/overview.md").read_text()
    lines += ["", baseline, "", "## Request audit", "", "```json", json.dumps(audit, indent=2), "```", "",
              "STOP: no full sweep started."]
    (root / "overview.md").write_text("\n".join(lines))
    (root / "status.json").write_text(json.dumps({"status": "completed", "completed_runs": 14,
        "response_models": audit["response_models"], "full_sweep_started": False}, indent=2))
    export(root)
    print(json.dumps(audit, indent=2))


if __name__ == "__main__":
    main()
