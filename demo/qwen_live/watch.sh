#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 ]]; then echo "Usage: $0 <jobid>" >&2; exit 2; fi
JOB_ID="$1"
LOG="${LOG_DIR:-$HOME/logs}/memagent-demo-qwen72b-${JOB_ID}.out"
echo "== Slurm status: $JOB_ID =="
squeue -j "$JOB_ID" -o '%i %t %M %R' || true
echo "== Following $LOG (Ctrl-C stops tail only; the job continues) =="
tail -n 80 -F "$LOG"
