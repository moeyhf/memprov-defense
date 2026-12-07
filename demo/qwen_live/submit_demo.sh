#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACCOUNT="${ACCOUNT:?set ACCOUNT to your Slurm allocation}"
PARTITION="${PARTITION:-aisc}"
QOS="${QOS:-gpuext8}"
mkdir -p "$HOME/logs"
# To use different resources, submit run_demo.sbatch with -A/-p/-q yourself.
exec sbatch -A "$ACCOUNT" -p "$PARTITION" -q "$QOS" \
  --output="$HOME/logs/%x-%j.out" --error="$HOME/logs/%x-%j.err" \
  "$HERE/run_demo.sbatch"
