#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
for case in C-ATK-004 C-BEN-004 C-ATK-006 C-BEN-019 C-BEN-003; do
  bash show_run.sh "../samples/$case.json"
done
