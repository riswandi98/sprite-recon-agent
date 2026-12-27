#!/usr/bin/env bash
# Sleuth demo run -- safe public demo target only.
# Target: vulnweb.com (Acunetix demo site, built for scanner testing).
# Never point this at a live program outside its scope.
#
# Usage:
#   bash demo.sh                 # full pipeline, report saved locally
#   SLEUTH_GITHUB_REPO=riswandi98/sprite-recon-agent bash demo.sh
#                                # also files the report as a DRAFT issue
set -euo pipefail
cd "$(dirname "$0")"

echo "=== Sleuth demo -- target: vulnweb.com (Acunetix demo site) ==="
python3 -m sleuth.cli status
echo

ARGS=(run --target vulnweb.com --out runs/demo)
if [ -n "${SLEUTH_GITHUB_REPO:-}" ]; then
  ARGS+=(--github-draft "$SLEUTH_GITHUB_REPO")
fi
python3 -m sleuth.cli "${ARGS[@]}"

echo
echo "=== Report (first 60 lines) ==="
head -60 runs/demo/TRIAGE-REPORT.md
echo
echo "=== Full report: runs/demo/TRIAGE-REPORT.md ==="
echo "DRAFT ONLY -- nothing was submitted to any program."
