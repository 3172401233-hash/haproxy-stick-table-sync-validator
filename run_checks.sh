#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON:-python3}"

echo "== compileall =="
"$PYTHON_BIN" -m compileall -q haproxy_stick_table_sync_validator tests run_validator.py

echo "== unittest =="
"$PYTHON_BIN" -m unittest discover -s tests -p 'test_*.py' -v

echo "== pressure =="
"$PYTHON_BIN" -m haproxy_stick_table_sync_validator pressure

echo "== acceptance =="
"$PYTHON_BIN" -m haproxy_stick_table_sync_validator acceptance \
  --output artifacts/acceptance-report.json \
  --load 12000 \
  --seeds 82300

echo "== demo smoke =="
"$PYTHON_BIN" -m haproxy_stick_table_sync_validator demo --load 2000

echo "All HAProxy stick-table sync validator checks passed."
