#!/usr/bin/env bash
# Same as run.ps1 for Linux/macOS. Needs internet. Legitimate packages only:
# every "malicious" verdict is a false positive.
set -euo pipefail
TOP="${1:-1000}"
go build -o sentinelpkg ./cmd/sentinelpkg
mkdir -p results
./sentinelpkg fetch --ecosystem pypi --top "$TOP" --out data/pypi-top
./sentinelpkg fetch --ecosystem npm  --top "$TOP" --out data/npm-top
./sentinelpkg batch data/pypi-top --out results/pypi-top.jsonl --summary results/pypi-top-summary.json || true
./sentinelpkg batch data/npm-top  --out results/npm-top.jsonl  --summary results/npm-top-summary.json || true
cat results/pypi-top-summary.json results/npm-top-summary.json
