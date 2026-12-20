#!/usr/bin/env bash
# Offline real-world false-positive check: scan every package installed in a
# Python environment. They are legitimate, so every "malicious" verdict is a
# false positive.   usage: tools/realworld/site_packages.sh [site-packages-dir]
set -euo pipefail
SITE="${1:-$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
for d in "$SITE"/*/; do
  n="$(basename "$d")"
  case "$n" in *.dist-info|*.egg-info|__pycache__|_distutils_hack) continue ;; esac
  cp -r "$d" "$WORK/$n"
done
go run ./cmd/sentinelpkg batch "$WORK" --out results/site-packages.jsonl --summary results/site-packages-summary.json || true
python3 - <<'PY'
import json
rs = [json.loads(l) for l in open("results/site-packages.jsonl")]
bad = [r for r in rs if r.get("verdict") == "malicious"]
print(f"{len(rs)} packages, {sum(r['files_scanned'] for r in rs)} files, {len(bad)} flagged ({len(bad)/max(len(rs),1):.1%})")
for r in bad:
    print("  ", r["package"], r.get("rules"))
PY
