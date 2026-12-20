#!/usr/bin/env bash
# CI real-world false-positive gate. Installs popular, legitimate PyPI and npm
# packages (with install scripts disabled) and scans what landed on disk.
# Every "malicious" verdict is a false positive; the job fails above MAX_FPR.
set -euo pipefail
shopt -s nullglob
MAX_FPR="${MAX_FPR:-0.02}"
WORK="$(mktemp -d)"
mkdir -p results "$WORK/py" "$WORK/npm"

python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install --quiet --disable-pip-version-check \
  boto3 requests urllib3 numpy pandas scipy scikit-learn matplotlib cryptography pyyaml \
  django flask fastapi sqlalchemy pydantic jinja2 click rich httpx aiohttp pillow lxml \
  beautifulsoup4 pytest black grpcio protobuf openai anthropic transformers tqdm
SITE="$("$WORK/venv/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
for d in "$SITE"/*/; do
  n="$(basename "$d")"
  case "$n" in *.dist-info|*.egg-info|__pycache__|_distutils_hack) continue ;; esac
  cp -r "$d" "$WORK/py/$n"
done

( cd "$WORK/npm" && npm init -y >/dev/null && npm install --ignore-scripts --no-audit --no-fund --silent \
  express lodash react react-dom axios webpack typescript eslint jest next vue chalk commander \
  dotenv moment dayjs uuid ws socket.io mongoose prisma esbuild vite >/dev/null )
mkdir -p "$WORK/npm-pkgs"
for d in "$WORK/npm/node_modules"/*/; do
  n="$(basename "$d")"
  case "$n" in .bin|.cache) continue ;; esac
  if [[ "$n" == @* ]]; then
    for s in "$d"*/; do cp -r "$s" "$WORK/npm-pkgs/${n}__$(basename "$s")"; done
  else
    cp -r "$d" "$WORK/npm-pkgs/$n"
  fi
done

go build -o "$WORK/sentinelpkg" ./cmd/sentinelpkg
status=0
for eco in py npm-pkgs; do
  "$WORK/sentinelpkg" batch "$WORK/$eco" --out "results/popular-$eco.jsonl" --summary "results/popular-$eco-summary.json" || true
done
python3 - "$MAX_FPR" <<'PY'
import json, sys
max_fpr = float(sys.argv[1])
ok = True
for eco in ("py", "npm-pkgs"):
    rs = [json.loads(l) for l in open(f"results/popular-{eco}.jsonl")]
    bad = [r for r in rs if r.get("verdict") == "malicious"]
    fpr = len(bad) / max(len(rs), 1)
    files = sum(r.get("files_scanned", 0) for r in rs)
    print(f"{eco}: {len(rs)} packages, {files} files, {len(bad)} false positives ({fpr:.2%})")
    for r in bad:
        print("   ", r["package"], r.get("rules"))
    ok &= fpr <= max_fpr
json.dump({"ok": ok}, open("results/popular-gate.json", "w"))
sys.exit(0 if ok else 1)
PY
