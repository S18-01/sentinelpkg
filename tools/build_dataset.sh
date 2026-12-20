#!/usr/bin/env bash
# Build a real evaluation dataset: known-malicious samples + popular legitimate packages.
#
# !!! SAFETY !!!
# Malicious samples are LIVE MALWARE. Run this only inside a disposable VM or
# container with no credentials, no SSH keys, no cloud tokens and no access to
# your home directory. Never `pip install` / `npm install` anything from the
# output directory. sentinelpkg only reads files; it never executes them.
#
#   docker run --rm -it -v "$PWD":/work -w /work --network bridge golang:1.24 bash
#   apt-get update && apt-get install -y python3-pip npm unzip git
#   N_MALICIOUS=100 N_BENIGN=100 ./tools/build_dataset.sh data/real
#
# Sources
#   malicious: DataDog/malicious-software-packages-dataset (zips encrypted with
#              the password "infected", as is convention for malware samples)
#   benign:    top PyPI packages (hugovk/top-pypi-packages) and popular npm packages,
#              downloaded as source archives without installing them
#
# The repository layouts of these sources can change; check the paths below
# against the upstream READMEs if a step finds nothing.
set -euo pipefail

OUT="${1:-data/real}"
N_MAL="${N_MALICIOUS:-100}"
N_BEN="${N_BENIGN:-100}"
WORK="$(mktemp -d)"
mkdir -p "$OUT"
LABELS="$OUT/labels.json"
echo "[" > "$LABELS"
first=1
add_label() {  # name label source
  [ $first -eq 1 ] && first=0 || echo "," >> "$LABELS"
  printf '  {"name": "%s", "label": "%s", "source": "%s"}' "$1" "$2" "$3" >> "$LABELS"
}

echo "== malicious samples (Datadog dataset)"
git clone --depth 1 https://github.com/DataDog/malicious-software-packages-dataset "$WORK/dd" >/dev/null 2>&1
mapfile -t zips < <(find "$WORK/dd/samples" -name '*.zip' | shuf -n "$N_MAL" --random-source=<(yes))
for z in "${zips[@]}"; do
  eco=$(echo "$z" | grep -oE 'samples/(pypi|npm)' | cut -d/ -f2)
  name="mal-${eco}-$(basename "$z" .zip | tr -c 'A-Za-z0-9._-' '_')"
  dest="$OUT/$name"
  mkdir -p "$dest"
  if unzip -q -P infected "$z" -d "$dest" 2>/dev/null; then
    # Samples are often nested archives (.tar.gz / .whl / .tgz): extract, never install.
    find "$dest" \( -name '*.tar.gz' -o -name '*.tgz' \) -exec tar -xzf {} -C "$dest" \; -delete 2>/dev/null || true
    find "$dest" -name '*.whl' -exec unzip -q -o {} -d "$dest" \; -delete 2>/dev/null || true
    add_label "$name" malicious "datadog:${z#"$WORK/dd/"}"
  else
    rm -rf "$dest"
  fi
done

echo "== benign PyPI packages (source distributions, not installed)"
curl -sSL https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json \
  | python3 -c "import json,sys; [print(r['project']) for r in json.load(sys.stdin)['rows'][:$((N_BEN/2))]]" \
  > "$WORK/pypi.txt"
while read -r pkg; do
  d="$WORK/pypi-dl/$pkg"; mkdir -p "$d"
  if pip download --no-deps --no-binary :all: --no-build-isolation -q -d "$d" "$pkg" 2>/dev/null; then
    f=$(find "$d" -type f | head -1)
    name="ben-pypi-$pkg"; mkdir -p "$OUT/$name"
    case "$f" in
      *.tar.gz) tar -xzf "$f" -C "$OUT/$name" ;;
      *.zip) unzip -q "$f" -d "$OUT/$name" ;;
      *) rm -rf "$OUT/$name"; continue ;;
    esac
    add_label "$name" benign "pypi:$(basename "$f")"
  fi
done < "$WORK/pypi.txt"

echo "== benign npm packages (npm pack, not installed)"
NPM_TOP=(react lodash express axios chalk commander debug uuid moment typescript webpack eslint jest
         vue next dotenv yargs semver glob minimist rxjs tslib ws body-parser cors classnames
         prop-types redux zod date-fns inquirer ora nodemon prettier rimraf mkdirp esbuild vite
         postcss tailwindcss sass mongoose pg mysql2 sequelize jsonwebtoken bcrypt socket.io
         node-fetch cheerio)
for pkg in "${NPM_TOP[@]:0:$((N_BEN/2))}"; do
  (cd "$WORK" && npm pack "$pkg" --silent >/dev/null 2>&1) || continue
  tgz=$(ls -t "$WORK"/*.tgz | head -1)
  name="ben-npm-$(echo "$pkg" | tr -c 'A-Za-z0-9._-' '_')"; mkdir -p "$OUT/$name"
  tar -xzf "$tgz" -C "$OUT/$name" && rm -f "$tgz"
  add_label "$name" benign "npm:$pkg"
done

echo "" >> "$LABELS"; echo "]" >> "$LABELS"
rm -rf "$WORK"
echo "dataset ready: $OUT ($(grep -c '"label"' "$LABELS") cases)"
echo "next: go run ./cmd/sentinelpkg eval --dataset $OUT --out results/static.json"
