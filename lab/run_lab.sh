#!/usr/bin/env bash
# Reproduce the "Real results" section of the README.
#   1. download official image layers + two Debian packages (lab/fetch_inputs.py)
#   2. build the install and weaken layers (lab/build_layers.py)
#   3. audit five images, read-only, and compare clean vs weakened
# Output goes to examples/lab/. Needs only Python 3.10+ and internet access for step 1.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
IMG=lab/images
L=lab/work/layers
OUT=examples/lab

$PY lab/fetch_inputs.py
$PY lab/build_layers.py
mkdir -p "$OUT"

audit() {  # name, layers...
  local name=$1; shift
  echo "== $name"
  mkdir -p "$OUT/$name"
  $PY -m baselineaudit audit --image "$@" --name "$name" --out "$OUT/$name" | grep -v '^wrote' | tee "$OUT/$name/summary.txt"
}

for d in debian-trixie-slim ubuntu-24.04 alpine-3.21; do
  audit "$d" "$IMG/$d/layer1.tar.gz"
done
audit debian-server "$IMG/debian-trixie-slim/layer1.tar.gz" "$L/install-ssh-sudo.tar"
audit debian-server-weakened "$IMG/debian-trixie-slim/layer1.tar.gz" "$L/install-ssh-sudo.tar" "$L/weaken.tar"

$PY -m baselineaudit compare "$OUT/debian-server/evidence.csv" "$OUT/debian-server-weakened/evidence.csv" \
  --names debian-server debian-server-weakened | tee "$OUT/compare-server-vs-weakened.md"
cat "$IMG"/*/source.txt > "$OUT/image-sources.txt"
ls "$IMG/debs" >> "$OUT/image-sources.txt"
