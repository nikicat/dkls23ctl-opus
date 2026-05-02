#!/usr/bin/env bash
# Build and run all QA scripts in this folder.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

echo "[+] cargo build"
cargo build --quiet

echo "[+] cargo test --test integration"
cargo test --test integration --quiet -- --test-threads=1

for s in test_singleton.sh test_threshold.sh test_reshare.sh; do
  echo "[+] $s"
  bash "$ROOT/scripts/$s"
done

echo "[+] all scripts passed"
