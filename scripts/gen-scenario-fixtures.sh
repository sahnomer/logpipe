#!/usr/bin/env bash
# Regenerate the deterministic fixtures for scenarios/observability/log-volume-explosion.
# Output is byte-for-byte reproducible (seeded SplitMix64 generator in src/synth).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$here/scenarios/observability/log-volume-explosion}"
cd "$here"
cargo run --quiet --release --bin loggen -- scenario all --out "$out"
