#!/usr/bin/env bash
# Scores Argus against OWASP BenchmarkJava at a pinned commit.
# Usage: benchmarks/run.sh [argus benchmark flags, e.g. --split even --json out.json]
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
suite="${BENCHMARK_DIR:-$root/benchmarks/BenchmarkJava}"
commit=86d670ff5ef683a73ba81926c7ba69412e77d364

if [ ! -d "$suite/.git" ]; then
  git init -q "$suite"
  git -C "$suite" remote add origin https://github.com/OWASP-Benchmark/BenchmarkJava.git
fi
if [ "$(git -C "$suite" rev-parse -q --verify HEAD || true)" != "$commit" ]; then
  git -C "$suite" fetch -q --depth 1 origin "$commit"
  git -C "$suite" checkout -q "$commit"
fi
cargo run -q --release --manifest-path "$root/Cargo.toml" -p argus -- benchmark "$suite" "$@"
