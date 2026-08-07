#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${PYTHON_BIN:-python3}"

cd -- "$repo_root"
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"

"$python_bin" -m compileall -q src/antiware_ios tests
"$python_bin" -m unittest discover -s tests -v
"$python_bin" -m antiware_ios validate-rules rules/example-rules.json
"$python_bin" -m antiware_ios --help

if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git diff --check
fi

printf '%s\n' "Quality gates passed. Review the full diff and coverage warnings before completing the iteration."
