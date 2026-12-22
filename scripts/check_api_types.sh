#!/usr/bin/env bash
# Fail when the committed API types are not what the published spec generates.
#
# Run before a release, and by release.yml: from 2026-11-09 to 2026-12-18 the
# weekly sync could not open its PR, and a check that never opened the SDK's
# types went on saying they matched. Not run on every PR, because the spec
# moves with each platform release and would fail changes that did not move it.
#
#   bash scripts/check_api_types.sh               # against the published spec
#   bash scripts/check_api_types.sh spec.json     # against a file
#
# It regenerates in place, so when it fails the fix is already in the working
# tree: review it, note any removed name in CHANGELOG.md, and commit.
set -euo pipefail
cd "$(dirname "$0")/.."

types="promptguard/generated/"
if [ -n "$(git status --porcelain -- "$types")" ]; then
  echo "error: $types has uncommitted changes; commit or discard them first." >&2
  exit 2
fi

spec="${1:-}"
if [ -z "$spec" ]; then
  spec="$(mktemp -d)/openapi-developer.json"
  curl --retry 3 --retry-delay 2 --fail --silent --show-error -o "$spec" \
    "https://docs.promptguard.co/api-reference/openapi-developer.json"
fi

python scripts/generate_types_from_spec.py "$spec"
# The generator's output is not formatted, and the committed file is.
ruff format --quiet "$types"

if [ -n "$(git status --porcelain -- "$types")" ]; then
  git --no-pager diff --stat -- "$types"
  echo "error: the API types are behind the published spec. They are regenerated in $types: commit them." >&2
  exit 1
fi
echo "API types match the published spec."
