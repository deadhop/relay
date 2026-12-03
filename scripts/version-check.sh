#!/usr/bin/env bash
# Fails when what the relay ships changed since BASE but its version did not go up.
# The status page footer and NIP-11 show the version, so two different builds must
# never carry the same one.
#   scripts/version-check.sh origin/main
set -euo pipefail
BASE="${1:?usage: version-check.sh BASE_REF}"
SHIPPED=(src assets Cargo.toml Cargo.lock Dockerfile)

git rev-parse --verify --quiet "$BASE^{commit}" >/dev/null || { echo "version-check: cannot resolve $BASE" >&2; exit 2; }

version_at() { git show "$1:Cargo.toml" | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1; }
OLD="$(version_at "$BASE")"
NEW="$(version_at HEAD)"
[[ -n "$OLD" && -n "$NEW" ]] || { echo "version-check: no version in Cargo.toml" >&2; exit 2; }

if git diff --quiet "$BASE" HEAD -- "${SHIPPED[@]}"; then
  echo "version-check: nothing shipped changed since $BASE (version $NEW)"
  exit 0
fi
if [[ "$OLD" == "$NEW" ]] || [[ "$(printf '%s\n%s\n' "$OLD" "$NEW" | sort -V | tail -1)" != "$NEW" ]]; then
  echo "version-check: shipped files changed since $BASE but the version is $NEW (was $OLD)." >&2
  echo "  Raise version in Cargo.toml (then cargo update -p deadhop-relay); see RELEASING.md." >&2
  git diff --stat "$BASE" HEAD -- "${SHIPPED[@]}" >&2
  exit 1
fi
echo "version-check: $OLD -> $NEW"
