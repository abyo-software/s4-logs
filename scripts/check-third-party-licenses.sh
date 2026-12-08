#!/usr/bin/env bash
# Verify that docs/THIRD_PARTY_LICENSES.html matches the current dependency
# graph (Cargo.lock) by regenerating it into a temp file and diffing.
#
#   scripts/check-third-party-licenses.sh          # check (CI); exit 1 if stale
#   scripts/check-third-party-licenses.sh --write  # regenerate in place
#
# Feature set: the `s4logs` binary (package s4logs-cli) with default
# features, exactly as release.yml and the Dockerfile build it. Dev-
# dependencies are excluded; targets cover the musl release triples and the
# glibc container build (about.toml).
#
# Requires cargo-about at exactly $CARGO_ABOUT_VERSION: other versions render
# differently and would make the diff noisy. Install with
#   cargo install cargo-about --version 0.9.0 --locked
# Runs offline (no clearlydefined.io lookups) so the output is reproducible.
set -euo pipefail

CARGO_ABOUT_VERSION="0.9.0"
OUT="docs/THIRD_PARTY_LICENSES.html"
ABOUT_ARGS=(-m crates/s4logs-cli/Cargo.toml)

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mode="check"
case "${1:-}" in
  "") ;;
  --write) mode="write" ;;
  *) echo "usage: $0 [--write]" >&2; exit 2 ;;
esac

if ! have="$(cargo about --version 2>/dev/null)"; then
  echo "error: cargo-about not found; install with: cargo install cargo-about --version ${CARGO_ABOUT_VERSION} --locked" >&2
  exit 2
fi
if [ "$have" != "cargo-about ${CARGO_ABOUT_VERSION}" ]; then
  echo "error: need cargo-about ${CARGO_ABOUT_VERSION}, found '${have}'" >&2
  exit 2
fi

# Make sure every crate source is in the local registry, then generate fully
# offline against the locked graph.
cargo fetch --locked >/dev/null

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# render <out.html> <template.hbs> <cargo-about args...>: cargo-about's HTML
# plus the notices it does not render (scripts/third_party_notices.py:
# NOTICE/COPYRIGHT files, bundled-code licenses, real texts where cargo-about
# fell back to a generic template; reviewed upstream copies for crates that
# ship none live in third-party-licenses/<name>-<version>/).
render() {
  local out="$1" hbs="$2"
  shift 2
  cargo about generate --frozen --fail -c about.toml "$@" --format json -o "$out.json"
  cargo about generate --frozen --fail -c about.toml "$@" -o "$out.base" "$hbs"
  python3 scripts/third_party_notices.py "$out.json" "$out.base" third-party-licenses > "$out"
}

python3 scripts/third_party_notices.py --self-test >/dev/null
render "$tmp/THIRD_PARTY_LICENSES.html" about.hbs "${ABOUT_ARGS[@]}"

if [ "$mode" = "write" ]; then
  mkdir -p "$(dirname "$OUT")"
  cp "$tmp/THIRD_PARTY_LICENSES.html" "$OUT"
  echo "wrote $OUT"
  exit 0
fi

if ! diff -u "$OUT" "$tmp/THIRD_PARTY_LICENSES.html"; then
  echo >&2
  echo "error: $OUT is stale; run scripts/check-third-party-licenses.sh --write and commit the result" >&2
  exit 1
fi
echo "$OUT is up to date"
