#!/usr/bin/env bash
# Offline test for scripts/install.sh: the license files shipped in the
# release tarball (LICENSE, NOTICE, THIRD_PARTY_LICENSES.html) must be
# installed next to the binary's prefix, not discarded with the temp dir.
# A fake `curl` on PATH serves a locally built tarball.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

case "$(uname -m)" in
  x86_64 | amd64) TARGET="x86_64-unknown-linux-musl" ;;
  aarch64 | arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *) echo "skip: unsupported arch"; exit 0 ;;
esac
VERSION="v9.9.9-test"

fail() { echo "FAIL: $*" >&2; exit 1; }

# make_release <dir> <with-third-party:yes|no>
make_release() {
  local dir="$1" with_tp="$2" stage="s4logs-${VERSION}-${TARGET}"
  mkdir -p "$dir/$stage"
  printf '#!/bin/sh\necho "s4logs %s"\n' "$VERSION" > "$dir/$stage/s4logs"
  chmod +x "$dir/$stage/s4logs"
  echo "license" > "$dir/$stage/LICENSE"
  echo "notice" > "$dir/$stage/NOTICE"
  echo "readme" > "$dir/$stage/README.md"
  if [ "$with_tp" = yes ]; then echo "<html>tp</html>" > "$dir/$stage/THIRD_PARTY_LICENSES.html"; fi
  tar -czf "$dir/$stage.tar.gz" -C "$dir" "$stage"
  (cd "$dir" && sha256sum "$stage.tar.gz" > "$stage.tar.gz.sha256")
}

# Fake curl: `curl -fsSL -o <out> <url>` copies basename(url) from $FAKE_RELEASE.
mkdir -p "$WORK/fakebin"
cat > "$WORK/fakebin/curl" <<'FAKE'
#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
cp "$FAKE_RELEASE/$(basename "$url")" "$out"
FAKE
chmod +x "$WORK/fakebin/curl"

run_install() {
  PATH="$WORK/fakebin:$PATH" FAKE_RELEASE="$1" S4LOGS_VERSION="$VERSION" \
    HOME="$WORK/home" "${@:2}" sh "$ROOT/scripts/install.sh" >/dev/null 2>"$WORK/stderr" \
    || { cat "$WORK/stderr" >&2; return 1; }
}

# 1. Default layout: ~/.local/bin -> ~/.local/share/doc/s4logs
make_release "$WORK/rel" yes
run_install "$WORK/rel" env
[ -x "$WORK/home/.local/bin/s4logs" ] || fail "binary not installed"
for f in LICENSE NOTICE THIRD_PARTY_LICENSES.html; do
  [ -s "$WORK/home/.local/share/doc/s4logs/$f" ] || fail "default: $f not installed"
done

# 2. Custom bin dir: <prefix>/bin -> <prefix>/share/doc/s4logs
run_install "$WORK/rel" env S4LOGS_INSTALL_DIR="$WORK/prefix/bin"
for f in LICENSE NOTICE THIRD_PARTY_LICENSES.html; do
  [ -s "$WORK/prefix/share/doc/s4logs/$f" ] || fail "prefix: $f not installed"
done

# 3. Explicit S4LOGS_DOC_DIR wins.
run_install "$WORK/rel" env S4LOGS_DOC_DIR="$WORK/docs-here"
[ -s "$WORK/docs-here/THIRD_PARTY_LICENSES.html" ] || fail "S4LOGS_DOC_DIR ignored"

# 4. Older releases without THIRD_PARTY_LICENSES.html still install.
rm -rf "${WORK:?}/rel-old" "${WORK:?}/home"
make_release "$WORK/rel-old" no
run_install "$WORK/rel-old" env
[ -s "$WORK/home/.local/share/doc/s4logs/LICENSE" ] || fail "old release: LICENSE not installed"
[ ! -e "$WORK/home/.local/share/doc/s4logs/THIRD_PARTY_LICENSES.html" ] || fail "old release: unexpected file"

echo "install-docs: all tests passed"
