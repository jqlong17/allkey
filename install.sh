#!/bin/sh
# One-line installer for allkey (macOS Apple Silicon & Linux x86_64/ARM64).
# Usage:
#   curl -q --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/install.sh | sh
#
# Optional environment variables:
#   ALLKEY_VERSION      Release version to install (e.g. v0.7.0 or 0.7.0; default: latest)
#   ALLKEY_INSTALL_DIR  Target directory (default: $HOME/.local/bin)

set -eu

REPO="jqlong17/allkey"

err() {
  printf 'allkey install error: %s\n' "$1" >&2
  exit 1
}

download() {
  curl -q --proto '=https' --tlsv1.2 -fsSL "$1" -o "$2"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}'
  else
    err "sha256sum, shasum, or openssl is required for checksum verification"
  fi
}

detect_asset() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}/${arch}" in
    Darwin/arm64)
      printf 'allkey-macos-arm64'
      ;;
    Darwin/x86_64)
      err "prebuilt macOS Intel (x86_64) binary is not published yet; build from source with 'cargo build --release --locked' (requires Swift and macOS 14+ SDK)"
      ;;
    Linux/x86_64 | Linux/amd64)
      printf 'allkey-linux-x86_64'
      ;;
    Linux/aarch64 | Linux/arm64)
      printf 'allkey-linux-arm64'
      ;;
    *)
      err "unsupported platform: ${os}/${arch}"
      ;;
  esac
}

is_version() {
  printf '%s\n' "$1" | awk 'NR != 1 || !/^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$/ { exit 1 }'
}

main() {
  asset="$(detect_asset)"
  archive="${asset}.tar.gz"
  install_dir="${ALLKEY_INSTALL_DIR:-${HOME}/.local/bin}"
  [ -n "$install_dir" ] || err "ALLKEY_INSTALL_DIR cannot be empty"

  command -v curl >/dev/null 2>&1 || err "curl is required for HTTPS downloads"
  command -v tar >/dev/null 2>&1 || err "tar is required"
  command -v mktemp >/dev/null 2>&1 || err "mktemp is required"
  command -v awk >/dev/null 2>&1 || err "awk is required"

  version="${ALLKEY_VERSION:-latest}"
  if [ "$version" = latest ]; then
    base_url="https://github.com/$REPO/releases/latest/download"
  else
    version="${version#v}"
    is_version "$version" || err "invalid ALLKEY_VERSION (expected e.g. v0.7.0 or latest)"
    base_url="https://github.com/$REPO/releases/download/v$version"
  fi

  tmp_dir="$(mktemp -d)"
  staged=""
  cleanup() {
    rm -rf "$tmp_dir"
    if [ -n "$staged" ]; then
      rm -f "$staged"
    fi
  }
  trap cleanup EXIT HUP INT TERM

  printf 'Downloading %s...\n' "$archive"
  download "${base_url}/${archive}" "${tmp_dir}/${archive}"
  download "${base_url}/SHA256SUMS.txt" "${tmp_dir}/SHA256SUMS.txt"

  expected="$(awk -v f="$archive" '($2 == f || $2 == "*" f) { print $1; exit }' "${tmp_dir}/SHA256SUMS.txt" | tr 'A-F' 'a-f')"
  printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' \
    || err "missing or invalid SHA-256 entry for ${archive} in SHA256SUMS.txt"

  actual="$(sha256_file "${tmp_dir}/${archive}" | tr 'A-F' 'a-f')"
  if [ "$expected" != "$actual" ]; then
    err "SHA-256 mismatch for ${archive} (expected ${expected}, got ${actual})"
  fi

  tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" "$asset"
  extracted="${tmp_dir}/${asset}"
  [ -f "$extracted" ] && [ ! -L "$extracted" ] \
    || err "expected regular binary '${asset}' not found in archive"

  mkdir -p -- "$install_dir"
  install_dir="$(CDPATH='' cd -P -- "$install_dir/" && pwd -P)"
  dest="${install_dir}/allkey"
  [ ! -d "$dest" ] && [ ! -L "$dest" ] || err "refusing directory or symlink: $dest"
  staged="$(mktemp "${install_dir}/.allkey.tmp.XXXXXX")"
  cp "$extracted" "$staged"
  chmod 0755 "$staged"

  reported="$("$staged" --version </dev/null)" || err "candidate failed --version"
  reported_version="${reported#allkey }"
  [ "$reported" = "allkey $reported_version" ] && is_version "$reported_version" \
    || err "invalid allkey --version output"
  [ "$version" = latest ] || [ "$reported_version" = "$version" ] \
    || err "expected allkey $version, got $reported"

  mv -f "$staged" "$dest"
  staged=""

  printf 'Installed %s (%s)\n' "$dest" "$reported"

  case "$install_dir" in
    *:*) printf 'Cannot add a directory containing ":" to PATH.\n'; return ;;
  esac
  norm_dir="${install_dir%/}"
  case ":${PATH:-}:" in
    *":${norm_dir}:"* | *":${norm_dir}/:"*) ;;
    *)
      printf '\nNote: %s is not in your PATH. Add it to your shell profile:\n' "$install_dir"
      printf '  export PATH="%s:$PATH"\n' "$(printf '%s' "$install_dir" | sed 's/["$\\`]/\\&/g')"
      ;;
  esac
}

main "$@"
