#!/bin/sh

# Keep the body inside a function so a streamed download is fully parsed
# before anything is installed.
main() {
  set -eu

  repo=${IPASBASE_LOCAL_AUTH_REPO:-iPASBase-Store/ipasbase-local-auth}
  releases_url=${IPASBASE_LOCAL_AUTH_RELEASES_URL:-https://github.com/$repo/releases}
  tag=${IPASBASE_LOCAL_AUTH_TAG:-}
  if [ -n "$tag" ]; then
    case "$tag" in
      *[!0-9A-Za-z._-]*|.*|*.|*..*) echo "Invalid IPASBASE_LOCAL_AUTH_TAG: $tag" >&2; exit 1 ;;
    esac
  fi

  say() { printf '%s\n' "$*"; }
  fail() { printf '%s\n' "$*" >&2; exit 1; }

  kernel=$(uname -s)
  case "$kernel" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "Unsupported operating system: $kernel. On Windows use install/windows.ps1." ;;
  esac
  machine=$(uname -m)
  case "$machine" in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    i[36]86) arch=386 ;;
    *) fail "Unsupported architecture: $machine" ;;
  esac
  case "$os-$arch" in
    # iSH on iOS/iPadOS emulates 32-bit x86 Linux.
    linux-386) target=ios-ish ;;
    linux-amd64|linux-arm64|darwin-amd64|darwin-arm64) target=$os-$arch ;;
    *) fail "Unsupported platform: $os/$arch" ;;
  esac

  bin_dir=${IPASBASE_LOCAL_AUTH_INSTALL_DIR:-$HOME/.local/bin}
  # Termux keeps user commands in PREFIX/bin, which is already on PATH.
  if [ -z "${IPASBASE_LOCAL_AUTH_INSTALL_DIR:-}" ] && [ -n "${TERMUX_VERSION:-}" ] && [ -n "${PREFIX:-}" ]; then
    bin_dir=$PREFIX/bin
  fi
  dest=$bin_dir/ipasbase-local-auth
  [ -e "$dest" ] && [ ! -f "$dest" ] && fail "The executable path is not a file: $dest"
  updating=false
  [ -f "$dest" ] && updating=true

  if command -v curl >/dev/null 2>&1; then
    downloader=curl
  elif command -v wget >/dev/null 2>&1; then
    downloader=wget
    say 'curl not found; continuing with wget...'
  else
    fail 'curl or wget is required'
  fi
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
    fail 'sha256sum or shasum is required'
  sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi
  }
  download() {
    if [ "$downloader" = curl ]; then curl -fsSL --retry 3 -o "$2" "$1"; else wget -q -O "$2" "$1"; fi
  }

  tmp_dir=$(mktemp -d)
  staged=
  trap 'rm -rf -- "$tmp_dir" ${staged:+"$staged"}' 0
  trap 'exit 1' HUP INT TERM

  if [ -n "$tag" ]; then
    release=$releases_url/download/$tag
  else
    say 'Checking the latest release...'
    release=$releases_url/latest/download
  fi
  download "$release/SHA256SUMS" "$tmp_dir/SHA256SUMS" || fail 'Could not download release checksums'

  archive=
  while read -r sum name; do
    case "$name" in
      ipasbase-local-auth-v*-"$target".tar.gz)
        archive=$name expected=$sum
        break
        ;;
    esac
  done <"$tmp_dir/SHA256SUMS"
  [ -n "$archive" ] || fail "The release has no archive for $target"
  case "$archive" in
    *[!0-9A-Za-z._-]*) fail "Unexpected archive name: $archive" ;;
  esac
  # The archive name carries the version, while the git tag is whatever the
  # release was cut from, so the download keeps using the base above.
  label=${tag:-${archive#ipasbase-local-auth-}}
  label=${label%-"$target".tar.gz}

  if [ "$updating" = true ]; then action=Updating; else action=Installing; fi
  say "$action $label ($target)"
  download "$release/$archive" "$tmp_dir/$archive" || {
    if [ "$downloader" = wget ] && [ "$target" = ios-ish ]; then
      printf '%s\n' 'BusyBox wget on iSH can fail on the release redirect; run "apk add curl" and try again.' >&2
    fi
    fail "Could not download $archive"
  }
  say 'Verifying checksum...'
  actual=$(sha256 "$tmp_dir/$archive") || fail 'sha256sum or shasum failed'
  [ "${actual%% *}" = "$expected" ] || fail 'Checksum mismatch; the existing installation was not changed'

  say 'Extracting binary...'
  mkdir -p "$bin_dir"
  staged=$(mktemp "$bin_dir/.ipasbase-local-auth.XXXXXX")
  tar -xzOf "$tmp_dir/$archive" ipasbase-local-auth >"$staged" && [ -s "$staged" ] ||
    fail "Could not extract ipasbase-local-auth from $archive; the existing installation was not changed"
  chmod 755 "$staged"
  mv -f -- "$staged" "$dest"
  staged=

  if [ "$updating" = true ]; then say "Updated: $dest"; else say "Installed: $dest"; fi
  if [ "$target" = ios-ish ] && [ -f /proc/ish/version ]; then
    say 'In iSH allow location and local network access when iOS asks, then keep this'
    say 'terminal in the foreground and open the printed http://127.0.0.1:5101 page in Safari.'
  fi
  case ":$PATH:" in
    *":$bin_dir:"*) say 'Run: ipasbase-local-auth' ;;
    *)
      say "Run: $dest"
      say "Optional: add $bin_dir to PATH to run ipasbase-local-auth directly."
      ;;
  esac
}

main "$@"
