#!/bin/sh
# Universal POSIX installer for Sweep (AppImage from GitHub Releases).
# Usage:
#   curl -fsSL https://github.com/chosenITman/sweep/releases/latest/download/install.sh | sh
#   sh install.sh [--version v1.1.1] [--yes | --no-setcap] [--uninstall]
set -eu

REPO="${SWEEP_REPO:-chosenITman/sweep}"
VERSION="${SWEEP_VERSION:-latest}"
ASSET="Sweep-x86_64.AppImage"
CHECKSUMS="SHA256SUMS.txt"
SETCAP_MODE="${SWEEP_SETCAP:-prompt}"
UNINSTALL=0

usage() {
  cat <<'EOF'
Sweep universal Linux installer

Usage:
  install.sh [options]

Options:
  --version <tag>   Install a specific GitHub release tag (e.g. v1.1.1; default: latest)
  --yes             Non-interactive install (accepted for script compatibility)
  --no-setcap       Skip capability notice (accepted for script compatibility)
  --uninstall       Remove installed Sweep binary, desktop entry, and icon
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "error: --version requires an argument" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    --yes)
      SETCAP_MODE="yes"
      shift
      ;;
    --no-setcap)
      SETCAP_MODE="no"
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -eq 0 ]; then
  BIN_DIR="${SWEEP_BIN_DIR:-/usr/local/bin}"
  LIB_DIR="${SWEEP_LIB_DIR:-/usr/local/lib/sweep}"
  DATA_DIR="${SWEEP_DATA_DIR:-/usr/local/share}"
else
  BIN_DIR="${SWEEP_BIN_DIR:-$HOME/.local/bin}"
  LIB_DIR="${SWEEP_LIB_DIR:-$HOME/.local/lib/sweep}"
  DATA_DIR="${SWEEP_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}}"
fi

BIN_PATH="$BIN_DIR/sweep"
DESKTOP_PATH="$DATA_DIR/applications/sweep.desktop"
ICON_PATH="$DATA_DIR/icons/hicolor/scalable/apps/sweep.svg"

refresh_desktop_caches() {
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DATA_DIR/applications" >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t "$DATA_DIR/icons/hicolor" >/dev/null 2>&1 || true
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  rm -rf "$BIN_PATH" "$LIB_DIR" "$DESKTOP_PATH" "$ICON_PATH"
  refresh_desktop_caches
  echo "Removed Sweep from $BIN_PATH"
  exit 0
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "error: prebuilt AppImage requires x86_64 (detected: $ARCH). Build from source with CMake instead." >&2
  exit 1
fi

fetch() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "error: curl or wget is required" >&2
    exit 1
  fi
}

verify_sha256() {
  file="$1"
  sums_file="$2"
  asset_name="$3"
  expected="$(awk -v name="$asset_name" '$2 == name || $2 == ("*" name) { print $1; exit }' "$sums_file")"
  [ -n "$expected" ] || return 0
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{ print $1 }')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{ print $1 }')"
  else
    echo "warning: sha256sum not found; skipping checksum verification" >&2
    return 0
  fi
  if [ "$actual" != "$expected" ]; then
    echo "error: SHA-256 mismatch for $asset_name" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    exit 1
  fi
  echo "==> Verified SHA-256 checksum."
}

if [ -n "${SWEEP_BASE_URL:-}" ]; then
  BASE_URL="${SWEEP_BASE_URL%/}"
  RAW_REF="main"
elif [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/$REPO/releases/latest/download"
  RAW_REF="main"
else
  BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
  RAW_REF="$VERSION"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sweep-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

echo "==> Downloading $ASSET from $REPO ($VERSION)..."
fetch "$BASE_URL/$ASSET" "$TMP_DIR/$ASSET"

if fetch "$BASE_URL/$CHECKSUMS" "$TMP_DIR/$CHECKSUMS" 2>/dev/null; then
  verify_sha256 "$TMP_DIR/$ASSET" "$TMP_DIR/$CHECKSUMS" "$ASSET"
fi

mkdir -p "$BIN_DIR" "$(dirname "$DESKTOP_PATH")" "$(dirname "$ICON_PATH")"
chmod 755 "$TMP_DIR/$ASSET"

# Probe whether unprivileged FUSE works on this host.
# Note: running an AppImage as root (e.g. via sudo) can mount /dev/fuse via
# mount(2) directly even when fusermount/fusermount3 is missing, which would
# then fail for normal users. Always require fusermount(3) and probe as
# $SUDO_USER when invoked under sudo.
has_fusermount() {
  for cand in fusermount3 fusermount /usr/bin/fusermount3 /usr/bin/fusermount /bin/fusermount3 /bin/fusermount; do
    if command -v "$cand" >/dev/null 2>&1 || [ -x "$cand" ]; then
      return 0
    fi
  done
  return 1
}

can_run_appimage_fuse() {
  appimage="$1"
  has_fusermount || return 1
  [ -c /dev/fuse ] || return 1
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && command -v su >/dev/null 2>&1; then
    case "$appimage" in
      *\'*) return 1 ;;
    esac
    chmod 755 "$TMP_DIR"
    rc=0
    su "$SUDO_USER" -s /bin/sh -c "'$appimage' --version >/dev/null 2>&1" || rc=$?
    chmod 700 "$TMP_DIR"
    return "$rc"
  fi
  "$appimage" --version >/dev/null 2>&1
}

EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
if can_run_appimage_fuse "$TMP_DIR/$ASSET"; then
  rm -rf "$LIB_DIR" "$BIN_PATH"
  mv -f "$TMP_DIR/$ASSET" "$BIN_PATH"

  SRC_DESKTOP="$EXTRACT_DIR/squashfs-root/usr/share/applications/sweep.desktop"
  SRC_ICON="$EXTRACT_DIR/squashfs-root/usr/share/icons/hicolor/scalable/apps/sweep.svg"
  (
    cd "$EXTRACT_DIR"
    APPIMAGE_EXTRACT_AND_RUN=1 "$BIN_PATH" --appimage-extract "usr/share/applications/sweep.desktop" >/dev/null 2>&1 || true
    APPIMAGE_EXTRACT_AND_RUN=1 "$BIN_PATH" --appimage-extract "usr/share/icons/hicolor/scalable/apps/sweep.svg" >/dev/null 2>&1 || true
  )
else
  echo "==> FUSE unavailable for unprivileged users; installing extracted runtime to $LIB_DIR..."
  (
    cd "$EXTRACT_DIR"
    "$TMP_DIR/$ASSET" --appimage-extract >/dev/null 2>&1
  )
  mkdir -p "$(dirname "$LIB_DIR")"
  rm -rf "$LIB_DIR" "$BIN_PATH"
  mv "$EXTRACT_DIR/squashfs-root" "$LIB_DIR"
  chmod -R a+rX "$LIB_DIR"
  cat > "$BIN_PATH" <<EOF
#!/bin/sh
exec "$LIB_DIR/AppRun" "\$@"
EOF
  chmod 755 "$BIN_PATH"

  SRC_DESKTOP="$LIB_DIR/usr/share/applications/sweep.desktop"
  SRC_ICON="$LIB_DIR/usr/share/icons/hicolor/scalable/apps/sweep.svg"
fi

if [ ! -f "$SRC_DESKTOP" ] || [ ! -f "$SRC_ICON" ]; then
  SRC_DESKTOP="$TMP_DIR/sweep.desktop"
  SRC_ICON="$TMP_DIR/sweep.svg"
  fetch "https://raw.githubusercontent.com/$REPO/$RAW_REF/share/sweep.desktop" "$SRC_DESKTOP"
  fetch "https://raw.githubusercontent.com/$REPO/$RAW_REF/share/sweep.svg" "$SRC_ICON"
fi

# Point Exec= at the installed path so GUI launchers work even if ~/.local/bin is not in PATH.
sed "s|^Exec=.*|Exec=$BIN_PATH|" "$SRC_DESKTOP" > "$DESKTOP_PATH"
cp -f "$SRC_ICON" "$ICON_PATH"
chmod 644 "$DESKTOP_PATH" "$ICON_PATH"
refresh_desktop_caches

echo "==> Installed Sweep to $BIN_PATH"
echo "    Desktop entry: $DESKTOP_PATH"
echo "    Icon:          $ICON_PATH"

# Note: file capabilities (setcap cap_net_raw+ep) are intentionally NOT applied
# to the bundled AppImage or extracted runtime because Linux AT_SECURE disables
# $ORIGIN/LD_LIBRARY_PATH on capability-bearing binaries and execve drops
# non-ambient caps across the AppImage runtime stub.
if [ "$SETCAP_MODE" != "no" ]; then
  echo "    Note: Standard LAN discovery runs unprivileged. For optional active"
  echo "          AF_PACKET duplicate-IP probing, run with sudo (or use a native"
  echo "          AUR/CMake build with: sudo setcap cap_net_raw+ep /usr/bin/sweep)."
fi

case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo ""
    echo "Note: $BIN_DIR is not in your PATH. Add it to your shell profile:"
    echo "  export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac
