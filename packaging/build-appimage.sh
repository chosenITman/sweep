#!/usr/bin/env bash
# Build a compact, standalone Sweep-x86_64.AppImage using linuxdeploy and
# linuxdeploy-plugin-qt (bundling Qt 6 Core, Gui, Qml, Quick, Svg, Network,
# PrintSupport, and DBus).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${ARCH:-$(uname -m)}"
BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/build-appimage}"
APPDIR="${APPDIR:-$BUILD_DIR/AppDir}"
TOOLS_DIR="${APPIMAGE_TOOLS_DIR:-$BUILD_DIR/tools}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist}"

if [[ "$ARCH" != "x86_64" ]]; then
  echo "error: AppImage packaging currently supports x86_64 (detected: $ARCH)" >&2
  exit 1
fi

find_qmake6() {
  for cand in "${QMAKE:-}" qmake6 /usr/lib/qt6/bin/qmake /usr/lib/x86_64-linux-gnu/qt6/bin/qmake /usr/lib64/qt6/bin/qmake qmake; do
    [[ -n "$cand" ]] || continue
    if command -v "$cand" >/dev/null 2>&1; then
      local bin
      bin="$(command -v "$cand")"
      if "$bin" -query QT_VERSION 2>/dev/null | grep -q '^6\.'; then
        echo "$bin"
        return 0
      fi
    elif [[ -x "$cand" ]] && "$cand" -query QT_VERSION 2>/dev/null | grep -q '^6\.'; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

download_tool() {
  local name="$1" url="$2" dest="$TOOLS_DIR/$1"
  if [[ -x "$dest" ]]; then
    echo "$dest"
    return 0
  fi
  mkdir -p "$TOOLS_DIR"
  echo "==> Downloading $name..." >&2
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$dest.tmp" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest.tmp" "$url"
  else
    echo "error: curl or wget is required to download $name" >&2
    exit 1
  fi
  chmod +x "$dest.tmp"
  mv "$dest.tmp" "$dest"
  echo "$dest"
}

QMAKE_BIN="$(find_qmake6)" || {
  echo "error: Qt 6 qmake (qmake6) not found in PATH or standard Qt6 directories" >&2
  exit 1
}
QT_PLUGINS_DIR="$("$QMAKE_BIN" -query QT_INSTALL_PLUGINS)"
QT_LIBS_DIR="$("$QMAKE_BIN" -query QT_INSTALL_LIBS)"

# Locate or download linuxdeploy & linuxdeploy-plugin-qt (FUSE-free friendly).
LINUXDEPLOY="${LINUXDEPLOY:-$(command -v linuxdeploy || true)}"
if [[ -z "$LINUXDEPLOY" ]]; then
  LINUXDEPLOY="$(download_tool \
    linuxdeploy-x86_64.AppImage \
    https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage)"
fi

LINUXDEPLOY_QT="${LINUXDEPLOY_PLUGIN_QT:-$(command -v linuxdeploy-plugin-qt || true)}"
if [[ -z "$LINUXDEPLOY_QT" ]]; then
  LINUXDEPLOY_QT="$(download_tool \
    linuxdeploy-plugin-qt-x86_64.AppImage \
    https://github.com/linuxdeploy/linuxdeploy-plugin-qt/releases/download/continuous/linuxdeploy-plugin-qt-x86_64.AppImage)"
fi

# Ensure linuxdeploy discovers linuxdeploy-plugin-qt on PATH.
if [[ "$(basename "$LINUXDEPLOY_QT")" != "linuxdeploy-plugin-qt" ]]; then
  mkdir -p "$TOOLS_DIR"
  ln -sf "$LINUXDEPLOY_QT" "$TOOLS_DIR/linuxdeploy-plugin-qt"
  export PATH="$TOOLS_DIR:$(dirname "$LINUXDEPLOY_QT"):$PATH"
else
  export PATH="$(dirname "$LINUXDEPLOY_QT"):$PATH"
fi

echo "==> Configuring and building Sweep (Release, LTO, no tests)..."
rm -rf "$APPDIR"
cmake -S "$ROOT_DIR" -B "$BUILD_DIR" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr \
  -DSWEEP_BUILD_TESTS=OFF \
  -DSWEEP_ENABLE_LTO=ON
cmake --build "$BUILD_DIR" -j"$(nproc)"
DESTDIR="$APPDIR" cmake --install "$BUILD_DIR"

if command -v strip >/dev/null 2>&1; then
  strip --strip-unneeded "$APPDIR/usr/bin/sweep"
fi

# Collect only the Qt 6 plugin subdirectories that exist in this Qt installation
# (SVG icons, CUPS PrintSupport, TLS/OpenSSL, Wayland/XCB, desktop themes).
EXTRA_PLUGINS=()
for plugin_dir in \
  iconengines \
  imageformats \
  printsupport \
  tls \
  networkinformation \
  platformthemes \
  wayland-shell-integration \
  wayland-decoration-client \
  wayland-graphics-integration-client
do
  if [[ -d "$QT_PLUGINS_DIR/$plugin_dir" ]]; then
    EXTRA_PLUGINS+=("$plugin_dir")
  fi
done

# Pre-deploy Qt6Svg so qsvgicon/qsvg imageformats work on distros without qt6-svg.
DEPLOY_ARGS=(
  --appdir "$APPDIR"
  -e "$APPDIR/usr/bin/sweep"
  -d "$APPDIR/usr/share/applications/sweep.desktop"
  -i "$APPDIR/usr/share/icons/hicolor/scalable/apps/sweep.svg"
)
if [[ -f "$QT_LIBS_DIR/libQt6Svg.so.6" ]]; then
  DEPLOY_ARGS+=(-l "$QT_LIBS_DIR/libQt6Svg.so.6")
fi

mkdir -p "$OUT_DIR"
OUTPUT_IMAGE="$OUT_DIR/Sweep-${ARCH}.AppImage"
rm -f "$OUTPUT_IMAGE"

export APPIMAGE_EXTRACT_AND_RUN=1
export QMAKE="$QMAKE_BIN"
export QML_SOURCES_PATHS="$ROOT_DIR/src"
export EXTRA_QT_PLUGINS="$(IFS=';'; echo "${EXTRA_PLUGINS[*]}")"
export ARCH
export OUTPUT="$OUTPUT_IMAGE"

echo "==> Bundling Qt 6 runtime into $APPDIR..."
"$LINUXDEPLOY" "${DEPLOY_ARGS[@]}" --plugin qt

# Trim bulky non-runtime artifacts if any slipped into AppDir.
rm -rf \
  "$APPDIR/usr/include" \
  "$APPDIR/usr/lib/cmake" \
  "$APPDIR/usr/lib/pkgconfig" \
  "$APPDIR/usr/share/doc" \
  "$APPDIR/usr/share/man" \
  "$APPDIR/usr/plugins/imageformats/libqjp2.so" \
  "$APPDIR/usr/plugins/imageformats/libqmng.so" \
  "$APPDIR/usr/plugins/imageformats/libqtiff.so" \
  "$APPDIR/usr/plugins/imageformats/libqwebp.so" \
  "$APPDIR/usr/plugins/imageformats/libqwbmp.so" \
  "$APPDIR/usr/plugins/imageformats/libqico.so" \
  "$APPDIR/usr/plugins/imageformats/libqicns.so" \
  "$APPDIR/usr/plugins/imageformats/libqgif.so" \
  "$APPDIR/usr/plugins/imageformats/libqtga.so" \
  "$APPDIR/usr/plugins/imageformats/libqpdf.so"

echo "==> Packing $OUTPUT_IMAGE..."
"$LINUXDEPLOY" --appdir "$APPDIR" --output appimage
chmod +x "$OUTPUT_IMAGE"

echo "==> Built: $OUTPUT_IMAGE ($(du -h "$OUTPUT_IMAGE" | cut -f1))"
