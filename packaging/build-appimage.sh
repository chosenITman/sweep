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

# Collect only the Qt 6 plugins that exist in this Qt installation
# (Wayland & offscreen platforms for GUI + headless PDF/print, SVG icons,
# CUPS PrintSupport, TLS/OpenSSL, desktop themes).
EXTRA_PLATFORMS=()
for plat in libqoffscreen.so libqwayland.so libqwayland-generic.so libqwayland-egl.so; do
  if [[ -f "$QT_PLUGINS_DIR/platforms/$plat" ]]; then
    EXTRA_PLATFORMS+=("$plat")
  fi
done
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
# Ensure linuxdeploy finds Qt libs when Qt is installed in a non-system prefix
# (e.g., /opt/Qt or install-qt-action) after `cmake --install` strips RPATH.
export LD_LIBRARY_PATH="$QT_LIBS_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# Disable linuxdeploy's bundled legacy `strip`, which fails on modern ELF
# `.relr.dyn` sections; we strip with the host toolchain below instead.
export NO_STRIP=1
export QMAKE="$QMAKE_BIN"
export QML_SOURCES_PATHS="$ROOT_DIR/src"
export EXTRA_PLATFORM_PLUGINS="$(IFS=';'; echo "${EXTRA_PLATFORMS[*]}")"
export EXTRA_QT_PLUGINS="$(IFS=';'; echo "${EXTRA_PLUGINS[*]}")"
export ARCH
export LDAI_OUTPUT="$OUTPUT_IMAGE"
export OUTPUT="$OUTPUT_IMAGE"

echo "==> Bundling Qt 6 runtime into $APPDIR..."
"$LINUXDEPLOY" "${DEPLOY_ARGS[@]}" --plugin qt

# linuxdeploy-plugin-qt omits wayland-graphics-integration-client (e.g.
# libqt-plugin-wayland-egl.so), which Wayland desktops such as Fedora GNOME
# require for Qt Quick rendering. Copy and patch RPATH explicitly.
if [[ -d "$QT_PLUGINS_DIR/wayland-graphics-integration-client" ]]; then
  mkdir -p "$APPDIR/usr/plugins/wayland-graphics-integration-client"
  for wplug in libqt-plugin-wayland-egl.so libdmabuf-server.so libdrm-egl-server.so libshm-emulation-server.so; do
    if [[ -f "$QT_PLUGINS_DIR/wayland-graphics-integration-client/$wplug" ]]; then
      cp -L "$QT_PLUGINS_DIR/wayland-graphics-integration-client/$wplug" \
        "$APPDIR/usr/plugins/wayland-graphics-integration-client/$wplug"
      if command -v patchelf >/dev/null 2>&1; then
        patchelf --set-rpath '$ORIGIN/../../lib' \
          "$APPDIR/usr/plugins/wayland-graphics-integration-client/$wplug"
      fi
    fi
  done
fi

# Bundle fallback copies of desktop GLVND/X11/font libraries in a separate
# directory that AppRun ONLY activates on headless servers where the host
# lacks them. Desktop hosts keep their native GPU/OpenGL/X11 libraries untouched.
FALLBACK_DIR="$APPDIR/usr/lib-fallback"
mkdir -p "$FALLBACK_DIR"
for flib in \
  libGLX.so.0 libOpenGL.so.0 libGL.so.1 libEGL.so.1 libGLdispatch.so.0 \
  libX11.so.6 libX11-xcb.so.1 libxcb.so.1 libXau.so.6 libXdmcp.so.6 \
  libwayland-client.so.0 libfontconfig.so.1 libfreetype.so.6 \
  libexpat.so.1 libpng16.so.16 libbrotlidec.so.1 libbrotlicommon.so.1 \
  libbsd.so.0 libmd.so.0 libffi.so.8 libcom_err.so.2 libgpg-error.so.0
do
  [[ -e "$APPDIR/usr/lib/$flib" ]] && continue
  for search_dir in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib /lib/x86_64-linux-gnu /lib64; do
    if [[ -e "$search_dir/$flib" ]]; then
      cp -L "$search_dir/$flib" "$FALLBACK_DIR/$flib"
      if command -v patchelf >/dev/null 2>&1; then
        patchelf --set-rpath '$ORIGIN:$ORIGIN/../lib' "$FALLBACK_DIR/$flib" 2>/dev/null || true
      fi
      break
    fi
  done
done

cat > "$BUILD_DIR/AppRun" <<'APPRUN_EOF'
#!/bin/sh
SELF="$(readlink -f "$0" 2>/dev/null || printf '%s\n' "$0")"
HERE="$(CDPATH= cd -- "$(dirname -- "$SELF")" && pwd)"
# On headless servers without desktop OpenGL/X11/font libraries installed, fall
# back to bundled stubs so CLI and offscreen PDF commands run with zero extra
# packages. Desktop hosts keep their native GPU drivers untouched.
if [ -d "$HERE/usr/lib-fallback" ]; then
  _need_fallback=1
  for _d in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib /lib/x86_64-linux-gnu /lib64; do
    if [ -e "$_d/libGLX.so.0" ] && [ -e "$_d/libOpenGL.so.0" ] \
      && [ -e "$_d/libX11.so.6" ] && [ -e "$_d/libfontconfig.so.1" ]; then
      _need_fallback=0
      break
    fi
  done
  if [ "$_need_fallback" -eq 1 ]; then
    export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:+$LD_LIBRARY_PATH:}$HERE/usr/lib:$HERE/usr/lib-fallback"
  fi
fi
exec "$HERE/usr/bin/sweep" "$@"
APPRUN_EOF
chmod 755 "$BUILD_DIR/AppRun"

# Trim bulky non-runtime artifacts, unused Qt Quick styles/modules (Sweep uses
# Material + native PortalFilePicker + compiled-in i18n JSON), and unused .qm files.
rm -rf \
  "$APPDIR/usr/include" \
  "$APPDIR/usr/lib/cmake" \
  "$APPDIR/usr/lib/pkgconfig" \
  "$APPDIR/usr/share/doc" \
  "$APPDIR/usr/share/man" \
  "$APPDIR/usr/translations" \
  "$APPDIR/usr/plugins/imageformats/libqjp2.so" \
  "$APPDIR/usr/plugins/imageformats/libqmng.so" \
  "$APPDIR/usr/plugins/imageformats/libqtiff.so" \
  "$APPDIR/usr/plugins/imageformats/libqwebp.so" \
  "$APPDIR/usr/plugins/imageformats/libqwbmp.so" \
  "$APPDIR/usr/plugins/imageformats/libqico.so" \
  "$APPDIR/usr/plugins/imageformats/libqicns.so" \
  "$APPDIR/usr/plugins/imageformats/libqgif.so" \
  "$APPDIR/usr/plugins/imageformats/libqtga.so" \
  "$APPDIR/usr/plugins/imageformats/libqpdf.so" \
  "$APPDIR/usr/qml/QtQuick/Controls/FluentWinUI3" \
  "$APPDIR/usr/qml/QtQuick/Controls/Fusion" \
  "$APPDIR/usr/qml/QtQuick/Controls/Imagine" \
  "$APPDIR/usr/qml/QtQuick/Controls/Native" \
  "$APPDIR/usr/qml/QtQuick/Controls/Universal" \
  "$APPDIR/usr/qml/QtQuick/Dialogs" \
  "$APPDIR/usr/qml/QtQuick/Pdf" \
  "$APPDIR/usr/qml/QtQuick/Particles" \
  "$APPDIR/usr/qml/QtQuick/LocalStorage" \
  "$APPDIR/usr/qml/QtQuick/tooling" \
  "$APPDIR/usr/lib/libQt6Pdf"*.so* \
  "$APPDIR/usr/lib/libQt6Sql"*.so* \
  "$APPDIR/usr/lib/libQt6QuickParticles"*.so* \
  "$APPDIR/usr/lib/libQt6QuickDialogs2"*.so* \
  "$APPDIR/usr/lib/libQt6QuickControls2FluentWinUI3"*.so* \
  "$APPDIR/usr/lib/libQt6QuickControls2Fusion"*.so* \
  "$APPDIR/usr/lib/libQt6QuickControls2Imagine"*.so* \
  "$APPDIR/usr/lib/libQt6QuickControls2Universal"*.so*

# Render a 256x256 PNG icon so appimagetool generates a spec-compliant .DirIcon.
if command -v rsvg-convert >/dev/null 2>&1; then
  rm -f "$APPDIR/.DirIcon"
  rsvg-convert -w 256 -h 256 "$ROOT_DIR/share/sweep.svg" -o "$APPDIR/sweep.png"
fi

if command -v strip >/dev/null 2>&1; then
  find "$APPDIR/usr/lib" "$APPDIR/usr/lib-fallback" "$APPDIR/usr/plugins" "$APPDIR/usr/qml" \
    -type f -name '*.so*' -exec strip --strip-unneeded {} + 2>/dev/null || true
fi

echo "==> Packing $OUTPUT_IMAGE..."
"$LINUXDEPLOY" --appdir "$APPDIR" --custom-apprun "$BUILD_DIR/AppRun" --output appimage
chmod +x "$OUTPUT_IMAGE"

echo "==> Built: $OUTPUT_IMAGE ($(du -h "$OUTPUT_IMAGE" | cut -f1))"
