#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the Android app (app/) into build/apk/idroid.apk with the SDK's command line
# tools (no Gradle). The app carries ikernel (build/android/ikernel, scripts/build.sh) as
# a native library: the one place in a package an app may execute a file from.
# Debuggable, so that run-as can put the firmware into its data directory.
set -e
ORIG_PWD="$(pwd)"
cd "$(dirname "$0")/.."
SDK="${ANDROID_HOME:-$HOME/dev/env/android-sdk}"
BT="$SDK/build-tools/$(ls "$SDK/build-tools" | sort -V | tail -1)"
JAR="$SDK/platforms/android-36/android.jar"
O=build/apk
# Optional variant overrides (defaults match stock dev.idroid.panel):
#   PACKAGE_ID   Android applicationId (e.g. dev.idroid.panel.pixel)
#   APP_LABEL    Launcher / About label (e.g. "iDroid Pixel")
#   PANEL_PORT   Loopback TCP fallback panel port (stock: 27042)
#   UPDATE_REPO  GitHub owner/repo for UpdateCheck (stock: tiann/iDroid)
#   KEYSTORE     Existing keystore to sign with (default: build/debug.keystore)
#   OUT_APK      Output APK path (default: build/apk/idroid.apk)
PACKAGE_ID="${PACKAGE_ID:-dev.idroid.panel}"
APP_LABEL="${APP_LABEL:-iDroid}"
PANEL_PORT="${PANEL_PORT:-27042}"
UPDATE_REPO="${UPDATE_REPO:-tiann/iDroid}"
KEYSTORE="${KEYSTORE:-}"
KEYSTORE_PASS="${KEYSTORE_PASS:-android}"
KEY_PASS="${KEY_PASS:-$KEYSTORE_PASS}"
OUT_APK="${OUT_APK:-$O/idroid.apk}"
case "$PACKAGE_ID" in
  ''|*.*[!A-Za-z0-9._]*|*[!A-Za-z0-9._]*)
    echo "build-apk.sh: invalid PACKAGE_ID: $PACKAGE_ID" >&2; exit 2 ;;
  *.*) ;;
  *) echo "build-apk.sh: PACKAGE_ID must contain a dot: $PACKAGE_ID" >&2; exit 2 ;;
esac
case "$PANEL_PORT" in
  ''|*[!0-9]*) echo "build-apk.sh: invalid PANEL_PORT: $PANEL_PORT" >&2; exit 2 ;;
esac
if [ -n "$KEYSTORE" ] && [ ! -f "$KEYSTORE" ]; then
  case "$KEYSTORE" in
    /*) ;;
    *) [ -f "$ORIG_PWD/$KEYSTORE" ] && KEYSTORE="$ORIG_PWD/$KEYSTORE" ;;
  esac
fi
case "$OUT_APK" in
  /*) ;;
  "$O"/*) ;;
  *) [ "$ORIG_PWD" != "$(pwd)" ] && OUT_APK="$ORIG_PWD/$OUT_APK" ;;
esac
esc_java() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
esc_sed() { printf '%s' "$1" | sed 's/[\\&|]/\\&/g'; }
esc_xml() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'; }
# The version, from git: the name is the last tag's ("v0.3" makes 0.3), with what came after
# it as git describe says it ("0.3-2-gabc1234", "-dirty" with uncommitted changes); the code
# is the number of commits, which only grows. Without git (a source archive) VERSION_NAME and
# VERSION_CODE give them.
if [ -z "$VERSION_NAME" ]; then
  VERSION_NAME="$(git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null | sed 's/^v//')"
  [ -n "$VERSION_NAME" ] || { VERSION_NAME=0.0-unknown; echo "build-apk.sh: no git tag: version $VERSION_NAME"; }
fi
if [ -z "$VERSION_CODE" ]; then
  VERSION_CODE="$(git rev-list --count HEAD 2>/dev/null)"
  [ -n "$VERSION_CODE" ] || { VERSION_CODE=1; echo "build-apk.sh: no git history: version code 1"; }
fi
rm -rf "$O" && mkdir -p "$O/classes" "$O/dex" "$O/gen"
MANIFEST=app/AndroidManifest.xml
RES_DIR=app/res
if [ "$PACKAGE_ID" != "dev.idroid.panel" ] || [ "$APP_LABEL" != "iDroid" ]; then
  mkdir -p "$O/manifest"
  PKG_SED="$(esc_sed "$PACKAGE_ID")"
  LBL_SED="$(esc_sed "$(esc_xml "$APP_LABEL")")"
  sed \
    -e "s|android:authorities=\"dev\\.idroid\\.panel\\.|android:authorities=\"${PKG_SED}.|g" \
    -e "s|android:taskAffinity=\"dev\\.idroid\\.panel\\.|android:taskAffinity=\"${PKG_SED}.|g" \
    -e "s|android:label=\"iDroid\"|android:label=\"${LBL_SED}\"|g" \
    app/AndroidManifest.xml > "$O/manifest/AndroidManifest.xml"
  MANIFEST="$O/manifest/AndroidManifest.xml"
fi
if [ "$PACKAGE_ID" != "dev.idroid.panel" ]; then
  cp -R app/res "$O/res-src"
  PKG_SED="$(esc_sed "$PACKAGE_ID")"
  LBL_SED="$(esc_sed "$(esc_xml "$APP_LABEL")")"
  if [ -f "$O/res-src/xml/shortcuts.xml" ]; then
    sed "s|android:targetPackage=\"dev\\.idroid\\.panel\"|android:targetPackage=\"${PKG_SED}\"|g" \
      "$O/res-src/xml/shortcuts.xml" > "$O/res-src/xml/shortcuts.xml.tmp"
    mv "$O/res-src/xml/shortcuts.xml.tmp" "$O/res-src/xml/shortcuts.xml"
  fi
  if [ -f "$O/res-src/values/strings.xml" ] && grep -q 'name="app_name"' "$O/res-src/values/strings.xml"; then
    sed "s|<string name=\"app_name\">[^<]*</string>|<string name=\"app_name\">${LBL_SED}</string>|g" \
      "$O/res-src/values/strings.xml" > "$O/res-src/values/strings.xml.tmp"
    mv "$O/res-src/values/strings.xml.tmp" "$O/res-src/values/strings.xml"
  fi
  RES_DIR="$O/res-src"
fi
"$BT/aapt2" compile --dir "$RES_DIR" -o "$O/res.zip"
if [ "$PACKAGE_ID" != "dev.idroid.panel" ]; then
  "$BT/aapt2" link --debug-mode --rename-manifest-package "$PACKAGE_ID" --custom-package dev.idroid.panel \
    -o "$O/base.apk" -I "$JAR" --manifest "$MANIFEST" --java "$O/gen" \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" "$O/res.zip"
else
  "$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest "$MANIFEST" --java "$O/gen" \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" "$O/res.zip"
fi
mkdir -p "$O/gen/dev/idroid/panel"
cat > "$O/gen/dev/idroid/panel/BuildConfig.java" <<EOF
// Generated by scripts/build-apk.sh; do not edit.
package dev.idroid.panel;

final class BuildConfig {
    static final String PACKAGE_ID = "$(esc_java "$PACKAGE_ID")";
    static final String APP_LABEL = "$(esc_java "$APP_LABEL")";
    static final String GPU_SOCKET = "@$(esc_java "$PACKAGE_ID").gpu";
    static final String DISPLAY_SOCKET = "$(esc_java "$PACKAGE_ID").display";
    static final String HOST_SOCKET_PREFIX = "@$(esc_java "$PACKAGE_ID")";
    static final int PANEL_PORT = $PANEL_PORT;
    static final String UPDATE_REPO = "$(esc_java "$UPDATE_REPO")";

    private BuildConfig() { }
}
EOF
javac --release 8 -Xlint:-options -cp "$JAR" -d "$O/classes" $(find app/src "$O/gen" -name '*.java')
"$BT/d8" --lib "$JAR" --min-api 26 --output "$O/dex" $(find "$O/classes" -name '*.class')
(cd "$O/dex" && zip -q -j ../base.apk classes.dex)
mkdir -p "$O/lib/arm64-v8a"
# The display link's two native pieces: the app's library and the relay a host of another user
# runs as the app's (tools/display-relay.c), a program named as a library so that it is unpacked.
NDK="${ANDROID_NDK:-$SDK/ndk/29.0.14206865}"
CC="$NDK/toolchains/llvm/prebuilt/$(ls "$NDK/toolchains/llvm/prebuilt" | head -1)/bin/aarch64-linux-android29-clang"
STRIP="$(dirname "$CC")/llvm-strip"
"$STRIP" -o "$O/lib/arm64-v8a/libikernel.so" build/android/ikernel
"$CC" -O3 -march=armv8.2-a -Wall -Wextra -shared -fPIC -o "$O/lib/arm64-v8a/libidroidpanel.so" app/jni/display.c \
  -landroid -lnativewindow -llog -ldl
"$STRIP" "$O/lib/arm64-v8a/libidroidpanel.so"
"$CC" -O3 -march=armv8.2-a -Wall -Wextra -fPIE -pie \
  -DIDROID_DISPLAY_LINK_NAME="\"${PACKAGE_ID}.display\"" \
  -o "$O/lib/arm64-v8a/libidroidrelay.so" tools/display-relay.c
"$STRIP" "$O/lib/arm64-v8a/libidroidrelay.so"
(cd "$O" && zip -q base.apk lib/arm64-v8a/libikernel.so lib/arm64-v8a/libidroidpanel.so lib/arm64-v8a/libidroidrelay.so)
# Hardware rendering, where it is built (scripts/build-gpu.sh; gpu/README.md): the GPU's
# host, its library and the library's compile helper, programs named as libraries like
# ikernel, without their debug information; and iOS's side, the Metal bundle, as assets
# the app puts into the root (app/src/.../Gpu.java).
if [ -f build/gpu/host/bin/gpu-host ] && [ -d build/gpu/bundle/reims-graphics.bundle ]; then
  "$STRIP" -o "$O/lib/arm64-v8a/libgpuhost.so" build/gpu/host/bin/gpu-host
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu.so" build/gpu/host/lib/libreims_vgpu.so
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu_compile.so" build/gpu/host/bin/reims-vgpu-compile
  mkdir -p "$O/assets/gpu"
  cp -R build/gpu/bundle/reims-graphics.bundle "$O/assets/gpu/"
  # The watch's (build-gpu.sh bundle), where it is built.
  if [ -d build/gpu/bundle-watch/reims-graphics.bundle ]; then
    mkdir -p "$O/assets/gpu-watch"
    cp -R build/gpu/bundle-watch/reims-graphics.bundle "$O/assets/gpu-watch/"
  fi
  (cd "$O" && zip -q -r base.apk lib/arm64-v8a/libgpuhost.so lib/arm64-v8a/libreims_vgpu.so \
    lib/arm64-v8a/libreims_vgpu_compile.so assets/gpu $([ -d assets/gpu-watch ] && echo assets/gpu-watch))
  # Turnip and what loads it (scripts/build-gpu.sh driver), which the host takes where the
  # device's own driver is below the floor (app/src/.../Gpu.java), with their licenses.
  if [ -f build/gpu/driver/libvulkan_freedreno.so ]; then
    cp build/gpu/driver/*.so "$O/lib/arm64-v8a/"
    DRIVER_LIBS="$(cd build/gpu/driver && ls *.so | sed 's|^|lib/arm64-v8a/|')"
    (cd "$O" && zip -q base.apk $DRIVER_LIBS)
  else
    echo "build-apk.sh: no build/gpu/driver: no Turnip where the device's driver is below the floor"
  fi
else
  echo "build-apk.sh: no build/gpu: the app will draw on the CPU"
fi
# The firmware's preparation on the device (tools/fwprep, Go with cgo for LZFSE): what the
# app's first-run guide runs after the download (app/src/.../FirmwareInstall.java).
if command -v go >/dev/null; then
  scripts/build-fwprep.sh android
  cp build/android/fwprep "$O/lib/arm64-v8a/libfwprep.so"
  (cd "$O" && zip -q base.apk lib/arm64-v8a/libfwprep.so)
  # The licenses of what it links, Go's and the modules' (the module cache writes a capital
  # as "!" and the small letter), for the settings' license page (SettingsActivity).
  MODS="$(go env GOMODCACHE)"
  mkdir -p "$O/assets"
  {
    echo "== Go $(go env GOVERSION)"; cat "$(go env GOROOT)/LICENSE"; echo
    go version -m build/android/fwprep | awk '$1 == "dep" { print $2, $3 }' | while read -r mod ver; do
      dir="$MODS/$(echo "$mod" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')@$ver"
      lic="$(ls "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/UNLICENSE* 2>/dev/null | head -1)"
      echo "== $mod $ver"
      if [ -n "$lic" ]; then cat "$lic"; else echo "(no license file: https://pkg.go.dev/$mod@$ver)"; fi
      echo
    done
  } > "$O/assets/NOTICES.txt"
  (cd "$O" && zip -q base.apk assets/NOTICES.txt)
else
  echo "build-apk.sh: no Go: the app cannot prepare a downloaded firmware"
fi
# The licenses of Turnip and libadrenotools, where the package carries them (above).
if [ -f "$O/lib/arm64-v8a/libvulkan_freedreno.so" ]; then
  mkdir -p "$O/assets"
  cat build/gpu/driver/LICENSES.txt >> "$O/assets/NOTICES.txt"
  (cd "$O" && zip -q base.apk assets/NOTICES.txt)
fi
if [ -f build/camera/ISP.mediacapture ]; then
  mkdir -p "$O/assets/camera"
  cp build/camera/ISP.mediacapture "$O/assets/camera/"
  (cd "$O" && zip -q base.apk assets/camera/ISP.mediacapture)
else
  echo "build-apk.sh: no build/camera/ISP.mediacapture: guest camera unavailable"
fi
# The speaker's driver (scripts/build-audio.sh), which the app puts into the root at every boot
# (app/src/.../GuestFiles.java).
if [ -f build/guest-audio/iDroidAudio.driver/iDroidAudio ]; then
  mkdir -p "$O/assets/audio"
  cp -R build/guest-audio/iDroidAudio.driver "$O/assets/audio/"
  (cd "$O" && zip -q -r base.apk assets/audio)
else
  echo "build-apk.sh: no build/guest-audio: iOS will have no sound device"
fi
if [ -f build/guest-camera/iDroidCamera.appex/iDroidCamera ] || [ -f build/guest-camera/MediaCapture/ISP.mediacapture ]; then
  mkdir -p "$O/assets/camera"
  [ -f build/guest-camera/iDroidCamera.appex/iDroidCamera ] && cp -R build/guest-camera/iDroidCamera.appex "$O/assets/camera/"
  [ -f build/guest-camera/MediaCapture/ISP.mediacapture ] && cp -R build/guest-camera/MediaCapture "$O/assets/camera/"
  (cd "$O" && zip -q -r base.apk assets/camera)
else
  echo "build-apk.sh: no build/guest-camera: iOS will have no camera extension"
fi
if [ -d build/guest-shims ] && ls build/guest-shims/*.dylib >/dev/null 2>&1; then
  mkdir -p "$O/assets/shims"
  cp build/guest-shims/*.dylib "$O/assets/shims/"
  (cd "$O" && zip -q -r base.apk assets/shims)
fi
# GuestFiles installs the bundled daemons in /usr/libexec and registers their jobs.
mkdir -p "$O/assets/daemons"
for daemon in build/guest-installer/idroid-installd build/guest-dns/idroid-dns; do
  if [ -f "$daemon" ]; then
    cp "$daemon" "$O/assets/daemons/"
  else
    echo "build-apk.sh: no $daemon"
  fi
done
(cd "$O" && zip -q -r base.apk assets/daemons)
# The app's own license, for the settings' license page.
mkdir -p "$O/assets" && cp LICENSE "$O/assets/LICENSE"
(cd "$O" && zip -q base.apk assets/LICENSE)
"$BT/zipalign" -f 4 "$O/base.apk" "$O/aligned.apk"
# One signing key for every build, so a new build installs over the last one.
if [ -n "$KEYSTORE" ] && [ -f "$KEYSTORE" ]; then
  KS="$KEYSTORE"
else
  KS=build/debug.keystore
  [ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias debug -keyalg RSA \
    -keysize 2048 -validity 10000 -dname "CN=iDroid debug" >/dev/null 2>&1
fi
mkdir -p "$(dirname "$OUT_APK")"
"$BT/apksigner" sign --ks "$KS" --ks-pass "pass:$KEYSTORE_PASS" --key-pass "pass:$KEY_PASS" --out "$OUT_APK" "$O/aligned.apk"
ls -l "$OUT_APK"
echo "build-apk.sh: $PACKAGE_ID ($APP_LABEL) version $VERSION_NAME ($VERSION_CODE)"
