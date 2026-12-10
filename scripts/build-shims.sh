#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the per-process iOS compatibility and hardware-bridge shims (arm64e, iOS SDK)
# into build/guest-shims/, installed to /usr/lib/idroid/ by GuestFiles.java and injected
# selectively via ikernel --inject NAME=/usr/lib/idroid/<shim>.dylib.
set -e
cd "$(dirname "$0")/.."
O=build/guest-shims
rm -rf "$O" && mkdir -p "$O"

build_shim() {
  name="$1"
  src="$2"
  shift 2
  out="$O/$name"
  xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -dynamiclib -fobjc-arc -O2 \
    -Wall -Wno-unused-parameter -Wl,-no_warn_inits -Wl,-not_for_dyld_shared_cache \
    -install_name "/usr/lib/idroid/$name" \
    "$@" "$src" -o "$out"
  codesign -f -s - "$out" 2>/dev/null
}

build_shim libidroid-camera-app.dylib guest/shims/camera_app_shim.m \
  -framework Foundation -framework CoreGraphics -framework QuartzCore
build_shim libidroid-locationd.dylib guest/shims/locationd_shim.m \
  -framework Foundation -framework CoreLocation
build_shim libidroid-brightness.dylib guest/shims/brightness_shim.m \
  -framework Foundation
build_shim libidroid-activation.dylib guest/shims/activation_shim.m \
  -framework CoreFoundation -Wl,-undefined,dynamic_lookup
build_shim libidroid-akd.dylib guest/shims/akd_shim.m \
  -framework CoreFoundation -framework Security
build_shim libidroid-appstored.dylib guest/shims/appstored_shim.m \
  -framework Foundation
build_shim libidroid-wallpaper.dylib guest/shims/wallpaper_shim.m \
  -framework Foundation -framework QuartzCore

ls -lh "$O"
