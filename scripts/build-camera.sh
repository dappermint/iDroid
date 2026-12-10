#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the guest camera provider (guest/camera: a CoreMediaIO CMIOExtension bundle,
# arm64e, iOS SDK) into build/guest-camera/iDroidCamera.appex.
set -e
cd "$(dirname "$0")/.."
O=build/guest-camera/iDroidCamera.appex
rm -rf "$O" && mkdir -p "$O"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -fobjc-arc -O2 -g -Wall -Wno-unused-parameter \
  -framework Foundation -framework CoreFoundation -framework CoreMedia -framework CoreVideo \
  -framework CoreMediaIO -framework IOSurface \
  guest/camera/idroid_camera.m -o "$O/iDroidCamera"
rm -rf "$O/iDroidCamera.dSYM"
# dyld loads nothing unsigned; an ad hoc signature satisfies ikernel's loader.
codesign -f -s - "$O/iDroidCamera" 2>/dev/null
cp guest/camera/Info.plist "$O/Info.plist"
ls -l "$O"
