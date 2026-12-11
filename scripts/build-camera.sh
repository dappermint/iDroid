#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd "$(dirname "$0")/.."
out=build/camera/ISP.mediacapture
mkdir -p build/camera
# cameracaptured loads Core Media, CMCapture and CMCaptureDevice before the ISP factory.
xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=16.0 -O2 \
    -dynamiclib -Wl,-not_for_dyld_shared_cache -fno-objc-arc -fno-objc-msgsend-selector-stubs -framework Foundation -framework CoreMedia -framework CoreVideo \
    -framework Accelerate -framework CoreFoundation -framework VideoToolbox -Wl,-U,_BWCMSampleBufferCreateCopyWithNewPixelBuffer \
    -Wl,-U,_CMBaseObjectGetDerivedStorage,-U,_CMDerivedObjectCreate \
    -Wl,-U,_FigCaptureDeviceGetClassID,-U,_FigCaptureStreamGetClassID \
    -Wl,-install_name,/System/Library/MediaCapture/ISP.mediacapture \
    guest/camera/provider.m guest/camera/preview-layer.m -o "$out"
codesign -fs - "$out"

O=build/guest-camera/iDroidCamera.appex
M=build/guest-camera/MediaCapture
rm -rf "$O" "$M" && mkdir -p "$O" "$M"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -fobjc-arc -O2 -g -Wall -Wno-unused-parameter \
  -framework Foundation -framework CoreFoundation -framework CoreMedia -framework CoreVideo \
  -framework CoreMediaIO -framework IOSurface \
  guest/camera/idroid_camera.m -o "$O/iDroidCamera"
rm -rf "$O/iDroidCamera.dSYM"
# dyld loads nothing unsigned; an ad hoc signature satisfies ikernel's loader.
codesign -f -s - "$O/iDroidCamera" 2>/dev/null
cp guest/camera/Info.plist "$O/Info.plist"

xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -dynamiclib -fobjc-arc -O2 -Wall \
  -Wno-unused-parameter -Wl,-no_warn_inits \
  -install_name /System/Library/MediaCapture/ISP.mediacapture \
  -framework Foundation -framework CoreFoundation -framework CoreMedia -framework CoreVideo \
  guest/camera/idroid_isp.m -o "$M/ISP.mediacapture"
codesign -f -s - "$M/ISP.mediacapture" 2>/dev/null

ls -l "$O" "$M"
