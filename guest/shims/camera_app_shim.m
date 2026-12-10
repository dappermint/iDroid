// SPDX-License-Identifier: GPL-3.0-or-later

// Camera.app preview layer bounds shim (/usr/lib/idroid/libidroid-camera-app.dylib).
//
// In iOS 27's Camera.app, AVSpatialOverCaptureVideoPreviewLayer can leave its internal
// preview CALayer sublayer at 0x0 when hardware over-capture metadata is absent.
// When the preview layer has valid non-zero bounds, ensure any zero-sized preview
// sublayer inherits its parent's bounds during layoutSublayers / setBounds:.

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>

static void (*origSpatialLayout)(id, SEL);
static void (*origSpatialSetBounds)(id, SEL, CGRect);
static void (*origPreviewLayout)(id, SEL);

static void sync_zero_sublayers(CALayer *layer) {
  if (!layer) return;
  CGRect b = layer.bounds;
  if (b.size.width <= 1.0 || b.size.height <= 1.0) {
    CALayer *sup = layer.superlayer;
    if (sup && sup.bounds.size.width > 1.0 && sup.bounds.size.height > 1.0) {
      b = sup.bounds;
      layer.bounds = b;
      layer.position = CGPointMake(CGRectGetMidX(b), CGRectGetMidY(b));
    } else {
      return;
    }
  }
  NSArray<CALayer *> *subs = [layer.sublayers copy];
  for (CALayer *sub in subs) {
    if (sub.bounds.size.width <= 1.0 || sub.bounds.size.height <= 1.0) {
      [CATransaction begin];
      [CATransaction setDisableActions:YES];
      sub.bounds = b;
      sub.position = CGPointMake(CGRectGetMidX(b), CGRectGetMidY(b));
      [CATransaction commit];
    }
  }
}

static void shim_spatial_layout(id self, SEL _cmd) {
  if (origSpatialLayout) origSpatialLayout(self, _cmd);
  sync_zero_sublayers((CALayer *)self);
}

static void shim_spatial_set_bounds(id self, SEL _cmd, CGRect bounds) {
  if (origSpatialSetBounds) origSpatialSetBounds(self, _cmd, bounds);
  sync_zero_sublayers((CALayer *)self);
}

static void shim_preview_layout(id self, SEL _cmd) {
  if (origPreviewLayout) origPreviewLayout(self, _cmd);
  sync_zero_sublayers((CALayer *)self);
}

static void hook_instance(const char *clsName, const char *selName, IMP repl, IMP *origOut) {
  Class cls = objc_getClass(clsName);
  if (!cls) return;
  SEL sel = sel_registerName(selName);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) return;
  const char *enc = method_getTypeEncoding(m);
  IMP prev = method_getImplementation(m);
  if (!class_addMethod(cls, sel, repl, enc)) {
    prev = method_setImplementation(m, repl);
  }
  if (origOut) *origOut = prev;
}

__attribute__((constructor))
static void idroid_camera_app_shim_init(void) {
  @autoreleasepool {
    hook_instance("AVSpatialOverCaptureVideoPreviewLayer", "layoutSublayers",
                  (IMP)shim_spatial_layout, (IMP *)&origSpatialLayout);
    hook_instance("AVSpatialOverCaptureVideoPreviewLayer", "setBounds:",
                  (IMP)shim_spatial_set_bounds, (IMP *)&origSpatialSetBounds);
    hook_instance("AVCaptureVideoPreviewLayer", "layoutSublayers",
                  (IMP)shim_preview_layout, (IMP *)&origPreviewLayout);
  }
}
