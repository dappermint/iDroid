// SPDX-License-Identifier: GPL-3.0-or-later

// Home Screen poster wallpaper rasterisation shim (/usr/lib/idroid/libidroid-wallpaper.dylib).
//
// CollectionsPoster and vector-stripe wallpapers construct large stacks of static
// CAShapeLayer sublayers that Core Animation re-tessellates on every frame during
// SpringBoard swipes. Caching any static container layer with >= 4 CAShapeLayer
// children into a single rasterised backing store cuts per-frame GPU work sharply.

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>

static void (*origLayerLayoutSublayers)(id, SEL);

static void maybe_rasterize_vector_backdrop(CALayer *layer) {
  if (!layer || layer.shouldRasterize) return;
  if (layer.bounds.size.width < 120.0 || layer.bounds.size.height < 120.0) return;
  if (layer.animationKeys.count > 0) return;
  NSArray<CALayer *> *subs = layer.sublayers;
  if (subs.count < 4) return;
  NSUInteger shapeCount = 0;
  for (CALayer *sub in subs) {
    if ([sub isKindOfClass:[CAShapeLayer class]]) {
      if (sub.animationKeys.count > 0) return;
      ++shapeCount;
    }
  }
  if (shapeCount >= 4) {
    CGFloat scale = layer.contentsScale > 0.0 ? layer.contentsScale : 3.0;
    layer.rasterizationScale = scale;
    layer.shouldRasterize = YES;
  }
}

static void shim_layer_layout_sublayers(id self, SEL _cmd) {
  if (origLayerLayoutSublayers) origLayerLayoutSublayers(self, _cmd);
  maybe_rasterize_vector_backdrop((CALayer *)self);
}

__attribute__((constructor))
static void idroid_wallpaper_shim_init(void) {
  @autoreleasepool {
    Class cls = [CALayer class];
    SEL sel = sel_registerName("layoutSublayers");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    origLayerLayoutSublayers = (void (*)(id, SEL))method_setImplementation(m, (IMP)shim_layer_layout_sublayers);
  }
}
