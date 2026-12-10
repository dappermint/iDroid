// SPDX-License-Identifier: GPL-3.0-or-later

// appstored storefront fallback shim (/usr/lib/idroid/libidroid-appstored.dylib).
//
// Ensures AppStore / appstored always sees a valid default storefront identifier
// ("143441-1,29", US) when no signed-in Apple ID storefront bag has been cached yet.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kDefaultStorefront = @"143441-1,29";

static NSString *(*origStorefrontID)(id, SEL);
static NSString *(*origAmsStorefront)(id, SEL);
static NSString *(*origStorefrontHeader)(id, SEL);

static NSString *shim_storefront_id(id self, SEL _cmd) {
  NSString *s = origStorefrontID ? origStorefrontID(self, _cmd) : nil;
  return (s && s.length > 0) ? s : kDefaultStorefront;
}

static NSString *shim_ams_storefront(id self, SEL _cmd) {
  NSString *s = origAmsStorefront ? origAmsStorefront(self, _cmd) : nil;
  return (s && s.length > 0) ? s : kDefaultStorefront;
}

static NSString *shim_storefront_header(id self, SEL _cmd) {
  NSString *s = origStorefrontHeader ? origStorefrontHeader(self, _cmd) : nil;
  return (s && s.length > 0) ? s : kDefaultStorefront;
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
static void idroid_appstored_shim_init(void) {
  @autoreleasepool {
    hook_instance("ASDStorefront", "storefrontID", (IMP)shim_storefront_id, (IMP *)&origStorefrontID);
    hook_instance("ACAccount", "ams_storefront", (IMP)shim_ams_storefront, (IMP *)&origAmsStorefront);
    hook_instance("Storefront", "storefrontHeaderValue", (IMP)shim_storefront_header,
                  (IMP *)&origStorefrontHeader);
  }
}
