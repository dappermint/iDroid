// SPDX-License-Identifier: GPL-3.0-or-later

// Display brightness & backlight transition shim (/usr/lib/idroid/libidroid-brightness.dylib).
//
// Injected into backboardd and SpringBoard:
// 1. Hooks BrightnessSystemClient DisplayBrightness / DisplayBrightnessFactor mutations
//    and forwards normalized brightness [0.01..1.0] to /dev/idroid-brightness so the iOS
//    Control Center and Settings brightness sliders control the Android display brightness.
// 2. Completes BacklightServicesHost display mode transitions immediately when hardware
//    DCP backlight control is absent so wake/sleep transitions do not hang.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <unistd.h>

static pthread_mutex_t gBrightnessLock = PTHREAD_MUTEX_INITIALIZER;
static int gBrightnessFd = -1;
static float gCurrentBrightness = 0.75f;

static BOOL (*origSetPropForKey)(id, SEL, id, NSString *);
static BOOL (*origSetPropForKeyDisplay)(id, SEL, id, NSString *, uint64_t);
static id (*origCopyPropForKey)(id, SEL, NSString *);
static id (*origCopyPropForKeyDisplay)(id, SEL, NSString *, uint64_t);
static void (*origTransitionMode)(id, SEL, NSInteger, id);

static BOOL extract_brightness(id val, float *outLevel) {
  if ([val isKindOfClass:[NSNumber class]]) {
    float v = [(NSNumber *)val floatValue];
    if (isfinite(v)) {
      *outLevel = v;
      return YES;
    }
  } else if ([val isKindOfClass:[NSDictionary class]]) {
    NSDictionary *d = (NSDictionary *)val;
    id b = d[@"Brightness"] ?: d[@"DisplayBrightness"] ?: d[@"BrightnessKey"];
    if ([b isKindOfClass:[NSNumber class]]) {
      float v = [(NSNumber *)b floatValue];
      if (isfinite(v)) {
        *outLevel = v;
        return YES;
      }
    }
  }
  return NO;
}

static void publish_brightness(float level) {
  if (!isfinite(level)) return;
  if (level < 0.01f) level = 0.01f;
  if (level > 1.0f) level = 1.0f;

  pthread_mutex_lock(&gBrightnessLock);
  gCurrentBrightness = level;
  if (gBrightnessFd < 0) {
    gBrightnessFd = open("/dev/idroid-brightness", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
  }
  if (gBrightnessFd >= 0) {
    if (write(gBrightnessFd, &level, sizeof(level)) < 0) {
      close(gBrightnessFd);
      gBrightnessFd = -1;
    }
  }
  pthread_mutex_unlock(&gBrightnessLock);
}

static BOOL is_brightness_key(NSString *key) {
  if (![key isKindOfClass:[NSString class]]) return NO;
  return [key isEqualToString:@"DisplayBrightness"] ||
         [key isEqualToString:@"DisplayBrightnessFactor"] ||
         [key isEqualToString:@"DisplayBrightness2"];
}

static BOOL shim_set_prop_for_key(id self, SEL _cmd, id val, NSString *key) {
  BOOL handled = NO;
  if (is_brightness_key(key)) {
    float level = 0.0f;
    if (extract_brightness(val, &level)) {
      publish_brightness(level);
      handled = YES;
    }
  }
  BOOL origOk = origSetPropForKey ? origSetPropForKey(self, _cmd, val, key) : NO;
  return origOk || handled;
}

static BOOL shim_set_prop_for_key_display(id self, SEL _cmd, id val, NSString *key, uint64_t display) {
  BOOL handled = NO;
  if (is_brightness_key(key)) {
    float level = 0.0f;
    if (extract_brightness(val, &level)) {
      publish_brightness(level);
      handled = YES;
    }
  }
  BOOL origOk = origSetPropForKeyDisplay ? origSetPropForKeyDisplay(self, _cmd, val, key, display) : NO;
  return origOk || handled;
}

static id fallback_brightness_value(NSString *key) {
  pthread_mutex_lock(&gBrightnessLock);
  float level = gCurrentBrightness;
  pthread_mutex_unlock(&gBrightnessLock);
  if ([key isEqualToString:@"DisplayBrightnessFactor"]) {
    return @(level);
  }
  return @{
    @"Brightness" : @(level),
    @"Nits" : @(level * 800.0f),
    @"NitsPhysical" : @(level * 800.0f),
  };
}

static id shim_copy_prop_for_key(id self, SEL _cmd, NSString *key) {
  id res = origCopyPropForKey ? origCopyPropForKey(self, _cmd, key) : nil;
  if (!res && is_brightness_key(key)) return fallback_brightness_value(key);
  return res;
}

static id shim_copy_prop_for_key_display(id self, SEL _cmd, NSString *key, uint64_t display) {
  id res = origCopyPropForKeyDisplay ? origCopyPropForKeyDisplay(self, _cmd, key, display) : nil;
  if (!res && is_brightness_key(key)) return fallback_brightness_value(key);
  return res;
}

static void shim_transition_display_mode(id self, SEL _cmd, NSInteger mode, id completion) {
  if (origTransitionMode) {
    origTransitionMode(self, _cmd, mode, completion);
    return;
  }
  if (completion) {
    void (^blk)(void) = (void (^)(void))completion;
    blk();
  }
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
static void idroid_brightness_shim_init(void) {
  @autoreleasepool {
    hook_instance("BrightnessSystemClient", "setProperty:forKey:",
                  (IMP)shim_set_prop_for_key, (IMP *)&origSetPropForKey);
    hook_instance("BrightnessSystemClient", "setProperty:withKey:andDisplay:",
                  (IMP)shim_set_prop_for_key_display, (IMP *)&origSetPropForKeyDisplay);
    hook_instance("BrightnessSystemClient", "copyPropertyForKey:",
                  (IMP)shim_copy_prop_for_key, (IMP *)&origCopyPropForKey);
    hook_instance("BrightnessSystemClient", "copyPropertyForKey:andDisplay:",
                  (IMP)shim_copy_prop_for_key_display, (IMP *)&origCopyPropForKeyDisplay);
    hook_instance("BLSHOSDisplayInterface", "transitionToDisplayMode:withCompletion:",
                  (IMP)shim_transition_display_mode, (IMP *)&origTransitionMode);
  }
}
