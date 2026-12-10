// SPDX-License-Identifier: GPL-3.0-or-later

// mobileactivationd MobileGestalt shim (/usr/lib/idroid/libidroid-activation.dylib).
//
// Interposes MGCopyAnswer / MGCopyAnswerWithError so mobileactivationd observes
// dev-fused AP/SEP answers when running without physical Apple SEP hardware.

#import <CoreFoundation/CoreFoundation.h>

#include <stdint.h>

extern CFTypeRef MGCopyAnswer(CFStringRef key) __attribute__((weak_import));
extern CFTypeRef MGCopyAnswerWithError(CFStringRef key, int *outError) __attribute__((weak_import));

static BOOL override_gestalt_key(CFStringRef key, CFTypeRef *outVal) {
  if (!key || !outVal) return NO;
  if (CFEqual(key, CFSTR("SigningFuse")) ||
      CFEqual(key, CFSTR("EffectiveProductionStatusAp")) ||
      CFEqual(key, CFSTR("EffectiveProductionStatusSEP")) ||
      CFEqual(key, CFSTR("EffectiveProductionStatus"))) {
    *outVal = CFRetain(kCFBooleanFalse);
    return YES;
  }
  if (CFEqual(key, CFSTR("SecurityDomain")) ||
      CFEqual(key, CFSTR("EffectiveSecurityModeAp")) ||
      CFEqual(key, CFSTR("EffectiveSecurityModeSEP"))) {
    int32_t zero = 0;
    *outVal = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &zero);
    return YES;
  }
  return NO;
}

static CFTypeRef idroid_MGCopyAnswer(CFStringRef key) {
  CFTypeRef val = NULL;
  if (override_gestalt_key(key, &val)) return val;
  return MGCopyAnswer ? MGCopyAnswer(key) : NULL;
}

static CFTypeRef idroid_MGCopyAnswerWithError(CFStringRef key, int *outError) {
  CFTypeRef val = NULL;
  if (override_gestalt_key(key, &val)) {
    if (outError) *outError = 0;
    return val;
  }
  return MGCopyAnswerWithError ? MGCopyAnswerWithError(key, outError) : NULL;
}

struct IDInterpose {
  const void *replacement;
  const void *original;
};

__attribute__((used, section("__DATA,__interpose")))
static const struct IDInterpose kGestaltInterpose[] = {
    { (const void *)idroid_MGCopyAnswer, (const void *)MGCopyAnswer },
    { (const void *)idroid_MGCopyAnswerWithError, (const void *)MGCopyAnswerWithError },
};
