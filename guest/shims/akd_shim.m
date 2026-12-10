// SPDX-License-Identifier: GPL-3.0-or-later

// akd Keychain accessibility shim (/usr/lib/idroid/libidroid-akd.dylib).
//
// AuthKit requests kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly ('akpu') for
// Apple ID credentials, which requires a SEP passcode keybag absent on iDroid.
// Interpose SecItem* APIs to rewrite 'akpu' -> kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly ('cku').

#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>

static CFDictionaryRef rewrite_accessibility_dict(CFDictionaryRef src, BOOL *didCopy) {
  *didCopy = NO;
  if (!src) return NULL;
  CFTypeRef acc = CFDictionaryGetValue(src, kSecAttrAccessible);
  if (!acc || CFGetTypeID(acc) != CFStringGetTypeID()) return src;
  if (!CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) return src;
  CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, src);
  if (!copy) return src;
  CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
  *didCopy = YES;
  return copy;
}

static OSStatus idroid_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
  BOOL copied = NO;
  CFDictionaryRef attrs = rewrite_accessibility_dict(attributes, &copied);
  OSStatus st = SecItemAdd(attrs, result);
  if (copied && attrs) CFRelease(attrs);
  return st;
}

static OSStatus idroid_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
  BOOL c1 = NO, c2 = NO;
  CFDictionaryRef q = rewrite_accessibility_dict(query, &c1);
  CFDictionaryRef a = rewrite_accessibility_dict(attributesToUpdate, &c2);
  OSStatus st = SecItemUpdate(q, a);
  if (c1 && q) CFRelease(q);
  if (c2 && a) CFRelease(a);
  return st;
}

static OSStatus idroid_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
  BOOL copied = NO;
  CFDictionaryRef q = rewrite_accessibility_dict(query, &copied);
  OSStatus st = SecItemCopyMatching(q, result);
  if (copied && q) CFRelease(q);
  return st;
}

static OSStatus idroid_SecItemDelete(CFDictionaryRef query) {
  BOOL copied = NO;
  CFDictionaryRef q = rewrite_accessibility_dict(query, &copied);
  OSStatus st = SecItemDelete(q);
  if (copied && q) CFRelease(q);
  return st;
}

struct IDInterpose {
  const void *replacement;
  const void *original;
};

__attribute__((used, section("__DATA,__interpose")))
static const struct IDInterpose kSecItemInterpose[] = {
    { (const void *)idroid_SecItemAdd, (const void *)SecItemAdd },
    { (const void *)idroid_SecItemUpdate, (const void *)SecItemUpdate },
    { (const void *)idroid_SecItemCopyMatching, (const void *)SecItemCopyMatching },
    { (const void *)idroid_SecItemDelete, (const void *)SecItemDelete },
};
