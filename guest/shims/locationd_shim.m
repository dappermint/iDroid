// SPDX-License-Identifier: GPL-3.0-or-later

// locationd compatibility & live GPS shim (/usr/lib/idroid/libidroid-locationd.dylib).
//
// 1. Bypasses CLMescalSigner FairPlay silo initialization so locationd does not
//    deadlock waiting for absent SEP fairplayd.H2.
// 2. Guards CLOrientationNotifier configuration dispatch against nil receivers.
// 3. Reads live 72-byte 'IDGP' GPS fixes from /dev/idroid-gps (bridged from Android
//    LocationManager via LocationLink) and feeds them into locationd through CoreLocation's
//    CLSimulationManager interface.

#import <CoreLocation/CoreLocation.h>
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <os/log.h>
#include <pthread.h>
#include <stdint.h>
#include <unistd.h>

enum {
  kGpsMagic = 0x50474449u,  // 'IDGP'
  kGpsFlagValid = 1u << 0,
  kGpsFlagAlt = 1u << 1,
  kGpsFlagSpeed = 1u << 2,
  kGpsFlagCourse = 1u << 3,
};

struct __attribute__((packed)) IDGpsFix {
  uint32_t magic;
  uint32_t flags;
  double latitude;
  double longitude;
  double altitude;
  double h_accuracy;
  double v_accuracy;
  double speed;
  double course;
  uint64_t timestamp_ms;
};
_Static_assert(sizeof(struct IDGpsFix) == 72, "IDGpsFix size");

static os_log_t gLog;
static void (*origOrientationSendConfig)(id, SEL);

static id shim_mescal_init_in_silo(id self, SEL _cmd, id silo) {
  (void)self;
  (void)_cmd;
  (void)silo;
  return nil;
}

static void shim_mescal_sign(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *)) {
  (void)self;
  (void)_cmd;
  (void)data;
  if (completion) {
    completion(nil, [NSError errorWithDomain:@"iDroidLocation" code:-1 userInfo:nil]);
  }
}

static void shim_orientation_send_config(id self, SEL _cmd) {
  if (!self) return;
  @try {
    if (origOrientationSendConfig) origOrientationSendConfig(self, _cmd);
  } @catch (NSException *e) {
    if (gLog) os_log(gLog, "guarded CLOrientationNotifier exception: %{public}@", e.reason);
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

static BOOL read_exact(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  while (n > 0) {
    ssize_t r = read(fd, p, n);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return NO;
    p += r;
    n -= (size_t)r;
  }
  return YES;
}

static void *gps_feed_thread(void *ctx) {
  (void)ctx;
  // Let locationd finish bringing up its XPC simulation listener before connecting.
  sleep(3);

  Class simCls = objc_getClass("CLSimulationManager");
  if (!simCls) {
    if (gLog) os_log(gLog, "CLSimulationManager unavailable; GPS feed inactive");
    return NULL;
  }

  while (YES) {
    int fd = open("/dev/idroid-gps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      sleep(5);
      continue;
    }

    @autoreleasepool {
      id sim = [[simCls alloc] init];
      BOOL started = NO;
      if (sim && [sim respondsToSelector:sel_registerName("setLocationDeliveryBehavior:")]) {
        ((void (*)(id, SEL, uint8_t))objc_msgSend)(sim, sel_registerName("setLocationDeliveryBehavior:"), 2);
      }
      if (sim && [sim respondsToSelector:sel_registerName("setLocationRepeatBehavior:")]) {
        ((void (*)(id, SEL, uint8_t))objc_msgSend)(sim, sel_registerName("setLocationRepeatBehavior:"), 1);
      }

      struct IDGpsFix fix;
      while (read_exact(fd, &fix, sizeof(fix))) {
        if (fix.magic != kGpsMagic || !(fix.flags & kGpsFlagValid)) continue;
        if (!isfinite(fix.latitude) || !isfinite(fix.longitude)) continue;
        if (fix.latitude < -90.0 || fix.latitude > 90.0 || fix.longitude < -180.0 || fix.longitude > 180.0) continue;

        @autoreleasepool {
          CLLocationCoordinate2D coord = CLLocationCoordinate2DMake(fix.latitude, fix.longitude);
          double hAcc = (isfinite(fix.h_accuracy) && fix.h_accuracy > 0.0) ? fix.h_accuracy : 10.0;
          double vAcc = ((fix.flags & kGpsFlagAlt) && isfinite(fix.v_accuracy) && fix.v_accuracy > 0.0)
                            ? fix.v_accuracy
                            : -1.0;
          double alt = (fix.flags & kGpsFlagAlt) && isfinite(fix.altitude) ? fix.altitude : 0.0;
          double course = (fix.flags & kGpsFlagCourse) && isfinite(fix.course) ? fix.course : -1.0;
          double speed = (fix.flags & kGpsFlagSpeed) && isfinite(fix.speed) ? fix.speed : -1.0;
          NSDate *ts = fix.timestamp_ms > 0
                           ? [NSDate dateWithTimeIntervalSince1970:(double)fix.timestamp_ms / 1000.0]
                           : [NSDate date];
          CLLocation *loc = [[CLLocation alloc] initWithCoordinate:coord
                                                          altitude:alt
                                                horizontalAccuracy:hAcc
                                                  verticalAccuracy:vAcc
                                                            course:course
                                                             speed:speed
                                                         timestamp:ts];
          if (sim && loc) {
            if ([sim respondsToSelector:sel_registerName("clearSimulatedLocations")]) {
              ((void (*)(id, SEL))objc_msgSend)(sim, sel_registerName("clearSimulatedLocations"));
            }
            if ([sim respondsToSelector:sel_registerName("appendSimulatedLocation:")]) {
              ((void (*)(id, SEL, id))objc_msgSend)(sim, sel_registerName("appendSimulatedLocation:"), loc);
            }
            if (!started && [sim respondsToSelector:sel_registerName("startLocationSimulation")]) {
              ((void (*)(id, SEL))objc_msgSend)(sim, sel_registerName("startLocationSimulation"));
              started = YES;
            }
            if ([sim respondsToSelector:sel_registerName("flush")]) {
              ((void (*)(id, SEL))objc_msgSend)(sim, sel_registerName("flush"));
            }
          }
        }
      }
    }
    close(fd);
    sleep(2);
  }
  return NULL;
}

__attribute__((constructor))
static void idroid_locationd_shim_init(void) {
  @autoreleasepool {
    gLog = os_log_create("dev.idroid.locationd", "shim");
    hook_instance("CLMescalSigner", "initInSilo:", (IMP)shim_mescal_init_in_silo, NULL);
    hook_instance("CLMescalSigner", "signData:withCompletion:", (IMP)shim_mescal_sign, NULL);
    hook_instance("CLOrientationNotifier", "sendConfiguration", (IMP)shim_orientation_send_config,
                  (IMP *)&origOrientationSendConfig);

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, gps_feed_thread, NULL);
    pthread_attr_destroy(&attr);
  }
}
