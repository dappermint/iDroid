// SPDX-License-Identifier: GPL-3.0-or-later

// Native iOS MediaCapture ISP plugin (/System/Library/MediaCapture/ISP.mediacapture) for iDroid.
//
// cameracaptured loads /System/Library/MediaCapture/ISP.mediacapture first in
// FigCaptureGetCaptureDeviceCreateFunction() and invokes ISPCaptureDeviceCreate().
// We expose a FigCaptureDevice with PortTypeBack (camera 0) and PortTypeFront (camera 1)
// FigCaptureStream objects backed by Android Camera2 over /dev/idroid-camera.

#import <CoreFoundation/CoreFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <math.h>
#include <os/log.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// ---- CoreMedia / CMCaptureDevice private ABI (resolved dynamically) ----

typedef OSStatus (*CMDerivedObjectCreate_fn)(CFAllocatorRef allocator,
                                             const void *vtable,
                                             uint32_t classID,
                                             CFTypeRef *outObject);
typedef void *(*CMBaseObjectGetDerivedStorage_fn)(CFTypeRef obj);
typedef uint32_t (*FigCaptureGetClassID_fn)(void);
typedef CFTypeRef (*CMNotificationCenterGetDefaultLocalCenter_fn)(void);
typedef OSStatus (*CMNotificationCenterPostNotification_fn)(CFTypeRef center,
                                                            CFStringRef name,
                                                            const void *object,
                                                            CFTypeRef payload);

static CMDerivedObjectCreate_fn pCMDerivedObjectCreate;
static CMBaseObjectGetDerivedStorage_fn pCMBaseObjectGetDerivedStorage;
static FigCaptureGetClassID_fn pFigCaptureDeviceGetClassID;
static FigCaptureGetClassID_fn pFigCaptureStreamGetClassID;
static CMNotificationCenterGetDefaultLocalCenter_fn pCMNotificationCenterGetDefaultLocalCenter;
static CMNotificationCenterPostNotification_fn pCMNotificationCenterPostNotification;

// Error codes matching CoreMedia / FigBaseObject.
enum {
  kIDFigErrParam = -12780,
  kIDFigErrUnsupported = -12782,
  kIDFigErrValueNotAvailable = -12783,
  kIDFigErrPropertyNotFound = -12784,
};

// Block ABI introspection so we verify handler signatures at runtime before invoking.
enum {
  kBlockHasCopyDispose = (1 << 25),
  kBlockHasSignature = (1 << 30),
};
struct IDBlockDescriptor1 {
  unsigned long reserved;
  unsigned long size;
};
struct IDBlockDescriptor2 {
  void (*copy)(void *dst, const void *src);
  void (*dispose)(const void *src);
};
struct IDBlockDescriptor3 {
  const char *signature;
  const char *layout;
};
struct IDBlockLayout {
  void *isa;
  volatile int32_t flags;
  int32_t reserved;
  void (*invoke)(void *, ...);
  struct IDBlockDescriptor1 *descriptor;
};

static const char *block_signature(id blockObj) {
  if (!blockObj) return "(null)";
  struct IDBlockLayout *b = (__bridge struct IDBlockLayout *)blockObj;
  if (!(b->flags & kBlockHasSignature) || !b->descriptor) return "(no-sig)";
  uint8_t *desc = (uint8_t *)b->descriptor + sizeof(struct IDBlockDescriptor1);
  if (b->flags & kBlockHasCopyDispose) desc += sizeof(struct IDBlockDescriptor2);
  const struct IDBlockDescriptor3 *d3 = (const struct IDBlockDescriptor3 *)desc;
  return d3->signature ? d3->signature : "(null-sig)";
}

// ---- Logging ----

static pthread_mutex_t gLogLock = PTHREAD_MUTEX_INITIALIZER;
static FILE *gLogFile = NULL;
static os_log_t gOsLog = NULL;
static uint32_t gLogLines = 0;
static BOOL gDebugLog = NO;

#define isp_dbg(...) do { if (gDebugLog) isp_log(__VA_ARGS__); } while (0)

static void isp_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void isp_log(const char *fmt, ...) {
  pthread_mutex_lock(&gLogLock);
  if (gLogLines >= 400) {
    pthread_mutex_unlock(&gLogLock);
    return;
  }
  ++gLogLines;
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  if (gOsLog) os_log(gOsLog, "%{public}s", buf);
  if (!gLogFile) {
    gLogFile = fopen("/tmp/idroid-isp.log", "a");
    if (gLogFile) setvbuf(gLogFile, NULL, _IOLBF, 0);
  }
  if (gLogFile) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(gLogFile, "[%ld.%03ld pid=%d] %s\n", (long)ts.tv_sec, ts.tv_nsec / 1000000L, getpid(), buf);
  }
  pthread_mutex_unlock(&gLogLock);
}

static NSString *short_desc(id obj) {
  if (!obj) return @"(nil)";
  if ([obj isKindOfClass:[NSString class]] || [obj isKindOfClass:[NSNumber class]]) {
    return [obj description];
  }
  if ([obj isKindOfClass:[NSDictionary class]]) {
    NSDictionary *d = (NSDictionary *)obj;
    NSMutableArray *parts = [NSMutableArray array];
    for (id k in d) {
      id v = d[k];
      if ([v isKindOfClass:[NSDictionary class]]) {
        NSMutableArray *sub = [NSMutableArray array];
        for (id sk in (NSDictionary *)v) {
          id sv = ((NSDictionary *)v)[sk];
          NSString *cn = NSStringFromClass([sv class]);
          if ([cn containsString:@"Block"]) {
            [sub addObject:[NSString stringWithFormat:@"%@=Block<%s>", sk, block_signature(sv)]];
          } else if ([sv isKindOfClass:[NSNumber class]] || [sv isKindOfClass:[NSString class]]) {
            [sub addObject:[NSString stringWithFormat:@"%@=%@", sk, sv]];
          } else {
            [sub addObject:[NSString stringWithFormat:@"%@=<%@>", sk, cn]];
          }
        }
        [parts addObject:[NSString stringWithFormat:@"%@={%@}", k, [sub componentsJoinedByString:@", "]]];
      } else {
        NSString *cn = NSStringFromClass([v class]);
        if ([cn containsString:@"Block"]) {
          [parts addObject:[NSString stringWithFormat:@"%@=Block<%s>", k, block_signature(v)]];
        } else if ([v isKindOfClass:[NSNumber class]] || [v isKindOfClass:[NSString class]]) {
          [parts addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
        } else {
          [parts addObject:[NSString stringWithFormat:@"%@=<%@>", k, cn]];
        }
      }
    }
    return [NSString stringWithFormat:@"{%@}", [parts componentsJoinedByString:@"; "]];
  }
  if ([obj isKindOfClass:[NSArray class]]) {
    return [NSString stringWithFormat:@"NSArray(%lu)", (unsigned long)[(NSArray *)obj count]];
  }
  NSString *cn = NSStringFromClass([obj class]);
  if ([cn containsString:@"Block"]) {
    return [NSString stringWithFormat:@"Block<%s>", block_signature(obj)];
  }
  return [NSString stringWithFormat:@"<%@:%p>", cn, (__bridge void *)obj];
}

// ---- /dev/idroid-camera hostlink protocol (matches kernel/hostlink.h & CameraLink.java) ----

enum {
  kCamCtrlMagic = 0x43434449u,   // 'IDCC'
  kCamFrameMagic = 0x4D434449u,  // 'IDCM'
  kCamCmdStop = 0u,
  kCamCmdStart = 1u,
  kCamCmdSwitch = 2u,
  kCamCmdTorch = 3u,
  kCamMaxPayload = 8u << 20,
};

struct CamCtrl {
  uint32_t magic;
  uint32_t cmd;
  uint32_t camera_id;
  uint32_t dims;
};
_Static_assert(sizeof(struct CamCtrl) == 16, "CamCtrl size");

struct CamFrameHdr {
  uint32_t magic;
  uint32_t camera_id;
  uint32_t width;
  uint32_t height;
  uint32_t y_stride;
  uint32_t payload_size;
  uint64_t timestamp_ns;
};
_Static_assert(sizeof(struct CamFrameHdr) == 32, "CamFrameHdr size");

static BOOL write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t w = write(fd, p, len);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return NO;
    p += w;
    len -= (size_t)w;
  }
  return YES;
}

static BOOL read_all(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    ssize_t r = read(fd, p, len);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return NO;
    p += r;
    len -= (size_t)r;
  }
  return YES;
}

static BOOL send_cam_ctrl_raw(int fd, uint32_t cmd, uint32_t camera_id, uint32_t arg) {
  struct CamCtrl ctrl = {
      .magic = kCamCtrlMagic,
      .cmd = cmd,
      .camera_id = camera_id,
      .dims = arg,
  };
  return write_all(fd, &ctrl, sizeof(ctrl));
}

static BOOL send_cam_ctrl(int fd, uint32_t cmd, uint32_t camera_id, uint32_t w, uint32_t h) {
  return send_cam_ctrl_raw(fd, cmd, camera_id, (w << 16) | (h & 0xFFFFu));
}

static BOOL valid_frame_header(const struct CamFrameHdr *hdr) {
  if (hdr->magic != kCamFrameMagic || hdr->payload_size == 0 || hdr->payload_size > kCamMaxPayload ||
      hdr->width == 0 || hdr->height == 0 || (hdr->width & 1u) != 0 || (hdr->height & 1u) != 0 ||
      hdr->y_stride < hdr->width) {
    return NO;
  }
  uint64_t minPayload = (uint64_t)hdr->y_stride * hdr->height + (uint64_t)hdr->y_stride * (hdr->height / 2u);
  return hdr->payload_size >= minPayload;
}

// ---- Colour space & frame metadata helpers ----

static NSDictionary *default_srgb_color_info(void) {
  return @{
    (NSString *)kCVImageBufferColorPrimariesKey : (NSString *)kCVImageBufferColorPrimaries_ITU_R_709_2,
    (NSString *)kCVImageBufferTransferFunctionKey : (NSString *)kCVImageBufferTransferFunction_ITU_R_709_2,
    (NSString *)kCVImageBufferYCbCrMatrixKey : (NSString *)kCVImageBufferYCbCrMatrix_ITU_R_601_4,
  };
}

static void apply_color_attachments(CVPixelBufferRef pb, NSDictionary *colorInfo) {
  NSDictionary *info = (colorInfo.count > 0) ? colorInfo : default_srgb_color_info();
  for (NSString *k in info) {
    id v = info[k];
    if (v) {
      CVBufferSetAttachment(pb, (__bridge CFStringRef)k, (__bridge CFTypeRef)v, kCVAttachmentMode_ShouldPropagate);
    }
  }
}

static CFMutableDictionaryRef create_frame_metadata(NSString *portType, CMTime pts, float zoomFactor,
                                                    NSNumber *stillSettingsID) {
  NSMutableDictionary *meta = [NSMutableDictionary dictionaryWithCapacity:20];
  if (portType) meta[@"PortType"] = portType;
  NSDictionary *ptsDict = CFBridgingRelease(CMTimeCopyAsDictionary(pts, kCFAllocatorDefault));
  if (ptsDict) meta[@"OriginalPresentationTimeStamp"] = ptsDict;
  meta[@"ExposureTime"] = @(1.0 / 30.0);
  meta[@"AGC"] = @256;
  meta[@"ispDGain"] = @256;
  meta[@"sensorDGain"] = @256;
  meta[@"ISOBase"] = @100;
  meta[@"CurrentFrameRate"] = @30.0;
  meta[@"LuxLevel"] = @300;
  meta[@"NormalizedSNR"] = @30.0;
  meta[@"AFStatus"] = @4;  // focused / idle (not 2 = coarse scan)
  meta[@"FocusingMethod"] = @1;
  meta[@"AEStable"] = @YES;
  meta[@"AELocked"] = @NO;
  meta[@"AWBStable"] = @YES;
  meta[@"AWBLocked"] = @NO;
  meta[@"AFLocked"] = @NO;
  meta[@"ZoomFactor"] = @(isfinite(zoomFactor) && zoomFactor >= 1.0f ? zoomFactor : 1.0f);
  if (stillSettingsID) {
    meta[@"StillImageSettingsID"] = stillSettingsID;
  }
  return (__bridge_retained CFMutableDictionaryRef)meta;
}

// ---- PixelBuffer conversion (NV12 -> NV12 or BGRA, with aspect-fill crop + scale + digital zoom) ----

static inline uint8_t clamp_u8(int v) {
  if (v < 0) return 0;
  if (v > 255) return 255;
  return (uint8_t)v;
}

static BOOL fill_pixel_buffer_from_nv12(const uint8_t *nv12, uint32_t srcW, uint32_t srcH, uint32_t srcStride,
                                        float zoomFactor, CVPixelBufferRef pb) {
  if (CVPixelBufferLockBaseAddress(pb, 0) != kCVReturnSuccess) return NO;

  size_t dstW = CVPixelBufferGetWidth(pb);
  size_t dstH = CVPixelBufferGetHeight(pb);
  OSType dstFmt = CVPixelBufferGetPixelFormatType(pb);
  if (dstW == 0 || dstH == 0) {
    CVPixelBufferUnlockBaseAddress(pb, 0);
    return NO;
  }

  // Compute aspect-fill source crop rectangle, then apply requested digital zoom.
  uint32_t cropW = srcW, cropH = srcH;
  uint64_t lhs = (uint64_t)srcW * dstH;
  uint64_t rhs = (uint64_t)dstW * srcH;
  if (lhs > rhs) {
    cropW = (uint32_t)((uint64_t)srcH * dstW / dstH) & ~1u;
    if (cropW < 2) cropW = 2;
    if (cropW > srcW) cropW = srcW;
  } else if (rhs > lhs) {
    cropH = (uint32_t)((uint64_t)srcW * dstH / dstW) & ~1u;
    if (cropH < 2) cropH = 2;
    if (cropH > srcH) cropH = srcH;
  }
  if (isfinite(zoomFactor) && zoomFactor > 1.01f) {
    if (zoomFactor > 8.0f) zoomFactor = 8.0f;
    cropW = ((uint32_t)(cropW / zoomFactor)) & ~1u;
    cropH = ((uint32_t)(cropH / zoomFactor)) & ~1u;
    if (cropW < 16) cropW = 16;
    if (cropH < 16) cropH = 16;
  }
  uint32_t cropX = ((srcW - cropW) / 2u) & ~1u;
  uint32_t cropY = ((srcH - cropH) / 2u) & ~1u;

  const uint8_t *srcY = nv12;
  const uint8_t *srcUV = nv12 + (size_t)srcStride * srcH;

  BOOL ok = NO;
  if (CVPixelBufferGetPlaneCount(pb) >= 2 &&
      (dstFmt == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
       dstFmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)) {
    uint8_t *dstY = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
    size_t dstYStride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
    size_t dstYHeight = CVPixelBufferGetHeightOfPlane(pb, 0);
    uint8_t *dstUV = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1);
    size_t dstUVStride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
    size_t dstUVHeight = CVPixelBufferGetHeightOfPlane(pb, 1);
    if (dstY && dstUV && dstYStride >= dstW && dstUVStride >= dstW && dstYHeight >= dstH &&
        dstUVHeight >= (dstH / 2)) {
      if (cropX == 0 && cropY == 0 && cropW == dstW && cropH == dstH) {
        for (size_t r = 0; r < dstH; ++r) {
          memcpy(dstY + r * dstYStride, srcY + r * srcStride, dstW);
        }
        size_t uvH = dstH / 2;
        for (size_t r = 0; r < uvH; ++r) {
          memcpy(dstUV + r * dstUVStride, srcUV + r * srcStride, dstW);
        }
      } else {
        uint32_t stepX = (uint32_t)(((uint64_t)cropW << 16) / dstW);
        for (size_t dy = 0; dy < dstH; ++dy) {
          uint32_t sy = cropY + (uint32_t)((dy * cropH) / dstH);
          const uint8_t *srow = srcY + (size_t)sy * srcStride + cropX;
          uint8_t *drow = dstY + dy * dstYStride;
          uint32_t acc = 0;
          for (size_t dx = 0; dx < dstW; ++dx) {
            drow[dx] = srow[acc >> 16];
            acc += stepX;
          }
        }
        size_t dstUvH = dstH / 2;
        size_t dstUvW = dstW / 2;
        uint32_t cropUvX = cropX / 2;
        uint32_t cropUvY = cropY / 2;
        uint32_t cropUvW = cropW / 2;
        uint32_t cropUvH = cropH / 2;
        uint32_t stepUvX = (uint32_t)(((uint64_t)cropUvW << 16) / dstUvW);
        for (size_t dy = 0; dy < dstUvH; ++dy) {
          uint32_t sy = cropUvY + (uint32_t)((dy * cropUvH) / dstUvH);
          const uint8_t *srow = srcUV + (size_t)sy * srcStride + (size_t)cropUvX * 2;
          uint8_t *drow = dstUV + dy * dstUVStride;
          uint32_t acc = 0;
          for (size_t dx = 0; dx < dstUvW; ++dx) {
            uint32_t sx = (acc >> 16) * 2;
            drow[dx * 2] = srow[sx];
            drow[dx * 2 + 1] = srow[sx + 1];
            acc += stepUvX;
          }
        }
      }
      ok = YES;
    }
  } else if (dstFmt == kCVPixelFormatType_32BGRA) {
    uint8_t *dst = (uint8_t *)CVPixelBufferGetBaseAddress(pb);
    size_t dstStride = CVPixelBufferGetBytesPerRow(pb);
    if (dst && dstStride >= dstW * 4) {
      uint32_t stepX = (uint32_t)(((uint64_t)cropW << 16) / dstW);
      for (size_t dy = 0; dy < dstH; ++dy) {
        uint32_t sy = cropY + (uint32_t)((dy * cropH) / dstH);
        const uint8_t *yRow = srcY + (size_t)sy * srcStride + cropX;
        const uint8_t *uvRow = srcUV + (size_t)(sy / 2) * srcStride + cropX;
        uint8_t *drow = dst + dy * dstStride;
        uint32_t acc = 0;
        for (size_t dx = 0; dx < dstW; ++dx) {
          uint32_t sx = acc >> 16;
          int y = yRow[sx];
          int u = uvRow[(sx & ~1u)] - 128;
          int v = uvRow[(sx & ~1u) + 1] - 128;
          drow[dx * 4 + 0] = clamp_u8(y + ((454 * u) >> 8));                 // B
          drow[dx * 4 + 1] = clamp_u8(y - ((88 * u + 183 * v) >> 8));        // G
          drow[dx * 4 + 2] = clamp_u8(y + ((359 * v) >> 8));                 // R
          drow[dx * 4 + 3] = 255;                                            // A
          acc += stepX;
        }
      }
      ok = YES;
    }
  }

  CVPixelBufferUnlockBaseAddress(pb, 0);
  return ok;
}

// ---- Global single-active-camera coordination ----

@class IDStreamState;
static pthread_mutex_t gRunLock = PTHREAD_MUTEX_INITIALIZER;
static NSMutableArray<IDStreamState *> *gAllStreams = nil;

// ---- ObjC state backing each FigCaptureStream ----

@interface IDSpyDict : NSDictionary
@property(nonatomic, strong) NSDictionary *inner;
@end

static NSMutableSet<NSString *> *gSpySeenKeys = nil;
static pthread_mutex_t gSpyLock = PTHREAD_MUTEX_INITIALIZER;

@implementation IDSpyDict
- (NSUInteger)count { return _inner.count; }
- (id)objectForKey:(id)aKey {
  id v = _inner[aKey];
  if ([aKey isKindOfClass:[NSString class]]) {
    pthread_mutex_lock(&gSpyLock);
    if (!gSpySeenKeys) gSpySeenKeys = [NSMutableSet set];
    if (![gSpySeenKeys containsObject:aKey]) {
      [gSpySeenKeys addObject:aKey];
      isp_log("fmtKey queried: %s (hit=%d)", [(NSString *)aKey UTF8String], v != nil);
    }
    pthread_mutex_unlock(&gSpyLock);
  }
  return v;
}
- (NSEnumerator *)keyEnumerator { return _inner.keyEnumerator; }
- (id)copyWithZone:(NSZone *)zone { return self; }
@end

@interface IDStreamState : NSObject
@property(nonatomic, assign) uint32_t cameraID;
@property(nonatomic, assign) uint32_t sensorID;
@property(nonatomic, copy) NSString *portType;
@property(nonatomic, copy) NSString *uniqueID;
@property(nonatomic, copy) NSString *localizedName;
@property(nonatomic, strong) NSArray<NSDictionary *> *supportedFormats;
@property(nonatomic, strong) NSDictionary *supportedProperties;
@property(nonatomic, strong) NSMutableDictionary *props;
@property(nonatomic, assign) int32_t formatIndex;
@property(nonatomic, assign) float minFPS;
@property(nonatomic, assign) float maxFPS;
@property(nonatomic, assign) float zoomFactor;
@property(nonatomic, assign) float torchLevel;
@property(nonatomic, assign) BOOL multiOutput;
@property(nonatomic, copy) NSDictionary *videoOutputsEnabled;
@property(nonatomic, copy) NSDictionary *videoOutputConfigs;
@property(nonatomic, copy) NSDictionary *videoOutputHandlers;
@property(nonatomic, copy) NSDictionary *videoOutputsColorInfo;
@property(nonatomic, assign) CFTypeRef streamRef;  // unretained back-pointer
- (OSStatus)startStreaming;
- (OSStatus)stopStreaming;
- (void)stopLocked;
- (void)applyTorchLevel:(float)level;
- (void)requestStillCaptureWithOptions:(id)opts;
- (CFMutableDictionaryRef)copyLastMetadata;
@end

@implementation IDStreamState {
  pthread_mutex_t _lock;
  int _fd;
  BOOL _running;
  BOOL _graphActive;
  BOOL _threadStarted;
  pthread_t _thread;
  BOOL _captureStillRequested;
  NSNumber *_pendingStillSettingsID;
  uint64_t _frameCount;
  NSDictionary *_lastMetadata;
}

- (instancetype)initWithCameraID:(uint32_t)cameraID
                        sensorID:(uint32_t)sensorID
                        portType:(NSString *)portType
                        uniqueID:(NSString *)uniqueID
                   localizedName:(NSString *)localizedName {
  self = [super init];
  if (!self) return nil;
  pthread_mutex_init(&_lock, NULL);
  _fd = -1;
  _cameraID = cameraID;
  _sensorID = sensorID;
  _portType = [portType copy];
  _uniqueID = [uniqueID copy];
  _localizedName = [localizedName copy];
  _formatIndex = 0;
  _minFPS = 15.0f;
  _maxFPS = 30.0f;
  _zoomFactor = 1.0f;
  _multiOutput = YES;
  _props = [NSMutableDictionary dictionary];
  _videoOutputsEnabled = @{ @"PrimaryScaler" : @YES };
  _videoOutputConfigs = @{};
  _videoOutputHandlers = @{};

  NSDictionary *ci = default_srgb_color_info();
  _videoOutputsColorInfo = @{
    @"PrimaryScaler" : ci,
    @"SecondaryScaler" : ci,
    @"StillImage" : ci,
    @"IntermediateTap" : ci,
  };

  _supportedFormats = [self buildSupportedFormats];
  _supportedProperties = [self buildSupportedProperties];

  pthread_mutex_lock(&gRunLock);
  if (!gAllStreams) gAllStreams = [NSMutableArray array];
  [gAllStreams addObject:self];
  pthread_mutex_unlock(&gRunLock);
  return self;
}

- (void)dealloc {
  [self stopStreaming];
  pthread_mutex_destroy(&_lock);
}

static NSDictionary *make_rect_dict(int32_t x, int32_t y, int32_t w, int32_t h) {
  return @{ @"X" : @(x), @"Y" : @(y), @"Width" : @(w), @"Height" : @(h) };
}

static NSDictionary *wrap_spy(NSDictionary *d) {
  if (!gDebugLog) return d;
  IDSpyDict *spy = [IDSpyDict new];
  spy.inner = d;
  return spy;
}

static NSDictionary *make_output_caps(int32_t w, int32_t h) {
  return wrap_spy(@{
    @"NativeWidth" : @(w),
    @"NativeHeight" : @(h),
    @"MinScaleFactor" : @0.125,
    @"MaxScaleFactor" : @16.0,
    @"MaxDownscaleFactor" : @16.0,
    @"DefaultCropRect" : make_rect_dict(0, 0, w, h),
    @"SupportedPixelFormats" : @[
      @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
      @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange),
      @(kCVPixelFormatType_32BGRA),
    ],
  });
}

static NSDictionary *make_format_entry(int32_t descW, int32_t descH, int32_t sensorW, int32_t sensorH,
                                       int32_t cropW, int32_t cropH, int32_t hqW, int32_t hqH,
                                       float minFps, float maxFps, BOOL binned, BOOL fes,
                                       int32_t fesW, int32_t fesH, int32_t cropForFesW, int32_t cropForFesH,
                                       BOOL sifr, int32_t sifrBin, int32_t afSys) {
  CMVideoFormatDescriptionRef desc = NULL;
  OSStatus st = CMVideoFormatDescriptionCreate(kCFAllocatorDefault,
                                               kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                                               descW, descH, NULL, &desc);
  if (st != noErr || !desc) return nil;
  id descObj = CFBridgingRelease(desc);

  int32_t scW = cropW > 0 ? cropW : sensorW;
  int32_t scH = cropH > 0 ? cropH : sensorH;
  NSDictionary *cropRect = make_rect_dict(0, 0, scW, scH);

  int32_t streamW = (fes && fesW > 0) ? fesW : scW;
  int32_t streamH = (fes && fesH > 0) ? fesH : scH;
  NSDictionary *outsDict = wrap_spy(@{
    @"PrimaryScaler" : make_output_caps(streamW, streamH),
    @"SecondaryScaler" : make_output_caps(streamW, streamH),
    @"IntermediateTap" : make_output_caps(streamW, streamH),
    @"StillImage" : make_output_caps(hqW > 0 ? hqW : scW, hqH > 0 ? hqH : scH),
  });

  NSMutableDictionary *d = [NSMutableDictionary dictionaryWithDictionary:@{
    @"FormatDescription" : descObj,
    @"NativeFormatDescription" : descObj,
    @"Width" : @(descW),
    @"Height" : @(descH),
    @"SensorWidth" : @(sensorW),
    @"SensorHeight" : @(sensorH),
    @"SensorCropWidth" : @(scW),
    @"SensorCropHeight" : @(scH),
    @"PostGDCCropWidth" : @(scW),
    @"PostGDCCropHeight" : @(scH),
    @"VideoMaxWidth" : @(descW),
    @"VideoMaxHeight" : @(descH),
    @"VideoCropRect" : cropRect,
    @"GeometricDistortionCorrectedCropRect" : cropRect,
    @"VideoMinFrameRate" : @(minFps),
    @"VideoMaxFrameRate" : @(maxFps),
    @"MaxFrameRate" : @(maxFps),
    @"VideoIsBinned" : @(binned),
    @"Binned" : @(binned),
    @"VideoBinningFactorHorizontal" : @(binned ? 2 : 1),
    @"VideoBinningFactorVertical" : @(binned ? 2 : 1),
    @"VideoScaleFactor" : @1.0,
    @"MaxScaleFactor" : @16.0,
    @"VideoFieldOfView" : @66.0,
    @"AutoFocusSystem" : @(afSys),
    @"SupportedOutputs" : outsDict,
  }];
  if (hqW > 0 && hqH > 0) {
    d[@"HighQualitySensorWidth"] = @(hqW);
    d[@"HighQualitySensorHeight"] = @(hqH);
  }
  if (fes) {
    d[@"FES"] = @YES;
    d[@"FESWidth"] = @(fesW);
    d[@"FESHeight"] = @(fesH);
    d[@"FrontEndScalerOutputWidth"] = @(fesW);
    d[@"FrontEndScalerOutputHeight"] = @(fesH);
    if (cropForFesW > 0 && cropForFesH > 0) {
      d[@"CropWidthForFES"] = @(cropForFesW);
      d[@"CropHeightForFES"] = @(cropForFesH);
    }
  }
  if (sifr) {
    d[@"SIFREnabled"] = @YES;
    if (sifrBin > 0) d[@"SIFRBinningFactor"] = @(sifrBin);
  }
  return wrap_spy([d copy]);
}

- (NSArray<NSDictionary *> *)buildSupportedFormats {
  NSMutableArray *arr = [NSMutableArray array];
  if (_cameraID == 0) {
    // D27 Back Camera FigCaptureStreamFormats
    NSArray *fmts = @[
      // Photo
      make_format_entry(4032, 3024, 4224, 3024, 4032, 3024, 4032, 3024, 1, 60, NO, NO, 0, 0, 0, 0, YES, 0, 2),
      // Video-FullSensor-FES-30
      make_format_entry(1920, 1080, 4224, 3024, 4224, 2640, 0, 0, 1, 30, NO, YES, 2464, 1764, 2464, 1540, YES, 0, 2),
      // Video-FES-60
      make_format_entry(1920, 1080, 4224, 2640, 4224, 2640, 0, 0, 1, 60, NO, YES, 2464, 1540, 0, 0, YES, 2, 2),
      // Video-60
      make_format_entry(3840, 2160, 4224, 2640, 4224, 2640, 0, 0, 1, 60, NO, NO, 0, 0, 0, 0, YES, 2, 2),
      // Video-30
      make_format_entry(3840, 2160, 4224, 2640, 4224, 2640, 0, 0, 1, 30, NO, NO, 0, 0, 0, 0, YES, 2, 2),
      // Video-4by3-Medium-Resolution
      make_format_entry(1920, 1440, 4224, 3024, 4032, 3024, 0, 0, 1, 60, NO, YES, 2464, 1764, 2352, 1764, YES, 2, 2),
      // Video-4by3-Low-Resolution
      make_format_entry(640, 480, 4224, 3024, 4032, 3024, 0, 0, 1, 60, NO, YES, 1440, 1080, 0, 0, YES, 2, 2),
    ];
    for (id f in fmts) if (f) [arr addObject:f];
  } else {
    // D27 Front Camera FigCaptureStreamFormats
    NSArray *fmts = @[
      // Photo
      make_format_entry(4032, 3024, 4032, 3024, 4032, 3024, 4032, 3024, 1, 30, NO, NO, 0, 0, 0, 0, YES, 0, 2),
      // Photo-3088x2316
      make_format_entry(3088, 2316, 4032, 3024, 3088, 2316, 3088, 2316, 1, 30, NO, NO, 0, 0, 0, 0, YES, 0, 2),
      // Video-FullSensor-FES-30
      make_format_entry(1920, 1080, 4032, 3024, 4032, 2520, 0, 0, 1, 30, NO, YES, 2112, 1584, 2112, 1320, YES, 0, 2),
      // Video-FES-60
      make_format_entry(1920, 1080, 4032, 2528, 4032, 2520, 0, 0, 1, 60, NO, YES, 2112, 1320, 0, 0, NO, 0, 2),
      // Video-30
      make_format_entry(3840, 2160, 4032, 2528, 4032, 2520, 0, 0, 1, 30, NO, NO, 0, 0, 0, 0, YES, 0, 2),
      // Video-4by3-Medium-Resolution
      make_format_entry(1920, 1440, 4032, 3024, 4032, 3024, 0, 0, 1, 60, NO, YES, 2112, 1584, 0, 0, YES, 0, 2),
      // Video-4by3-Low-Resolution
      make_format_entry(640, 480, 4032, 3024, 4032, 3024, 0, 0, 1, 60, NO, YES, 1136, 852, 0, 0, NO, 0, 2),
    ];
    for (id f in fmts) if (f) [arr addObject:f];
  }
  return [arr copy];
}

- (NSDictionary *)buildSupportedProperties {
  NSDictionary *ro = @{ @"ReadWriteStatus" : @"ReadOnly" };
  NSDictionary *rw = @{ @"ReadWriteStatus" : @"ReadWrite" };
  return @{
    @"SupportedPropertiesDictionary" : ro,
    @"PortType" : ro,
    @"UniqueID" : ro,
    @"LocalizedName" : ro,
    @"Clock" : ro,
    @"ModuleInfo" : ro,
    @"SensorIDString" : ro,
    @"PixelSize" : ro,
    @"SupportedFormatsArray" : ro,
    @"FormatIndex" : rw,
    @"MinimumFrameRate" : rw,
    @"MaximumFrameRate" : rw,
    @"MaximumAllowedFrameRate" : rw,
    @"MultipleOutputSupportEnabled" : rw,
    @"VideoOutputsEnabled" : rw,
    @"VideoOutputConfigurations" : rw,
    @"VideoOutputHandlers" : rw,
    @"VideoOutputsColorInfo" : rw,
    @"ZoomFactor" : rw,
    @"TorchLevel" : rw,
    @"TorchActive" : ro,
    @"TorchAvailable" : ro,
    @"StillImageCaptureNow" : rw,
    @"StillImageCaptureEnabled" : rw,
    @"RawBufferCompressionEnabled" : rw,
    @"AutoFocusMode" : rw,
    @"AFWindowParams" : rw,
    @"AutoFocusNow" : rw,
    @"LockAFNow" : rw,
  };
}

- (void)postNotification:(CFStringRef)name payload:(CFTypeRef)payload {
  if (pCMNotificationCenterGetDefaultLocalCenter && pCMNotificationCenterPostNotification && _streamRef) {
    CFTypeRef center = pCMNotificationCenterGetDefaultLocalCenter();
    if (center) {
      pCMNotificationCenterPostNotification(center, name, _streamRef, payload);
    }
  }
}

- (CFMutableDictionaryRef)copyLastMetadata {
  pthread_mutex_lock(&_lock);
  NSDictionary *last = _lastMetadata;
  pthread_mutex_unlock(&_lock);
  if (last) {
    return (__bridge_retained CFMutableDictionaryRef)[last mutableCopy];
  }
  return create_frame_metadata(_portType, CMClockGetTime(CMClockGetHostTimeClock()), _zoomFactor, nil);
}

static void invoke_pixel_buffer_handler(id handlerObj, CVPixelBufferRef pb, CMTime pts, NSString *outID, uint64_t n) {
  if (!handlerObj || !pb) return;
  const char *sig = block_signature(handlerObj);
  if (n <= 3 || (n % 300 == 0)) {
    isp_log("delivering frame #%llu to %s handler sig=%s pb=%zux%zu fmt=0x%08x", (unsigned long long)n,
            outID.UTF8String, sig, CVPixelBufferGetWidth(pb), CVPixelBufferGetHeight(pb),
            (unsigned int)CVPixelBufferGetPixelFormatType(pb));
  }
  if (sig && strstr(sig, "v40@?0^{__CVBuffer=}8{?=qiIq}16")) {
    typedef void (^PBHandler2)(CVPixelBufferRef, CMTime);
    ((PBHandler2)handlerObj)(pb, pts);
  } else if (sig && strstr(sig, "^{__CVBuffer=}8{?=qiIq}16") && strstr(sig, "Dictionary")) {
    typedef void (^PBHandler3)(CVPixelBufferRef, CMTime, CFDictionaryRef);
    ((PBHandler3)handlerObj)(pb, pts, NULL);
  } else {
    if (n <= 3) {
      isp_log("WARNING: unexpected PixelBufferHandler signature '%s', invoking as (CVPixelBufferRef, CMTime)", sig);
    }
    typedef void (^PBHandler2)(CVPixelBufferRef, CMTime);
    ((PBHandler2)handlerObj)(pb, pts);
  }
}

static void *isp_reader_entry(void *ctx) {
  @autoreleasepool {
    IDStreamState *self = (IDStreamState *)CFBridgingRelease(ctx);
    [self readerLoop];
  }
  return NULL;
}

- (void)readerLoop {
  uint8_t *payload = NULL;
  size_t payloadCap = 0;
  uint64_t poolExhaustCount = 0;

  isp_log("stream[%u %s] readerLoop started", _cameraID, _portType.UTF8String);

  while (YES) {
    @autoreleasepool {
      pthread_mutex_lock(&_lock);
      BOOL running = _running;
      int fd = _fd;
      pthread_mutex_unlock(&_lock);
      if (!running || fd < 0) break;

      struct CamFrameHdr hdr;
      if (!read_all(fd, &hdr, sizeof(hdr))) {
        isp_log("stream[%u] read_all(hdr) EOF/err=%d", _cameraID, errno);
        break;
      }
      if (!valid_frame_header(&hdr)) {
        isp_log("stream[%u] bad hdr magic=%#x %ux%u stride=%u size=%u", _cameraID, hdr.magic, hdr.width, hdr.height,
                hdr.y_stride, hdr.payload_size);
        break;
      }
      if (hdr.payload_size > payloadCap) {
        uint8_t *nb = (uint8_t *)realloc(payload, hdr.payload_size);
        if (!nb) break;
        payload = nb;
        payloadCap = hdr.payload_size;
      }
      if (!read_all(fd, payload, hdr.payload_size)) {
        isp_log("stream[%u] read_all(payload) EOF/err=%d", _cameraID, errno);
        break;
      }

      pthread_mutex_lock(&_lock);
      BOOL graphActive = _graphActive;
      NSDictionary *enabled = _videoOutputsEnabled;
      NSDictionary *configs = _videoOutputConfigs;
      NSDictionary *handlers = _videoOutputHandlers;
      NSDictionary *colorInfos = _videoOutputsColorInfo;
      float zoom = _zoomFactor;
      BOOL wantStill = _captureStillRequested;
      NSNumber *stillID = _pendingStillSettingsID;
      uint64_t frameNum = ++_frameCount;
      pthread_mutex_unlock(&_lock);

      if (!graphActive) continue;

      CMTime pts = CMClockGetTime(CMClockGetHostTimeClock());

      NSArray<NSString *> *outOrder = @[ @"PrimaryScaler", @"SecondaryScaler", @"StillImage" ];
      for (NSString *outID in outOrder) {
        BOOL isStill = [outID isEqualToString:@"StillImage"];
        if (isStill && !wantStill) continue;
        if (!isStill) {
          NSNumber *en = enabled[outID];
          if (en && !en.boolValue) continue;
        }
        NSDictionary *hDict = handlers[outID];
        id pbHandler = [hDict isKindOfClass:[NSDictionary class]] ? hDict[@"PixelBufferHandler"] : nil;
        if (!pbHandler) continue;

        NSDictionary *cfg = [configs[outID] isKindOfClass:[NSDictionary class]] ? configs[outID] : nil;
        id poolObj = cfg[@"BufferPool"];
        if (!poolObj || CFGetTypeID((__bridge CFTypeRef)poolObj) != CVPixelBufferPoolGetTypeID()) {
          if (frameNum <= 5) {
            isp_log("stream[%u] output %s has no BufferPool in VideoOutputConfigurations", _cameraID, outID.UTF8String);
          }
          continue;
        }
        CVPixelBufferPoolRef cfgPool = (__bridge CVPixelBufferPoolRef)poolObj;
        CVPixelBufferRef pb = NULL;
        CVReturn rc = CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, cfgPool, &pb);
        if (rc != kCVReturnSuccess || !pb) {
          if (++poolExhaustCount <= 5 || (poolExhaustCount % 300 == 0)) {
            isp_log("stream[%u] cfgPool(%s) busy rc=%d (count=%llu)", _cameraID, outID.UTF8String, rc,
                    (unsigned long long)poolExhaustCount);
          }
          continue;
        }

        if (fill_pixel_buffer_from_nv12(payload, hdr.width, hdr.height, hdr.y_stride, zoom, pb)) {
          NSDictionary *ci = [colorInfos[outID] isKindOfClass:[NSDictionary class]] ? colorInfos[outID] : nil;
          apply_color_attachments(pb, ci);

          // Attach mutable MetadataDictionary onto CVPixelBuffer (required by FigImageControl_Focus
          // and BWFrameStatisticsByPortType).
          CFMutableDictionaryRef meta = create_frame_metadata(_portType, pts, zoom, isStill ? stillID : nil);
          CVBufferSetAttachment(pb, CFSTR("MetadataDictionary"), meta, kCVAttachmentMode_ShouldPropagate);
          pthread_mutex_lock(&_lock);
          _lastMetadata = [(__bridge NSDictionary *)meta copy];
          if (isStill) {
            _captureStillRequested = NO;
            _pendingStillSettingsID = nil;
          }
          BOOL stillActive = _graphActive;
          pthread_mutex_unlock(&_lock);
          CFRelease(meta);

          if (stillActive) {
            invoke_pixel_buffer_handler(pbHandler, pb, pts, outID, frameNum);
          }
        }
        CFRelease(pb);
      }
    }
  }

  int closeFd = -1;
  pthread_mutex_lock(&_lock);
  if (_running) {
    _running = NO;
    closeFd = _fd;
    _fd = -1;
  }
  pthread_mutex_unlock(&_lock);
  if (closeFd >= 0) close(closeFd);

  free(payload);
  isp_log("stream[%u %s] readerLoop exited (frames=%llu)", _cameraID, _portType.UTF8String,
          (unsigned long long)_frameCount);
}

- (void)stopLocked {
  pthread_mutex_lock(&_lock);
  _graphActive = NO;
  if (!_running && _fd < 0 && !_threadStarted) {
    pthread_mutex_unlock(&_lock);
    return;
  }
  _running = NO;
  int fd = _fd;
  _fd = -1;
  BOOL join = _threadStarted;
  _threadStarted = NO;
  pthread_t th = _thread;
  pthread_mutex_unlock(&_lock);

  if (fd >= 0) {
    send_cam_ctrl(fd, kCamCmdStop, _cameraID, 0, 0);
    shutdown(fd, SHUT_RDWR);
    close(fd);
  }
  if (join) pthread_join(th, NULL);
  isp_log("stream[%u %s] STOPPED", _cameraID, _portType.UTF8String);
  [self postNotification:CFSTR("StreamStopped") payload:NULL];
}

- (OSStatus)startStreaming {
  pthread_mutex_lock(&gRunLock);
  // Stop any other stream first: Android CameraLink streams one sensor at a time.
  for (IDStreamState *other in gAllStreams) {
    if (other != self) [other stopLocked];
  }

  pthread_mutex_lock(&_lock);
  _graphActive = YES;
  if (_running) {
    pthread_mutex_unlock(&_lock);
    pthread_mutex_unlock(&gRunLock);
    return noErr;
  }
  BOOL joinOld = _threadStarted;
  _threadStarted = NO;
  pthread_t oldTh = _thread;
  pthread_mutex_unlock(&_lock);
  if (joinOld) pthread_join(oldTh, NULL);

  uint32_t reqW = 1280, reqH = 720;
  int fd = open("/dev/idroid-camera", O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    int err = errno;
    pthread_mutex_unlock(&gRunLock);
    isp_log("stream[%u] open(/dev/idroid-camera) failed errno=%d (%s)", _cameraID, err, strerror(err));
    return kIDFigErrValueNotAvailable;
  }
  if (!send_cam_ctrl(fd, kCamCmdStart, _cameraID, reqW, reqH)) {
    close(fd);
    pthread_mutex_unlock(&gRunLock);
    isp_log("stream[%u] send_cam_ctrl START failed", _cameraID);
    return kIDFigErrValueNotAvailable;
  }

  pthread_mutex_lock(&_lock);
  _fd = fd;
  _running = YES;
  _graphActive = YES;
  _frameCount = 0;
  void *retained = (__bridge_retained void *)self;
  if (pthread_create(&_thread, NULL, isp_reader_entry, retained) != 0) {
    CFRelease(retained);
    close(_fd);
    _fd = -1;
    _running = NO;
    _graphActive = NO;
    pthread_mutex_unlock(&_lock);
    pthread_mutex_unlock(&gRunLock);
    return kIDFigErrValueNotAvailable;
  }
  _threadStarted = YES;
  pthread_mutex_unlock(&_lock);
  pthread_mutex_unlock(&gRunLock);

  isp_log("stream[%u %s] STARTED req=%ux%u", _cameraID, _portType.UTF8String, reqW, reqH);
  [self postNotification:CFSTR("StreamStarted") payload:NULL];
  return noErr;
}

- (OSStatus)stopStreaming {
  pthread_mutex_lock(&gRunLock);
  [self stopLocked];
  pthread_mutex_unlock(&gRunLock);
  return noErr;
}

- (void)applyTorchLevel:(float)level {
  if (_cameraID != 0) return;  // rear flash/torch only
  if (!isfinite(level) || level < 0.0f) level = 0.0f;
  if (level > 1.0f) level = 1.0f;
  uint32_t milli = (uint32_t)lroundf(level * 1000.0f);
  pthread_mutex_lock(&_lock);
  _torchLevel = level;
  int fd = _fd;
  pthread_mutex_unlock(&_lock);
  if (fd >= 0) {
    send_cam_ctrl_raw(fd, kCamCmdTorch, _cameraID, milli);
  } else {
    int tmp = open("/dev/idroid-camera", O_RDWR | O_CLOEXEC);
    if (tmp >= 0) {
      send_cam_ctrl_raw(tmp, kCamCmdTorch, _cameraID, milli);
      close(tmp);
    }
  }
  isp_log("stream[%u] TorchLevel=%.2f", _cameraID, level);
}

- (void)requestStillCaptureWithOptions:(id)opts {
  NSNumber *sid = nil;
  if ([opts isKindOfClass:[NSDictionary class]]) {
    id v = ((NSDictionary *)opts)[@"SettingsID"] ?: ((NSDictionary *)opts)[@"StillImageSettingsID"];
    if ([v isKindOfClass:[NSNumber class]]) sid = (NSNumber *)v;
  }
  pthread_mutex_lock(&_lock);
  _captureStillRequested = YES;
  _pendingStillSettingsID = sid;
  pthread_mutex_unlock(&_lock);
  isp_log("stream[%u] StillImageCaptureNow requested sid=%s", _cameraID, sid ? sid.description.UTF8String : "(nil)");
}

@end

// ---- Derived Storage Structs ----

typedef struct {
  void *stateObj;  // retained IDStreamState *
} IDStreamStorage;

typedef struct {
  CFArrayRef streams;               // retained CFArray of FigCaptureStreamRef
  CFDictionaryRef supportedProps;   // retained CFDictionary
  void *extraProps;                 // retained NSMutableDictionary *
} IDDeviceStorage;

static IDStreamState *stream_state(CFTypeRef obj) {
  if (!obj || !pCMBaseObjectGetDerivedStorage) return nil;
  IDStreamStorage *st = (IDStreamStorage *)pCMBaseObjectGetDerivedStorage(obj);
  return st ? (__bridge IDStreamState *)st->stateObj : nil;
}

// ---- FigCaptureStream VTable Callbacks ----

static void id_stream_invalidate(CFTypeRef obj) {
  IDStreamState *s = stream_state(obj);
  isp_log("stream[%s] Invalidate", s ? s.portType.UTF8String : "?");
  [s stopStreaming];
}

static void id_stream_finalize(CFTypeRef obj) {
  IDStreamStorage *st = (IDStreamStorage *)pCMBaseObjectGetDerivedStorage(obj);
  if (st && st->stateObj) {
    IDStreamState *s = (IDStreamState *)CFBridgingRelease(st->stateObj);
    st->stateObj = NULL;
    pthread_mutex_lock(&gRunLock);
    [s stopLocked];
    [gAllStreams removeObject:s];
    pthread_mutex_unlock(&gRunLock);
  }
}

static CFStringRef id_stream_copy_debug_desc(CFTypeRef obj) {
  IDStreamState *s = stream_state(obj);
  NSString *desc = [NSString stringWithFormat:@"iDroidISPStream(%@ cam=%u)", s.portType ?: @"?", s.cameraID];
  return (CFStringRef)CFBridgingRetain(desc);
}

static OSStatus id_stream_copy_property(CFTypeRef obj, CFStringRef cfKey, CFAllocatorRef alloc, void *valOut) {
  (void)alloc;
  if (valOut) *(CFTypeRef *)valOut = NULL;
  IDStreamState *s = stream_state(obj);
  NSString *key = (__bridge NSString *)cfKey;
  if (!s || !key) return kIDFigErrParam;

  id val = nil;
  if ([key isEqualToString:@"SupportedPropertiesDictionary"]) {
    val = s.supportedProperties;
  } else if ([key isEqualToString:@"PortType"]) {
    val = s.portType;
  } else if ([key isEqualToString:@"UniqueID"]) {
    val = s.uniqueID;
  } else if ([key isEqualToString:@"LocalizedName"]) {
    val = s.localizedName;
  } else if ([key isEqualToString:@"Clock"]) {
    CMClockRef clk = CMClockGetHostTimeClock();
    if (valOut) *(CFTypeRef *)valOut = CFRetain(clk);
    isp_log("stream[%s] CopyProperty Clock -> HostTimeClock", s.portType.UTF8String);
    return noErr;
  } else if ([key isEqualToString:@"SupportedFormatsArray"]) {
    val = s.supportedFormats;
  } else if ([key isEqualToString:@"FormatIndex"]) {
    val = @(s.formatIndex);
  } else if ([key isEqualToString:@"MinimumFrameRate"]) {
    val = @(s.minFPS);
  } else if ([key isEqualToString:@"MaximumFrameRate"] || [key isEqualToString:@"MaximumAllowedFrameRate"]) {
    val = @(s.maxFPS);
  } else if ([key isEqualToString:@"MultipleOutputSupportEnabled"]) {
    val = @(s.multiOutput);
  } else if ([key isEqualToString:@"VideoOutputsEnabled"]) {
    val = s.videoOutputsEnabled;
  } else if ([key isEqualToString:@"VideoOutputConfigurations"]) {
    val = s.videoOutputConfigs;
  } else if ([key isEqualToString:@"VideoOutputsColorInfo"]) {
    val = s.videoOutputsColorInfo;
  } else if ([key isEqualToString:@"ZoomFactor"]) {
    val = @(s.zoomFactor);
  } else if ([key isEqualToString:@"TorchLevel"]) {
    val = @(s.torchLevel);
  } else if ([key isEqualToString:@"TorchActive"]) {
    val = @(s.cameraID == 0 && s.torchLevel > 0.0f);
  } else if ([key isEqualToString:@"TorchAvailable"]) {
    val = @(s.cameraID == 0);
  } else if ([key isEqualToString:@"ModuleInfo"]) {
    val = @{
      @"sensorID" : @(s.sensorID),
      @"ModuleLensID" : @0,
      @"ModuleActuatorID" : @0,
      @"ModuleIntegratorID" : @1,
    };
  } else if ([key isEqualToString:@"SensorIDString"]) {
    val = [NSString stringWithFormat:@"0x%04x", s.sensorID];
  } else if ([key isEqualToString:@"PixelSize"]) {
    val = @1.9f;
  } else if (s.props[key] != nil) {
    val = s.props[key];
  }

  if (val != nil) {
    isp_dbg("stream[%s] CopyProperty %s -> %s", s.portType.UTF8String, key.UTF8String, short_desc(val).UTF8String);
    if (valOut) *(CFTypeRef *)valOut = CFBridgingRetain(val);
    return noErr;
  }

  isp_dbg("stream[%s] CopyProperty UNHANDLED %s", s.portType.UTF8String, key.UTF8String);
  return kIDFigErrPropertyNotFound;
}

static OSStatus id_stream_set_property(CFTypeRef obj, CFStringRef cfKey, CFTypeRef cfVal) {
  IDStreamState *s = stream_state(obj);
  NSString *key = (__bridge NSString *)cfKey;
  id val = (__bridge id)cfVal;
  if (!s || !key) return kIDFigErrParam;

  isp_dbg("stream[%s] SetProperty %s = %s", s.portType.UTF8String, key.UTF8String, short_desc(val).UTF8String);

  if ([key isEqualToString:@"FormatIndex"] && [val isKindOfClass:[NSNumber class]]) {
    s.formatIndex = [val intValue];
    return noErr;
  }
  if ([key isEqualToString:@"MinimumFrameRate"] && [val isKindOfClass:[NSNumber class]]) {
    s.minFPS = [val floatValue];
    return noErr;
  }
  if (([key isEqualToString:@"MaximumFrameRate"] || [key isEqualToString:@"MaximumAllowedFrameRate"]) &&
      [val isKindOfClass:[NSNumber class]]) {
    s.maxFPS = [val floatValue];
    return noErr;
  }
  if ([key isEqualToString:@"ZoomFactor"] && [val isKindOfClass:[NSNumber class]]) {
    float z = [val floatValue];
    s.zoomFactor = (isfinite(z) && z >= 1.0f) ? z : 1.0f;
    return noErr;
  }
  if ([key isEqualToString:@"TorchLevel"] && [val isKindOfClass:[NSNumber class]]) {
    [s applyTorchLevel:[val floatValue]];
    return noErr;
  }
  if ([key isEqualToString:@"MultipleOutputSupportEnabled"] && [val isKindOfClass:[NSNumber class]]) {
    s.multiOutput = [val boolValue];
    return noErr;
  }
  if ([key isEqualToString:@"VideoOutputsEnabled"] && [val isKindOfClass:[NSDictionary class]]) {
    s.videoOutputsEnabled = (NSDictionary *)val;
    return noErr;
  }
  if ([key isEqualToString:@"VideoOutputConfigurations"] && [val isKindOfClass:[NSDictionary class]]) {
    s.videoOutputConfigs = (NSDictionary *)val;
    return noErr;
  }
  if ([key isEqualToString:@"VideoOutputsColorInfo"] && [val isKindOfClass:[NSDictionary class]]) {
    NSMutableDictionary *merged = [s.videoOutputsColorInfo mutableCopy];
    [merged addEntriesFromDictionary:(NSDictionary *)val];
    s.videoOutputsColorInfo = merged;
    return noErr;
  }
  if ([key isEqualToString:@"VideoOutputHandlers"] && [val isKindOfClass:[NSDictionary class]]) {
    NSMutableDictionary *copied = [NSMutableDictionary dictionary];
    NSDictionary *outer = (NSDictionary *)val;
    for (id outKey in outer) {
      id inner = outer[outKey];
      if ([inner isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *sub = [NSMutableDictionary dictionary];
        for (id hk in (NSDictionary *)inner) {
          id hv = ((NSDictionary *)inner)[hk];
          sub[hk] = [hv copy];
        }
        copied[outKey] = sub;
      } else {
        copied[outKey] = [inner copy];
      }
    }
    s.videoOutputHandlers = copied;
    return noErr;
  }
  if ([key isEqualToString:@"StillImageCaptureNow"]) {
    [s requestStillCaptureWithOptions:val];
    return noErr;
  }

  if (val) s.props[key] = val;
  else [s.props removeObjectForKey:key];
  return noErr;
}

static OSStatus id_stream_start(CFTypeRef obj) {
  IDStreamState *s = stream_state(obj);
  isp_log("stream[%s] Start()", s ? s.portType.UTF8String : "?");
  return s ? [s startStreaming] : kIDFigErrParam;
}

static OSStatus id_stream_stop(CFTypeRef obj) {
  IDStreamState *s = stream_state(obj);
  isp_log("stream[%s] Stop()", s ? s.portType.UTF8String : "?");
  return s ? [s stopStreaming] : kIDFigErrParam;
}

static OSStatus id_stream_add_attachments(CFTypeRef obj, CMSampleBufferRef sbuf, CFDictionaryRef opts) {
  (void)opts;
  IDStreamState *s = stream_state(obj);
  if (!s || !sbuf) return noErr;

  CFTypeRef pbMeta = NULL;
  CVImageBufferRef pb = CMSampleBufferGetImageBuffer(sbuf);
  if (pb) {
    pbMeta = CVBufferCopyAttachment(pb, CFSTR("MetadataDictionary"), NULL);
  }
  CFMutableDictionaryRef meta = NULL;
  if (pbMeta && CFGetTypeID(pbMeta) == CFDictionaryGetTypeID()) {
    meta = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, (CFDictionaryRef)pbMeta);
    CFRelease(pbMeta);
  } else {
    if (pbMeta) CFRelease(pbMeta);
    meta = [s copyLastMetadata];
  }
  if (!meta) return noErr;

  CFTypeRef existing = CMGetAttachment(sbuf, CFSTR("MetadataDictionary"), NULL);
  if (existing && CFGetTypeID(existing) == CFDictionaryGetTypeID()) {
    NSMutableDictionary *dst = (__bridge NSMutableDictionary *)meta;
    [dst addEntriesFromDictionary:(__bridge NSDictionary *)existing];
  }
  CMSetAttachment(sbuf, CFSTR("MetadataDictionary"), meta, kCMAttachmentMode_ShouldPropagate);
  CFRelease(meta);
  return noErr;
}

static OSStatus id_stream_enqueue_reaction(CFTypeRef obj, CFStringRef effect) {
  (void)obj;
  (void)effect;
  return noErr;
}

static OSStatus id_stream_send_command(CFTypeRef obj, CFStringRef cmd) {
  IDStreamState *s = stream_state(obj);
  isp_log("stream[%s] SendCommandProperty %s", s ? s.portType.UTF8String : "?",
          cmd ? [(__bridge NSString *)cmd UTF8String] : "(null)");
  return noErr;
}

// ---- FigCaptureDevice VTable Callbacks ----

static void id_dev_invalidate(CFTypeRef obj) {
  isp_log("device Invalidate");
  IDDeviceStorage *st = (IDDeviceStorage *)pCMBaseObjectGetDerivedStorage(obj);
  if (st && st->streams) {
    CFIndex n = CFArrayGetCount(st->streams);
    for (CFIndex i = 0; i < n; i++) {
      id_stream_invalidate(CFArrayGetValueAtIndex(st->streams, i));
    }
  }
}

static void id_dev_finalize(CFTypeRef obj) {
  isp_log("device Finalize");
  IDDeviceStorage *st = (IDDeviceStorage *)pCMBaseObjectGetDerivedStorage(obj);
  if (!st) return;
  if (st->streams) {
    CFRelease(st->streams);
    st->streams = NULL;
  }
  if (st->supportedProps) {
    CFRelease(st->supportedProps);
    st->supportedProps = NULL;
  }
  if (st->extraProps) {
    CFRelease(st->extraProps);
    st->extraProps = NULL;
  }
}

static CFStringRef id_dev_copy_debug_desc(CFTypeRef obj) {
  (void)obj;
  return (CFStringRef)CFRetain(CFSTR("iDroidISPDevice"));
}

static OSStatus id_dev_copy_property(CFTypeRef obj, CFStringRef cfKey, CFAllocatorRef alloc, void *valOut) {
  (void)alloc;
  if (valOut) *(CFTypeRef *)valOut = NULL;
  IDDeviceStorage *st = (IDDeviceStorage *)pCMBaseObjectGetDerivedStorage(obj);
  NSString *key = (__bridge NSString *)cfKey;
  if (!st || !key) return kIDFigErrParam;

  if ([key isEqualToString:@"SupportedPropertiesDictionary"]) {
    if (valOut) *(CFTypeRef *)valOut = CFRetain(st->supportedProps);
    isp_log("device CopyProperty SupportedPropertiesDictionary");
    return noErr;
  }
  if ([key isEqualToString:@"StreamArray"]) {
    if (valOut) *(CFTypeRef *)valOut = CFRetain(st->streams);
    isp_log("device CopyProperty StreamArray (count=%ld)", (long)CFArrayGetCount(st->streams));
    return noErr;
  }
  if ([key isEqualToString:@"Clock"]) {
    if (valOut) *(CFTypeRef *)valOut = CFRetain(CMClockGetHostTimeClock());
    isp_log("device CopyProperty Clock -> HostTimeClock");
    return noErr;
  }
  if ([key isEqualToString:@"SupportedSynchronizedStreamsGroups"]) {
    if (valOut) *(CFTypeRef *)valOut = CFBridgingRetain(@[]);
    isp_log("device CopyProperty SupportedSynchronizedStreamsGroups -> []");
    return noErr;
  }
  if ([key isEqualToString:@"SupportedISPProcessionSessionTypes"]) {
    isp_log("device CopyProperty SupportedISPProcessionSessionTypes -> unsupported");
    return kIDFigErrUnsupported;
  }
  if ([key isEqualToString:@"UnitInfo"]) {
    if (valOut) *(CFTypeRef *)valOut = CFBridgingRetain(@{ @"DeviceName" : @"iDroidISP" });
    isp_log("device CopyProperty UnitInfo");
    return noErr;
  }
  if ([key isEqualToString:@"UniqueID"]) {
    if (valOut) *(CFTypeRef *)valOut = CFRetain(CFSTR("iDroidISPDevice"));
    return noErr;
  }
  NSMutableDictionary *extra = (__bridge NSMutableDictionary *)st->extraProps;
  if (extra[key]) {
    isp_log("device CopyProperty %s -> %s", key.UTF8String, short_desc(extra[key]).UTF8String);
    if (valOut) *(CFTypeRef *)valOut = CFBridgingRetain(extra[key]);
    return noErr;
  }

  isp_log("device CopyProperty UNHANDLED %s", key.UTF8String);
  return kIDFigErrPropertyNotFound;
}

static OSStatus id_dev_set_property(CFTypeRef obj, CFStringRef cfKey, CFTypeRef cfVal) {
  IDDeviceStorage *st = (IDDeviceStorage *)pCMBaseObjectGetDerivedStorage(obj);
  NSString *key = (__bridge NSString *)cfKey;
  id val = (__bridge id)cfVal;
  isp_log("device SetProperty %s = %s", key ? key.UTF8String : "?", short_desc(val).UTF8String);
  if (st && st->extraProps && key) {
    NSMutableDictionary *extra = (__bridge NSMutableDictionary *)st->extraProps;
    if (val) extra[key] = val;
    else [extra removeObjectForKey:key];
  }
  return noErr;
}

static OSStatus id_dev_request_control(CFTypeRef dev, CFArrayRef streams, CFDictionaryRef options) {
  (void)dev;
  isp_log("device RequestControlOfStreams count=%ld options=%s",
          streams ? (long)CFArrayGetCount(streams) : 0L,
          short_desc((__bridge id)options).UTF8String);
  return noErr;
}

static OSStatus id_dev_relinquish_control(CFTypeRef dev, CFArrayRef streams) {
  (void)dev;
  isp_log("device RelinquishControlOfStreams count=%ld", streams ? (long)CFArrayGetCount(streams) : 0L);
  return noErr;
}

static OSStatus id_dev_copy_isp_session(CFTypeRef dev, CFDictionaryRef opts, CFTypeRef *outSession) {
  (void)dev;
  (void)opts;
  if (outSession) *outSession = NULL;
  isp_log("device CopyISPProcessingSession -> unsupported");
  return kIDFigErrUnsupported;
}

// ---- Static VTables ----

typedef struct {
  uint64_t version;
  const void *baseVTable;
  const void *classVTable;
} IDTopVTable;

static const void *kStreamBaseVTable[] = {
    (const void *)1,
    (const void *)sizeof(IDStreamStorage),
    NULL,
    (const void *)id_stream_invalidate,
    (const void *)id_stream_finalize,
    (const void *)id_stream_copy_debug_desc,
    (const void *)id_stream_copy_property,
    (const void *)id_stream_set_property,
};

static const void *kStreamClassVTable[] = {
    (const void *)3,
    (const void *)id_stream_start,
    (const void *)id_stream_stop,
    (const void *)id_stream_add_attachments,
    (const void *)id_stream_enqueue_reaction,
    (const void *)id_stream_send_command,
};

static const IDTopVTable kStreamVTable = {
    .version = 0,
    .baseVTable = kStreamBaseVTable,
    .classVTable = kStreamClassVTable,
};

static const void *kDeviceBaseVTable[] = {
    (const void *)1,
    (const void *)sizeof(IDDeviceStorage),
    NULL,
    (const void *)id_dev_invalidate,
    (const void *)id_dev_finalize,
    (const void *)id_dev_copy_debug_desc,
    (const void *)id_dev_copy_property,
    (const void *)id_dev_set_property,
};

static const void *kDeviceClassVTable[] = {
    (const void *)2,
    (const void *)id_dev_copy_isp_session,
    (const void *)id_dev_request_control,
    (const void *)id_dev_relinquish_control,
    NULL,
};

static const IDTopVTable kDeviceVTable = {
    .version = 0,
    .baseVTable = kDeviceBaseVTable,
    .classVTable = kDeviceClassVTable,
};

// ---- Symbol resolution & plugin entry point ----

static BOOL resolve_symbols(void) {
  static dispatch_once_t once;
  static BOOL ok = NO;
  dispatch_once(&once, ^{
    void *hCM = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);
    void *hCD = dlopen("/System/Library/PrivateFrameworks/CMCaptureDevice.framework/CMCaptureDevice", RTLD_LAZY);
    pCMDerivedObjectCreate = (CMDerivedObjectCreate_fn)dlsym(hCM ?: RTLD_DEFAULT, "CMDerivedObjectCreate");
    pCMBaseObjectGetDerivedStorage =
        (CMBaseObjectGetDerivedStorage_fn)dlsym(hCM ?: RTLD_DEFAULT, "CMBaseObjectGetDerivedStorage");
    pCMNotificationCenterGetDefaultLocalCenter =
        (CMNotificationCenterGetDefaultLocalCenter_fn)dlsym(hCM ?: RTLD_DEFAULT,
                                                            "CMNotificationCenterGetDefaultLocalCenter");
    pCMNotificationCenterPostNotification =
        (CMNotificationCenterPostNotification_fn)dlsym(hCM ?: RTLD_DEFAULT,
                                                       "CMNotificationCenterPostNotification");
    pFigCaptureDeviceGetClassID =
        (FigCaptureGetClassID_fn)dlsym(hCD ?: RTLD_DEFAULT, "FigCaptureDeviceGetClassID");
    pFigCaptureStreamGetClassID =
        (FigCaptureGetClassID_fn)dlsym(hCD ?: RTLD_DEFAULT, "FigCaptureStreamGetClassID");
    ok = (pCMDerivedObjectCreate && pCMBaseObjectGetDerivedStorage &&
          pFigCaptureDeviceGetClassID && pFigCaptureStreamGetClassID);
    isp_log("resolve_symbols ok=%d create=%p storage=%p devCID=%p strCID=%p", ok,
            pCMDerivedObjectCreate, pCMBaseObjectGetDerivedStorage,
            pFigCaptureDeviceGetClassID, pFigCaptureStreamGetClassID);
  });
  return ok;
}

static CFTypeRef create_stream(CFAllocatorRef allocator, uint32_t cameraID, uint32_t sensorID,
                               NSString *portType, NSString *uniqueID, NSString *name) {
  CFTypeRef streamObj = NULL;
  OSStatus err = pCMDerivedObjectCreate(allocator ?: kCFAllocatorDefault, &kStreamVTable,
                                        pFigCaptureStreamGetClassID(), &streamObj);
  if (err != noErr || !streamObj) {
    isp_log("CMDerivedObjectCreate(stream %s) failed err=%d", portType.UTF8String, (int)err);
    return NULL;
  }
  IDStreamStorage *st = (IDStreamStorage *)pCMBaseObjectGetDerivedStorage(streamObj);
  IDStreamState *state = [[IDStreamState alloc] initWithCameraID:cameraID
                                                        sensorID:sensorID
                                                        portType:portType
                                                        uniqueID:uniqueID
                                                   localizedName:name];
  state.streamRef = streamObj;
  st->stateObj = (void *)CFBridgingRetain(state);
  return streamObj;
}

__attribute__((constructor))
static void idroid_isp_ctor(void) {
  gDebugLog = (getenv("IDROID_ISP_DEBUG") != NULL);
  gOsLog = os_log_create("dev.idroid.isp", "mediacapture");
  isp_log("ISP.mediacapture loaded in pid=%d uid=%d debug=%d", getpid(), getuid(), gDebugLog);
}

// ---- In-process CMCapture graph compatibility shims (inside cameracaptured) ----
//
// iOS 27's CMCapture graph assumes Apple ISP/NRF/VIS hardware nodes and a hardware
// microphone. Since ISP.mediacapture runs directly inside cameracaptured, we disable
// unsupported hardware-only graph stages cleanly at runtime via verified ObjC method
// overrides so live preview and still capture run end-to-end on our virtual ISP stream.

static int gStitcherRotationDeg = -1;

static BOOL (*origAudioStart)(id, SEL, NSError **);
static void (*origEmitSampleBuffer)(id, SEL, CMSampleBufferRef);
static int (*origQualityPrioritization)(id, SEL);
static int (*origFusionScheme)(id, SEL);
static void (*origStitcherSetRotation)(id, SEL, int);
static void (*origPixelTransferSetCropMode)(id, SEL, int);
static BOOL (*origGraphStart)(id, SEL, NSError **);
static BOOL (*origGraphCommit)(id, SEL, int64_t, NSError **);
static int (*origMSConfigure)(id, SEL, id);
static BOOL (*origMSStart)(id, SEL, NSError **);
static void (*origMSPrepare)(id, SEL);
static BOOL (*origSupportsISP)(id, SEL, int, int *);
static BOOL (*origConnectOut)(id, SEL, id, id, id, BOOL);

static BOOL shim_connect_out(id self, SEL _cmd, id outObj, id inObj, id stage, BOOL deferred) {
  if (!outObj || !inObj) {
    id node = (inObj && [inObj respondsToSelector:sel_registerName("node")])
                  ? ((id(*)(id, SEL))objc_msgSend)(inObj, sel_registerName("node"))
                  : nil;
    isp_log("shim: BWGraph connectOutput:%s toInput:%s node=%s stage=%s -> skipping nil endpoint",
            outObj ? "ok" : "NIL", inObj ? [[inObj description] UTF8String] : "NIL",
            node ? [[node description] UTF8String] : "(nil)",
            stage ? [[stage description] UTF8String] : "(nil)");
    return NO;
  }
  return origConnectOut ? origConnectOut(self, _cmd, outObj, inObj, stage, deferred) : NO;
}

static BOOL shim_graph_start(id self, SEL _cmd, NSError **outErr) {
  NSError *err = nil;
  BOOL ok = origGraphStart ? origGraphStart(self, _cmd, &err) : NO;
  isp_log("trace: BWGraph start -> ok=%d err=%s", ok, err ? err.description.UTF8String : "(nil)");
  if (outErr) *outErr = err;
  return ok;
}

static BOOL shim_graph_commit(id self, SEL _cmd, int64_t cid, NSError **outErr) {
  NSError *err = nil;
  BOOL ok = origGraphCommit ? origGraphCommit(self, _cmd, cid, &err) : NO;
  isp_log("trace: BWGraph commit(%lld) -> ok=%d err=%s", (long long)cid, ok, err ? err.description.UTF8String : "(nil)");
  if (outErr) *outErr = err;
  return ok;
}

typedef struct { int32_t w; int32_t h; } IDDims;

static int shim_ms_configure(id self, SEL _cmd, id cfg) {
  int r = origMSConfigure ? origMSConfigure(self, _cmd, cfg) : -1;
  static int logged = 0;
  if (logged++ < 5 && cfg) {
    unsigned int fi = [cfg respondsToSelector:sel_registerName("formatIndex")]
                          ? ((unsigned int(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("formatIndex"))
                          : 999;
    IDDims sc = [cfg respondsToSelector:sel_registerName("sensorCropDimensions")]
                    ? ((IDDims(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("sensorCropDimensions"))
                    : (IDDims){-1, -1};
    IDDims gdc = [cfg respondsToSelector:sel_registerName("postGDCCropDimensions")]
                     ? ((IDDims(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("postGDCCropDimensions"))
                     : (IDDims){-1, -1};
    IDDims prev = [cfg respondsToSelector:sel_registerName("preferredPreviewDimensions")]
                      ? ((IDDims(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("preferredPreviewDimensions"))
                      : (IDDims){-1, -1};
    isp_log("trace: MS configure -> %d fi=%u sc=%dx%d gdc=%dx%d prev=%dx%d",
            r, fi, sc.w, sc.h, gdc.w, gdc.h, prev.w, prev.h);
  }
  return r;
}

static BOOL shim_ms_start(id self, SEL _cmd, NSError **outErr) {
  NSError *err = nil;
  BOOL ok = origMSStart ? origMSStart(self, _cmd, &err) : NO;
  isp_log("trace: BWMultiStreamCameraSourceNode start -> ok=%d err=%s", ok, err ? err.description.UTF8String : "(nil)");
  if (outErr) *outErr = err;
  return ok;
}

static void shim_ms_prepare(id self, SEL _cmd) {
  isp_log("trace: BWMultiStreamCameraSourceNode prepareForCurrentConfigurationToBecomeLive ENTER");
  if (origMSPrepare) origMSPrepare(self, _cmd);
  isp_log("trace: BWMultiStreamCameraSourceNode prepareForCurrentConfigurationToBecomeLive EXIT");
}

static BOOL shim_supports_isp(id self, SEL _cmd, int typ, int *errOut) {
  int err = 0;
  BOOL ok = origSupportsISP ? origSupportsISP(self, _cmd, typ, &err) : NO;
  isp_log("trace: supportsISPProcessingSessionType(%d) -> ok=%d err=%d", typ, ok, err);
  if (errOut) *errOut = err;
  return ok;
}

static int shim_return_zero_int(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return 0;
}

static BOOL shim_return_no_bool(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return NO;
}

static id shim_return_empty_array(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return @[];
}

static void shim_prewarm_noop(Class self, SEL _cmd, uint32_t v, BOOL b) {
  (void)self;
  (void)_cmd;
  (void)v;
  (void)b;
}

static BOOL shim_audio_start(id self, SEL _cmd, NSError **outErr) {
  NSError *err = nil;
  BOOL ok = origAudioStart ? origAudioStart(self, _cmd, &err) : NO;
  if (ok) return YES;
  // CoreAudio kAudioHardwareUnspecifiedError / 'nope' (0x6e6f7065) when no mic input exists.
  if (err && (err.code == 0x6E6F7065L || err.code == -50)) {
    static BOOL logged = NO;
    if (!logged) {
      logged = YES;
      isp_log("shim: BWAudioSourceNode start swallowed missing-mic error (%ld)", (long)err.code);
    }
    if (outErr) *outErr = nil;
    return YES;
  }
  if (outErr) *outErr = err;
  return NO;
}

static void shim_emit_sample_buffer(id self, SEL _cmd, CMSampleBufferRef sbuf) {
  if (!sbuf) return;
  if (origEmitSampleBuffer) origEmitSampleBuffer(self, _cmd, sbuf);
}

static int shim_quality_prioritization(id self, SEL _cmd) {
  int q = origQualityPrioritization ? origQualityPrioritization(self, _cmd) : 1;
  return q > 1 ? 1 : q;
}

static int shim_fusion_scheme(id self, SEL _cmd) {
  int scheme = origFusionScheme ? origFusionScheme(self, _cmd) : 2;
  return scheme > 2 ? 2 : scheme;
}

static void shim_passthrough_render(id self, SEL _cmd, CMSampleBufferRef sbuf, id input) {
  (void)_cmd;
  (void)input;
  if (!sbuf) return;
  id output = ((id(*)(id, SEL))objc_msgSend)(self, sel_registerName("output"));
  if (output) {
    ((void (*)(id, SEL, CMSampleBufferRef))objc_msgSend)(output, sel_registerName("emitSampleBuffer:"), sbuf);
  }
}

static void shim_stitcher_set_rotation(id self, SEL _cmd, int degrees) {
  gStitcherRotationDeg = degrees;
  isp_log("shim: BWPreviewStitcherNode setRotationDegrees:%d", degrees);
  if (origStitcherSetRotation) origStitcherSetRotation(self, _cmd, degrees);
}

static void shim_pixel_transfer_set_crop_mode(id self, SEL _cmd, int mode) {
  if (mode == 1) {
    // Bypass FinalCropRect metadata crop (which is invalid when BWPreviewStitcherNode is passed through)
    // and apply the stitcher's portrait rotation directly on the Preview Scaler.
    int rot = (gStitcherRotationDeg >= 0) ? gStitcherRotationDeg : 90;
    SEL rotSel = sel_registerName("setRotationDegrees:");
    if ([self respondsToSelector:rotSel]) {
      ((void (*)(id, SEL, int))objc_msgSend)(self, rotSel, rot);
    }
    static int logged = 0;
    if (logged++ < 4) {
      isp_log("shim: BWPixelTransferNode cropMode 1->0, rotation=%d", rot);
    }
    mode = 0;
  }
  if (origPixelTransferSetCropMode) origPixelTransferSetCropMode(self, _cmd, mode);
}

static BOOL swap_instance_method(const char *clsName, const char *selName, IMP replacement, IMP *origOut) {
  Class cls = objc_getClass(clsName);
  if (!cls) {
    isp_log("shim: class %s not found", clsName);
    return NO;
  }
  SEL sel = sel_registerName(selName);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) {
    isp_log("shim: -[%s %s] not found", clsName, selName);
    return NO;
  }
  const char *enc = method_getTypeEncoding(m);
  IMP prev = method_getImplementation(m);
  if (!class_addMethod(cls, sel, replacement, enc)) {
    prev = method_setImplementation(m, replacement);
  }
  if (origOut) *origOut = prev;
  isp_log("shim: hooked -[%s %s] enc=%s", clsName, selName, enc ?: "?");
  return YES;
}

static BOOL swap_class_method(const char *clsName, const char *selName, IMP replacement, IMP *origOut) {
  Class cls = objc_getClass(clsName);
  if (!cls) {
    isp_log("shim: class %s not found", clsName);
    return NO;
  }
  Class meta = object_getClass((id)cls);
  SEL sel = sel_registerName(selName);
  Method m = class_getClassMethod(cls, sel);
  if (!m) {
    isp_log("shim: +[%s %s] not found", clsName, selName);
    return NO;
  }
  const char *enc = method_getTypeEncoding(m);
  IMP prev = method_getImplementation(m);
  if (!class_addMethod(meta, sel, replacement, enc)) {
    prev = method_setImplementation(m, replacement);
  }
  if (origOut) *origOut = prev;
  isp_log("shim: hooked +[%s %s] enc=%s", clsName, selName, enc ?: "?");
  return YES;
}

static void install_cmcapture_shims_once(void) {
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    swap_instance_method("FigVideoCaptureConnectionConfiguration", "videoStabilizationMethod",
                         (IMP)shim_return_zero_int, NULL);
    swap_instance_method("FigVideoCaptureConnectionConfiguration", "videoStabilizationType",
                         (IMP)shim_return_zero_int, NULL);
    swap_instance_method("BWAudioSourceNode", "start:", (IMP)shim_audio_start, (IMP *)&origAudioStart);
    swap_instance_method("BWNodeOutput", "emitSampleBuffer:", (IMP)shim_emit_sample_buffer,
                         (IMP *)&origEmitSampleBuffer);
    swap_instance_method("FigCaptureStillImageSettings", "qualityPrioritization",
                         (IMP)shim_quality_prioritization, (IMP *)&origQualityPrioritization);
    swap_instance_method("FigCaptureSourceAttributes", "stillImageNoiseReductionAndFusionScheme",
                         (IMP)shim_fusion_scheme, (IMP *)&origFusionScheme);
    swap_instance_method("FigCaptureSourceAttributes", "softISPSupported", (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "stillImageStabilizationSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "ispMBNRSupported", (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "ispMotionDataSupported", (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "stillImageDepthWithDemosaicedRawSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "stillImageDepthWithDCProcessingSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "stillImageDepthWithResponsiveShutterSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "availableObjectDetectionMetadataIdentifiers",
                         (IMP)shim_return_empty_array, NULL);
    swap_instance_method("FigCaptureSourceAttributes", "availableMetadataIdentifiers",
                         (IMP)shim_return_empty_array, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "usesPacked10BitFirmwareStillImageOutputPixelFormat",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isHDRSupported", (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isVideoHDRFusionSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isStillImageDepthSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isStillImageDisparitySupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isStereoFusionSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "gdcInStillImageSinkPipelineSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "configureForSoftISPSupport",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "temporalNoiseReductionRawEnabled",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "sushiRawSupported", (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isDeepFusionSupported", (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "isStillImageStabilizationSupported",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("FigCaptureSourceVideoFormat", "configureForStillImageStabilizationSupport",
                         (IMP)shim_return_no_bool, NULL);
    swap_instance_method("BWGNRNode", "renderSampleBuffer:forInput:", (IMP)shim_passthrough_render, NULL);
    swap_instance_method("BWPreviewStitcherNode", "renderSampleBuffer:forInput:",
                         (IMP)shim_passthrough_render, NULL);
    swap_instance_method("BWPreviewStitcherNode", "setRotationDegrees:", (IMP)shim_stitcher_set_rotation,
                         (IMP *)&origStitcherSetRotation);
    swap_instance_method("BWPixelTransferNode", "setCropMode:", (IMP)shim_pixel_transfer_set_crop_mode,
                         (IMP *)&origPixelTransferSetCropMode);
    swap_class_method("BWCoreImageFilterRenderer", "prewarmPortraitFilterVersion:semanticStyleFilters:",
                      (IMP)shim_prewarm_noop, NULL);
    swap_instance_method("BWGraph", "start:", (IMP)shim_graph_start, (IMP *)&origGraphStart);
    swap_instance_method("BWGraph", "commitConfigurationWithID:error:", (IMP)shim_graph_commit,
                         (IMP *)&origGraphCommit);
    swap_instance_method("BWMultiStreamCameraSourceNode", "configure:", (IMP)shim_ms_configure,
                         (IMP *)&origMSConfigure);
    swap_instance_method("BWMultiStreamCameraSourceNode", "start:", (IMP)shim_ms_start, (IMP *)&origMSStart);
    swap_instance_method("BWMultiStreamCameraSourceNode", "prepareForCurrentConfigurationToBecomeLive",
                         (IMP)shim_ms_prepare, (IMP *)&origMSPrepare);
    swap_instance_method("BWFigCaptureDevice", "supportsISPProcessingSessionType:error:", (IMP)shim_supports_isp,
                         (IMP *)&origSupportsISP);
    swap_instance_method("BWGraph", "connectOutput:toInput:pipelineStage:deferredAttach:", (IMP)shim_connect_out,
                         (IMP *)&origConnectOut);
  });
}

__attribute__((visibility("default")))
OSStatus ISPCaptureDeviceCreate(CFAllocatorRef allocator, CFDictionaryRef options, CFTypeRef *outDevice) {
  @autoreleasepool {
    install_cmcapture_shims_once();
    isp_log("ISPCaptureDeviceCreate(alloc=%p, options=%s, out=%p)", allocator,
            short_desc((__bridge id)options).UTF8String, outDevice);
    if (!outDevice) return kIDFigErrParam;
    *outDevice = NULL;
    if (!resolve_symbols()) return kIDFigErrValueNotAvailable;

    CFTypeRef back = create_stream(allocator, 0, 0x0703, @"PortTypeBack",
                                   @"com.apple.avfoundation.avcapturedevice.built-in_video:0", @"Back Camera");
    CFTypeRef front = create_stream(allocator, 1, 0x0714, @"PortTypeFront",
                                    @"com.apple.avfoundation.avcapturedevice.built-in_video:1", @"Front Camera");
    if (!back || !front) {
      if (back) CFRelease(back);
      if (front) CFRelease(front);
      return kIDFigErrValueNotAvailable;
    }

    CFTypeRef devObj = NULL;
    OSStatus err = pCMDerivedObjectCreate(allocator ?: kCFAllocatorDefault, &kDeviceVTable,
                                          pFigCaptureDeviceGetClassID(), &devObj);
    if (err != noErr || !devObj) {
      isp_log("CMDerivedObjectCreate(device) failed err=%d", (int)err);
      CFRelease(back);
      CFRelease(front);
      return err ? err : kIDFigErrValueNotAvailable;
    }

    IDDeviceStorage *dst = (IDDeviceStorage *)pCMBaseObjectGetDerivedStorage(devObj);
    CFTypeRef vals[2] = { back, front };
    dst->streams = CFArrayCreate(kCFAllocatorDefault, vals, 2, &kCFTypeArrayCallBacks);
    CFRelease(back);
    CFRelease(front);

    NSDictionary *ro = @{ @"ReadWriteStatus" : @"ReadOnly" };
    NSDictionary *devProps = @{
      @"SupportedPropertiesDictionary" : ro,
      @"StreamArray" : ro,
      @"Clock" : ro,
      @"SupportedSynchronizedStreamsGroups" : ro,
      @"UnitInfo" : ro,
      @"UniqueID" : ro,
    };
    dst->supportedProps = (CFDictionaryRef)CFBridgingRetain(devProps);
    dst->extraProps = (void *)CFBridgingRetain([NSMutableDictionary dictionary]);

    *outDevice = devObj;
    isp_log("ISPCaptureDeviceCreate -> OK dev=%p (2 streams: PortTypeBack, PortTypeFront)", devObj);
    return noErr;
  }
}
