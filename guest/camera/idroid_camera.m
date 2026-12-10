// SPDX-License-Identifier: GPL-3.0-or-later

// Guest camera provider for iDroid: a CoreMediaIO CMIOExtension exposing Android's back
// and front Camera2 streams over /dev/idroid-camera (kernel/hostlink.h, port +5) as
// IOSurface-backed NV12 CVPixelBuffers / CMSampleBuffers.
//
// Also includes a `--self-test [camera_id] [frames]` CLI mode to verify the full
// Android Camera2 -> hostlink -> /dev/idroid-camera -> IOSurface CVPixelBuffer pipeline
// directly inside iOS independently of cmioextensiond registration.

#import "cmio_ios_decl.h"

#import <CoreFoundation/CoreFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>

#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <os/log.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static os_log_t gCamLog;

enum {
  kCamCtrlMagic = 0x43434449u,   // 'IDCC'
  kCamFrameMagic = 0x4D434449u,  // 'IDCM'
  kCamCmdStop = 0u,
  kCamCmdStart = 1u,
  kCamCmdSwitch = 2u,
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

static BOOL send_cam_ctrl(int fd, uint32_t cmd, uint32_t camera_id, uint32_t w, uint32_t h) {
  struct CamCtrl ctrl = {
      .magic = kCamCtrlMagic,
      .cmd = cmd,
      .camera_id = camera_id,
      .dims = (w << 16) | (h & 0xFFFFu),
  };
  return write_all(fd, &ctrl, sizeof ctrl);
}

static uint64_t host_time_ns(void) {
  static mach_timebase_info_data_t tb;
  if (tb.denom == 0) mach_timebase_info(&tb);
  return (uint64_t)(((__uint128_t)mach_absolute_time() * tb.numer) / tb.denom);
}

static BOOL valid_frame_header(const struct CamFrameHdr *hdr) {
  if (hdr->magic != kCamFrameMagic || hdr->payload_size == 0 || hdr->payload_size > kCamMaxPayload ||
      hdr->width == 0 || hdr->height == 0 || (hdr->width & 1u) != 0 || (hdr->height & 1u) != 0 ||
      hdr->y_stride < hdr->width) {
    return NO;
  }
  const uint64_t minPayload =
      (uint64_t)hdr->y_stride * hdr->height + (uint64_t)hdr->y_stride * (hdr->height / 2u);
  return hdr->payload_size >= minPayload;
}

static CVPixelBufferPoolRef create_nv12_surface_pool(uint32_t width, uint32_t height) {
  NSDictionary *pbAttrs = @{
    (NSString *)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange),
    (NSString *)kCVPixelBufferWidthKey : @(width),
    (NSString *)kCVPixelBufferHeightKey : @(height),
    (NSString *)kCVPixelBufferIOSurfacePropertiesKey : @{},
    (NSString *)kCVPixelBufferMetalCompatibilityKey : @YES,
  };
  NSDictionary *poolAttrs = @{
    (NSString *)kCVPixelBufferPoolMinimumBufferCountKey : @4,
  };
  CVPixelBufferPoolRef pool = NULL;
  CVReturn rc = CVPixelBufferPoolCreate(kCFAllocatorDefault, (__bridge CFDictionaryRef)poolAttrs,
                                        (__bridge CFDictionaryRef)pbAttrs, &pool);
  if (rc != kCVReturnSuccess) return NULL;
  return pool;
}

static void attach_nv12_color_space(CVPixelBufferRef pb, uint32_t height) {
  CFStringRef matrix = height >= 720 ? kCVImageBufferYCbCrMatrix_ITU_R_709_2
                                     : kCVImageBufferYCbCrMatrix_ITU_R_601_4;
  CVBufferSetAttachment(pb, kCVImageBufferColorPrimariesKey, kCVImageBufferColorPrimaries_ITU_R_709_2,
                        kCVAttachmentMode_ShouldPropagate);
  CVBufferSetAttachment(pb, kCVImageBufferTransferFunctionKey, kCVImageBufferTransferFunction_ITU_R_709_2,
                        kCVAttachmentMode_ShouldPropagate);
  CVBufferSetAttachment(pb, kCVImageBufferYCbCrMatrixKey, matrix, kCVAttachmentMode_ShouldPropagate);
}

static BOOL copy_nv12_into_pixel_buffer(const uint8_t *nv12, uint32_t width, uint32_t height, uint32_t y_stride,
                                        CVPixelBufferRef pb) {
  if (CVPixelBufferGetPlaneCount(pb) < 2) return NO;
  if (CVPixelBufferLockBaseAddress(pb, 0) != kCVReturnSuccess) return NO;
  uint8_t *dstY = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
  size_t dstYStride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
  size_t dstYHeight = CVPixelBufferGetHeightOfPlane(pb, 0);
  uint8_t *dstUV = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1);
  size_t dstUVStride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
  size_t dstUVHeight = CVPixelBufferGetHeightOfPlane(pb, 1);
  uint32_t uvH = height / 2u;
  if (!dstY || !dstUV || dstYStride < width || dstUVStride < width || dstYHeight < height || dstUVHeight < uvH) {
    CVPixelBufferUnlockBaseAddress(pb, 0);
    return NO;
  }
  const uint8_t *srcY = nv12;
  for (uint32_t r = 0; r < height; ++r) {
    memcpy(dstY + r * dstYStride, srcY + (size_t)r * y_stride, width);
  }
  const uint8_t *srcUV = nv12 + (size_t)y_stride * height;
  for (uint32_t r = 0; r < uvH; ++r) {
    memcpy(dstUV + r * dstUVStride, srcUV + (size_t)r * y_stride, width);
  }
  CVPixelBufferUnlockBaseAddress(pb, 0);
  return YES;
}

// ---- Stream source ----

@interface IDroidCameraStreamSource : NSObject <CMIOExtensionStreamSource>
@property(nonatomic, assign, readonly) uint32_t cameraID;
@property(nonatomic, strong, nullable) CMIOExtensionStream *stream;
- (instancetype)initWithCameraID:(uint32_t)cameraID localizedName:(NSString *)name streamID:(NSUUID *)streamID;
@end

@implementation IDroidCameraStreamSource {
  NSArray<CMIOExtensionStreamFormat *> *_formats;
  NSUInteger _activeFormatIndex;
  uint32_t _widths[2];
  uint32_t _heights[2];
  pthread_mutex_t _lock;
  int _fd;
  BOOL _streaming;
  pthread_t _readerThread;
  BOOL _readerStarted;
}

- (instancetype)initWithCameraID:(uint32_t)cameraID localizedName:(NSString *)name streamID:(NSUUID *)streamID {
  self = [super init];
  if (!self) return nil;
  _cameraID = cameraID;
  _fd = -1;
  _activeFormatIndex = 0;
  _widths[0] = 1280;
  _heights[0] = 720;
  _widths[1] = 640;
  _heights[1] = 480;
  pthread_mutex_init(&_lock, NULL);

  CMTime fps30 = CMTimeMake(1, 30);
  NSMutableArray<CMIOExtensionStreamFormat *> *fmts = [NSMutableArray arrayWithCapacity:2];
  for (int i = 0; i < 2; ++i) {
    CMVideoFormatDescriptionRef desc = NULL;
    OSStatus st = CMVideoFormatDescriptionCreate(
        kCFAllocatorDefault, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, (int32_t)_widths[i], (int32_t)_heights[i],
        NULL, &desc);
    if (st == noErr && desc != NULL) {
      CMIOExtensionStreamFormat *fmt =
          [CMIOExtensionStreamFormat streamFormatWithFormatDescription:desc
                                                      maxFrameDuration:fps30
                                                      minFrameDuration:fps30
                                                   validFrameDurations:nil];
      if (fmt) [fmts addObject:fmt];
      CFRelease(desc);
    }
  }
  _formats = [fmts copy];
  _stream = [CMIOExtensionStream streamWithLocalizedName:name
                                                streamID:streamID
                                               direction:CMIOExtensionStreamDirectionSource
                                               clockType:CMIOExtensionStreamClockTypeHostTime
                                                  source:self];
  return self;
}

- (void)dealloc {
  [self stopStreamAndReturnError:NULL];
  pthread_mutex_destroy(&_lock);
}

- (NSArray<CMIOExtensionStreamFormat *> *)formats {
  return _formats;
}

- (NSSet<CMIOExtensionProperty> *)availableProperties {
  return [NSSet setWithObjects:CMIOExtensionPropertyStreamActiveFormatIndex,
                               CMIOExtensionPropertyStreamFrameDuration,
                               CMIOExtensionPropertyStreamMaxFrameDuration, nil];
}

- (nullable CMIOExtensionStreamProperties *)streamPropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties
                                                                    error:(NSError *_Nullable *)outError {
  CMIOExtensionStreamProperties *props = [CMIOExtensionStreamProperties streamPropertiesWithDictionary:@{}];
  if ([properties containsObject:CMIOExtensionPropertyStreamActiveFormatIndex]) {
    pthread_mutex_lock(&_lock);
    NSUInteger activeIdx = _activeFormatIndex;
    pthread_mutex_unlock(&_lock);
    props.activeFormatIndex = @(activeIdx);
  }
  if ([properties containsObject:CMIOExtensionPropertyStreamFrameDuration]) {
    NSDictionary *d = CFBridgingRelease(CMTimeCopyAsDictionary(CMTimeMake(1, 30), kCFAllocatorDefault));
    props.frameDuration = d;
  }
  if ([properties containsObject:CMIOExtensionPropertyStreamMaxFrameDuration]) {
    NSDictionary *d = CFBridgingRelease(CMTimeCopyAsDictionary(CMTimeMake(1, 30), kCFAllocatorDefault));
    props.maxFrameDuration = d;
  }
  return props;
}

- (BOOL)setStreamProperties:(CMIOExtensionStreamProperties *)streamProperties error:(NSError *_Nullable *)outError {
  if (streamProperties.activeFormatIndex != nil) {
    NSUInteger idx = streamProperties.activeFormatIndex.unsignedIntegerValue;
    if (idx >= _formats.count) {
      if (outError) {
        *outError = [NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil];
      }
      return NO;
    }
    pthread_mutex_lock(&_lock);
    _activeFormatIndex = idx;
    if (_streaming && _fd >= 0) {
      send_cam_ctrl(_fd, kCamCmdSwitch, _cameraID, _widths[idx], _heights[idx]);
    }
    pthread_mutex_unlock(&_lock);
  }
  return YES;
}

- (BOOL)authorizedToStartStreamForClient:(CMIOExtensionClient *)client {
  return YES;
}

static void *stream_reader_entry(void *ctx) {
  @autoreleasepool {
    IDroidCameraStreamSource *self = (IDroidCameraStreamSource *)CFBridgingRelease(ctx);
    [self readerLoop];
  }
  return NULL;
}

- (void)readerLoop {
  CVPixelBufferPoolRef pool = NULL;
  uint32_t poolW = 0, poolH = 0;
  CMVideoFormatDescriptionRef fmtDesc = NULL;
  uint8_t *payload = NULL;
  size_t payloadCap = 0;
  BOOL firstFrame = YES;

  while (YES) {
    @autoreleasepool {
      pthread_mutex_lock(&_lock);
      BOOL running = _streaming;
      int fd = _fd;
      pthread_mutex_unlock(&_lock);
      if (!running || fd < 0) break;

      struct CamFrameHdr hdr;
      if (!read_all(fd, &hdr, sizeof hdr)) break;
      if (!valid_frame_header(&hdr)) {
        os_log_error(gCamLog, "bad frame header magic=%#x %ux%u stride=%u size=%u", hdr.magic, hdr.width, hdr.height,
                     hdr.y_stride, hdr.payload_size);
        break;
      }
      if (hdr.payload_size > payloadCap) {
        uint8_t *nb = (uint8_t *)realloc(payload, hdr.payload_size);
        if (!nb) break;
        payload = nb;
        payloadCap = hdr.payload_size;
      }
      if (!read_all(fd, payload, hdr.payload_size)) break;

      if (!pool || poolW != hdr.width || poolH != hdr.height) {
        if (pool) CFRelease(pool);
        if (fmtDesc) CFRelease(fmtDesc);
        fmtDesc = NULL;
        pool = create_nv12_surface_pool(hdr.width, hdr.height);
        poolW = hdr.width;
        poolH = hdr.height;
        if (!pool) continue;
      }

      CVPixelBufferRef pb = NULL;
      if (CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &pb) != kCVReturnSuccess || !pb) continue;
      if (!copy_nv12_into_pixel_buffer(payload, hdr.width, hdr.height, hdr.y_stride, pb)) {
        CFRelease(pb);
        continue;
      }
      attach_nv12_color_space(pb, hdr.height);
      if (!fmtDesc) {
        CMVideoFormatDescriptionCreateForImageBuffer(kCFAllocatorDefault, pb, &fmtDesc);
      }
      if (fmtDesc) {
        CMSampleTimingInfo timing = {
            .duration = CMTimeMake(1, 30),
            .presentationTimeStamp = CMClockGetTime(CMClockGetHostTimeClock()),
            .decodeTimeStamp = kCMTimeInvalid,
        };
        CMSampleBufferRef sbuf = NULL;
        if (CMSampleBufferCreateForImageBuffer(kCFAllocatorDefault, pb, true, NULL, NULL, fmtDesc, &timing, &sbuf) ==
                noErr &&
            sbuf) {
          CMIOExtensionStreamDiscontinuityFlags disc =
              firstFrame ? CMIOExtensionStreamDiscontinuityFlagTime : CMIOExtensionStreamDiscontinuityFlagNone;
          firstFrame = NO;
          [self.stream sendSampleBuffer:sbuf discontinuity:disc hostTimeInNanoseconds:host_time_ns()];
          CFRelease(sbuf);
        }
      }
      CFRelease(pb);
    }
  }

  // If the stream ended unexpectedly (host EOF/error), clear live state so a later startStream can reopen cleanly.
  int closeFd = -1;
  pthread_mutex_lock(&_lock);
  if (_streaming) {
    _streaming = NO;
    closeFd = _fd;
    _fd = -1;
  }
  pthread_mutex_unlock(&_lock);
  if (closeFd >= 0) close(closeFd);

  free(payload);
  if (fmtDesc) CFRelease(fmtDesc);
  if (pool) CFRelease(pool);
}

- (BOOL)startStreamAndReturnError:(NSError *_Nullable *)outError {
  pthread_mutex_lock(&_lock);
  if (_streaming) {
    pthread_mutex_unlock(&_lock);
    return YES;
  }
  BOOL joinOld = _readerStarted;
  _readerStarted = NO;
  pthread_t oldTh = _readerThread;
  pthread_mutex_unlock(&_lock);
  if (joinOld) pthread_join(oldTh, NULL);

  pthread_mutex_lock(&_lock);
  if (_streaming) {
    pthread_mutex_unlock(&_lock);
    return YES;
  }
  int fd = open("/dev/idroid-camera", O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    int err = errno;
    pthread_mutex_unlock(&_lock);
    os_log_error(gCamLog, "open /dev/idroid-camera failed: %d", err);
    if (outError) {
      *outError = [NSError errorWithDomain:NSPOSIXErrorDomain code:err userInfo:nil];
    }
    return NO;
  }
  uint32_t w = _widths[_activeFormatIndex];
  uint32_t h = _heights[_activeFormatIndex];
  if (!send_cam_ctrl(fd, kCamCmdStart, _cameraID, w, h)) {
    close(fd);
    pthread_mutex_unlock(&_lock);
    if (outError) {
      *outError = [NSError errorWithDomain:NSPOSIXErrorDomain code:EIO userInfo:nil];
    }
    return NO;
  }
  _fd = fd;
  _streaming = YES;
  void *retainedSelf = (__bridge_retained void *)self;
  if (pthread_create(&_readerThread, NULL, stream_reader_entry, retainedSelf) != 0) {
    CFRelease(retainedSelf);
    close(_fd);
    _fd = -1;
    _streaming = NO;
    pthread_mutex_unlock(&_lock);
    if (outError) {
      *outError = [NSError errorWithDomain:NSPOSIXErrorDomain code:EAGAIN userInfo:nil];
    }
    return NO;
  }
  _readerStarted = YES;
  pthread_mutex_unlock(&_lock);
  os_log(gCamLog, "started camera %u (%ux%u)", _cameraID, w, h);
  return YES;
}

- (BOOL)stopStreamAndReturnError:(NSError *_Nullable *)outError {
  pthread_mutex_lock(&_lock);
  if (!_streaming && _fd < 0) {
    pthread_mutex_unlock(&_lock);
    return YES;
  }
  _streaming = NO;
  int fd = _fd;
  _fd = -1;
  BOOL join = _readerStarted;
  _readerStarted = NO;
  pthread_t th = _readerThread;
  pthread_mutex_unlock(&_lock);

  if (fd >= 0) {
    send_cam_ctrl(fd, kCamCmdStop, _cameraID, 0, 0);
    shutdown(fd, SHUT_RDWR);
    close(fd);
  }
  if (join) pthread_join(th, NULL);
  os_log(gCamLog, "stopped camera %u", _cameraID);
  return YES;
}

@end

// ---- Device source ----

@interface IDroidCameraDeviceSource : NSObject <CMIOExtensionDeviceSource>
@property(nonatomic, strong, readonly) CMIOExtensionDevice *device;
@property(nonatomic, strong, readonly) IDroidCameraStreamSource *streamSource;
- (instancetype)initWithCameraID:(uint32_t)cameraID
                   localizedName:(NSString *)name
                        deviceID:(NSUUID *)deviceID
                        streamID:(NSUUID *)streamID;
@end

@implementation IDroidCameraDeviceSource

- (instancetype)initWithCameraID:(uint32_t)cameraID
                   localizedName:(NSString *)name
                        deviceID:(NSUUID *)deviceID
                        streamID:(NSUUID *)streamID {
  self = [super init];
  if (!self) return nil;
  if ([CMIOExtensionDevice respondsToSelector:@selector(deviceWithLocalizedName:deviceID:legacyDeviceID:source:)]) {
    _device = [CMIOExtensionDevice deviceWithLocalizedName:name
                                                  deviceID:deviceID
                                            legacyDeviceID:deviceID.UUIDString
                                                    source:self];
  } else {
    _device = [CMIOExtensionDevice deviceWithLocalizedName:name deviceID:deviceID source:self];
  }
  _streamSource = [[IDroidCameraStreamSource alloc] initWithCameraID:cameraID
                                                       localizedName:name
                                                            streamID:streamID];
  NSError *err = nil;
  if (_streamSource.stream && ![_device addStream:_streamSource.stream error:&err]) {
    os_log_error(gCamLog, "addStream failed: %{public}@", err);
  }
  return self;
}

- (NSSet<CMIOExtensionProperty> *)availableProperties {
  return [NSSet setWithObjects:CMIOExtensionPropertyDeviceModel,
                               CMIOExtensionPropertyDeviceTransportType,
                               CMIOExtensionPropertyDeviceIsSuspended, nil];
}

- (nullable CMIOExtensionDeviceProperties *)devicePropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties
                                                                    error:(NSError *_Nullable *)outError {
  CMIOExtensionDeviceProperties *props = [CMIOExtensionDeviceProperties devicePropertiesWithDictionary:@{}];
  if ([properties containsObject:CMIOExtensionPropertyDeviceModel]) {
    props.model = @"iDroid Camera";
  }
  if ([properties containsObject:CMIOExtensionPropertyDeviceTransportType]) {
    props.transportType = @(0x626C746Eu);  // kAudioDeviceTransportTypeBuiltIn ('bltn')
  }
  if ([properties containsObject:CMIOExtensionPropertyDeviceIsSuspended]) {
    props.suspended = @NO;
  }
  return props;
}

- (BOOL)setDeviceProperties:(CMIOExtensionDeviceProperties *)deviceProperties error:(NSError *_Nullable *)outError {
  return YES;
}

@end

// ---- Provider source ----

@interface IDroidCameraProviderSource : NSObject <CMIOExtensionProviderSource>
@property(nonatomic, strong, readonly) CMIOExtensionProvider *provider;
@property(nonatomic, strong, readonly) NSArray<IDroidCameraDeviceSource *> *deviceSources;
@end

@implementation IDroidCameraProviderSource

- (instancetype)init {
  self = [super init];
  if (!self) return nil;
  dispatch_queue_t q = dispatch_queue_create("dev.idroid.camera.client", DISPATCH_QUEUE_SERIAL);
  _provider = [CMIOExtensionProvider providerWithSource:self clientQueue:q];

  IDroidCameraDeviceSource *back = [[IDroidCameraDeviceSource alloc]
      initWithCameraID:0
         localizedName:@"iDroid Back Camera"
              deviceID:[[NSUUID alloc] initWithUUIDString:@"A1D00001-2705-4C41-8D01-000000000001"]
              streamID:[[NSUUID alloc] initWithUUIDString:@"A1D00001-2705-4C41-8D01-000000000101"]];
  IDroidCameraDeviceSource *front = [[IDroidCameraDeviceSource alloc]
      initWithCameraID:1
         localizedName:@"iDroid Front Camera"
              deviceID:[[NSUUID alloc] initWithUUIDString:@"A1D00001-2705-4C41-8D01-000000000002"]
              streamID:[[NSUUID alloc] initWithUUIDString:@"A1D00001-2705-4C41-8D01-000000000102"]];
  _deviceSources = @[ back, front ];
  for (IDroidCameraDeviceSource *ds in _deviceSources) {
    NSError *err = nil;
    if (![_provider addDevice:ds.device error:&err]) {
      os_log_error(gCamLog, "addDevice failed: %{public}@", err);
    }
  }
  return self;
}

- (BOOL)connectClient:(CMIOExtensionClient *)client error:(NSError *_Nullable *)outError {
  return YES;
}

- (void)disconnectClient:(CMIOExtensionClient *)client {
}

- (NSSet<CMIOExtensionProperty> *)availableProperties {
  return [NSSet setWithObjects:CMIOExtensionPropertyProviderName, CMIOExtensionPropertyProviderManufacturer, nil];
}

- (nullable CMIOExtensionProviderProperties *)providerPropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties
                                                                        error:(NSError *_Nullable *)outError {
  CMIOExtensionProviderProperties *props = [CMIOExtensionProviderProperties providerPropertiesWithDictionary:@{}];
  if ([properties containsObject:CMIOExtensionPropertyProviderName]) props.name = @"iDroid Camera";
  if ([properties containsObject:CMIOExtensionPropertyProviderManufacturer]) props.manufacturer = @"iDroid";
  return props;
}

- (BOOL)setProviderProperties:(CMIOExtensionProviderProperties *)providerProperties
                        error:(NSError *_Nullable *)outError {
  return YES;
}

@end

// ---- CLI self-test & entry point ----

static int run_self_test(uint32_t camera_id, int want_frames) {
  int fd = open("/dev/idroid-camera", O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "iDroidCamera: open /dev/idroid-camera failed: %s\n", strerror(errno));
    return 1;
  }
  if (!send_cam_ctrl(fd, kCamCmdStart, camera_id, 1280, 720)) {
    fprintf(stderr, "iDroidCamera: send START failed\n");
    close(fd);
    return 1;
  }
  CVPixelBufferPoolRef pool = NULL;
  uint32_t poolW = 0, poolH = 0;
  uint8_t *payload = NULL;
  size_t payloadCap = 0;
  int received = 0;
  for (; received < want_frames; ++received) {
    struct CamFrameHdr hdr;
    if (!read_all(fd, &hdr, sizeof hdr)) break;
    if (!valid_frame_header(&hdr)) {
      fprintf(stderr, "iDroidCamera: bad frame header magic=%#x %ux%u stride=%u size=%u\n", hdr.magic, hdr.width,
              hdr.height, hdr.y_stride, hdr.payload_size);
      break;
    }
    if (hdr.payload_size > payloadCap) {
      uint8_t *nb = (uint8_t *)realloc(payload, hdr.payload_size);
      if (!nb) break;
      payload = nb;
      payloadCap = hdr.payload_size;
    }
    if (!read_all(fd, payload, hdr.payload_size)) break;
    if (!pool || poolW != hdr.width || poolH != hdr.height) {
      if (pool) CFRelease(pool);
      pool = create_nv12_surface_pool(hdr.width, hdr.height);
      poolW = hdr.width;
      poolH = hdr.height;
    }
    CVPixelBufferRef pb = NULL;
    uint32_t surfaceID = 0;
    if (pool && CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &pb) == kCVReturnSuccess && pb) {
      copy_nv12_into_pixel_buffer(payload, hdr.width, hdr.height, hdr.y_stride, pb);
      IOSurfaceRef surf = CVPixelBufferGetIOSurface(pb);
      if (surf) surfaceID = IOSurfaceGetID(surf);
      CFRelease(pb);
    }
    uint64_t lumaSum = 0;
    size_t yCount = (size_t)hdr.width * hdr.height;
    for (size_t i = 0; i < yCount; i += 64) lumaSum += payload[i];
    double avgLuma = yCount ? (double)lumaSum / (double)((yCount + 63) / 64) : 0.0;
    printf("frame %d: cam=%u %ux%u stride=%u bytes=%u ts=%llu iosurface=%u avgY=%.1f\n", received + 1,
           hdr.camera_id, hdr.width, hdr.height, hdr.y_stride, hdr.payload_size,
           (unsigned long long)hdr.timestamp_ns, surfaceID, avgLuma);
  }
  send_cam_ctrl(fd, kCamCmdStop, camera_id, 0, 0);
  close(fd);
  free(payload);
  if (pool) CFRelease(pool);
  return received == want_frames ? 0 : 1;
}

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    gCamLog = os_log_create("dev.idroid.camera", "provider");
    if (argc >= 2 && strcmp(argv[1], "--self-test") == 0) {
      uint32_t cam = argc >= 3 ? (uint32_t)atoi(argv[2]) : 0;
      int frames = argc >= 4 ? atoi(argv[3]) : 5;
      if (frames < 1) frames = 1;
      return run_self_test(cam, frames);
    }
    IDroidCameraProviderSource *providerSource = [[IDroidCameraProviderSource alloc] init];
    [CMIOExtensionProvider startServiceWithProvider:providerSource.provider];
    CFRunLoopRun();
  }
  return 0;
}
