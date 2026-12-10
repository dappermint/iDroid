// SPDX-License-Identifier: GPL-3.0-or-later

// The phone's built-in audio, as the iOS audio server sees it: a CoreAudio server plug-in
// (the public AudioServerPlugIn interface) that audiomxd's HAL loads from
// /Library/Audio/Plug-Ins/HAL beside the firmware's own drivers. On a phone the built-in
// devices come from BuiltinAudioPlugin, over the kernel's IOAudio2 family; here there is no
// such hardware, and this driver stands for it: one duplex device, 48 kHz 16-bit (stereo
// speaker output + mono microphone input).
//
// Output: what the HAL mixes is written to /dev/idroid-audio (kernel/hostlink.h: first a
// 16-byte format record, then one write per IO cycle).
// Input: opened lazily on /dev/idroid-audio-in only while the HAL requests ReadInput (and
// closed when idle or on StopIO) so Android's microphone stays completely off unless an iOS
// app is actively recording. Reads are non-blocking and zero-filled when no host client is
// streaming, so CoreAudio IO never stalls.
#include <CoreAudio/AudioServerPlugIn.h>
#include <CoreFoundation/CFPlugInCOM.h>
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <os/log.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

enum {
  kObjPlugIn = kAudioObjectPlugInObject,
  kObjDevice = 2,
  kObjOutStream = 3,
  kObjInStream = 4,
};

#define kDeviceUID CFSTR("Speaker")
#define kSampleRate 48000.0
#define kOutChannels 2
#define kOutBytesPerFrame (kOutChannels * 2)
#define kInChannels 1
#define kInBytesPerFrame (kInChannels * 2)
// The device's clock: a time stamp every kPeriodFrames, counted from when IO started.
#define kPeriodFrames 4800

static os_log_t gLog;
static AudioServerPlugInHostRef gHost;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t gMicLock = PTHREAD_MUTEX_INITIALIZER;
static UInt32 gRefCount;
static UInt32 gIOClients;          // guarded by gLock
static UInt64 gAnchorHostTime;     // guarded by gLock: host time of sample 0
static UInt64 gPeriods;            // guarded by gLock: time stamps given so far
static Float64 gHostTicksPerFrame;
static UInt64 gHostTicksPerSec;
static int gSpeaker = -1;          // /dev/idroid-audio
static int gMic = -1;              // /dev/idroid-audio-in (guarded by gMicLock)
static UInt64 gLastMicOpenTry;     // guarded by gMicLock
static UInt64 gLastMicRead;        // guarded by gMicLock

static const AudioStreamBasicDescription kOutFormat = {
    .mSampleRate = kSampleRate,
    .mFormatID = kAudioFormatLinearPCM,
    .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagsNativeEndian | kAudioFormatFlagIsPacked,
    .mBytesPerPacket = kOutBytesPerFrame,
    .mFramesPerPacket = 1,
    .mBytesPerFrame = kOutBytesPerFrame,
    .mChannelsPerFrame = kOutChannels,
    .mBitsPerChannel = 16,
};

static const AudioStreamBasicDescription kInFormat = {
    .mSampleRate = kSampleRate,
    .mFormatID = kAudioFormatLinearPCM,
    .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagsNativeEndian | kAudioFormatFlagIsPacked,
    .mBytesPerPacket = kInBytesPerFrame,
    .mFramesPerPacket = 1,
    .mBytesPerFrame = kInBytesPerFrame,
    .mChannelsPerFrame = kInChannels,
    .mBitsPerChannel = 16,
};

static const char* fourcc(UInt32 v, char out[5]) {
  for (int i = 0; i < 4; ++i) {
    char c = (char)(v >> (24 - 8 * i));
    out[i] = (c >= 32 && c < 127) ? c : '.';
  }
  out[4] = 0;
  return out;
}

// ---- properties ----

// One value of a fixed size.
#define PUT(type, value)                                                \
  do {                                                                  \
    *outSize = sizeof(type);                                            \
    if (out) {                                                          \
      if (inSize < sizeof(type)) return kAudioHardwareBadPropertySizeError; \
      *(type*)out = (value);                                            \
    }                                                                   \
    return kAudioHardwareNoError;                                       \
  } while (0)

// An array: all of it is the size; as many items as fit are given.
static OSStatus put_array(const void* items, UInt32 count, UInt32 item_size, UInt32 inSize, UInt32* outSize, void* out) {
  if (!out) {
    *outSize = count * item_size;
    return kAudioHardwareNoError;
  }
  UInt32 n = inSize / item_size;
  if (n > count) n = count;
  memcpy(out, items, (size_t)n * item_size);
  *outSize = n * item_size;
  return kAudioHardwareNoError;
}

// The value of a property, or with out == NULL its size; kAudioHardwareUnknownPropertyError
// for what the object does not have.
static OSStatus property(AudioObjectID object, const AudioObjectPropertyAddress* a, UInt32 qualifierSize,
                         const void* qualifier, UInt32 inSize, UInt32* outSize, void* out) {
  const bool output_side = a->mScope == kAudioObjectPropertyScopeGlobal || a->mScope == kAudioObjectPropertyScopeOutput;
  const bool input_side = a->mScope == kAudioObjectPropertyScopeGlobal || a->mScope == kAudioObjectPropertyScopeInput;
  static const AudioObjectID kDevice[1] = {kObjDevice};
  static const AudioObjectID kOutStreamArr[1] = {kObjOutStream};
  static const AudioObjectID kInStreamArr[1] = {kObjInStream};
  static const AudioObjectID kAllStreams[2] = {kObjOutStream, kObjInStream};
  switch (object) {
    case kObjPlugIn:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioPlugInClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kAudioObjectUnknown);
        case kAudioObjectPropertyManufacturer: PUT(CFStringRef, CFSTR("iDroid"));
        case kAudioObjectPropertyOwnedObjects:
        case kAudioPlugInPropertyDeviceList: return put_array(kDevice, 1, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioPlugInPropertyBoxList: return put_array(kDevice, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioPlugInPropertyTranslateUIDToBox: PUT(AudioObjectID, kAudioObjectUnknown);
        case kAudioPlugInPropertyTranslateUIDToDevice: {
          bool ours = qualifierSize == sizeof(CFStringRef) && qualifier && *(CFStringRef*)qualifier &&
                      CFEqual(*(CFStringRef*)qualifier, kDeviceUID);
          PUT(AudioObjectID, ours ? kObjDevice : kAudioObjectUnknown);
        }
        case kAudioPlugInPropertyResourceBundle: PUT(CFStringRef, CFSTR(""));
      }
      break;
    case kObjDevice:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioDeviceClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kObjPlugIn);
        case kAudioObjectPropertyName: PUT(CFStringRef, CFSTR("Speaker"));
        case kAudioObjectPropertyManufacturer: PUT(CFStringRef, CFSTR("iDroid"));
        case kAudioDevicePropertyDeviceUID: PUT(CFStringRef, kDeviceUID);
        case kAudioDevicePropertyModelUID: PUT(CFStringRef, CFSTR("iDroidAudio"));
        case kAudioDevicePropertyTransportType: PUT(UInt32, kAudioDeviceTransportTypeBuiltIn);
        case kAudioDevicePropertyRelatedDevices: return put_array(kDevice, 1, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioDevicePropertyClockDomain: PUT(UInt32, 0);
        case kAudioDevicePropertyDeviceIsAlive: PUT(UInt32, 1);
        case kAudioDevicePropertyDeviceIsRunning: {
          pthread_mutex_lock(&gLock);
          UInt32 running = gIOClients > 0;
          pthread_mutex_unlock(&gLock);
          PUT(UInt32, running);
        }
        case kAudioDevicePropertyDeviceCanBeDefaultDevice: PUT(UInt32, output_side || input_side);
        case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice: PUT(UInt32, output_side);
        case kAudioDevicePropertyLatency:
        case kAudioDevicePropertySafetyOffset: PUT(UInt32, 0);
        case kAudioObjectPropertyOwnedObjects:
        case kAudioDevicePropertyStreams:
          if (a->mScope == kAudioObjectPropertyScopeOutput)
            return put_array(kOutStreamArr, 1, sizeof(AudioObjectID), inSize, outSize, out);
          if (a->mScope == kAudioObjectPropertyScopeInput)
            return put_array(kInStreamArr, 1, sizeof(AudioObjectID), inSize, outSize, out);
          if (a->mScope == kAudioObjectPropertyScopeGlobal)
            return put_array(kAllStreams, 2, sizeof(AudioObjectID), inSize, outSize, out);
          return put_array(kAllStreams, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioObjectPropertyControlList: return put_array(kAllStreams, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioDevicePropertyNominalSampleRate: PUT(Float64, kSampleRate);
        case kAudioDevicePropertyAvailableNominalSampleRates: {
          static const AudioValueRange kRates[1] = {{kSampleRate, kSampleRate}};
          return put_array(kRates, 1, sizeof(AudioValueRange), inSize, outSize, out);
        }
        case kAudioDevicePropertyIsHidden: PUT(UInt32, 0);
        case kAudioDevicePropertyZeroTimeStampPeriod: PUT(UInt32, kPeriodFrames);
        case kAudioDevicePropertyPreferredChannelsForStereo: {
          if (a->mScope == kAudioObjectPropertyScopeInput) return kAudioHardwareUnknownPropertyError;
          static const UInt32 kLeftRight[2] = {1, 2};
          *outSize = sizeof kLeftRight;
          if (out) {
            if (inSize < sizeof kLeftRight) return kAudioHardwareBadPropertySizeError;
            memcpy(out, kLeftRight, sizeof kLeftRight);
          }
          return kAudioHardwareNoError;
        }
        case kAudioDevicePropertyPreferredChannelLayout: {
          const bool mono = a->mScope == kAudioObjectPropertyScopeInput;
          const UInt32 ch = mono ? kInChannels : kOutChannels;
          const UInt32 size = offsetof(AudioChannelLayout, mChannelDescriptions) + ch * sizeof(AudioChannelDescription);
          *outSize = size;
          if (out) {
            if (inSize < size) return kAudioHardwareBadPropertySizeError;
            AudioChannelLayout* layout = out;
            memset(layout, 0, size);
            layout->mChannelLayoutTag = kAudioChannelLayoutTag_UseChannelDescriptions;
            layout->mNumberChannelDescriptions = ch;
            if (mono) {
              layout->mChannelDescriptions[0].mChannelLabel = kAudioChannelLabel_Mono;
            } else {
              layout->mChannelDescriptions[0].mChannelLabel = kAudioChannelLabel_Left;
              layout->mChannelDescriptions[1].mChannelLabel = kAudioChannelLabel_Right;
            }
          }
          return kAudioHardwareNoError;
        }
      }
      break;
    case kObjOutStream:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioStreamClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kObjDevice);
        case kAudioObjectPropertyOwnedObjects: return put_array(kOutStreamArr, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioStreamPropertyIsActive: PUT(UInt32, 1);
        case kAudioStreamPropertyDirection: PUT(UInt32, 0);  // output
        case kAudioStreamPropertyTerminalType: PUT(UInt32, kAudioStreamTerminalTypeSpeaker);
        case kAudioStreamPropertyStartingChannel: PUT(UInt32, 1);
        case kAudioStreamPropertyLatency: PUT(UInt32, 0);
        case kAudioStreamPropertyVirtualFormat:
        case kAudioStreamPropertyPhysicalFormat: PUT(AudioStreamBasicDescription, kOutFormat);
        case kAudioStreamPropertyAvailableVirtualFormats:
        case kAudioStreamPropertyAvailablePhysicalFormats: {
          static const AudioStreamRangedDescription kFormats[1] = {{kOutFormat, {kSampleRate, kSampleRate}}};
          return put_array(kFormats, 1, sizeof(AudioStreamRangedDescription), inSize, outSize, out);
        }
      }
      break;
    case kObjInStream:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioStreamClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kObjDevice);
        case kAudioObjectPropertyOwnedObjects: return put_array(kInStreamArr, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioStreamPropertyIsActive: PUT(UInt32, 1);
        case kAudioStreamPropertyDirection: PUT(UInt32, 1);  // input
        case kAudioStreamPropertyTerminalType: PUT(UInt32, kAudioStreamTerminalTypeMicrophone);
        case kAudioStreamPropertyStartingChannel: PUT(UInt32, 1);
        case kAudioStreamPropertyLatency: PUT(UInt32, 0);
        case kAudioStreamPropertyVirtualFormat:
        case kAudioStreamPropertyPhysicalFormat: PUT(AudioStreamBasicDescription, kInFormat);
        case kAudioStreamPropertyAvailableVirtualFormats:
        case kAudioStreamPropertyAvailablePhysicalFormats: {
          static const AudioStreamRangedDescription kFormats[1] = {{kInFormat, {kSampleRate, kSampleRate}}};
          return put_array(kFormats, 1, sizeof(AudioStreamRangedDescription), inSize, outSize, out);
        }
      }
      break;
    default:
      return kAudioHardwareBadObjectError;
  }
  return kAudioHardwareUnknownPropertyError;
}

static bool settable(AudioObjectID object, AudioObjectPropertySelector selector) {
  if (object == kObjDevice) return selector == kAudioDevicePropertyNominalSampleRate;
  if (object == kObjOutStream || object == kObjInStream)
    return selector == kAudioStreamPropertyIsActive || selector == kAudioStreamPropertyVirtualFormat ||
           selector == kAudioStreamPropertyPhysicalFormat;
  return false;
}

// What the server asks for and the device does not have, once each: how to learn what the
// layers above (Virtual Audio) expect of a built-in device.
static void note_unknown(AudioObjectID object, const AudioObjectPropertyAddress* a) {
  static UInt32 seen[64][2];
  static int count;
  pthread_mutex_lock(&gLock);
  bool is_new = count < 64;
  for (int i = 0; i < count && is_new; ++i) is_new = !(seen[i][0] == object && seen[i][1] == a->mSelector);
  if (is_new) {
    seen[count][0] = object;
    seen[count++][1] = a->mSelector;
  }
  pthread_mutex_unlock(&gLock);
  char sel[5], scope[5];
  if (is_new)
    os_log_debug(gLog, "object %u has no property '%{public}s' (scope '%{public}s', element %u)", object,
           fourcc(a->mSelector, sel), fourcc(a->mScope, scope), a->mElement);
}

static Boolean HasProperty(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                           const AudioObjectPropertyAddress* address) {
  UInt32 size = 0;
  bool has = property(object, address, 0, NULL, 0, &size, NULL) == kAudioHardwareNoError;
  if (!has) note_unknown(object, address);
  return has;
}

static OSStatus IsPropertySettable(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                                   const AudioObjectPropertyAddress* address, Boolean* outIsSettable) {
  UInt32 size = 0;
  OSStatus err = property(object, address, 0, NULL, 0, &size, NULL);
  if (err == kAudioHardwareNoError) *outIsSettable = settable(object, address->mSelector);
  return err;
}

static OSStatus GetPropertyDataSize(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                                    const AudioObjectPropertyAddress* address, UInt32 qualifierSize,
                                    const void* qualifier, UInt32* outDataSize) {
  return property(object, address, qualifierSize, qualifier, 0, outDataSize, NULL);
}

static OSStatus GetPropertyData(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                                const AudioObjectPropertyAddress* address, UInt32 qualifierSize, const void* qualifier,
                                UInt32 inDataSize, UInt32* outDataSize, void* outData) {
  if (!outData) return kAudioHardwareIllegalOperationError;
  return property(object, address, qualifierSize, qualifier, inDataSize, outDataSize, outData);
}

static OSStatus SetPropertyData(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                                const AudioObjectPropertyAddress* address, UInt32 qualifierSize, const void* qualifier,
                                UInt32 inDataSize, const void* inData) {
  char sel[5];
  os_log_debug(gLog, "set '%{public}s' of object %u (%u bytes)", fourcc(address->mSelector, sel), object, inDataSize);
  if (!settable(object, address->mSelector)) return kAudioHardwareUnsupportedOperationError;
  switch (address->mSelector) {
    case kAudioDevicePropertyNominalSampleRate:
      if (inDataSize != sizeof(Float64)) return kAudioHardwareBadPropertySizeError;
      return *(const Float64*)inData == kSampleRate ? kAudioHardwareNoError : kAudioHardwareIllegalOperationError;
    case kAudioStreamPropertyIsActive:
      return kAudioHardwareNoError;
    default: {  // the stream's format: one fixed format per stream
      if (inDataSize != sizeof(AudioStreamBasicDescription)) return kAudioHardwareBadPropertySizeError;
      const AudioStreamBasicDescription* want = (object == kObjInStream) ? &kInFormat : &kOutFormat;
      const AudioStreamBasicDescription* f = inData;
      bool same = f->mSampleRate == want->mSampleRate && f->mFormatID == want->mFormatID &&
                  f->mFormatFlags == want->mFormatFlags && f->mChannelsPerFrame == want->mChannelsPerFrame &&
                  f->mBitsPerChannel == want->mBitsPerChannel;
      if (!same)
        os_log(gLog, "format refused on stream %u: %.0f Hz, flags %#x, %u channels, %u bits", object, f->mSampleRate,
               f->mFormatFlags, f->mChannelsPerFrame, f->mBitsPerChannel);
      return same ? kAudioHardwareNoError : kAudioDeviceUnsupportedFormatError;
    }
  }
}

// ---- the driver ----

static HRESULT QueryInterface(void* driver, REFIID iid, LPVOID* outInterface);
static ULONG AddRef(void* driver) {
  pthread_mutex_lock(&gLock);
  ULONG n = ++gRefCount;
  pthread_mutex_unlock(&gLock);
  return n;
}
static ULONG Release(void* driver) {
  pthread_mutex_lock(&gLock);
  ULONG n = gRefCount ? --gRefCount : 0;
  pthread_mutex_unlock(&gLock);
  return n;
}

static OSStatus Initialize(AudioServerPlugInDriverRef driver, AudioServerPlugInHostRef host) {
  gHost = host;
  mach_timebase_info_data_t tb;
  mach_timebase_info(&tb);
  gHostTicksPerFrame = (1e9 / kSampleRate) * tb.denom / tb.numer;
  gHostTicksPerSec = (UInt64)(1e9 * tb.denom / tb.numer);
  gSpeaker = open("/dev/idroid-audio", O_WRONLY | O_CLOEXEC);
  const UInt32 format[4] = {0x55414449 /* 'IDAU' */, (UInt32)kSampleRate, kOutChannels, 16};
  if (gSpeaker >= 0) write(gSpeaker, format, sizeof format);
  os_log(gLog, "device '%{public}@', %.0f Hz, %dch out / %dch in, 16-bit: %{public}s", kDeviceUID, kSampleRate,
         kOutChannels, kInChannels, gSpeaker >= 0 ? "ready" : "no /dev/idroid-audio, the sound goes nowhere");
  return kAudioHardwareNoError;
}

static OSStatus CreateDevice(AudioServerPlugInDriverRef driver, CFDictionaryRef description,
                             const AudioServerPlugInClientInfo* client, AudioObjectID* outDevice) {
  return kAudioHardwareUnsupportedOperationError;
}
static OSStatus DestroyDevice(AudioServerPlugInDriverRef driver, AudioObjectID device) {
  return kAudioHardwareUnsupportedOperationError;
}
static OSStatus AddDeviceClient(AudioServerPlugInDriverRef driver, AudioObjectID device,
                                const AudioServerPlugInClientInfo* client) {
  return kAudioHardwareNoError;
}
static OSStatus RemoveDeviceClient(AudioServerPlugInDriverRef driver, AudioObjectID device,
                                   const AudioServerPlugInClientInfo* client) {
  return kAudioHardwareNoError;
}
static OSStatus PerformDeviceConfigurationChange(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt64 action,
                                                 void* info) {
  return kAudioHardwareNoError;
}
static OSStatus AbortDeviceConfigurationChange(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt64 action,
                                               void* info) {
  return kAudioHardwareNoError;
}

static OSStatus StartIO(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client) {
  if (device != kObjDevice) return kAudioHardwareBadObjectError;
  pthread_mutex_lock(&gLock);
  if (gIOClients++ == 0) {
    gPeriods = 0;
    gAnchorHostTime = mach_absolute_time();
  }
  UInt32 n = gIOClients;
  pthread_mutex_unlock(&gLock);
  os_log(gLog, "IO started (client %u, %u running)", client, n);
  return kAudioHardwareNoError;
}

static void mic_close_locked(void) {
  if (gMic >= 0) {
    close(gMic);
    gMic = -1;
  }
}

static OSStatus StopIO(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client) {
  if (device != kObjDevice) return kAudioHardwareBadObjectError;
  pthread_mutex_lock(&gLock);
  if (gIOClients) --gIOClients;
  UInt32 n = gIOClients;
  pthread_mutex_unlock(&gLock);
  if (n == 0) {
    pthread_mutex_lock(&gMicLock);
    mic_close_locked();
    pthread_mutex_unlock(&gMicLock);
  }
  os_log(gLog, "IO stopped (client %u, %u running)", client, n);
  return kAudioHardwareNoError;
}

// The clock: sample kPeriodFrames * n was at the anchor plus n periods of host time.
static OSStatus GetZeroTimeStamp(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client,
                                 Float64* outSampleTime, UInt64* outHostTime, UInt64* outSeed) {
  if (device != kObjDevice) return kAudioHardwareBadObjectError;
  const Float64 ticks_per_period = gHostTicksPerFrame * kPeriodFrames;
  pthread_mutex_lock(&gLock);
  UInt64 now = mach_absolute_time();
  if (gAnchorHostTime + (UInt64)((gPeriods + 1) * ticks_per_period) <= now) ++gPeriods;
  *outSampleTime = (Float64)(gPeriods * kPeriodFrames);
  *outHostTime = gAnchorHostTime + (UInt64)(gPeriods * ticks_per_period);
  *outSeed = 1;
  pthread_mutex_unlock(&gLock);
  return kAudioHardwareNoError;
}

static OSStatus WillDoIOOperation(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client,
                                  UInt32 operation, Boolean* outWillDo, Boolean* outWillDoInPlace) {
  *outWillDo = (operation == kAudioServerPlugInIOOperationWriteMix ||
                operation == kAudioServerPlugInIOOperationReadInput);
  *outWillDoInPlace = true;
  return kAudioHardwareNoError;
}

static OSStatus BeginIOOperation(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client,
                                 UInt32 operation, UInt32 frames, const AudioServerPlugInIOCycleInfo* cycle) {
  return kAudioHardwareNoError;
}

static OSStatus DoIOOperation(AudioServerPlugInDriverRef driver, AudioObjectID device, AudioObjectID stream,
                              UInt32 client, UInt32 operation, UInt32 frames, const AudioServerPlugInIOCycleInfo* cycle,
                              void* mainBuffer, void* secondaryBuffer) {
  if (operation == kAudioServerPlugInIOOperationWriteMix && stream == kObjOutStream) {
    // The mix, in the stream's format. A write that is not taken (nobody reads fast enough)
    // is a cycle lost: this thread does not wait.
    if (gSpeaker >= 0) write(gSpeaker, mainBuffer, (size_t)frames * kOutBytesPerFrame);
    // If input went idle while playback kept running, close the mic promptly.
    if (gMic >= 0 && gHostTicksPerSec > 0 && mach_absolute_time() - gLastMicRead > gHostTicksPerSec * 2) {
      if (pthread_mutex_trylock(&gMicLock) == 0) {
        if (gMic >= 0 && mach_absolute_time() - gLastMicRead > gHostTicksPerSec * 2) mic_close_locked();
        pthread_mutex_unlock(&gMicLock);
      }
    }
    return kAudioHardwareNoError;
  }
  if (operation == kAudioServerPlugInIOOperationReadInput && stream == kObjInStream) {
    const size_t need = (size_t)frames * kInBytesPerFrame;
    uint8_t* dst = (uint8_t*)mainBuffer;
    size_t got = 0;
    const UInt64 now = mach_absolute_time();
    pthread_mutex_lock(&gMicLock);
    gLastMicRead = now;
    if (gMic < 0 && (gLastMicOpenTry == 0 || now - gLastMicOpenTry >= gHostTicksPerSec)) {
      gLastMicOpenTry = now;
      gMic = open("/dev/idroid-audio-in", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    }
    while (gMic >= 0 && got < need) {
      ssize_t r = read(gMic, dst + got, need - got);
      if (r > 0) {
        got += (size_t)r;
      } else if (r == 0) {
        mic_close_locked();
        break;
      } else {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        mic_close_locked();
        break;
      }
    }
    pthread_mutex_unlock(&gMicLock);
    if (got < need) memset(dst + got, 0, need - got);
    return kAudioHardwareNoError;
  }
  return kAudioHardwareNoError;
}

static OSStatus EndIOOperation(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client, UInt32 operation,
                               UInt32 frames, const AudioServerPlugInIOCycleInfo* cycle) {
  return kAudioHardwareNoError;
}

static AudioServerPlugInDriverInterface gInterface = {
    NULL,
    QueryInterface,
    AddRef,
    Release,
    Initialize,
    CreateDevice,
    DestroyDevice,
    AddDeviceClient,
    RemoveDeviceClient,
    PerformDeviceConfigurationChange,
    AbortDeviceConfigurationChange,
    HasProperty,
    IsPropertySettable,
    GetPropertyDataSize,
    GetPropertyData,
    SetPropertyData,
    StartIO,
    StopIO,
    GetZeroTimeStamp,
    WillDoIOOperation,
    BeginIOOperation,
    DoIOOperation,
    EndIOOperation,
};
static AudioServerPlugInDriverInterface* gInterfacePtr = &gInterface;
static AudioServerPlugInDriverRef gDriver = &gInterfacePtr;

static HRESULT QueryInterface(void* driver, REFIID iid, LPVOID* outInterface) {
  CFUUIDRef wanted = CFUUIDCreateFromUUIDBytes(NULL, iid);
  bool ours = CFEqual(wanted, IUnknownUUID) || CFEqual(wanted, kAudioServerPlugInDriverInterfaceUUID);
  CFRelease(wanted);
  if (!ours) {
    *outInterface = NULL;
    return E_NOINTERFACE;
  }
  AddRef(driver);
  *outInterface = gDriver;
  return S_OK;
}

// The factory named in Info.plist (CFPlugInFactories).
void* IDroidAudio_Create(CFAllocatorRef allocator, CFUUIDRef requestedType) {
  if (!CFEqual(requestedType, kAudioServerPlugInTypeUUID)) return NULL;
  if (!gLog) gLog = os_log_create("dev.idroid.audio", "driver");
  return gDriver;
}
