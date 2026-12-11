// SPDX-License-Identifier: GPL-3.0-or-later

// The phone's built-in audio, as the iOS audio server sees it: a CoreAudio server plug-in
// (the public AudioServerPlugIn interface) that audiomxd's HAL loads from
// /Library/Audio/Plug-Ins/HAL beside the firmware's own drivers. Exposes two built-in
// devices sharing one clock domain so VirtualAudio.plugin and AVAudioSession route both
// output and microphone input cleanly:
//   - "Speaker" (built-in stereo 48 kHz 16-bit output -> /dev/idroid-audio)
//   - "BuiltInMicrophoneDevice" (built-in mono 48 kHz 16-bit input <- /dev/idroid-audio-in)
//
// What the HAL mixes for the device is written, as it comes, to /dev/idroid-audio, which
// ikernel has in devfs and passes on to the host (kernel/hostlink.h): first what the
// samples are, then one write per IO cycle. The clock is the host's time; nothing paces
// the device but that.
//
// A second device stands for the phone's linear actuator. iOS synthesizes its haptics as
// audio and plays them on the device with the UID "Actuator": one channel, the waveform the
// motor is to follow. That goes to /dev/idroid-haptic, which ikernel connects to the app.
#include <CoreAudio/AudioServerPlugIn.h>
#include <CoreFoundation/CFPlugInCOM.h>
#include <CoreFoundation/CFPreferences.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <string.h>
#include <unistd.h>

enum {
  kObjPlugIn = kAudioObjectPlugInObject,
  kObjSpeakerDevice = 2,
  kObjOutStream = 3,
  kObjInStream = 4,
  kObjMicDevice = 5,
  kObjActuator,
  kObjActuatorStream,

  // Standard CoreAudio device property selectors omitted from the public iOS SDK header.
  kPropBufferFrameSize = 'fsiz',
  kPropBufferFrameSizeRange = 'fsz#',
  kPropDataSource = 'ssrc',
  kPropDataSources = 'ssc#',
  kPropDataSourceNameCFString = 'lscn',
};

#define kSpeakerUID CFSTR("Speaker")
#define kMicUID CFSTR("BuiltInMicrophoneDevice")
#define kDataSourceSpeaker ((UInt32)'ispk')
#define kDataSourceMic ((UInt32)'imic')
#define kActuatorUID CFSTR("Actuator")
enum { kSpeaker, kMic, kActuator, kDeviceCount };
#define kSampleRate 48000.0
#define kOutChannels 2
#define kOutBytesPerFrame (kOutChannels * 2)
#define kInChannels 1
#define kInBytesPerFrame (kInChannels * 2)
// The shared clock: a time stamp every kPeriodFrames, counted from when IO started.
#define kPeriodFrames 4800

static os_log_t gLog;
static AudioServerPlugInHostRef gHost;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t gMicLock = PTHREAD_MUTEX_INITIALIZER;
static UInt32 gRefCount;
static UInt32 gSpeakerBufferFrames = 512;
static UInt32 gMicBufferFrames = 512;
static UInt32 gIOClients[kDeviceCount];       // guarded by gLock
static UInt64 gAnchorHostTime[kDeviceCount];  // guarded by gLock: host time of sample 0
static UInt64 gPeriods[kDeviceCount];         // guarded by gLock: time stamps given so far
static Float64 gHostTicksPerFrame;
static UInt64 gHostTicksPerSec;
static int gSpeaker = -1;          // /dev/idroid-audio
static int gMic = -1;              // /dev/idroid-audio-in (guarded by gMicLock)
static UInt64 gLastMicOpenTry;     // guarded by gMicLock
static int gHaptic = -1;           // /dev/idroid-haptic, replaced under gLock
static atomic_bool gHapticGone = true;  // nobody is at its other end: the IO thread leaves it alone
static int gVolumeDev = -1;        // /dev/idroid-volume: iOS's volume, one record a change
static float gVolume = -1;         // what iOS has; -1 until the first reading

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

// The actuator's: the same but for its one channel.
static const AudioStreamBasicDescription kActuatorFormat = {
    .mSampleRate = kSampleRate,
    .mFormatID = kAudioFormatLinearPCM,
    .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagsNativeEndian | kAudioFormatFlagIsPacked,
    .mBytesPerPacket = 2,
    .mFramesPerPacket = 1,
    .mBytesPerFrame = 2,
    .mChannelsPerFrame = 1,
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

// ---- the system volume ----

// The volume the HUD shows is MediaExperience's, not the HAL's: measured with a probe, the
// audio server reads a control's class and never its level, and the scalar lives in
// com.apple.mediaexperience's 'volumes' -> 'Speaker~Speaker' -> 'Audio/Video'. A record goes
// to /dev/idroid-volume when it changes, and the app sets the phone's media volume to it.
#define kVolumeMagic 0x4C564449  // 'IDVL'
#define kVolumeDomain CFSTR("com.apple.mediaexperience")
#define kVolumeDeviceKey CFSTR("Speaker~Speaker")
#define kVolumeValueKey CFSTR("Audio/Video")

static float system_volume(void) {
  CFPropertyListRef volumes = CFPreferencesCopyAppValue(CFSTR("volumes"), kVolumeDomain);
  float out = -1;
  if (volumes && CFGetTypeID(volumes) == CFDictionaryGetTypeID()) {
    CFTypeRef device = CFDictionaryGetValue(volumes, kVolumeDeviceKey);
    if (device && CFGetTypeID(device) == CFDictionaryGetTypeID()) {
      CFTypeRef value = CFDictionaryGetValue(device, kVolumeValueKey);
      if (value && CFGetTypeID(value) == CFNumberGetTypeID()) {
        double d = -1;
        if (CFNumberGetValue(value, kCFNumberFloat64Type, &d)) out = (float)d;  // the plist's precision
      }
    }
  }
  if (volumes) CFRelease(volumes);
  return out;
}

// Setting it is MediaExperience's too: the preference file alone is mediaserverd's to write.
static id gAVController;
static bool gAVTried;

static bool av_ready(void) {
  if (gAVTried) return gAVController != NULL;
  gAVTried = true;
  if (!dlopen("/System/Library/PrivateFrameworks/MediaExperience.framework/MediaExperience", RTLD_LAZY)) return false;
  Class cls = objc_getClass("AVSystemController");
  if (!cls) return false;
  gAVController = ((id(*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("sharedAVSystemController"));
  return gAVController != NULL;
}

static void system_volume_set(float v) {
  if (!av_ready()) return;
  ((void(*)(id, SEL, float, id))objc_msgSend)(gAVController, sel_registerName("setVolumeTo:forCategory:"), v,
                                              (id)CFSTR("Audio/Video"));
}

static void volume_report(float v) {
  if (gVolumeDev < 0) return;
  uint8_t r[8];
  uint32_t magic = kVolumeMagic;
  memcpy(r, &magic, sizeof magic);
  memcpy(r + 4, &v, sizeof v);
  write(gVolumeDev, r, sizeof r);  // SIGPIPE is ignored below: a host that went is EPIPE
}

// The app that plays the haptics comes and goes with the screen: the device is opened as iOS
// starts the actuator, and tried again while it runs, which can be for as long as a game does.
static void haptic_open(void) {  // holds gLock
  if (gHaptic >= 0) close(gHaptic);
  gHaptic = open("/dev/idroid-haptic", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
  atomic_store(&gHapticGone, gHaptic < 0);
}

static void haptic_retry(void) {
  pthread_mutex_lock(&gLock);
  if (gIOClients[kActuator] && atomic_load(&gHapticGone)) haptic_open();
  pthread_mutex_unlock(&gLock);
}

// Half a second's pace: the HUD and the players change it, no notification comes to a HAL
// plug-in.
static void* volume_reader(void* arg) {
  (void)arg;
  while (true) {
    haptic_retry();
    if (gVolumeDev >= 0) {
      struct pollfd p = {gVolumeDev, POLLIN, 0};
      int ready = poll(&p, 1, 500);  // half a second's pace for the preference too
      if (ready < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (ready > 0 && (p.revents & POLLIN)) {
        uint8_t r[8];
        ssize_t n = read(gVolumeDev, r, sizeof r);
        if (n == (ssize_t)sizeof r) {
          uint32_t magic;
          float v;
          memcpy(&magic, r, 4);
          memcpy(&v, r + 4, 4);
          if (magic == kVolumeMagic && v >= 0 && v <= 1) {
            float d = v > gVolume ? v - gVolume : gVolume - v;
            if (gVolume < 0 || d > 0.002f) {
              gVolume = v;
              system_volume_set(v);  // iOS's own volume, the HUD's included
            }
          }
        }
      }
    } else {
      struct timespec ts = {0, 500 * 1000 * 1000};
      nanosleep(&ts, NULL);
    }
    float v = system_volume();
    if (v < 0) continue;
    float d = v > gVolume ? v - gVolume : gVolume - v;
    if (gVolume < 0 || d > 0.002f) {
      gVolume = v;
      volume_report(v);  // the phone follows
    }
  }
  return NULL;
}

// ---- properties ----

#define PUT(type, value)                                                \
  do {                                                                  \
    *outSize = sizeof(type);                                            \
    if (out) {                                                          \
      if (inSize < sizeof(type)) return kAudioHardwareBadPropertySizeError; \
      *(type*)out = (value);                                            \
    }                                                                   \
    return kAudioHardwareNoError;                                       \
  } while (0)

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

static OSStatus device_property(bool isMic, const AudioObjectPropertyAddress* a, UInt32 inSize,
                                UInt32* outSize, void* out) {
  static const AudioObjectID kAllDevices[2] = {kObjSpeakerDevice, kObjMicDevice};
  static const AudioObjectID kOutStreamArr[1] = {kObjOutStream};
  static const AudioObjectID kInStreamArr[1] = {kObjInStream};
  const AudioObjectPropertyScope nativeScope =
      isMic ? kAudioObjectPropertyScopeInput : kAudioObjectPropertyScopeOutput;
  const bool matchesScope = (a->mScope == kAudioObjectPropertyScopeGlobal || a->mScope == nativeScope);

  switch (a->mSelector) {
    case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
    case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioDeviceClassID);
    case kAudioObjectPropertyOwner: PUT(AudioObjectID, kObjPlugIn);
    case kAudioObjectPropertyName:
      PUT(CFStringRef, isMic ? CFSTR("iPhone Microphone") : CFSTR("Speaker"));
    case kAudioObjectPropertyManufacturer: PUT(CFStringRef, CFSTR("iDroid"));
    case kAudioDevicePropertyDeviceUID: PUT(CFStringRef, isMic ? kMicUID : kSpeakerUID);
    case kAudioDevicePropertyModelUID:
      PUT(CFStringRef, isMic ? CFSTR("iDroidAudioMic") : CFSTR("iDroidAudio"));
    case kAudioDevicePropertyTransportType: PUT(UInt32, kAudioDeviceTransportTypeBuiltIn);
    case kAudioDevicePropertyRelatedDevices:
      return put_array(kAllDevices, 2, sizeof(AudioObjectID), inSize, outSize, out);
    case kAudioDevicePropertyClockDomain: PUT(UInt32, 1);
    case kAudioDevicePropertyDeviceIsAlive: PUT(UInt32, 1);
    case kAudioDevicePropertyDeviceIsRunning: {
      pthread_mutex_lock(&gLock);
      UInt32 running = gIOClients[isMic ? kMic : kSpeaker] > 0;
      pthread_mutex_unlock(&gLock);
      PUT(UInt32, running);
    }
    case kAudioDevicePropertyDeviceCanBeDefaultDevice: PUT(UInt32, matchesScope);
    case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
      PUT(UInt32, !isMic && matchesScope);
    case kAudioDevicePropertyLatency:
    case kAudioDevicePropertySafetyOffset: PUT(UInt32, 0);
    case kAudioObjectPropertyOwnedObjects:
    case kAudioDevicePropertyStreams:
      if (matchesScope) {
        return put_array(isMic ? kInStreamArr : kOutStreamArr, 1, sizeof(AudioObjectID), inSize, outSize, out);
      }
      return put_array(kOutStreamArr, 0, sizeof(AudioObjectID), inSize, outSize, out);
    case kAudioObjectPropertyControlList:
      return put_array(kOutStreamArr, 0, sizeof(AudioObjectID), inSize, outSize, out);
    case kAudioDevicePropertyNominalSampleRate: PUT(Float64, kSampleRate);
    case kAudioDevicePropertyAvailableNominalSampleRates: {
      static const AudioValueRange kRates[1] = {{kSampleRate, kSampleRate}};
      return put_array(kRates, 1, sizeof(AudioValueRange), inSize, outSize, out);
    }
    case kPropBufferFrameSize:
      PUT(UInt32, isMic ? gMicBufferFrames : gSpeakerBufferFrames);
    case kPropBufferFrameSizeRange: {
      static const AudioValueRange kRange = {64.0, 4096.0};
      PUT(AudioValueRange, kRange);
    }
    case kPropDataSource:
      if (!matchesScope) return kAudioHardwareUnknownPropertyError;
      PUT(UInt32, isMic ? kDataSourceMic : kDataSourceSpeaker);
    case kPropDataSources: {
      if (!matchesScope) return kAudioHardwareUnknownPropertyError;
      UInt32 ds = isMic ? kDataSourceMic : kDataSourceSpeaker;
      return put_array(&ds, 1, sizeof(UInt32), inSize, outSize, out);
    }
    case kPropDataSourceNameCFString: {
      if (!matchesScope) return kAudioHardwareUnknownPropertyError;
      *outSize = sizeof(AudioValueTranslation);
      if (out) {
        if (inSize < sizeof(AudioValueTranslation)) return kAudioHardwareBadPropertySizeError;
        AudioValueTranslation* tr = (AudioValueTranslation*)out;
        if (!tr->mInputData || tr->mInputDataSize < sizeof(UInt32) ||
            !tr->mOutputData || tr->mOutputDataSize < sizeof(CFStringRef))
          return kAudioHardwareBadPropertySizeError;
        CFStringRef name = isMic ? CFSTR("Internal Microphone") : CFSTR("Internal Speaker");
        CFRetain(name);
        *(CFStringRef*)tr->mOutputData = name;
        tr->mOutputDataSize = sizeof(CFStringRef);
      }
      return kAudioHardwareNoError;
    }
    case kAudioDevicePropertyIsHidden: PUT(UInt32, 0);
    case kAudioDevicePropertyZeroTimeStampPeriod: PUT(UInt32, kPeriodFrames);
    case kAudioDevicePropertyPreferredChannelsForStereo: {
      if (isMic || !matchesScope) return kAudioHardwareUnknownPropertyError;
      static const UInt32 kLeftRight[2] = {1, 2};
      *outSize = sizeof kLeftRight;
      if (out) {
        if (inSize < sizeof kLeftRight) return kAudioHardwareBadPropertySizeError;
        memcpy(out, kLeftRight, sizeof kLeftRight);
      }
      return kAudioHardwareNoError;
    }
    case kAudioDevicePropertyPreferredChannelLayout: {
      if (!matchesScope) return kAudioHardwareUnknownPropertyError;
      const UInt32 ch = isMic ? kInChannels : kOutChannels;
      const UInt32 size = offsetof(AudioChannelLayout, mChannelDescriptions) + ch * sizeof(AudioChannelDescription);
      *outSize = size;
      if (out) {
        if (inSize < size) return kAudioHardwareBadPropertySizeError;
        AudioChannelLayout* layout = out;
        memset(layout, 0, size);
        layout->mChannelLayoutTag = kAudioChannelLayoutTag_UseChannelDescriptions;
        layout->mNumberChannelDescriptions = ch;
        if (isMic) {
          layout->mChannelDescriptions[0].mChannelLabel = kAudioChannelLabel_Mono;
        } else {
          layout->mChannelDescriptions[0].mChannelLabel = kAudioChannelLabel_Left;
          layout->mChannelDescriptions[1].mChannelLabel = kAudioChannelLabel_Right;
        }
      }
      return kAudioHardwareNoError;
    }
  }
  return kAudioHardwareUnknownPropertyError;
}

static OSStatus property(AudioObjectID object, const AudioObjectPropertyAddress* a, UInt32 qualifierSize,
                         const void* qualifier, UInt32 inSize, UInt32* outSize, void* out) {
  const bool output_side = a->mScope == kAudioObjectPropertyScopeGlobal || a->mScope == kAudioObjectPropertyScopeOutput;
  static const AudioObjectID kDevices[kDeviceCount] = {kObjSpeakerDevice, kObjMicDevice, kObjActuator};
  const int index = object == kObjActuator || object == kObjActuatorStream ? kActuator : kSpeaker;
  const CFStringRef uid = index == kActuator ? kActuatorUID : kSpeakerUID;
  const AudioStreamBasicDescription* format = index == kActuator ? &kActuatorFormat : &kOutFormat;
  const UInt32 channels = format->mChannelsPerFrame;
  const AudioObjectID device[1] = {index == kActuator ? kObjActuator : kObjSpeakerDevice};
  const AudioObjectID stream[1] = {index == kActuator ? kObjActuatorStream : kObjOutStream};
  switch (object) {
    case kObjPlugIn:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioPlugInClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kAudioObjectUnknown);
        case kAudioObjectPropertyManufacturer: PUT(CFStringRef, CFSTR("iDroid"));
        case kAudioObjectPropertyOwnedObjects:
        case kAudioPlugInPropertyDeviceList:
          return put_array(kDevices, kDeviceCount, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioPlugInPropertyBoxList: return put_array(kDevices, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioPlugInPropertyTranslateUIDToBox: PUT(AudioObjectID, kAudioObjectUnknown);
        case kAudioPlugInPropertyTranslateUIDToDevice: {
          AudioObjectID found = kAudioObjectUnknown;
          if (qualifierSize == sizeof(CFStringRef) && qualifier && *(CFStringRef*)qualifier) {
            CFStringRef uid = *(CFStringRef*)qualifier;
            if (CFEqual(uid, kSpeakerUID)) found = kObjSpeakerDevice;
            else if (CFEqual(uid, kMicUID)) found = kObjMicDevice;
            else if (CFEqual(uid, kActuatorUID)) found = kObjActuator;
          }
          PUT(AudioObjectID, found);
        }
        case kAudioPlugInPropertyResourceBundle: PUT(CFStringRef, CFSTR(""));
      }
      break;
    case kObjSpeakerDevice:
      return device_property(false, a, inSize, outSize, out);
    case kObjMicDevice:
      return device_property(true, a, inSize, outSize, out);
    case kObjActuator:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioDeviceClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kObjPlugIn);
        case kAudioObjectPropertyName: PUT(CFStringRef, uid);
        case kAudioObjectPropertyManufacturer: PUT(CFStringRef, CFSTR("iDroid"));
        case kAudioDevicePropertyDeviceUID: PUT(CFStringRef, uid);
        case kAudioDevicePropertyModelUID: PUT(CFStringRef, CFSTR("iDroidAudio"));
        case kAudioDevicePropertyTransportType: PUT(UInt32, kAudioDeviceTransportTypeBuiltIn);
        case kAudioDevicePropertyRelatedDevices: return put_array(device, 1, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioDevicePropertyClockDomain: PUT(UInt32, 0);
        case kAudioDevicePropertyDeviceIsAlive: PUT(UInt32, 1);
        case kAudioDevicePropertyDeviceIsRunning: {
          pthread_mutex_lock(&gLock);
          UInt32 running = gIOClients[index] > 0;
          pthread_mutex_unlock(&gLock);
          PUT(UInt32, running);
        }
        case kAudioDevicePropertyDeviceCanBeDefaultDevice:
        case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
          PUT(UInt32, output_side && index == kSpeaker);  // no sound on the motor
        case kAudioDevicePropertyLatency:
        case kAudioDevicePropertySafetyOffset: PUT(UInt32, 0);
        case kAudioObjectPropertyOwnedObjects:
        case kAudioDevicePropertyStreams: return put_array(stream, output_side, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioObjectPropertyControlList: return put_array(stream, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioDevicePropertyNominalSampleRate: PUT(Float64, kSampleRate);
        case kAudioDevicePropertyAvailableNominalSampleRates: {
          static const AudioValueRange kRates[1] = {{kSampleRate, kSampleRate}};
          return put_array(kRates, 1, sizeof(AudioValueRange), inSize, outSize, out);
        }
        case kAudioDevicePropertyIsHidden: PUT(UInt32, 0);
        case kAudioDevicePropertyZeroTimeStampPeriod: PUT(UInt32, kPeriodFrames);
        case kAudioDevicePropertyPreferredChannelsForStereo: {
          const UInt32 kLeftRight[2] = {1, channels};
          *outSize = sizeof kLeftRight;
          if (out) {
            if (inSize < sizeof kLeftRight) return kAudioHardwareBadPropertySizeError;
            memcpy(out, kLeftRight, sizeof kLeftRight);
          }
          return kAudioHardwareNoError;
        }
        case kAudioDevicePropertyPreferredChannelLayout: {
          const UInt32 size = offsetof(AudioChannelLayout, mChannelDescriptions) + channels * sizeof(AudioChannelDescription);
          *outSize = size;
          if (out) {
            if (inSize < size) return kAudioHardwareBadPropertySizeError;
            AudioChannelLayout* layout = out;
            memset(layout, 0, size);
            layout->mChannelLayoutTag = kAudioChannelLayoutTag_UseChannelDescriptions;
            layout->mNumberChannelDescriptions = channels;
            layout->mChannelDescriptions[0].mChannelLabel = channels == 1 ? kAudioChannelLabel_Mono : kAudioChannelLabel_Left;
            if (channels == 2) layout->mChannelDescriptions[1].mChannelLabel = kAudioChannelLabel_Right;
          }
          return kAudioHardwareNoError;
        }
      }
      break;
    case kObjOutStream:
    case kObjActuatorStream:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioStreamClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, device[0]);
        case kAudioObjectPropertyOwnedObjects: return put_array(stream, 0, sizeof(AudioObjectID), inSize, outSize, out);
        case kAudioStreamPropertyIsActive: PUT(UInt32, 1);
        case kAudioStreamPropertyDirection: PUT(UInt32, 0);  // output
        case kAudioStreamPropertyTerminalType:
          PUT(UInt32, index == kActuator ? kAudioStreamTerminalTypeUnknown : kAudioStreamTerminalTypeSpeaker);
        case kAudioStreamPropertyStartingChannel: PUT(UInt32, 1);
        case kAudioStreamPropertyLatency: PUT(UInt32, 0);
        case kAudioStreamPropertyVirtualFormat:
        case kAudioStreamPropertyPhysicalFormat: PUT(AudioStreamBasicDescription, *format);
        case kAudioStreamPropertyAvailableVirtualFormats:
        case kAudioStreamPropertyAvailablePhysicalFormats: {
          const AudioStreamRangedDescription kFormats[1] = {{*format, {kSampleRate, kSampleRate}}};
          return put_array(kFormats, 1, sizeof(AudioStreamRangedDescription), inSize, outSize, out);
        }
      }
      break;
    case kObjInStream:
      switch (a->mSelector) {
        case kAudioObjectPropertyBaseClass: PUT(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: PUT(AudioClassID, kAudioStreamClassID);
        case kAudioObjectPropertyOwner: PUT(AudioObjectID, kObjMicDevice);
        case kAudioObjectPropertyOwnedObjects:
          return put_array(kDevices, 0, sizeof(AudioObjectID), inSize, outSize, out);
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
  if (object == kObjActuator) return selector == kAudioDevicePropertyNominalSampleRate;
  if (object == kObjSpeakerDevice || object == kObjMicDevice)
    return selector == kAudioDevicePropertyNominalSampleRate ||
           selector == kPropBufferFrameSize ||
           selector == kPropDataSource;
  if (object == kObjOutStream || object == kObjInStream || object == kObjActuatorStream)
    return selector == kAudioStreamPropertyIsActive || selector == kAudioStreamPropertyVirtualFormat ||
           selector == kAudioStreamPropertyPhysicalFormat;
  return false;
}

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
    case kPropBufferFrameSize: {
      if (inDataSize != sizeof(UInt32)) return kAudioHardwareBadPropertySizeError;
      UInt32 v = *(const UInt32*)inData;
      if (v < 64 || v > 4096) return kAudioHardwareIllegalOperationError;
      if (object == kObjMicDevice) gMicBufferFrames = v;
      else gSpeakerBufferFrames = v;
      return kAudioHardwareNoError;
    }
    case kPropDataSource:
      return kAudioHardwareNoError;
    case kAudioStreamPropertyIsActive:
      return kAudioHardwareNoError;
    default: {
      if (inDataSize != sizeof(AudioStreamBasicDescription)) return kAudioHardwareBadPropertySizeError;
      const AudioStreamBasicDescription* want = object == kObjInStream ? &kInFormat :
          object == kObjActuatorStream ? &kActuatorFormat : &kOutFormat;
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
  signal(SIGPIPE, SIG_IGN);
  gSpeaker = open("/dev/idroid-audio", O_WRONLY | O_CLOEXEC);
  const UInt32 format[4] = {0x55414449 /* 'IDAU' */, (UInt32)kSampleRate, kOutChannels, 16};
  if (gSpeaker >= 0) write(gSpeaker, format, sizeof format);
  gVolumeDev = open("/dev/idroid-volume", O_RDWR | O_CLOEXEC);
  if (gVolumeDev >= 0) {
    int one = 1;
    setsockopt(gVolumeDev, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);  // a host that went: EPIPE
  }
  if (gVolumeDev >= 0) {
    gVolume = system_volume();
    if (gVolume >= 0) volume_report(gVolume);  // what iOS has now, before the first change
    pthread_t t;
    if (pthread_create(&t, NULL, volume_reader, NULL) == 0) pthread_detach(t);
  }
  os_log(gLog, "devices '%{public}@' (out %dch) + '%{public}@' (in %dch), %.0f Hz 16-bit: %{public}s",
         kSpeakerUID, kOutChannels, kMicUID, kInChannels, kSampleRate,
         gSpeaker >= 0 ? "ready" : "no /dev/idroid-audio");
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

static void mic_close_locked(void) {
  if (gMic >= 0) {
    close(gMic);
    gMic = -1;
  }
}

static int device_index(AudioObjectID device) {
  return device == kObjSpeakerDevice ? kSpeaker : device == kObjMicDevice ? kMic : device == kObjActuator ? kActuator : -1;
}

static OSStatus StartIO(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client) {
  const int i = device_index(device);
  if (i < 0) return kAudioHardwareBadObjectError;
  pthread_mutex_lock(&gLock);
  if (gIOClients[i]++ == 0) {
    gPeriods[i] = 0;
    gAnchorHostTime[i] = mach_absolute_time();
    if (i == kActuator) haptic_open();  // anew: the app that was there may be gone, or back
  }
  UInt32 n = gIOClients[i];
  pthread_mutex_unlock(&gLock);
  os_log(gLog, "device %u: IO started (client %u, %u running)", device, client, n);
  return kAudioHardwareNoError;
}

static OSStatus StopIO(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client) {
  const int i = device_index(device);
  if (i < 0) return kAudioHardwareBadObjectError;
  pthread_mutex_lock(&gLock);
  if (gIOClients[i]) --gIOClients[i];
  UInt32 n = gIOClients[i];
  pthread_mutex_unlock(&gLock);
  if (device == kObjMicDevice && n == 0) {
    pthread_mutex_lock(&gMicLock);
    mic_close_locked();
    pthread_mutex_unlock(&gMicLock);
  }
  os_log(gLog, "IO stopped on device %u (client %u, %u running)", device, client, n);
  return kAudioHardwareNoError;
}

static OSStatus GetZeroTimeStamp(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client,
                                 Float64* outSampleTime, UInt64* outHostTime, UInt64* outSeed) {
  const int i = device_index(device);
  if (i < 0) return kAudioHardwareBadObjectError;
  const Float64 ticks_per_period = gHostTicksPerFrame * kPeriodFrames;
  pthread_mutex_lock(&gLock);
  UInt64 now = mach_absolute_time();
  // The most recent period is the one now falls in: after a stall (a descheduled
  // IO thread, a busy machine) whole periods are gone, and the HAL's clock needs
  // the mapping at once, not one period per call.
  if (gAnchorHostTime[i] && ticks_per_period > 0 && now > gAnchorHostTime[i]) {
    UInt64 periods = (UInt64)((now - gAnchorHostTime[i]) / ticks_per_period);
    if (periods > gPeriods[i]) gPeriods[i] = periods;
  }
  *outSampleTime = (Float64)(gPeriods[i] * kPeriodFrames);
  *outHostTime = gAnchorHostTime[i] + (UInt64)(gPeriods[i] * ticks_per_period);
  *outSeed = 1;
  pthread_mutex_unlock(&gLock);
  return kAudioHardwareNoError;
}

static OSStatus WillDoIOOperation(AudioServerPlugInDriverRef driver, AudioObjectID device, UInt32 client,
                                  UInt32 operation, Boolean* outWillDo, Boolean* outWillDoInPlace) {
  if (device == kObjMicDevice) {
    *outWillDo = (operation == kAudioServerPlugInIOOperationReadInput);
  } else if (device == kObjSpeakerDevice || device == kObjActuator) {
    *outWillDo = (operation == kAudioServerPlugInIOOperationWriteMix);
  } else {
    *outWillDo = false;
  }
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
  if (operation == kAudioServerPlugInIOOperationWriteMix && stream == kObjActuatorStream) {
    // A cycle the app has no room for is lost; where there is no app, volume_reader looks for it.
    if (!atomic_load(&gHapticGone) &&
        write(gHaptic, mainBuffer, (size_t)frames * kActuatorFormat.mBytesPerFrame) < 0 && errno != EAGAIN)
      atomic_store(&gHapticGone, true);
    return kAudioHardwareNoError;
  }
  if (operation == kAudioServerPlugInIOOperationWriteMix && stream == kObjOutStream) {
    if (gSpeaker >= 0) write(gSpeaker, mainBuffer, (size_t)frames * kOutBytesPerFrame);
    return kAudioHardwareNoError;
  }
  if (operation == kAudioServerPlugInIOOperationReadInput && stream == kObjInStream) {
    const size_t need = (size_t)frames * kInBytesPerFrame;
    uint8_t* dst = (uint8_t*)mainBuffer;
    size_t got = 0;
    const UInt64 now = mach_absolute_time();
    pthread_mutex_lock(&gMicLock);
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

void* IDroidAudio_Create(CFAllocatorRef allocator, CFUUIDRef requestedType) {
  if (!CFEqual(requestedType, kAudioServerPlugInTypeUUID)) return NULL;
  if (!gLog) gLog = os_log_create("dev.idroid.audio", "driver");
  return gDriver;
}
