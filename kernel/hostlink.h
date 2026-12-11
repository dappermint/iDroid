// SPDX-License-Identifier: GPL-3.0-or-later

// The host's end of the device's panel. The phone has a display and a touch sensor wired
// to the SoC; here both end at an abstract AF_UNIX socket verified with SO_PEERCRED
// (--panel-socket @PREFIX -> @PREFIX.panel, .audio, .mic, .hw, .camera), or when unset,
// a TCP socket on the loopback interface (--panel-port N -> 127.0.0.1:N..N+5), where host
// programs (the Android app showing the screen, a tool beside it) take the frames the
// framebuffer presents and send the touches the digitizer reports.
//
// Server to client, 16-byte headers:
//   a frame: u32 'IDFB', u32 width, u32 height, u32 sequence, then width * height * 4
//     bytes of RGBA (sent when the picture is not the one sent last);
//   the panel's power: u32 'IDPW', u32 on, u32 refresh rate, u32 0 (off: the screen is dark
//     whatever the last frame was; the rate, in Hz, is how often iOS draws at most, which
//     is what the client's screen should refresh at: 0 from a server that does not say);
//   a motion sensor's rate: u32 'IDSR', u32 sensor (1 accelerometer, 2 gyro, 3 magnetometer,
//     4 device motion, 5 orientation), u32 microseconds between the samples iOS wants of it,
//     0: none (sensor off), u32 0. Sent when it changes and, for the sensors that are on, to
//     a client that connects.
// Client to server, 20 bytes each but 'IDDM':
//   a touch change: u32 'IDTC', u32 finger, u32 phase (0 down, 1 move, 2 up, 3 cancel), f32 x,
//     f32 y (0..1 across the panel, origin top left);
//   when the touch changes and sensor samples that follow happened: u32 'IDTM', u64
//     nanoseconds of the host's monotonic clock (CLOCK_MONOTONIC, which Android's input
//     events are stamped with), u64 0. A screen gives a frame's samples all at once:
//     without their times iOS sees them bunched, and a finger's speed is taken from the
//     times. 0, and a client that never says: each happened when it arrived;
//   a button change: u32 'IDKY', u32 HID usage page, u32 usage, u32 down, u32 0;
//   a wheel's turn: u32 'IDCR', f32 how far (a watch's Digital Crown: positive scrolls
//     down, in the units of a scroll event, about a point each), then zeros;
//   a motion sensor's sample: u32 'IDSN', u32 sensor (as 'IDSR'), f32 x, f32 y, f32 z, in
//     iOS's terms: the device's axes (x to the right, y to the top of the screen, z out of
//     it), and g (the phone lying face up reads z -1), radians a second (counterclockwise
//     about the axis seen from its end), microtesla. Orientation: x is which way up the phone
//     is held, as UIDeviceOrientation numbers it (1 portrait, 2 upside down, 3 landscape with
//     the top to the left, 4 to the right, 5 face up, 6 face down), sent when it changes;
//   a device motion sample, 48 bytes: u32 'IDDM', f32 attitude (a quaternion x, y, z, w, from
//     a reference frame with z vertical to the device's axes), f32 rotation rate x, y, z
//     (radians a second, without the gyro's bias), f32 user acceleration x, y, z (g, without
//     gravity, as the accelerometer's), u32 0;
//   which pictures it takes: u32 'IDNP', u32 1, then zeros: none that the GPU's host shows
//     itself (the display link, kernel/display_link.h), which the app that shows those has
//     no use for. With u32 0, every picture again.
// All little-endian. The process whose framebuffer or digitizer client comes first
// (backboardd) serves the socket.
//
// The speaker ends at a second socket, on the port after the panel's (g_port + 1). The audio
// driver in the guest (guest/audio) writes what the audio server mixes for the built-in
// speaker to /dev/idroid-audio: 16 bytes that say what the samples are (u32 'IDAU', u32
// sample rate, u32 channels, u32 bits per sample), then interleaved PCM, one write per IO
// cycle while there is sound.
//
// Channel map (abstract @PREFIX.<suffix> with --panel-socket, or 127.0.0.1:(g_port + offset)):
//   +0  panel  - panel display, touch, and hardware buttons
//   +1  audio  - speaker output (/dev/idroid-audio)
//   +3  mic    - microphone input (/dev/idroid-audio-in): server sends u32 'IDMI', rate, channels,
//                bits (16 bytes); host streams 16-bit PCM while the guest holds the device open.
//   +4  hw     - hardware bridge (motion sensors, orientation): host sends 20-byte 'IDSN' packets;
//                state is mirrored into a process-shared mapping in path::shm_dir()/idroid-hw.
//   +5  camera - camera bridge (/dev/idroid-camera): guest writes 16-byte 'IDCC' control commands
//                (cmd, camera_id, width<<16|height); host streams 32-byte 'IDCM' headers + NV12.
//
// The battery's fuel gauge uses a Unix socket in the Android app's private directory
// (--battery-socket, served by serve_battery -> kernel/battery.h).
#pragma once
#include <atomic>
#include <cstdint>

namespace idroid::hostlink {

inline constexpr int kDefaultPort = 27042;
extern int g_port;        // --panel-port; 0: no TCP socket (ignored when --panel-socket is set)
extern int g_refresh_hz;  // --refresh: the panel's refresh rate

// Sets the abstract AF_UNIX socket prefix (--panel-socket @PREFIX). When non-empty, all five
// hostlink channels listen on abstract sockets @PREFIX.{panel,audio,mic,hw,camera} and enforce
// SO_PEERCRED UID == getuid() instead of binding 127.0.0.1 TCP ports. Pass null/empty to clear.
void set_socket_prefix(const char* prefix);
bool has_socket_prefix();
// The motion sensors, by their number in 'IDSR' and 'IDSN'.
enum Sensor : int { kAccelerometer = 1, kGyro = 2, kMagnetometer = 3, kDeviceMotion = 4, kOrientation = 5 };
inline constexpr int kSensors = 5;

struct Input {
  enum Kind : uint32_t { kTouch, kKey, kDisconnected, kWheel, kSensor, kDeviceMotion } kind;
  int source;  // panel connection that owns the contact until lift or disconnect
  uint32_t a, b;  // touch: finger, phase; key: usage page << 16 | usage, down; sensor: Sensor
  float x, y, z;  // touch: x, y; wheel: y, how far; sensor: x, y, z
  float motion[10];  // device motion: attitude x, y, z, w, rotation rate, user acceleration
  uint64_t time_ns;  // touch, sensor, device motion: when, on the host's monotonic clock (0: now)
};
using InputSink = void (*)(const Input&);

// Battery state published by the Android host over the hardware link (+4).
struct BatteryState {
  bool valid;
  uint32_t level;           // 0..100
  bool is_charging;
  bool external_connected;
  bool fully_charged;
  bool battery_present;
  uint32_t plugged_type;    // 0 none, 1 AC, 2 USB, 4 wireless
  uint32_t voltage_mv;      // millivolts
  int32_t temperature_cC;   // centi-Celsius (e.g. 2950 = 29.50 C)
  uint64_t update_time;     // unix epoch seconds
  uint32_t seq;             // even sequence number (bumps by 2 on every update)
};

// Motion sensor sample published by the Android host over the hardware link (+4).
struct SensorSample {
  enum Kind : uint32_t { kAccel = 1, kGyro = 2, kOrientation = 3 } kind;
  float x, y, z;            // accel: g (Apple axes); gyro: deg/s
  uint32_t value;           // orientation: Apple device orientation usage (1..6)
  uint64_t time_ns;         // host CLOCK_MONOTONIC ns (0: now)
};

// Starts serving (once per process). Input goes to the sink, on the link's thread.
// Also starts the hardware link server on g_port + 4 in the same process.
void start();
void set_input_sink(InputSink sink);

// Reads the latest live battery state from the process-shared hardware region.
// Returns true if the host has reported at least one update; fills safe defaults otherwise.
bool battery_state(BatteryState* out);
// Process-shared atomic words woken via futex whenever battery or sensor state updates.
std::atomic<uint32_t>* battery_seq_word();
std::atomic<uint32_t>* sensor_seq_word();
// Reads up to max_count new sensor samples starting from *cursor (in/out ring cursor).
// Returns the number of samples copied into out.
uint32_t sensor_read(uint32_t* cursor, SensorSample* out, uint32_t max_count);

// Serves the battery link from the first process, which lives as long as the system: the
// gauge has its first reading before the processes that read it start. Readings go to
// kernel/battery.h.
bool serve_battery(const char* path);
void battery_before_fork();
void battery_after_fork(bool child);

// The panel is switched on or off (it starts on).
void power(bool on);

// How often iOS wants a motion sensor's samples (microseconds between them, 0: none).
void sensor_interval(Sensor sensor, uint32_t us);

// The picture: what the framebuffer shows now, BGRA8 or RGBA16F rows. The link
// reads it between lock and unlock (lock: false if there is none), when it is told the
// picture changed and has a client to send it to: at most kMaxFps times a second, and
// not at all if what it reads is what it sent last.
struct Picture {
  const uint8_t* pixels;
  uint32_t width, height;
  uint64_t bytes_per_row;
  bool rgba16f;
};
inline constexpr int kMaxFps = 30;
void set_scanout(bool (*lock)(Picture*), void (*unlock)());
// The picture changed. `shown_by_host`: the GPU's host shows this one itself, so only a client
// that takes those too reads it.
void changed(bool shown_by_host = false);

// Opens the speaker (kAudioDevice in devfs): the descriptor the guest writes to, with
// O_CLOEXEC if asked. Writes never wait. -1 with errno on failure.
inline constexpr char kAudioDevice[] = "/dev/idroid-audio";
int audio_open(bool cloexec);

// Opens the microphone (kAudioInDevice in devfs): non-blocking stream descriptor the guest
// reads 48 kHz mono 16-bit PCM from. Listening on g_port + 3 only while open.
inline constexpr char kAudioInDevice[] = "/dev/idroid-audio-in";
int audio_in_open(bool cloexec);

// Opens the camera channel (kCameraDevice in devfs): bidirectional stream descriptor.
// Guest writes 16-byte 'IDCC' commands and reads 32-byte 'IDCM' headers + NV12 payloads.
// Listening on g_port + 5 only while open.
inline constexpr char kCameraDevice[] = "/dev/idroid-camera";
int camera_open(bool cloexec, bool nonblock = false);

// Opens the GPS channel (kGpsDevice in devfs): stream descriptor receiving 72-byte 'IDGP'
// location fix records from Android LocationLink. Listening on g_port + 6 only while open.
inline constexpr char kGpsDevice[] = "/dev/idroid-gps";
int gps_open(bool cloexec, bool nonblock = false);

// Opens the brightness control channel (kBrightnessDevice in devfs): guest writes a 4-byte
// normalized float [0.0..1.0] (or 8-byte 'IDBR' + milli) to adjust the Android display brightness.
inline constexpr char kBrightnessDevice[] = "/dev/idroid-brightness";
int brightness_open(bool cloexec);
// The speaker's volume, from the driver in the guest to the app that plays its sound:
// /dev/idroid-volume, 8-byte records, u32 'IDVL' and f32 (0..1), one when iOS's volume
// changes. The app reads them from a socket beside the root (g_volume_socket).
inline constexpr char kVolumeDevice[] = "/dev/idroid-volume";
inline constexpr uint32_t kVolumeMagic = 0x4C564449;  // 'IDVL'
extern const char* g_volume_socket;
int volume_open(bool cloexec);
void volume_before_fork();
void volume_after_fork(bool child);

}  // namespace idroid::hostlink
