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
//     is what the client's screen should refresh at: 0 from a server that does not say).
// Client to server, 20 bytes each:
//   a touch change: u32 'IDTC', u32 finger, u32 phase (0 down, 1 move, 2 up, 3 cancel), f32 x,
//     f32 y (0..1 across the panel, origin top left);
//   when the touch changes that follow happened: u32 'IDTM', u64 nanoseconds of the
//     host's monotonic clock (CLOCK_MONOTONIC, which Android's input events are stamped
//     with), u64 0. A screen gives a frame's samples all at once: without their times iOS
//     sees them bunched, and a finger's speed is taken from the times. 0, and a client
//     that never says: each happened when it arrived;
//   a button change: u32 'IDKY', u32 HID usage page, u32 usage, u32 down, u32 0;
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
// cycle while there is sound. The process that opens the device (audiomxd) serves the socket:
// a client gets the 16 bytes, then the samples as they are played. One that does not keep up
// loses whole cycles, never part of one.
//
// Channel map (abstract @PREFIX.<suffix> with --panel-socket, or 127.0.0.1:(g_port + offset)):
//   +0  panel  - panel display, touch, and hardware buttons
//   +1  audio  - speaker output (/dev/idroid-audio)
//   +2  reserved for network bridge (NetLink)
//   +3  mic    - microphone input (/dev/idroid-audio-in): server sends u32 'IDMI', rate, channels,
//                bits (16 bytes); host streams 16-bit PCM while the guest holds the device open.
//   +4  hw     - hardware bridge (battery & motion sensors): host sends 20-byte packets:
//                  battery: u32 'IDBT', u32 level (0..100), u32 flags, u32 voltage_mv, s32 temp_cC
//                  sensor:  u32 'IDSN', u32 kind (1 accel, 2 gyro, 3 orient), f32 x, f32 y, f32 z
//                state is mirrored into a process-shared mapping in path::shm_dir()/idroid-hw so
//                every guest process (powerd, SpringBoard, backboardd, locationd) reads live values.
//   +5  camera - camera bridge (/dev/idroid-camera): guest writes 16-byte 'IDCC' control commands
//                (cmd, camera_id, width<<16|height); host streams 32-byte 'IDCM' headers followed
//                by contiguous NV12 frames while the guest holds the device open.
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

struct Input {
  enum Kind : uint32_t { kTouch, kKey, kDisconnected } kind;
  int source;  // panel connection that owns the contact until lift or disconnect
  uint32_t a, b;  // touch: finger, phase; key: usage page << 16 | usage, down
  float x, y;     // touch
  uint64_t time_ns;  // touch: when, on the host's monotonic clock (0: now)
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

// Process-shared snapshot of host network state (from NetLink's .netlink-state or
// Linux getifaddrs), cached in the shared hardware mapping so at most one process
// refreshes every 2 seconds across all guest processes.
struct NetState {
  int64_t updated_sec;     // CLOCK_MONOTONIC seconds (> 0 when populated)
  uint16_t dns_port;       // NetLink local DNS port (0 if NetLink not running)
  uint8_t ipv6_dns;        // non-zero if NetLink listens on [::1]:dns_port
  uint8_t has_ipv6;        // non-zero if a global IPv6 address is present
  uint32_t ipv4;           // network byte order
  uint32_t mask;           // network byte order
  uint32_t bcast;          // network byte order
  uint32_t gw;             // network byte order
  uint32_t mtu;
  uint32_t host_lo_idx;
  uint32_t host_en0_idx;
  uint8_t ipv6[16];
  uint8_t mac[6];
  char host_iface[32];
};

// Lock-free seqlock read of the process-shared NetState cache.
bool net_state_read(NetState* out);
// Returns cached NetState from shared memory if fresh (< max_age_sec); otherwise takes a
// process-shared refresh lock, re-checks freshness, invokes refresh(now_sec, out) once, and
// publishes to shared memory. Returns false only if shared memory is unavailable.
bool net_state_get_or_refresh(int64_t now_sec, int64_t max_age_sec,
                              void (*refresh)(int64_t now_sec, NetState* out), NetState* out);

// The panel is switched on or off (it starts on).
void power(bool on);

// The picture: what the framebuffer shows now, BGRA rows of bytes_per_row bytes. The link
// reads it between lock and unlock (lock: false if there is none), when it is told the
// picture changed and has a client to send it to: at most kMaxFps times a second, and
// not at all if what it reads is what it sent last.
struct Picture {
  const uint8_t* bgra;
  uint32_t width, height;
  uint64_t bytes_per_row;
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

}  // namespace idroid::hostlink
