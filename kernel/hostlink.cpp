// SPDX-License-Identifier: GPL-3.0-or-later

#include "signals.h"
#include "hostlink.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <mutex>
#ifdef __aarch64__
#include <arm_neon.h>
#endif
#include <ctime>
#include <vector>

#include "battery.h"
#include "log.h"
#include "path.h"
#include "shm.h"

namespace idroid::hostlink {
int g_port = kDefaultPort;
int g_refresh_hz = 60;
namespace {

constexpr uint32_t kFrameMagic = 0x42464449;  // 'IDFB'
constexpr uint32_t kPowerMagic = 0x57504449;  // 'IDPW'
constexpr uint32_t kTouchMagic = 0x43544449;  // 'IDTC'
constexpr uint32_t kKeyMagic = 0x594b4449;    // 'IDKY'
constexpr uint32_t kTimeMagic = 0x4d544449;   // 'IDTM'
constexpr uint32_t kNoPicturesMagic = 0x504e4449;  // 'IDNP'

// Abstract AF_UNIX socket prefix (without leading '@'), inherited across fork().
char g_sock_prefix[96] = {};

bool use_unix_hostlink() { return g_sock_prefix[0] != '\0'; }
bool hostlink_enabled() { return use_unix_hostlink() || g_port > 0; }

// Creates and listens on one hostlink channel: abstract AF_UNIX @<prefix>.<suffix> when
// --panel-socket is set, or 127.0.0.1:(g_port + tcp_offset) when falling back to TCP.
int listen_host_channel(const char* suffix, int tcp_offset, bool nonblock) {
  if (!hostlink_enabled()) return -1;
  const int backlog = nonblock ? 1 : 4;
  const int type = SOCK_STREAM | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
  if (use_unix_hostlink()) {
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    const int n = snprintf(sa.sun_path + 1, sizeof(sa.sun_path) - 1, "%s.%s", g_sock_prefix, suffix);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(sa.sun_path) - 1) {
      logf("ikernel: %s link: abstract socket name too long", suffix);
      return -1;
    }
    const socklen_t sa_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + static_cast<size_t>(n));
    int ls = socket(AF_UNIX, type, 0);
    if (ls < 0 || bind(ls, reinterpret_cast<const sockaddr*>(&sa), sa_len) != 0 || listen(ls, backlog) != 0) {
      logf("ikernel: %s link: cannot listen on @%s.%s: errno %d", suffix, g_sock_prefix, suffix, errno);
      if (ls >= 0) close(ls);
      return -1;
    }
    logf("ikernel: %s link on @%s.%s", suffix, g_sock_prefix, suffix);
    return ls;
  }
  const int port = g_port + tcp_offset;
  int ls = socket(AF_INET, type, 0);
  int one = 1;
  if (ls >= 0) setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(port));
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (ls < 0 || bind(ls, reinterpret_cast<const sockaddr*>(&sa), sizeof sa) != 0 || listen(ls, backlog) != 0) {
    logf("ikernel: %s link: cannot listen on 127.0.0.1:%d: errno %d", suffix, port, errno);
    if (ls >= 0) close(ls);
    return -1;
  }
  logf("ikernel: %s link on 127.0.0.1:%d", suffix, port);
  return ls;
}

// Accepts one peer from a hostlink listener. For AF_UNIX, enforces SO_PEERCRED UID == getuid()
// and closes unauthorized peers immediately; for TCP, enables TCP_NODELAY.
int accept_host_channel(int ls, bool is_unix, bool nonblock) {
  const int flags = SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
  while (true) {
    int fd = accept4(ls, nullptr, nullptr, flags);
    if (fd < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (is_unix) {
      struct ucred cred{};
      cred.pid = -1;
      cred.uid = static_cast<uid_t>(-1);
      cred.gid = static_cast<gid_t>(-1);
      socklen_t len = sizeof cred;
      if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
          len != sizeof cred || cred.uid != getuid()) {
        logf("ikernel: hostlink: rejected peer uid=%u (expected %u)",
             static_cast<unsigned>(cred.uid), static_cast<unsigned>(getuid()));
        close(fd);
        if (nonblock) {
          errno = EAGAIN;
          return -1;
        }
        continue;
      }
    } else {
      int one = 1;
      setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    }
    return fd;
  }
}

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
uint32_t g_changes = 0;  // changed() calls (under g_lock)
uint32_t g_host_changes = 0;  // those of pictures the GPU's host shows itself (under g_lock)
std::atomic<bool (*)(Picture*)> g_scanout_lock{nullptr};
std::atomic<void (*)()> g_scanout_unlock{nullptr};
bool g_power = true;
// A client of the panel link: the app that shows the panel, a tool beside it (tools/panel.py).
struct PanelClient {
  int fd;
  bool gone = false;  // its connection ended (under g_lock)
  bool host_shown = true;  // it takes the pictures the GPU's host shows itself too (under g_lock)
};
std::atomic<InputSink> g_sink{nullptr};
std::atomic<bool> g_started{false};

bool write_all(int fd, const void* p, size_t n) {
  const uint8_t* b = static_cast<const uint8_t*>(p);
  while (n) {
    ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    b += w;
    n -= static_cast<size_t>(w);
  }
  return true;
}

// Reads the client's input until it closes the connection.
void* touch_main(void* arg) {
  PanelClient* client = static_cast<PanelClient*>(arg);
  const int fd = client->fd;
  uint8_t pkt[20];
  size_t have = 0;
  uint64_t at = 0;  // when the client's touches happened, as it last said
  while (true) {
    ssize_t r = recv(fd, pkt + have, sizeof pkt - have, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    have += static_cast<size_t>(r);
    if (have < sizeof pkt) continue;
    have = 0;
    uint32_t magic, w[4];
    memcpy(&magic, pkt, 4);
    memcpy(w, pkt + 4, 16);
    Input in{};
    in.source = fd;
    if (magic == kTouchMagic) {
      in.kind = Input::kTouch;
      in.a = w[0];
      in.b = w[1];
      memcpy(&in.x, &w[2], 4);
      memcpy(&in.y, &w[3], 4);
      in.time_ns = at;
    } else if (magic == kTimeMagic) {
      memcpy(&at, &w[0], 8);
      continue;
    } else if (magic == kKeyMagic) {
      in.kind = Input::kKey;
      in.a = w[0] << 16 | (w[1] & 0xffff);
      in.b = w[2];
    } else if (magic == kNoPicturesMagic) {
      pthread_mutex_lock(&g_lock);
      client->host_shown = w[0] == 0;
      pthread_mutex_unlock(&g_lock);
      continue;
    } else {
      break;
    }
    if (InputSink sink = g_sink.load()) sink(in);
  }
  Input ended{};
  ended.kind = Input::kDisconnected;
  ended.source = fd;
  if (InputSink sink = g_sink.load()) sink(ended);
  pthread_mutex_lock(&g_lock);
  client->gone = true;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
  return nullptr;
}

uint64_t now_ms() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000 + static_cast<uint64_t>(ts.tv_nsec) / 1000000;
}

// Reads the picture into `out` as RGBA. Returns a hash of it, or 0 if there is none.
uint64_t scan(std::vector<uint8_t>* out, uint32_t* width, uint32_t* height) {
  auto lock = g_scanout_lock.load();
  auto unlock = g_scanout_unlock.load();
  Picture p;
  if (!lock || !unlock || !lock(&p)) return 0;
  out->resize(static_cast<size_t>(p.width) * p.height * 4);
  uint8_t* d = out->data();
  constexpr uint64_t kPrime = 0x100000001b3ull;
  uint64_t h0 = 0xcbf29ce484222325ull ^ (static_cast<uint64_t>(p.width) << 32 | p.height);
  uint64_t h1 = 0x9e3779b97f4a7c15ull ^ h0;
  uint64_t h2 = 0xbf58476d1ce4e5b9ull ^ h1;
  uint64_t h3 = 0x94d049bb133111ebull ^ h2;
#ifdef __aarch64__
  const uint8x16_t kSwiz = {2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15};
  const uint8x16_t kAlpha = {0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff};
#endif
  for (uint32_t y = 0; y < p.height; ++y) {
    const uint8_t* s = p.bgra + y * p.bytes_per_row;
    uint32_t x = 0;
#ifdef __aarch64__
    for (; x + 16 <= p.width; x += 16, s += 64, d += 64) {
      uint8x16_t v0 = vld1q_u8(s);
      uint8x16_t v1 = vld1q_u8(s + 16);
      uint8x16_t v2 = vld1q_u8(s + 32);
      uint8x16_t v3 = vld1q_u8(s + 48);
      vst1q_u8(d, vorrq_u8(vqtbl1q_u8(v0, kSwiz), kAlpha));
      vst1q_u8(d + 16, vorrq_u8(vqtbl1q_u8(v1, kSwiz), kAlpha));
      vst1q_u8(d + 32, vorrq_u8(vqtbl1q_u8(v2, kSwiz), kAlpha));
      vst1q_u8(d + 48, vorrq_u8(vqtbl1q_u8(v3, kSwiz), kAlpha));
      uint64x2_t q0 = veorq_u64(vreinterpretq_u64_u8(v0), vreinterpretq_u64_u8(v2));
      uint64x2_t q1 = veorq_u64(vreinterpretq_u64_u8(v1), vreinterpretq_u64_u8(v3));
      h0 = (h0 ^ vgetq_lane_u64(q0, 0)) * kPrime;
      h1 = (h1 ^ vgetq_lane_u64(q0, 1)) * kPrime;
      h2 = (h2 ^ vgetq_lane_u64(q1, 0)) * kPrime;
      h3 = (h3 ^ vgetq_lane_u64(q1, 1)) * kPrime;
    }
#endif
    for (; x < p.width; ++x, s += 4, d += 4) {
      uint32_t px;
      memcpy(&px, s, 4);
      h0 = (h0 ^ px) * kPrime;
      d[0] = s[2];
      d[1] = s[1];
      d[2] = s[0];
      d[3] = 0xff;
    }
  }
  unlock();
  *width = p.width;
  *height = p.height;
  uint64_t hash = h0 ^ (h1 * 0x9e3779b97f4a7c15ull) ^ (h2 * 0xbf58476d1ce4e5b9ull) ^ (h3 * 0x94d049bb133111ebull);
  return hash ? hash : 1;
}

// One client, on a thread of its own: it gets the picture as it is now, then every change of
// it. Each client's input goes to the one sink.
void* serve_client(void* arg) {
  PanelClient client{static_cast<int>(reinterpret_cast<intptr_t>(arg))};
  const int fd = client.fd;
  pthread_mutex_lock(&g_lock);
  uint32_t seen = g_changes - 1;  // the picture as it is counts as a change
  uint32_t seen_host = g_host_changes;
  pthread_mutex_unlock(&g_lock);
  pthread_t reader;
  create_host_thread(&reader, nullptr, touch_main, &client);
  std::vector<uint8_t> out;
  uint64_t sent_hash = 0, scanned_at = 0;
  int sent_power = -1;
  while (true) {
    uint32_t hdr[4] = {};
    pthread_mutex_lock(&g_lock);
    while (!client.gone && g_changes == seen && sent_power == g_power) pthread_cond_wait(&g_cond, &g_lock);
    bool gone = client.gone;
    bool power_changed = !gone && sent_power != g_power;
    if (power_changed) {
      sent_power = g_power;
      hdr[0] = kPowerMagic;
      hdr[1] = g_power;
      hdr[2] = static_cast<uint32_t>(g_refresh_hz);
    }
    pthread_mutex_unlock(&g_lock);
    if (gone) break;
    if (power_changed) {
      if (!write_all(fd, hdr, sizeof hdr)) break;
      continue;
    }
    // The picture changed. Not more often than the client can use.
    uint64_t now = now_ms(), gap = 1000 / kMaxFps;
    if (now - scanned_at < gap) usleep(static_cast<useconds_t>((gap - (now - scanned_at)) * 1000));
    pthread_mutex_lock(&g_lock);
    // Nothing to read for a client that takes none of the host's pictures, where every change
    // since was one of those.
    const bool skip = !client.host_shown && g_changes - seen == g_host_changes - seen_host;
    seen = g_changes;  // changes from here on are another picture
    seen_host = g_host_changes;
    pthread_mutex_unlock(&g_lock);
    if (skip) continue;
    scanned_at = now_ms();
    uint32_t w = 0, h = 0;
    uint64_t hash = scan(&out, &w, &h);
    if (!hash || hash == sent_hash) continue;  // nothing to show, or the same picture again
    sent_hash = hash;
    hdr[0] = kFrameMagic;
    hdr[1] = w;
    hdr[2] = h;
    hdr[3] = seen;
    if (!write_all(fd, hdr, sizeof hdr) || !write_all(fd, out.data(), out.size())) break;
  }
  shutdown(fd, SHUT_RDWR);
  pthread_join(reader, nullptr);
  close(fd);
  return nullptr;
}

void* listen_main(void*) {
  const bool is_unix = use_unix_hostlink();
  int ls = listen_host_channel("panel", 0, false);
  if (ls < 0) return nullptr;
  while (true) {
    int fd = accept_host_channel(ls, is_unix, false);
    if (fd < 0) break;
    pthread_t thread;
    if (create_host_thread(&thread, nullptr, serve_client, reinterpret_cast<void*>(static_cast<intptr_t>(fd))) != 0) {
      close(fd);
      continue;
    }
    pthread_detach(thread);
  }
  close(ls);
  return nullptr;
}

// ---- the battery ----

constexpr uint32_t kBatteryMagic = 0x54424449;  // 'IDBT'
std::mutex g_battery_fds_lock;
int g_battery_listener = -1;
int g_battery_client = -1;

bool valid_battery_report(const battery::Report& r) {
  return r.percent >= 0 && r.percent <= 100 &&
         r.status >= 1 && r.status <= battery::kStatusFull &&
         r.plugged >= 0 && (r.present == 0 || r.present == 1) &&
         r.temperature >= -2731 && r.temperature <= 2000 &&
         r.voltage >= 0 && r.voltage <= 100000 &&
         r.current >= -100000 && r.current <= 100000 &&
         r.charge >= -1 && r.cycles >= -1;
}

// The fuel gauge's readings, from one client at a time, for as long as the system runs.
void* battery_main(void*) {
  const int ls = g_battery_listener;
  const uid_t uid = getuid();
  while (true) {
    pollfd ready{ls, POLLIN, 0};
    if (poll(&ready, 1, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    int fd;
    {
      // The listener is nonblocking so fork only waits for the descriptor
      // to be recorded, never for a client to connect.
      std::lock_guard<std::mutex> hold(g_battery_fds_lock);
      fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno == EINTR || errno == EAGAIN) continue;
        break;
      }
      g_battery_client = fd;
    }
    ucred peer{};
    socklen_t len = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 && peer.uid == uid) {
      uint8_t record[4 + sizeof(battery::Report)];
      size_t have = 0;
      while (true) {
        ssize_t r = recv(fd, record + have, sizeof record - have, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        have += static_cast<size_t>(r);
        if (have < sizeof record) continue;
        have = 0;
        uint32_t magic;
        memcpy(&magic, record, 4);
        if (magic != kBatteryMagic) break;
        battery::Report reading;
        memcpy(&reading, record + 4, sizeof reading);
        if (valid_battery_report(reading)) battery::report(reading);
      }
    }
    std::lock_guard<std::mutex> hold(g_battery_fds_lock);
    close(fd);
    g_battery_client = -1;
  }
  std::lock_guard<std::mutex> hold(g_battery_fds_lock);
  close(ls);
  g_battery_listener = -1;
  return nullptr;
}

// ---- the speaker ----

constexpr uint32_t kAudioMagic = 0x55414449;  // 'IDAU'

// What the guest's driver writes to `in` (one record per write), out to the socket's
// client. Ends when the guest has closed the device.
void* audio_main(void* arg) {
  const int in = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  const bool is_unix = use_unix_hostlink();
  int ls = listen_host_channel("audio", 1, true);
  uint32_t format[4] = {};      // the driver's first record; format[0] == 0: not seen yet
  size_t may_lag = 0;           // bytes a client may be behind before it loses cycles (200 ms)
  int client = -1;
  bool client_has_format = false;
  std::vector<uint8_t> out;     // what the client's socket has not taken yet
  std::vector<uint8_t> record(1 << 16);
  auto drop_client = [&] {
    if (client >= 0) close(client);
    client = -1;
    out.clear();
  };
  while (true) {
    if (client >= 0 && !client_has_format && format[0]) {
      const uint8_t* f = reinterpret_cast<const uint8_t*>(format);
      out.insert(out.end(), f, f + sizeof format);
      client_has_format = true;
    }
    while (client >= 0 && !out.empty()) {
      ssize_t w = send(client, out.data(), out.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
      if (w > 0) {
        out.erase(out.begin(), out.begin() + w);
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) drop_client();
        break;
      }
    }
    pollfd fds[3] = {{in, POLLIN, 0},
                     {ls, POLLIN, 0},
                     {client, static_cast<short>(POLLIN | (out.empty() ? 0 : POLLOUT)), 0}};
    if (poll(fds, 3, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (fds[2].revents & (POLLIN | POLLHUP | POLLERR)) {
      // A client sends nothing: this is its end of the connection closing.
      uint8_t byte;
      ssize_t r = recv(client, &byte, 1, MSG_DONTWAIT);
      if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) drop_client();
    }
    if (fds[1].revents & POLLIN) {
      int fd = accept_host_channel(ls, is_unix, true);
      if (fd >= 0) {  // the newcomer is the client
        drop_client();
        client = fd;
        client_has_format = false;
      }
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      ssize_t r = recv(in, record.data(), record.size(), MSG_DONTWAIT);
      if (r == 0) break;  // closed by the guest
      if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
        break;
      }
      if (!format[0]) {
        uint32_t f[4] = {};
        if (r == sizeof f) memcpy(f, record.data(), sizeof f);
        if (f[0] != kAudioMagic || !f[1] || !f[2] || !f[3]) {
          logf("ikernel: audio link: the device's first write is not a format");
          break;
        }
        memcpy(format, f, sizeof f);
        may_lag = static_cast<size_t>(f[1]) * f[2] * (f[3] / 8) / 5;
        logf("ikernel: speaker: %u Hz, %u channels, %u bits", f[1], f[2], f[3]);
      } else if (client >= 0 && client_has_format && out.size() <= may_lag) {
        out.insert(out.end(), record.data(), record.data() + r);
      }
    }
  }
  drop_client();
  if (ls >= 0) close(ls);
  close(in);
  return nullptr;
}

// ---- the microphone (/dev/idroid-audio-in, g_port + 3) ----

constexpr uint32_t kMicMagic = 0x494d4449;  // 'IDMI'
constexpr uint32_t kMicSampleRate = 48000;
constexpr uint32_t kMicChannels = 1;
constexpr uint32_t kMicBits = 16;
constexpr size_t kMicFrameBytes = kMicChannels * (kMicBits / 8);
// Keep at most 100 ms buffered toward the guest so voice latency stays tight.
constexpr size_t kMicMaxLagBytes = kMicSampleRate * kMicFrameBytes / 10;

void* audio_in_main(void* arg) {
  const int out = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  const bool is_unix = use_unix_hostlink();
  int ls = listen_host_channel("mic", 3, true);
  const uint32_t hdr[4] = {kMicMagic, kMicSampleRate, kMicChannels, kMicBits};
  int client = -1;
  size_t hdr_sent = 0;
  std::vector<uint8_t> to_guest;
  uint8_t buf[8192];
  auto drop_client = [&] {
    if (client >= 0) close(client);
    client = -1;
    hdr_sent = 0;
  };
  bool guest_open = true;
  while (guest_open) {
    while (client >= 0 && hdr_sent < sizeof hdr) {
      ssize_t w = send(client, reinterpret_cast<const uint8_t*>(hdr) + hdr_sent, sizeof hdr - hdr_sent,
                       MSG_NOSIGNAL | MSG_DONTWAIT);
      if (w > 0) {
        hdr_sent += static_cast<size_t>(w);
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) drop_client();
        break;
      }
    }
    while (!to_guest.empty()) {
      ssize_t w = send(out, to_guest.data(), to_guest.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
      if (w > 0) {
        to_guest.erase(to_guest.begin(), to_guest.begin() + w);
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) guest_open = false;
        break;
      }
    }
    if (!guest_open) break;
    short client_events = 0;
    if (client >= 0) client_events = static_cast<short>(POLLIN | (hdr_sent < sizeof hdr ? POLLOUT : 0));
    pollfd fds[3] = {
        {out, static_cast<short>(POLLIN | (to_guest.empty() ? 0 : POLLOUT)), 0},
        {ls, POLLIN, 0},
        {client, client_events, 0},
    };
    if (poll(fds, 3, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (fds[0].revents & (POLLHUP | POLLERR)) break;
    if (fds[0].revents & POLLIN) {
      uint8_t tmp[64];
      ssize_t r = recv(out, tmp, sizeof tmp, MSG_DONTWAIT);
      if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) break;
    }
    if (fds[1].revents & POLLIN) {
      int fd = accept_host_channel(ls, is_unix, true);
      if (fd >= 0) {
        drop_client();
        client = fd;
        hdr_sent = 0;
      }
    }
    if (client >= 0 && (fds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t r = recv(client, buf, sizeof buf, MSG_DONTWAIT);
      if (r > 0) {
        to_guest.insert(to_guest.end(), buf, buf + r);
        if (to_guest.size() > kMicMaxLagBytes) {
          size_t drop = to_guest.size() - kMicMaxLagBytes;
          drop -= drop % kMicFrameBytes;
          if (drop > 0) to_guest.erase(to_guest.begin(), to_guest.begin() + static_cast<ptrdiff_t>(drop));
        }
      } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        drop_client();
      }
    }
  }
  drop_client();
  if (ls >= 0) close(ls);
  close(out);
  return nullptr;
}

// ---- hardware bridge: battery & motion sensors (g_port + 4) ----

constexpr uint32_t kSensorMagic = 0x4e534449;   // 'IDSN'
constexpr uint32_t kSensorRingSize = 64;
constexpr uint32_t kSensorRingMask = kSensorRingSize - 1;

struct SensorRingSlot {
  std::atomic<uint32_t> seq;
  SensorSample sample;
};

struct SharedHardware {
  // Seqlock for battery state: odd while updating, even when consistent; futex-woken on update.
  std::atomic<uint32_t> battery_seq;
  uint32_t battery_valid;
  uint32_t level;
  uint32_t flags;
  uint32_t voltage_mv;
  int32_t temperature_cC;
  uint64_t update_time;

  // Lock-free single-producer / multi-consumer sensor ring; futex-woken on push.
  std::atomic<uint32_t> sensor_write_idx;
  SensorRingSlot ring[kSensorRingSize];

  // Guest-requested screen brightness (0..1000 milli-units); bumped whenever guest writes /dev/idroid-brightness.
  std::atomic<uint32_t> brightness_seq;
  std::atomic<uint32_t> brightness_milli;
};

std::atomic<SharedHardware*> g_hw_shm{nullptr};

SharedHardware* hw_shm() {
  if (SharedHardware* p = g_hw_shm.load(std::memory_order_acquire)) return p;
  const char* dir = path::shm_dir();
  if (!dir || !dir[0]) return nullptr;
  mkdir(dir, 0777);
  char f[path::kMax + 64];
  snprintf(f, sizeof f, "%s/idroid-hw", dir);
  int fd = open(f, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0) return nullptr;
  struct stat st{};
  if (fstat(fd, &st) == 0 && st.st_size < static_cast<off_t>(sizeof(SharedHardware)))
    (void)ftruncate(fd, static_cast<off_t>(sizeof(SharedHardware)));
  void* m = mmap(nullptr, sizeof(SharedHardware), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (m == MAP_FAILED) return nullptr;
  auto* p = static_cast<SharedHardware*>(m);
  SharedHardware* expected = nullptr;
  if (!g_hw_shm.compare_exchange_strong(expected, p, std::memory_order_acq_rel, std::memory_order_acquire)) {
    munmap(m, sizeof(SharedHardware));
    return expected;
  }
  return p;
}

void hw_publish_battery(uint32_t level, uint32_t flags, uint32_t voltage_mv, int32_t temp_cC) {
  SharedHardware* hw = hw_shm();
  if (!hw) return;
  if (level > 100) level = 100;
  uint32_t s = hw->battery_seq.load(std::memory_order_relaxed);
  if (s & 1) ++s;  // recover if a previous writer died mid-update
  hw->battery_seq.store(s + 1, std::memory_order_release);
  hw->battery_valid = 1;
  hw->level = level;
  hw->flags = flags;
  hw->voltage_mv = voltage_mv ? voltage_mv : 3900;
  hw->temperature_cC = temp_cC;
  hw->update_time = static_cast<uint64_t>(time(nullptr));
  hw->battery_seq.store(s + 2, std::memory_order_release);
  shm::futex_wake_all(&hw->battery_seq);
}

void hw_publish_sensor(const SensorSample& sample) {
  SharedHardware* hw = hw_shm();
  if (!hw) return;
  uint32_t idx = hw->sensor_write_idx.load(std::memory_order_relaxed);
  SensorRingSlot& slot = hw->ring[idx & kSensorRingMask];
  slot.seq.store(0, std::memory_order_relaxed);
  slot.sample = sample;
  slot.seq.store(idx + 1, std::memory_order_release);
  hw->sensor_write_idx.store(idx + 1, std::memory_order_release);
  shm::futex_wake_all(&hw->sensor_write_idx);
}

constexpr uint32_t kBrightnessMagic = 0x52424449;  // 'IDBR'

void* hw_client_main(void* arg) {
  const int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  uint8_t pkt[20];
  size_t have = 0;
  uint64_t at = 0;
  SharedHardware* hw = hw_shm();
  uint32_t sent_brightness_seq = hw ? hw->brightness_seq.load(std::memory_order_acquire) : 0;
  while (true) {
    if (hw) {
      uint32_t cur_seq = hw->brightness_seq.load(std::memory_order_acquire);
      if (cur_seq != sent_brightness_seq) {
        sent_brightness_seq = cur_seq;
        uint32_t msg[2] = {kBrightnessMagic, hw->brightness_milli.load(std::memory_order_relaxed)};
        (void)send(fd, msg, sizeof msg, MSG_NOSIGNAL | MSG_DONTWAIT);
      }
    }
    pollfd pfd = {fd, POLLIN, 0};
    int pr = poll(&pfd, 1, 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;
    if (pfd.revents & (POLLHUP | POLLERR)) break;
    ssize_t r = recv(fd, pkt + have, sizeof pkt - have, MSG_DONTWAIT);
    if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
    if (r <= 0) break;
    have += static_cast<size_t>(r);
    if (have < sizeof pkt) continue;
    have = 0;
    uint32_t magic, w[4];
    memcpy(&magic, pkt, 4);
    memcpy(w, pkt + 4, 16);
    if (magic == kTimeMagic) {
      memcpy(&at, &w[0], 8);
    } else if (magic == kBatteryMagic) {
      int32_t temp_cC;
      memcpy(&temp_cC, &w[3], 4);
      hw_publish_battery(w[0], w[1], w[2], temp_cC);
    } else if (magic == kSensorMagic) {
      SensorSample s{};
      s.time_ns = at;
      at = 0;
      if (w[0] == SensorSample::kAccel || w[0] == SensorSample::kGyro) {
        s.kind = static_cast<SensorSample::Kind>(w[0]);
        memcpy(&s.x, &w[1], 4);
        memcpy(&s.y, &w[2], 4);
        memcpy(&s.z, &w[3], 4);
        hw_publish_sensor(s);
      } else if (w[0] == SensorSample::kOrientation) {
        s.kind = SensorSample::kOrientation;
        s.value = w[1];
        hw_publish_sensor(s);
      }
    } else {
      break;
    }
  }
  close(fd);
  return nullptr;
}

void* hw_listen_main(void*) {
  const bool is_unix = use_unix_hostlink();
  int ls = listen_host_channel("hw", 4, false);
  if (ls < 0) return nullptr;
  while (true) {
    int fd = accept_host_channel(ls, is_unix, false);
    if (fd < 0) break;
    pthread_t thread;
    if (create_host_thread(&thread, nullptr, hw_client_main, reinterpret_cast<void*>(static_cast<intptr_t>(fd))) != 0) {
      close(fd);
      continue;
    }
    pthread_detach(thread);
  }
  close(ls);
  return nullptr;
}

// ---- the camera (/dev/idroid-camera, g_port + 5) ----

constexpr uint32_t kCamCtrlMagic = 0x43434449;   // 'IDCC'
constexpr uint32_t kCamFrameMagic = 0x4d434449;  // 'IDCM'
constexpr uint32_t kCamMaxPayload = 8u << 20;    // 8 MiB ceiling per NV12 frame

void* camera_main(void* arg) {
  const int guest = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  int big = 2 << 20;
  setsockopt(guest, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
  const bool is_unix = use_unix_hostlink();
  int ls = -1;
  for (int attempt = 0; attempt < 10; ++attempt) {
    ls = listen_host_channel("camera", 5, true);
    if (ls >= 0) break;
    struct timespec ts = {0, 20 * 1000 * 1000};  // 20 ms for a previous holder's close() to finish
    nanosleep(&ts, nullptr);
  }
  if (ls < 0) {
    logf("ikernel: camera link: failed to listen on camera channel (%s)", strerror(errno));
    close(guest);
    return nullptr;
  }

  int client = -1;
  std::vector<uint8_t> to_client;
  uint8_t last_cmd[16] = {};
  bool has_active_cmd = false;
  uint8_t cmd_in[16];
  size_t cmd_have = 0;

  // Incoming framed packet assembly from Android CameraLink: 32-byte header + payload.
  uint8_t hdr_in[32];
  size_t hdr_have = 0;
  std::vector<uint8_t> rx_frame;
  size_t rx_need = 0;
  size_t rx_have = 0;

  // Double-buffered latest frame toward guest: newer completed frames replace pending_frame.
  std::vector<uint8_t> pending_frame;
  std::vector<uint8_t> sending_frame;
  size_t sending_off = 0;

  auto drop_client = [&] {
    if (client >= 0) close(client);
    client = -1;
    to_client.clear();
    hdr_have = 0;
    rx_frame.clear();
    rx_need = rx_have = 0;
  };

  bool guest_open = true;
  while (guest_open) {
    if (sending_frame.empty() && !pending_frame.empty()) {
      sending_frame = std::move(pending_frame);
      pending_frame.clear();
      sending_off = 0;
    }
    while (client >= 0 && !to_client.empty()) {
      ssize_t w = send(client, to_client.data(), to_client.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
      if (w > 0) {
        to_client.erase(to_client.begin(), to_client.begin() + w);
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) drop_client();
        break;
      }
    }
    while (!sending_frame.empty()) {
      ssize_t w = send(guest, sending_frame.data() + sending_off, sending_frame.size() - sending_off,
                       MSG_NOSIGNAL | MSG_DONTWAIT);
      if (w > 0) {
        sending_off += static_cast<size_t>(w);
        if (sending_off >= sending_frame.size()) {
          sending_frame.clear();
          sending_off = 0;
          if (!pending_frame.empty()) {
            sending_frame = std::move(pending_frame);
            pending_frame.clear();
          }
        }
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) guest_open = false;
        break;
      }
    }
    if (!guest_open) break;

    short guest_ev = static_cast<short>(POLLIN | (sending_frame.empty() ? 0 : POLLOUT));
    short client_ev = client >= 0 ? static_cast<short>(POLLIN | (to_client.empty() ? 0 : POLLOUT)) : 0;
    pollfd fds[3] = {
        {guest, guest_ev, 0},
        {ls, POLLIN, 0},
        {client, client_ev, 0},
    };
    if (poll(fds, 3, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (fds[0].revents & (POLLHUP | POLLERR)) break;
    if (fds[0].revents & POLLIN) {
      ssize_t r = recv(guest, cmd_in + cmd_have, sizeof cmd_in - cmd_have, MSG_DONTWAIT);
      if (r == 0) break;
      if (r < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
      } else {
        cmd_have += static_cast<size_t>(r);
        if (cmd_have == sizeof cmd_in) {
          cmd_have = 0;
          uint32_t magic = 0, cmd = 0;
          memcpy(&magic, cmd_in, 4);
          memcpy(&cmd, cmd_in + 4, 4);
          if (magic == kCamCtrlMagic) {
            if (cmd != 3) {  // cmd 3 = torch control: forward without altering stream state
              memcpy(last_cmd, cmd_in, 16);
              has_active_cmd = (cmd != 0);
              if (!has_active_cmd || cmd == 2) pending_frame.clear();
            }
            if (client >= 0) to_client.insert(to_client.end(), cmd_in, cmd_in + 16);
          } else {
            logf("ikernel: camera link: bad control magic %#x", magic);
          }
        }
      }
    }
    if (fds[1].revents & POLLIN) {
      int fd = accept_host_channel(ls, is_unix, true);
      if (fd >= 0) {
        drop_client();
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
        client = fd;
        if (has_active_cmd) to_client.insert(to_client.end(), last_cmd, last_cmd + 16);
      }
    }
    if (client >= 0 && (fds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
      for (int iter = 0; iter < 16 && client >= 0; ++iter) {
        if (rx_need == 0) {
          ssize_t r = recv(client, hdr_in + hdr_have, sizeof hdr_in - hdr_have, MSG_DONTWAIT);
          if (r == 0) { drop_client(); break; }
          if (r < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) drop_client();
            break;
          }
          hdr_have += static_cast<size_t>(r);
          if (hdr_have < sizeof hdr_in) break;
          hdr_have = 0;
          uint32_t magic = 0, width = 0, height = 0, y_stride = 0, payload_size = 0;
          memcpy(&magic, hdr_in, 4);
          memcpy(&width, hdr_in + 8, 4);
          memcpy(&height, hdr_in + 12, 4);
          memcpy(&y_stride, hdr_in + 16, 4);
          memcpy(&payload_size, hdr_in + 20, 4);
          const uint64_t min_payload =
              static_cast<uint64_t>(y_stride) * height + static_cast<uint64_t>(y_stride) * (height / 2);
          if (magic != kCamFrameMagic || width == 0 || height == 0 || (width & 1u) != 0 || (height & 1u) != 0 ||
              y_stride < width || payload_size == 0 || payload_size > kCamMaxPayload ||
              payload_size < min_payload) {
            logf("ikernel: camera link: bad frame header (magic=%#x %ux%u stride=%u size=%u)",
                 magic, width, height, y_stride, payload_size);
            drop_client();
            break;
          }
          rx_need = sizeof hdr_in + payload_size;
          rx_frame.resize(rx_need);
          memcpy(rx_frame.data(), hdr_in, sizeof hdr_in);
          rx_have = sizeof hdr_in;
        } else {
          ssize_t r = recv(client, rx_frame.data() + rx_have, rx_need - rx_have, MSG_DONTWAIT);
          if (r == 0) { drop_client(); break; }
          if (r < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) drop_client();
            break;
          }
          rx_have += static_cast<size_t>(r);
          if (rx_have == rx_need) {
            if (has_active_cmd) pending_frame = std::move(rx_frame);
            rx_frame.clear();
            rx_need = rx_have = 0;
            break;
          }
        }
      }
    }
  }
  if (client >= 0) {
    const uint32_t stop_cmd[4] = {kCamCtrlMagic, 0, 0, 0};
    (void)send(client, stop_cmd, sizeof stop_cmd, MSG_NOSIGNAL | MSG_DONTWAIT);
  }
  drop_client();
  if (ls >= 0) close(ls);
  close(guest);
  return nullptr;
}

// ---- GPS location bridge (/dev/idroid-gps, g_port + 6) ----

constexpr uint32_t kGpsMagic = 0x50474449;  // 'IDGP'
constexpr size_t kGpsPacketSize = 72;

void* gps_main(void* arg) {
  const int guest = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  const bool is_unix = use_unix_hostlink();
  int ls = -1;
  for (int attempt = 0; attempt < 10; ++attempt) {
    ls = listen_host_channel("gps", 6, true);
    if (ls >= 0) break;
    struct timespec ts = {0, 20 * 1000 * 1000};
    nanosleep(&ts, nullptr);
  }
  if (ls < 0) {
    close(guest);
    return nullptr;
  }

  int client = -1;
  uint8_t rx[kGpsPacketSize];
  size_t rx_have = 0;
  auto drop_client = [&]() {
    if (client >= 0) {
      close(client);
      client = -1;
    }
    rx_have = 0;
  };

  while (true) {
    pollfd fds[3] = {
        {guest, POLLIN, 0},
        {ls, POLLIN, 0},
        {client, client >= 0 ? static_cast<short>(POLLIN) : static_cast<short>(0), 0},
    };
    if (poll(fds, 3, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (fds[0].revents & (POLLHUP | POLLERR)) break;
    if (fds[0].revents & POLLIN) {
      uint8_t tmp[64];
      ssize_t r = recv(guest, tmp, sizeof tmp, MSG_DONTWAIT);
      if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) break;
    }
    if (fds[1].revents & POLLIN) {
      int fd = accept_host_channel(ls, is_unix, true);
      if (fd >= 0) {
        drop_client();
        client = fd;
      }
    }
    if (client >= 0 && (fds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t r = recv(client, rx + rx_have, kGpsPacketSize - rx_have, MSG_DONTWAIT);
      if (r == 0) {
        drop_client();
      } else if (r < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) drop_client();
      } else {
        rx_have += static_cast<size_t>(r);
        if (rx_have == kGpsPacketSize) {
          rx_have = 0;
          uint32_t magic = 0;
          memcpy(&magic, rx, 4);
          if (magic == kGpsMagic) {
            ssize_t w = send(guest, rx, kGpsPacketSize, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
          } else {
            drop_client();
          }
        }
      }
    }
  }
  drop_client();
  close(ls);
  close(guest);
  return nullptr;
}

// ---- brightness control (/dev/idroid-brightness -> SharedHardware -> HardwareLink) ----

void* brightness_main(void* arg) {
  const int guest = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  SharedHardware* hw = hw_shm();
  uint8_t buf[16];
  while (true) {
    ssize_t r = recv(guest, buf, sizeof buf, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    if (!hw) continue;
    uint32_t milli = 500;
    if (r >= 8) {
      uint32_t magic = 0;
      memcpy(&magic, buf, 4);
      if (magic == kBrightnessMagic) {
        memcpy(&milli, buf + 4, 4);
      } else {
        float f = 0.5f;
        memcpy(&f, buf, 4);
        if (f < 0.01f) f = 0.01f;
        if (f > 1.0f) f = 1.0f;
        milli = static_cast<uint32_t>(f * 1000.0f + 0.5f);
      }
    } else if (r >= 4) {
      float f = 0.5f;
      memcpy(&f, buf, 4);
      if (f < 0.01f) f = 0.01f;
      if (f > 1.0f) f = 1.0f;
      milli = static_cast<uint32_t>(f * 1000.0f + 0.5f);
    } else {
      continue;
    }
    if (milli > 1000) milli = 1000;
    hw->brightness_milli.store(milli, std::memory_order_relaxed);
    hw->brightness_seq.fetch_add(1, std::memory_order_release);
  }
  close(guest);
  return nullptr;
}

}  // namespace

int audio_open(bool cloexec) {
  // Records, so that a write is taken whole or not at all.
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) return -1;
  fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, audio_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    errno = e;
    return -1;
  }
  return pair[1];
}

int audio_in_open(bool cloexec) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) return -1;
  fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, audio_in_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    errno = e;
    return -1;
  }
  return pair[1];
}

int camera_open(bool cloexec, bool nonblock) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) return -1;
  if (nonblock) fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, camera_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    errno = e;
    return -1;
  }
  return pair[1];
}

int gps_open(bool cloexec, bool nonblock) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) return -1;
  if (nonblock) fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, gps_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    errno = e;
    return -1;
  }
  return pair[1];
}

int brightness_open(bool cloexec) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) return -1;
  fcntl(pair[1], F_SETFL, fcntl(pair[1], F_GETFL) | O_NONBLOCK);
  if (!cloexec) fcntl(pair[1], F_SETFD, 0);
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int e = create_host_thread(&t, &attr, brightness_main, reinterpret_cast<void*>(static_cast<intptr_t>(pair[0])));
  pthread_attr_destroy(&attr);
  if (e != 0) {
    close(pair[0]);
    close(pair[1]);
    errno = e;
    return -1;
  }
  return pair[1];
}

bool battery_state(BatteryState* out) {
  *out = {};
  out->level = 100;
  out->battery_present = true;
  out->voltage_mv = 4000;
  out->temperature_cC = 2500;
  SharedHardware* hw = hw_shm();
  if (!hw) return false;
  for (int tries = 0; tries < 64; ++tries) {
    uint32_t s1 = hw->battery_seq.load(std::memory_order_acquire);
    if (s1 & 1) {
#ifdef __aarch64__
      asm volatile("yield");
#endif
      continue;
    }
    if (!hw->battery_valid) return false;
    BatteryState tmp{};
    tmp.valid = true;
    tmp.level = hw->level > 100 ? 100 : hw->level;
    uint32_t fl = hw->flags;
    tmp.is_charging = (fl & 1u) != 0;
    tmp.external_connected = (fl & 2u) != 0;
    tmp.fully_charged = (fl & 4u) != 0;
    tmp.battery_present = (fl & 8u) != 0;
    tmp.plugged_type = fl >> 16;
    tmp.voltage_mv = hw->voltage_mv ? hw->voltage_mv : 3900;
    tmp.temperature_cC = hw->temperature_cC;
    tmp.update_time = hw->update_time;
    tmp.seq = s1;
    std::atomic_thread_fence(std::memory_order_acquire);
    uint32_t s2 = hw->battery_seq.load(std::memory_order_acquire);
    if (s1 == s2) {
      *out = tmp;
      return true;
    }
  }
  return false;
}

std::atomic<uint32_t>* battery_seq_word() {
  SharedHardware* hw = hw_shm();
  return hw ? &hw->battery_seq : nullptr;
}

std::atomic<uint32_t>* sensor_seq_word() {
  SharedHardware* hw = hw_shm();
  return hw ? &hw->sensor_write_idx : nullptr;
}

uint32_t sensor_read(uint32_t* cursor, SensorSample* out, uint32_t max_count) {
  SharedHardware* hw = hw_shm();
  if (!hw || !cursor || !out || max_count == 0) return 0;
  uint32_t w = hw->sensor_write_idx.load(std::memory_order_acquire);
  uint32_t c = *cursor;
  if (w == c) return 0;
  if (w - c > kSensorRingSize) c = w - kSensorRingSize;
  uint32_t n = 0;
  while (c != w && n < max_count) {
    const SensorRingSlot& slot = hw->ring[c & kSensorRingMask];
    uint32_t s1 = slot.seq.load(std::memory_order_acquire);
    SensorSample sample = slot.sample;
    std::atomic_thread_fence(std::memory_order_acquire);
    uint32_t s2 = slot.seq.load(std::memory_order_acquire);
    ++c;
    if (s1 == c && s2 == c) out[n++] = sample;
  }
  *cursor = c;
  return n;
}

void set_socket_prefix(const char* prefix) {
  if (!prefix || !prefix[0] || strcmp(prefix, "none") == 0) {
    g_sock_prefix[0] = '\0';
    return;
  }
  if (prefix[0] == '@') ++prefix;
  const size_t n = strlen(prefix);
  if (n == 0 || n >= sizeof(g_sock_prefix)) {
    g_sock_prefix[0] = '\0';
    return;
  }
  memcpy(g_sock_prefix, prefix, n + 1);
}

bool has_socket_prefix() { return use_unix_hostlink(); }

void start() {
  if (!hostlink_enabled() || g_started.exchange(true)) return;
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  create_host_thread(&t, &attr, listen_main, nullptr);
  pthread_t hw_t;
  create_host_thread(&hw_t, &attr, hw_listen_main, nullptr);
  pthread_attr_destroy(&attr);
}

bool serve_battery(const char* path) {
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof addr.sun_path) {
    logf("ikernel: battery link: socket path is too long");
    return false;
  }
  strcpy(addr.sun_path, path);
  auto bound = [&](int fd) { return bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0; };
  // A socket left by an ikernel that is gone is in the way; anything else at the path (a
  // file, a socket that answers) stays. The app kills the last system just before it boots
  // this one, so a socket that answers gets a second to stop.
  struct stat st;
  auto stale = [&]() {
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
    // Nonblocking: a listener whose backlog is full answers EAGAIN, and is not stale.
    for (int tries = 0; tries < 20; ++tries) {
      int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      if (probe < 0) return false;
      const int r = connect(probe, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
      const int err = errno;
      close(probe);
      if (r != 0 && err != EAGAIN && err != EINPROGRESS) return err == ECONNREFUSED;
      usleep(50000);
    }
    return false;
  };
  // The socket it found stale is the one it removes: same device and inode.
  auto still_there = [&]() {
    struct stat now;
    return lstat(path, &now) == 0 && now.st_dev == st.st_dev && now.st_ino == st.st_ino;
  };
  // Two ikernels starting on the same path take turns from the stale check to listen(), so
  // neither removes the socket the other has just made. The lock file stays beside it.
  char lock_path[sizeof addr.sun_path + 8];
  snprintf(lock_path, sizeof lock_path, "%s.lock", path);
  const int lock = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (lock < 0 || flock(lock, LOCK_EX) != 0) {
    logf("ikernel: battery link: cannot lock %s: errno %d", lock_path, errno);
    if (lock >= 0) close(lock);
    return false;
  }
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  bool ok = fd >= 0 && bound(fd);
  if (fd >= 0 && !ok && errno == EADDRINUSE && stale() && still_there() && unlink(path) == 0) ok = bound(fd);
  ok = ok && listen(fd, 1) == 0;
  const int listen_errno = errno;
  close(lock);  // closing it unlocks
  if (!ok) {
    logf("ikernel: battery link: cannot listen on %s: errno %d", path, listen_errno);
    if (fd >= 0) close(fd);
    return false;
  }
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  g_battery_listener = fd;
  int err = create_host_thread(&t, &attr, battery_main, nullptr);
  pthread_attr_destroy(&attr);
  if (err != 0) {
    logf("ikernel: battery link: cannot start listener: errno %d", err);
    close(fd);
    g_battery_listener = -1;
    unlink(path);
    return false;
  }
  return true;
}

void battery_before_fork() { g_battery_fds_lock.lock(); }

void battery_after_fork(bool child) {
  if (child) {
    if (g_battery_client >= 0) close(g_battery_client);
    if (g_battery_listener >= 0) close(g_battery_listener);
    g_battery_client = g_battery_listener = -1;
  }
  g_battery_fds_lock.unlock();
}

void set_input_sink(InputSink sink) { g_sink.store(sink); }

void power(bool on) {
  pthread_mutex_lock(&g_lock);
  g_power = on;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

void set_scanout(bool (*lock)(Picture*), void (*unlock)()) {
  g_scanout_lock.store(lock);
  g_scanout_unlock.store(unlock);
}

void changed(bool shown_by_host) {
  if (!hostlink_enabled()) return;
  start();
  pthread_mutex_lock(&g_lock);
  ++g_changes;
  if (shown_by_host) ++g_host_changes;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

}  // namespace idroid::hostlink
