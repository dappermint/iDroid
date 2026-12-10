// SPDX-License-Identifier: GPL-3.0-or-later

// Host-shared networking for iOS on Android:
//   - Darwin <-> Linux BSD socket syscalls (AF_UNIX with guest rootfs path mapping,
//     AF_INET, AF_INET6, connectx/disconnectx, sendmsg/recvmsg + cmsghdr translation,
//     getsockopt/setsockopt translation, inert PF_SYSTEM & PF_ROUTE sockets)
//   - Socket/interface ioctls (SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFNETMASK,
//     SIOCGIFBRDADDR, SIOCGIFMTU, SIOCGIFMEDIA, SIOCGIFFUNCTIONALTYPE, ...)
//   - CTL_NET PF_ROUTE sysctls (NET_RT_IFLIST, NET_RT_IFLIST2, NET_RT_DUMP, NET_RT_DUMP2)
//   - NECP client/session/policy evaluation (Network.framework / NSURLSession / Safari)
//   - Transparent DNS port-53 bridging to NetLink's local DNS forwarder
#include "bsd_net.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <new>

#include "darwin.h"
#include "hostlink.h"
#include "lock.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "vm.h"

namespace idroid::net {
namespace {

namespace d = idroid::darwin;
using trap::Sys;

template <typename T>
T* gp(uint64_t addr) {
  return reinterpret_cast<T*>(addr);
}

Sys host(long r) {
  return r < 0 ? Sys::fail(d::err(errno)) : Sys::ok(static_cast<uint64_t>(r));
}

// ---- Darwin ABI constants (verified against arm64 Apple SDK) ---------------------------

constexpr uint8_t kDAfUnspec = 0;
constexpr uint8_t kDAfUnix = 1;
constexpr uint8_t kDAfInet = 2;
constexpr uint8_t kDAfRoute = 17;
constexpr uint8_t kDAfLink = 18;
constexpr uint8_t kDAfInet6 = 30;
constexpr uint8_t kDAfSystem = 32;

constexpr int kDSolSocket = 0xffff;
constexpr int kDIpProtoIp = 0;
constexpr int kDIpProtoTcp = 6;
constexpr int kDIpProtoIpv6 = 41;

// Darwin SOL_SOCKET options.
constexpr int kDSoDebug = 0x0001;
constexpr int kDSoAcceptConn = 0x0002;
constexpr int kDSoReuseAddr = 0x0004;
constexpr int kDSoKeepAlive = 0x0008;
constexpr int kDSoDontRoute = 0x0010;
constexpr int kDSoBroadcast = 0x0020;
constexpr int kDSoLingerTicks = 0x0080;
constexpr int kDSoOobInline = 0x0100;
constexpr int kDSoReusePort = 0x0200;
constexpr int kDSoTimestamp = 0x0400;
constexpr int kDSoSndBuf = 0x1001;
constexpr int kDSoRcvBuf = 0x1002;
constexpr int kDSoSndLowat = 0x1003;
constexpr int kDSoRcvLowat = 0x1004;
constexpr int kDSoSndTimeo = 0x1005;
constexpr int kDSoRcvTimeo = 0x1006;
constexpr int kDSoError = 0x1007;
constexpr int kDSoType = 0x1008;
constexpr int kDSoNRead = 0x1020;
constexpr int kDSoNoSigPipe = 0x1022;
constexpr int kDSoLingerSec = 0x1080;

// Darwin IPPROTO_TCP options.
constexpr int kDTcpNoDelay = 0x01;
constexpr int kDTcpMaxSeg = 0x02;
constexpr int kDTcpNoPush = 0x04;
constexpr int kDTcpKeepAlive = 0x10;
constexpr int kDTcpKeepIntvl = 0x101;
constexpr int kDTcpKeepCnt = 0x102;
constexpr int kDTcpNotSentLowat = 0x201;

// Darwin IPPROTO_IP options.
constexpr int kDIpHdrIncl = 2;
constexpr int kDIpTos = 3;
constexpr int kDIpTtl = 4;
constexpr int kDIpRecvDstAddr = 7;
constexpr int kDIpMcastIf = 9;
constexpr int kDIpMcastTtl = 10;
constexpr int kDIpMcastLoop = 11;
constexpr int kDIpAddMembership = 12;
constexpr int kDIpDropMembership = 13;
constexpr int kDIpRecvIf = 20;
constexpr int kDIpRecvTtl = 24;
constexpr int kDIpBoundIf = 25;
constexpr int kDIpPktInfo = 26;

// Darwin IPPROTO_IPV6 options.
constexpr int kDIpv6UnicastHops = 4;
constexpr int kDIpv6McastIf = 9;
constexpr int kDIpv6McastHops = 10;
constexpr int kDIpv6McastLoop = 11;
constexpr int kDIpv6JoinGroup = 12;
constexpr int kDIpv6LeaveGroup = 13;
constexpr int kDIpv6V6Only = 27;
constexpr int kDIpv6RecvTClass = 35;
constexpr int kDIpv6TClass = 36;
constexpr int kDIpv6RecvHopLimit = 37;
constexpr int kDIpv6PktInfo = 46;
constexpr int kDIpv6HopLimit = 47;
constexpr int kDIpv6RecvPktInfo = 61;
constexpr int kDIpv6BoundIf = 125;

// Darwin MSG_* flags.
constexpr int kDMsgOob = 0x1;
constexpr int kDMsgPeek = 0x2;
constexpr int kDMsgDontRoute = 0x4;
constexpr int kDMsgEor = 0x8;
constexpr int kDMsgTrunc = 0x10;
constexpr int kDMsgCtrunc = 0x20;
constexpr int kDMsgWaitAll = 0x40;
constexpr int kDMsgDontWait = 0x80;

// Darwin SCM_* types.
constexpr int kDScmRights = 1;
constexpr int kDScmTimestamp = 2;

// Darwin interface indices synthesized by iDroid.
constexpr uint32_t kIfIndexLo0 = 1;
constexpr uint32_t kIfIndexEn0 = 2;

// Darwin IFF_* / IFT_* / IFM_* constants.
constexpr uint32_t kDIffUp = 0x0001;
constexpr uint32_t kDIffBroadcast = 0x0002;
constexpr uint32_t kDIffLoopback = 0x0008;
constexpr uint32_t kDIffRunning = 0x0040;
constexpr uint32_t kDIffSimplex = 0x0800;
constexpr uint32_t kDIffMulticast = 0x8000;
constexpr uint32_t kDLo0Flags = kDIffUp | kDIffLoopback | kDIffRunning | kDIffMulticast;
constexpr uint32_t kDEn0Flags = kDIffUp | kDIffBroadcast | kDIffRunning | kDIffSimplex | kDIffMulticast;

constexpr uint8_t kDIftEther = 0x06;
constexpr uint8_t kDIftLoop = 0x18;

constexpr uint32_t kDIfrTypeLoopback = 1;
constexpr uint32_t kDIfrTypeWifiInfra = 3;

// Darwin routing constants.
constexpr int kDCtlNet = 4;
constexpr int kDNetRtDump = 1;
constexpr int kDNetRtFlags = 2;
constexpr int kDNetRtIfList = 3;
constexpr int kDNetRtStat = 4;
constexpr int kDNetRtIfList2 = 6;
constexpr int kDNetRtDump2 = 7;

constexpr uint8_t kDRtmVersion = 5;
constexpr uint8_t kDRtmGet = 0x04;
constexpr uint8_t kDRtmNewAddr = 0x0c;
constexpr uint8_t kDRtmIfInfo = 0x0e;
constexpr uint8_t kDRtmIfInfo2 = 0x12;
constexpr uint8_t kDRtmGet2 = 0x14;

constexpr int32_t kDRtaDst = 0x01;
constexpr int32_t kDRtaGateway = 0x02;
constexpr int32_t kDRtaNetmask = 0x04;
constexpr int32_t kDRtaIfp = 0x10;
constexpr int32_t kDRtaIfa = 0x20;
constexpr int32_t kDRtaBrd = 0x80;

constexpr int32_t kDRtfUp = 0x00000001;
constexpr int32_t kDRtfGateway = 0x00000002;
constexpr int32_t kDRtfHost = 0x00000004;
constexpr int32_t kDRtfStatic = 0x00000800;
constexpr int32_t kDRtfLocal = 0x00200000;
constexpr int32_t kDRtfGlobal = 0x40000000;

// Darwin arm64 4-byte sockaddr rounding used in routing messages and CMSG_ALIGN.
inline uint32_t align4(uint32_t n) { return (n + 3u) & ~3u; }

constexpr int kDEmsgSize = 40;
constexpr int kDEaddrNotAvail = 49;

// ---- Darwin ABI structs ----------------------------------------------------------------

struct DMsghdr {
  uint64_t msg_name;
  uint32_t msg_namelen;
  uint32_t pad0;
  uint64_t msg_iov;
  int32_t msg_iovlen;
  uint32_t pad1;
  uint64_t msg_control;
  uint32_t msg_controllen;
  int32_t msg_flags;
};
static_assert(sizeof(DMsghdr) == 48);

struct DCmsghdr {
  uint32_t cmsg_len;
  int32_t cmsg_level;
  int32_t cmsg_type;
};
static_assert(sizeof(DCmsghdr) == 12);

struct DSaEndpoints {
  uint32_t sae_srcif;
  uint32_t pad0;
  uint64_t sae_srcaddr;
  uint32_t sae_srcaddrlen;
  uint32_t pad1;
  uint64_t sae_dstaddr;
  uint32_t sae_dstaddrlen;
  uint32_t pad2;
};
static_assert(sizeof(DSaEndpoints) == 40);

struct DSockaddrDl {
  uint8_t sdl_len;
  uint8_t sdl_family;
  uint16_t sdl_index;
  uint8_t sdl_type;
  uint8_t sdl_nlen;
  uint8_t sdl_alen;
  uint8_t sdl_slen;
  uint8_t sdl_data[12];
};
static_assert(sizeof(DSockaddrDl) == 20);

struct DIfaMsghdr {
  uint16_t ifam_msglen;
  uint8_t ifam_version;
  uint8_t ifam_type;
  int32_t ifam_addrs;
  int32_t ifam_flags;
  uint16_t ifam_index;
  uint16_t pad0;
  int32_t ifam_metric;
};
static_assert(sizeof(DIfaMsghdr) == 20);

// ---- Per-FD tracking & NECP tables -----------------------------------------------------

enum class SockKind : uint8_t {
  kNone = 0,
  kNormal,
  kSysEvent,
  kSysControl,
  kRoute,
  kNecp,
  kNecpSession,
};

struct FdMeta {
  SockKind kind = SockKind::kNone;
  uint8_t darwin_family = 0;
  uint8_t sock_type = 0;
  bool nosigpipe = false;
  bool ip_recvif = false;
  bool ip_pktinfo = false;
  bool ipv6_recv_pktinfo = false;
  bool dns_redirected = false;
  uint8_t dns_orig_family = 0;
  uint16_t dns_orig_port = 0;  // network byte order
  uint8_t dns_orig_addr[16] = {};
  uint32_t bound_if = 0;
  uint8_t necp_slot_p1 = 0;  // 0 = none, 1..kMaxNecpFds = slot + 1
};

constexpr int kMaxTrackedFds = 4096;
constexpr int kFdChunkShift = 8;
constexpr int kFdChunkSize = 1 << kFdChunkShift;  // 256
constexpr int kFdChunkMask = kFdChunkSize - 1;
constexpr int kFdChunks = kMaxTrackedFds >> kFdChunkShift;  // 16
constexpr size_t kFdChunkBytes = (sizeof(FdMeta) * kFdChunkSize + 4095) & ~size_t{4095};
// Lazy 2-level slab: non-networking daemons carry 128 B instead of 144 KiB in .bss
// and skip g_lock in on_close()/on_dup()/meta_snapshot() via g_fds_any.
FdMeta* g_fd_chunks[kFdChunks];
std::atomic<bool> g_fds_any{false};

// Lock held. Returns nullptr if fd is out of range or its chunk has not been allocated.
FdMeta* fd_meta_get(int fd) {
  if (fd < 0 || fd >= kMaxTrackedFds) return nullptr;
  FdMeta* chunk = g_fd_chunks[fd >> kFdChunkShift];
  return chunk ? &chunk[fd & kFdChunkMask] : nullptr;
}

// Lock held. Lazily allocates the chunk for fd on first socket/network fd use.
FdMeta* fd_meta_ensure(int fd) {
  if (fd < 0 || fd >= kMaxTrackedFds) return nullptr;
  int c = fd >> kFdChunkShift;
  if (!g_fd_chunks[c]) {
    void* p = mmap(nullptr, kFdChunkBytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return nullptr;
    g_fd_chunks[c] = static_cast<FdMeta*>(p);
    g_fds_any.store(true, std::memory_order_release);
  }
  return &g_fd_chunks[c][fd & kFdChunkMask];
}

// NECP per-client and per-fd state (all-zero initialized so the table lives in .bss).
constexpr int kMaxNecpFds = 32;
constexpr int kMaxNecpClients = 64;
constexpr size_t kMaxNecpParams = 512;

struct NecpClient {
  bool used;
  uint8_t id[16];
  uint8_t params[kMaxNecpParams];
  uint32_t params_len;
  bool is_local;
  bool result_dirty;
  bool has_flow;
  uint8_t flow_id[16];
};

struct NecpFd {
  bool used;
  int refs;
  NecpClient clients[kMaxNecpClients];
};

// Lazy-allocated on first necp_open() so processes that never open NECP pay 0 bytes
// (avoids 1.14 MiB of static .bss per forked process).
NecpFd* g_necp = nullptr;
std::atomic<uint64_t> g_uuid_counter{0};
std::atomic<uint32_t> g_necp_policy_id{0};

// Cached host network state (shared across processes via hostlink::NetState, with local fallback).
using HostNet = hostlink::NetState;

HostNet g_host_net;
Lock g_lock;

// ---- Safe guest memory helpers ---------------------------------------------------------

bool copy_to_guest(uint64_t dst, const void* src, size_t len) {
  if (!len) return true;
  if (!dst || !vm::range_in_guest(dst, len)) return false;
  memobj::prepare_write(dst, len);
  memcpy(gp<void>(dst), src, len);
  return true;
}

bool copy_from_guest(void* dst, uint64_t src, size_t len) {
  if (!len) return true;
  if (!src || !vm::range_in_guest(src, len)) return false;
  memcpy(dst, gp<const void>(src), len);
  return true;
}

// ---- Host network state refresh --------------------------------------------------------

int64_t mono_sec() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec;
}

bool parse_ipv4_nbo(const char* s, uint32_t* out) {
  struct in_addr a{};
  if (!s || !*s || inet_pton(AF_INET, s, &a) != 1) return false;
  *out = a.s_addr;
  return true;
}

// Reads key=value lines from <root>/../.netlink-state written by NetLink.java.
bool read_netlink_state(HostNet* out) {
  const char* root = path::root();
  if (!root || !*root) return false;
  char file[path::kMax + 32];
  snprintf(file, sizeof file, "%s/../.netlink-state", root);
  int fd = open(file, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  char buf[1024];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return false;
  buf[n] = 0;

  bool got_ipv4 = false;
  char* save = nullptr;
  for (char* line = strtok_r(buf, "\n", &save); line; line = strtok_r(nullptr, "\n", &save)) {
    char* eq = strchr(line, '=');
    if (!eq) continue;
    *eq = 0;
    const char* key = line;
    const char* val = eq + 1;
    if (!strcmp(key, "port")) {
      int p = atoi(val);
      if (p > 0 && p <= 65535) out->dns_port = static_cast<uint16_t>(p);
    } else if (!strcmp(key, "ipv6_dns")) {
      out->ipv6_dns = atoi(val) != 0 ? 1 : 0;
    } else if (!strcmp(key, "iface")) {
      snprintf(out->host_iface, sizeof out->host_iface, "%s", val);
    } else if (!strcmp(key, "ipv4")) {
      if (parse_ipv4_nbo(val, &out->ipv4)) got_ipv4 = true;
    } else if (!strcmp(key, "mask")) {
      parse_ipv4_nbo(val, &out->mask);
    } else if (!strcmp(key, "gw")) {
      parse_ipv4_nbo(val, &out->gw);
    } else if (!strcmp(key, "mtu")) {
      int m = atoi(val);
      if (m >= 576 && m <= 65535) out->mtu = static_cast<uint32_t>(m);
    } else if (!strcmp(key, "ipv6")) {
      struct in6_addr a6{};
      if (inet_pton(AF_INET6, val, &a6) == 1) {
        memcpy(out->ipv6, &a6, 16);
        out->has_ipv6 = 1;
      }
    }
  }
  return got_ipv4;
}

// Fallback discovery via Linux getifaddrs() (may be restricted on newer Android SELinux).
bool scan_host_ifaddrs(HostNet* out) {
  struct ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0 || !list) return false;

  int best_score = -1;
  bool found = false;
  for (struct ifaddrs* ifa = list; ifa; ifa = ifa->ifa_next) {
    if (!ifa->ifa_name || !ifa->ifa_addr) continue;
    if (!(ifa->ifa_flags & IFF_UP)) continue;
    if (ifa->ifa_flags & IFF_LOOPBACK) continue;
    if (ifa->ifa_addr->sa_family != AF_INET) continue;
    const auto* sin = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
    uint32_t ip_h = ntohl(sin->sin_addr.s_addr);
    if ((ip_h >> 24) == 127 || ip_h == 0) continue;

    int score = 1;
    if (strncmp(ifa->ifa_name, "wlan", 4) == 0 || strncmp(ifa->ifa_name, "eth", 3) == 0) score = 3;
    else if (strncmp(ifa->ifa_name, "rmnet", 5) == 0 || strncmp(ifa->ifa_name, "ccmni", 5) == 0) score = 2;
    if (score > best_score) {
      best_score = score;
      found = true;
      out->ipv4 = sin->sin_addr.s_addr;
      if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
        out->mask = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_netmask)->sin_addr.s_addr;
      } else {
        out->mask = htonl(0xffffff00u);
      }
      if ((ifa->ifa_flags & IFF_BROADCAST) && ifa->ifa_broadaddr && ifa->ifa_broadaddr->sa_family == AF_INET) {
        out->bcast = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_broadaddr)->sin_addr.s_addr;
      }
      snprintf(out->host_iface, sizeof out->host_iface, "%s", ifa->ifa_name);
    }
  }

  // Pick up MAC and global IPv6 on the chosen interface when visible.
  if (found && out->host_iface[0]) {
    for (struct ifaddrs* ifa = list; ifa; ifa = ifa->ifa_next) {
      if (!ifa->ifa_name || !ifa->ifa_addr) continue;
      if (strcmp(ifa->ifa_name, out->host_iface) != 0) continue;
      if (ifa->ifa_addr->sa_family == AF_PACKET) {
        const auto* sll = reinterpret_cast<const struct sockaddr_ll*>(ifa->ifa_addr);
        if (sll->sll_halen == 6) memcpy(out->mac, sll->sll_addr, 6);
      } else if (ifa->ifa_addr->sa_family == AF_INET6 && !out->has_ipv6) {
        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(ifa->ifa_addr);
        if ((s6->sin6_addr.s6_addr[0] & 0xe0) == 0x20) {  // global unicast 2000::/3
          memcpy(out->ipv6, &s6->sin6_addr, 16);
          out->has_ipv6 = 1;
        }
      }
    }
  }
  freeifaddrs(list);
  return found;
}

void refresh_host_net(int64_t now, HostNet* out) {
  HostNet fresh{};
  fresh.updated_sec = now ? now : 1;
  fresh.mtu = 1500;
  static const uint8_t kDefaultMac[6] = {0x02, 0x49, 0x44, 0x52, 0x4f, 0x49};
  memcpy(fresh.mac, kDefaultMac, 6);
  fresh.host_lo_idx = if_nametoindex("lo");
  if (!fresh.host_lo_idx) fresh.host_lo_idx = 1;

  bool have_v4 = read_netlink_state(&fresh);
  if (!have_v4) have_v4 = scan_host_ifaddrs(&fresh);

  if (!have_v4 || !fresh.ipv4) {
    // Fallback virtual IPv4 when offline or restricted; host sockets still route via Android netd.
    fresh.ipv4 = htonl(0x0a00020fu);   // 10.0.2.15
    fresh.mask = htonl(0xffffff00u);   // 255.255.255.0
    fresh.bcast = htonl(0x0a0002ffu);  // 10.0.2.255
    fresh.gw = htonl(0x0a000202u);     // 10.0.2.2
  } else {
    if (!fresh.mask) fresh.mask = htonl(0xffffff00u);
    if (!fresh.bcast) fresh.bcast = (fresh.ipv4 & fresh.mask) | ~fresh.mask;
    if (!fresh.gw) fresh.gw = (fresh.ipv4 & fresh.mask) | htonl(1u);
  }

  if (fresh.host_iface[0]) fresh.host_en0_idx = if_nametoindex(fresh.host_iface);
  *out = fresh;
}

HostNet get_host_net() {
  int64_t now = mono_sec();
  HostNet shared{};
  if (hostlink::net_state_get_or_refresh(now, 2, refresh_host_net, &shared)) return shared;

  // Fallback to per-process cache only if shared hardware mapping is unavailable.
  {
    Hold h(g_lock);
    if (g_host_net.updated_sec != 0 && now >= g_host_net.updated_sec &&
        now - g_host_net.updated_sec < 2)
      return g_host_net;
  }

  HostNet fresh{};
  refresh_host_net(now, &fresh);
  Hold h(g_lock);
  g_host_net = fresh;
  return g_host_net;
}

uint32_t darwin_ifindex_to_linux(uint32_t didx, const HostNet& hn) {
  if (didx == 0) return 0;
  if (didx == kIfIndexLo0) return hn.host_lo_idx;
  if (didx == kIfIndexEn0) return hn.host_en0_idx;
  return didx;
}

uint32_t linux_ifindex_to_darwin(uint32_t lidx, const HostNet& hn) {
  if (lidx == 0) return 0;
  if (lidx == hn.host_lo_idx) return kIfIndexLo0;
  if (hn.host_en0_idx && lidx == hn.host_en0_idx) return kIfIndexEn0;
  return kIfIndexEn0;
}

// ---- RAII dirfd helper for long AF_UNIX paths (> 107 chars) ----------------------------

struct ScopedDirFd {
  int fd = -1;
  ~ScopedDirFd() {
    if (fd >= 0) close(fd);
  }
};

// ---- Bidirectional sockaddr conversion -------------------------------------------------

// Converts a Darwin sockaddr into a Linux sockaddr_storage. Returns 0 or a Darwin errno.
int darwin_to_linux_sockaddr(const uint8_t* dsa, uint32_t dlen, struct sockaddr_storage* lsa,
                             socklen_t* llen, ScopedDirFd* dirfd_out) {
  if (!dsa || dlen < 2) return d::EINVAL_;
  memset(lsa, 0, sizeof *lsa);
  uint8_t fam = dsa[1];

  switch (fam) {
    case kDAfUnspec: {
      lsa->ss_family = AF_UNSPEC;
      *llen = sizeof(struct sockaddr);
      return 0;
    }
    case kDAfInet: {
      if (dlen < 16) return d::EINVAL_;
      auto* sin = reinterpret_cast<struct sockaddr_in*>(lsa);
      sin->sin_family = AF_INET;
      memcpy(&sin->sin_port, dsa + 2, 2);
      memcpy(&sin->sin_addr, dsa + 4, 4);
      *llen = sizeof(struct sockaddr_in);
      return 0;
    }
    case kDAfInet6: {
      if (dlen < 28) return d::EINVAL_;
      auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(lsa);
      sin6->sin6_family = AF_INET6;
      memcpy(&sin6->sin6_port, dsa + 2, 2);
      memcpy(&sin6->sin6_flowinfo, dsa + 4, 4);
      memcpy(&sin6->sin6_addr, dsa + 8, 16);
      uint32_t dscope = 0;
      memcpy(&dscope, dsa + 24, 4);
      if (dscope) {
        HostNet hn = get_host_net();
        sin6->sin6_scope_id = darwin_ifindex_to_linux(dscope, hn);
      }
      *llen = sizeof(struct sockaddr_in6);
      return 0;
    }
    case kDAfUnix: {
      auto* sun = reinterpret_cast<struct sockaddr_un*>(lsa);
      sun->sun_family = AF_UNIX;
      uint32_t max_in = dlen - 2;
      if (max_in > 104) max_in = 104;
      char gpath[106];
      size_t plen = 0;
      while (plen < max_in && dsa[2 + plen] != 0) {
        gpath[plen] = static_cast<char>(dsa[2 + plen]);
        ++plen;
      }
      gpath[plen] = 0;
      if (plen == 0) {
        *llen = sizeof(sa_family_t);
        return 0;
      }
      char hpath[path::kMax];
      if (int e = path::resolve(gpath, false, hpath)) return e;
      size_t hlen = strlen(hpath);
      if (hlen < sizeof(sun->sun_path)) {
        memcpy(sun->sun_path, hpath, hlen + 1);
        *llen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + hlen + 1);
        return 0;
      }
      // Host path exceeds Linux sun_path[108]: open parent directory and address via /proc/self/fd.
      if (!dirfd_out) return d::ENAMETOOLONG_;
      char* slash = strrchr(hpath, '/');
      if (!slash || !slash[1]) return d::ENAMETOOLONG_;
      *slash = 0;
      const char* base = slash + 1;
      int dfd = open(hpath[0] ? hpath : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (dfd < 0) return d::err(errno);
      dirfd_out->fd = dfd;
      int n = snprintf(sun->sun_path, sizeof(sun->sun_path), "/proc/self/fd/%d/%s", dfd, base);
      if (n <= 0 || static_cast<size_t>(n) >= sizeof(sun->sun_path)) return d::ENAMETOOLONG_;
      *llen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + static_cast<size_t>(n) + 1);
      return 0;
    }
    default:
      return d::EAFNOSUPPORT_;
  }
}

// Converts a Linux sockaddr_storage into a Darwin sockaddr buffer. Returns full Darwin length.
uint32_t linux_to_darwin_sockaddr(const struct sockaddr_storage* lsa, socklen_t llen, uint8_t* out,
                                  uint32_t cap) {
  uint8_t tmp[128] = {};
  uint32_t full = 0;

  if (llen < sizeof(sa_family_t)) return 0;

  switch (lsa->ss_family) {
    case AF_INET: {
      const auto* sin = reinterpret_cast<const struct sockaddr_in*>(lsa);
      tmp[0] = 16;
      tmp[1] = kDAfInet;
      memcpy(tmp + 2, &sin->sin_port, 2);
      memcpy(tmp + 4, &sin->sin_addr, 4);
      full = 16;
      break;
    }
    case AF_INET6: {
      const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(lsa);
      tmp[0] = 28;
      tmp[1] = kDAfInet6;
      memcpy(tmp + 2, &sin6->sin6_port, 2);
      memcpy(tmp + 4, &sin6->sin6_flowinfo, 4);
      memcpy(tmp + 8, &sin6->sin6_addr, 16);
      uint32_t dscope = 0;
      if (sin6->sin6_scope_id) {
        HostNet hn = get_host_net();
        dscope = linux_ifindex_to_darwin(sin6->sin6_scope_id, hn);
      }
      memcpy(tmp + 24, &dscope, 4);
      full = 28;
      break;
    }
    case AF_UNIX: {
      const auto* sun = reinterpret_cast<const struct sockaddr_un*>(lsa);
      tmp[1] = kDAfUnix;
      size_t off = offsetof(struct sockaddr_un, sun_path);
      if (llen <= off || sun->sun_path[0] == 0) {
        tmp[0] = 2;
        full = 2;
      } else {
        char hpath[128];
        size_t max_h = llen - off;
        if (max_h >= sizeof hpath) max_h = sizeof hpath - 1;
        memcpy(hpath, sun->sun_path, max_h);
        hpath[max_h] = 0;
        const char* guest = hpath;
        size_t rl = path::root_len();
        if (rl && strncmp(hpath, path::root(), rl) == 0 && (hpath[rl] == '/' || hpath[rl] == 0))
          guest = hpath[rl] ? hpath + rl : "/";
        size_t glen = strlen(guest);
        if (glen > 103) glen = 103;
        memcpy(tmp + 2, guest, glen);
        tmp[2 + glen] = 0;
        full = static_cast<uint32_t>(2 + glen + 1);
        tmp[0] = static_cast<uint8_t>(full);
      }
      break;
    }
    default:
      tmp[0] = 16;
      tmp[1] = static_cast<uint8_t>(lsa->ss_family);
      full = 16;
      break;
  }

  if (out && cap) memcpy(out, tmp, cap < full ? cap : full);
  return full;
}

bool write_darwin_sockaddr_to_guest(const struct sockaddr_storage* lsa, socklen_t llen,
                                    uint64_t addr_ptr, uint64_t len_ptr) {
  if (!len_ptr) return true;
  uint32_t cap = 0;
  if (!copy_from_guest(&cap, len_ptr, 4)) return false;
  uint8_t tmp[128];
  uint32_t to_copy_cap = cap < sizeof tmp ? cap : sizeof tmp;
  uint32_t full = linux_to_darwin_sockaddr(lsa, llen, tmp, to_copy_cap);
  if (addr_ptr && cap) {
    uint32_t n = cap < full ? cap : full;
    if (!copy_to_guest(addr_ptr, tmp, n)) return false;
  }
  return copy_to_guest(len_ptr, &full, 4);
}

// ---- Transparent DNS port-53 bridging --------------------------------------------------

bool is_ipv4_mapped_v6(const struct in6_addr& a) {
  static const uint8_t kPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  return memcmp(a.s6_addr, kPrefix, 12) == 0;
}

// Rewrites outbound port-53 destinations to NetLink's local forwarder (or 8.8.8.8:53 when
// NetLink is not running and the guest targets 127.0.0.1:53). Records the original target
// on the fd so recvfrom/recvmsg/getpeername can restore the expected peer address.
void maybe_redirect_dns_outbound(int fd, struct sockaddr_storage* lsa, socklen_t* llen) {
  HostNet hn = get_host_net();
  bool redirected = false;
  uint8_t orig_fam = 0;
  uint16_t orig_port = 0;
  uint8_t orig_addr[16] = {};

  if (lsa->ss_family == AF_INET) {
    auto* sin = reinterpret_cast<struct sockaddr_in*>(lsa);
    if (ntohs(sin->sin_port) != 53) return;
    orig_fam = kDAfInet;
    orig_port = sin->sin_port;
    memcpy(orig_addr, &sin->sin_addr, 4);
    if (hn.dns_port > 0) {
      sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      sin->sin_port = htons(hn.dns_port);
      redirected = true;
    } else if (sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
      sin->sin_addr.s_addr = htonl(0x08080808u);  // 8.8.8.8 fallback without NetLink
      redirected = true;
    }
  } else if (lsa->ss_family == AF_INET6) {
    auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(lsa);
    if (ntohs(sin6->sin6_port) != 53) return;
    orig_fam = kDAfInet6;
    orig_port = sin6->sin6_port;
    memcpy(orig_addr, &sin6->sin6_addr, 16);
    if (hn.dns_port > 0) {
      if (is_ipv4_mapped_v6(sin6->sin6_addr)) {
        uint32_t lo = htonl(INADDR_LOOPBACK);
        memcpy(sin6->sin6_addr.s6_addr + 12, &lo, 4);
        sin6->sin6_port = htons(hn.dns_port);
        redirected = true;
      } else if (hn.ipv6_dns) {
        sin6->sin6_addr = in6addr_loopback;
        sin6->sin6_port = htons(hn.dns_port);
        sin6->sin6_scope_id = 0;
        redirected = true;
      }
    } else if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
      // [::1]:53 without NetLink -> 2001:4860:4860::8888
      static const uint8_t kGoogleV6[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0,
                                            0,    0,    0,    0,    0,    0,    0x88, 0x88};
      memcpy(&sin6->sin6_addr, kGoogleV6, 16);
      sin6->sin6_scope_id = 0;
      redirected = true;
    }
  }
  (void)llen;

  if (redirected && fd >= 0 && fd < kMaxTrackedFds) {
    Hold h(g_lock);
    if (FdMeta* m = fd_meta_ensure(fd)) {
      m->dns_redirected = true;
      m->dns_orig_family = orig_fam;
      m->dns_orig_port = orig_port;
      memcpy(m->dns_orig_addr, orig_addr, 16);
    }
  }
}

void maybe_restore_dns_inbound(int fd, struct sockaddr_storage* lsa, socklen_t* llen) {
  if (fd < 0 || fd >= kMaxTrackedFds || !g_fds_any.load(std::memory_order_acquire)) return;
  FdMeta snap{};
  {
    Hold h(g_lock);
    FdMeta* m = fd_meta_get(fd);
    if (!m) return;
    snap = *m;
  }
  if (!snap.dns_redirected) return;
  HostNet hn = get_host_net();

  bool matches = false;
  if (lsa->ss_family == AF_INET) {
    const auto* sin = reinterpret_cast<const struct sockaddr_in*>(lsa);
    if (hn.dns_port > 0 && sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ntohs(sin->sin_port) == hn.dns_port) {
      matches = true;
    } else if (hn.dns_port == 0 && sin->sin_addr.s_addr == htonl(0x08080808u) &&
               ntohs(sin->sin_port) == 53) {
      matches = true;
    }
  } else if (lsa->ss_family == AF_INET6) {
    const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(lsa);
    if (hn.dns_port > 0 && ntohs(sin6->sin6_port) == hn.dns_port) {
      if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) matches = true;
      else if (is_ipv4_mapped_v6(sin6->sin6_addr)) {
        uint32_t v4;
        memcpy(&v4, sin6->sin6_addr.s6_addr + 12, 4);
        if (v4 == htonl(INADDR_LOOPBACK)) matches = true;
      }
    }
  }
  if (!matches) return;

  memset(lsa, 0, sizeof *lsa);
  if (snap.dns_orig_family == kDAfInet) {
    auto* sin = reinterpret_cast<struct sockaddr_in*>(lsa);
    sin->sin_family = AF_INET;
    sin->sin_port = snap.dns_orig_port;
    memcpy(&sin->sin_addr, snap.dns_orig_addr, 4);
    *llen = sizeof(struct sockaddr_in);
  } else if (snap.dns_orig_family == kDAfInet6) {
    auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(lsa);
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = snap.dns_orig_port;
    memcpy(&sin6->sin6_addr, snap.dns_orig_addr, 16);
    *llen = sizeof(struct sockaddr_in6);
  }
}

// ---- Flag translations -----------------------------------------------------------------

int darwin_msg_flags_to_linux(int dflags, bool is_send) {
  int lf = 0;
  if (dflags & kDMsgOob) lf |= MSG_OOB;
  if (dflags & kDMsgPeek) lf |= MSG_PEEK;
  if (dflags & kDMsgDontRoute) lf |= MSG_DONTROUTE;
  if (dflags & kDMsgEor) lf |= MSG_EOR;
  if (dflags & kDMsgTrunc) lf |= MSG_TRUNC;
  if (dflags & kDMsgWaitAll) lf |= MSG_WAITALL;
  if (dflags & kDMsgDontWait) lf |= MSG_DONTWAIT;
  if (is_send) lf |= MSG_NOSIGNAL;
  return lf;
}

int linux_msg_flags_to_darwin(int lflags) {
  int df = 0;
  if (lflags & MSG_OOB) df |= kDMsgOob;
  if (lflags & MSG_EOR) df |= kDMsgEor;
  if (lflags & MSG_TRUNC) df |= kDMsgTrunc;
  if (lflags & MSG_CTRUNC) df |= kDMsgCtrunc;
  return df;
}

FdMeta meta_snapshot(int fd) {
  if (fd < 0 || fd >= kMaxTrackedFds || !g_fds_any.load(std::memory_order_acquire)) return {};
  Hold h(g_lock);
  FdMeta* m = fd_meta_get(fd);
  return m ? *m : FdMeta{};
}

// ---- Helper: build Darwin sockaddr_dl --------------------------------------------------

void fill_sockaddr_dl(DSockaddrDl* sdl, uint32_t ifindex, const HostNet& hn) {
  memset(sdl, 0, sizeof *sdl);
  sdl->sdl_len = sizeof(DSockaddrDl);
  sdl->sdl_family = kDAfLink;
  sdl->sdl_index = static_cast<uint16_t>(ifindex);
  if (ifindex == kIfIndexLo0) {
    sdl->sdl_type = kDIftLoop;
    sdl->sdl_nlen = 3;
    sdl->sdl_alen = 0;
    memcpy(sdl->sdl_data, "lo0", 3);
  } else {
    sdl->sdl_type = kDIftEther;
    sdl->sdl_nlen = 3;
    sdl->sdl_alen = 6;
    memcpy(sdl->sdl_data, "en0", 3);
    memcpy(sdl->sdl_data + 3, hn.mac, 6);
  }
}

void fill_darwin_sin(uint8_t out[16], uint32_t addr_nbo, uint16_t port_nbo = 0) {
  memset(out, 0, 16);
  out[0] = 16;
  out[1] = kDAfInet;
  memcpy(out + 2, &port_nbo, 2);
  memcpy(out + 4, &addr_nbo, 4);
}

void fill_darwin_sin6(uint8_t out[28], const uint8_t addr[16], uint32_t scope = 0,
                      uint16_t port_nbo = 0) {
  memset(out, 0, 28);
  out[0] = 28;
  out[1] = kDAfInet6;
  memcpy(out + 2, &port_nbo, 2);
  memcpy(out + 8, addr, 16);
  memcpy(out + 24, &scope, 4);
}

// ---- Ancillary data (cmsghdr) translation ----------------------------------------------

size_t darwin_cmsg_to_linux(const uint8_t* dctrl, uint32_t dlen, uint8_t* lctrl, size_t lcap) {
  if (!dctrl || dlen < sizeof(DCmsghdr)) return 0;
  HostNet hn = get_host_net();
  struct msghdr dummy{};
  dummy.msg_control = lctrl;
  dummy.msg_controllen = lcap;
  struct cmsghdr* lc = nullptr;
  size_t total = 0;

  uint32_t off = 0;
  while (off + sizeof(DCmsghdr) <= dlen) {
    DCmsghdr dc{};
    memcpy(&dc, dctrl + off, sizeof dc);
    if (dc.cmsg_len < sizeof(DCmsghdr) || off + dc.cmsg_len > dlen) break;
    const uint8_t* data = dctrl + off + sizeof(DCmsghdr);
    uint32_t datalen = dc.cmsg_len - static_cast<uint32_t>(sizeof(DCmsghdr));

    int llevel = -1, ltype = -1;
    uint8_t converted[256];
    const void* src_ptr = data;
    size_t src_len = datalen;

    if (dc.cmsg_level == kDSolSocket && dc.cmsg_type == kDScmRights) {
      llevel = SOL_SOCKET;
      ltype = SCM_RIGHTS;
    } else if (dc.cmsg_level == kDIpProtoIp && dc.cmsg_type == kDIpPktInfo && datalen >= 12) {
      llevel = IPPROTO_IP;
      ltype = IP_PKTINFO;
      struct in_pktinfo pi{};
      memcpy(&pi, data, 12);
      // Clear bound ifindex if virtual unless mapped to a valid Linux interface.
      pi.ipi_ifindex = static_cast<int>(darwin_ifindex_to_linux(static_cast<uint32_t>(pi.ipi_ifindex), hn));
      memcpy(converted, &pi, sizeof pi);
      src_ptr = converted;
      src_len = sizeof pi;
    } else if (dc.cmsg_level == kDIpProtoIpv6 && dc.cmsg_type == kDIpv6PktInfo && datalen >= 20) {
      llevel = IPPROTO_IPV6;
      ltype = IPV6_PKTINFO;
      struct in6_pktinfo pi6{};
      memcpy(&pi6, data, 20);
      pi6.ipi6_ifindex = darwin_ifindex_to_linux(pi6.ipi6_ifindex, hn);
      memcpy(converted, &pi6, sizeof pi6);
      src_ptr = converted;
      src_len = sizeof pi6;
    } else if (dc.cmsg_level == kDIpProtoIpv6 && dc.cmsg_type == kDIpv6HopLimit && datalen >= 4) {
      llevel = IPPROTO_IPV6;
      ltype = IPV6_HOPLIMIT;
    } else if (dc.cmsg_level == kDIpProtoIpv6 && dc.cmsg_type == kDIpv6TClass && datalen >= 4) {
      llevel = IPPROTO_IPV6;
      ltype = IPV6_TCLASS;
    }

    if (llevel >= 0) {
      size_t space = CMSG_SPACE(src_len);
      if (total + space <= lcap) {
        lc = lc ? reinterpret_cast<struct cmsghdr*>(lctrl + total)
                : CMSG_FIRSTHDR(&dummy);
        if (lc) {
          memset(lc, 0, space);
          lc->cmsg_level = llevel;
          lc->cmsg_type = ltype;
          lc->cmsg_len = CMSG_LEN(src_len);
          memcpy(CMSG_DATA(lc), src_ptr, src_len);
          total += space;
        }
      }
    }

    uint32_t step = align4(dc.cmsg_len);
    if (step == 0 || off + step < off) break;
    off += step;
  }
  return total;
}

uint32_t linux_cmsg_to_darwin(const struct msghdr& lmsg, const FdMeta& meta, uint8_t* dctrl,
                              uint32_t dcap, bool* truncated) {
  if (!dctrl || dcap < sizeof(DCmsghdr) || lmsg.msg_controllen == 0) return 0;
  HostNet hn = get_host_net();
  uint32_t used = 0;

  auto append = [&](int32_t level, int32_t type, const void* data, uint32_t dlen) {
    uint32_t need = static_cast<uint32_t>(sizeof(DCmsghdr)) + dlen;
    uint32_t space = align4(need);
    if (used + space > dcap) {
      if (truncated) *truncated = true;
      return;
    }
    DCmsghdr dc{need, level, type};
    memcpy(dctrl + used, &dc, sizeof dc);
    if (dlen) memcpy(dctrl + used + sizeof dc, data, dlen);
    if (space > need) memset(dctrl + used + need, 0, space - need);
    used += space;
  };

  for (struct cmsghdr* lc = CMSG_FIRSTHDR(const_cast<struct msghdr*>(&lmsg)); lc;
       lc = CMSG_NXTHDR(const_cast<struct msghdr*>(&lmsg), lc)) {
    if (lc->cmsg_len < CMSG_LEN(0)) continue;
    const uint8_t* data = CMSG_DATA(lc);
    uint32_t dlen = static_cast<uint32_t>(lc->cmsg_len - CMSG_LEN(0));

    if (lc->cmsg_level == SOL_SOCKET && lc->cmsg_type == SCM_RIGHTS) {
      append(kDSolSocket, kDScmRights, data, dlen);
    } else if (lc->cmsg_level == SOL_SOCKET && lc->cmsg_type == SCM_TIMESTAMP &&
               dlen >= sizeof(struct timeval)) {
      struct timeval ltv{};
      memcpy(&ltv, data, sizeof ltv);
      struct { int64_t sec; int32_t usec; int32_t pad; } dtv{ltv.tv_sec, static_cast<int32_t>(ltv.tv_usec), 0};
      append(kDSolSocket, kDScmTimestamp, &dtv, sizeof dtv);
    } else if (lc->cmsg_level == IPPROTO_IP && lc->cmsg_type == IP_PKTINFO &&
               dlen >= sizeof(struct in_pktinfo)) {
      struct in_pktinfo pi{};
      memcpy(&pi, data, sizeof pi);
      uint32_t didx = linux_ifindex_to_darwin(static_cast<uint32_t>(pi.ipi_ifindex), hn);
      if (meta.ip_pktinfo || !meta.ip_recvif) {
        pi.ipi_ifindex = static_cast<int>(didx);
        append(kDIpProtoIp, kDIpPktInfo, &pi, sizeof pi);
      }
      if (meta.ip_recvif) {
        DSockaddrDl sdl{};
        fill_sockaddr_dl(&sdl, didx, hn);
        append(kDIpProtoIp, kDIpRecvIf, &sdl, sizeof sdl);
      }
    } else if (lc->cmsg_level == IPPROTO_IP && lc->cmsg_type == IP_TTL && dlen >= 4) {
      append(kDIpProtoIp, kDIpRecvTtl, data, 4);
    } else if (lc->cmsg_level == IPPROTO_IPV6 && lc->cmsg_type == IPV6_PKTINFO &&
               dlen >= sizeof(struct in6_pktinfo)) {
      struct in6_pktinfo pi6{};
      memcpy(&pi6, data, sizeof pi6);
      pi6.ipi6_ifindex = linux_ifindex_to_darwin(pi6.ipi6_ifindex, hn);
      append(kDIpProtoIpv6, kDIpv6PktInfo, &pi6, sizeof pi6);
    } else if (lc->cmsg_level == IPPROTO_IPV6 && lc->cmsg_type == IPV6_HOPLIMIT && dlen >= 4) {
      append(kDIpProtoIpv6, kDIpv6HopLimit, data, 4);
    } else if (lc->cmsg_level == IPPROTO_IPV6 && lc->cmsg_type == IPV6_TCLASS && dlen >= 4) {
      append(kDIpProtoIpv6, kDIpv6TClass, data, 4);
    }
  }
  return used;
}

// ---- NECP helpers ----------------------------------------------------------------------

void generate_uuid(uint8_t out[16]) {
  uint64_t seq = g_uuid_counter.fetch_add(1, std::memory_order_relaxed) + 1;
  uint64_t hi = (static_cast<uint64_t>(proc::self_pid()) << 32) ^ 0x6944726f69644e45ull;
  uint64_t lo = seq ^ (static_cast<uint64_t>(mono_sec()) << 32);
  memcpy(out, &hi, 8);
  memcpy(out + 8, &lo, 8);
  out[6] = static_cast<uint8_t>((out[6] & 0x0f) | 0x40);  // version 4
  out[8] = static_cast<uint8_t>((out[8] & 0x3f) | 0x80);  // RFC 4122 variant
}

// Scans NECP client parameter TLVs for loopback destination or required lo0 interface.
bool necp_params_want_local(const uint8_t* p, uint32_t len) {
  uint32_t off = 0;
  while (off + 5 <= len) {
    uint8_t type = p[off];
    uint32_t vlen = 0;
    memcpy(&vlen, p + off + 1, 4);
    if (vlen > len - (off + 5)) break;
    const uint8_t* val = p + off + 5;
    // NECP_CLIENT_PARAMETER_BOUND_INTERFACE (2) / REQUIRED_INTERFACE (2): interface name.
    if (type == 2 && vlen >= 3 && strncmp(reinterpret_cast<const char*>(val), "lo0", 3) == 0) {
      return true;
    }
    // NECP_CLIENT_PARAMETER_REMOTE_ADDRESS (12): necp_policy_condition_addr {u8 prefix, sockaddr}.
    if (type == 12 && vlen >= 17) {
      const uint8_t* sa = val + 1;
      if (sa[1] == kDAfInet && vlen >= 17) {
        uint32_t ip;
        memcpy(&ip, sa + 4, 4);
        if ((ntohl(ip) >> 24) == 127) return true;
      } else if (sa[1] == kDAfInet6 && vlen >= 29) {
        struct in6_addr a6{};
        memcpy(&a6, sa + 8, 16);
        if (IN6_IS_ADDR_LOOPBACK(&a6)) return true;
      }
    }
    off += 5 + vlen;
  }
  return false;
}

struct TlvWriter {
  uint8_t* buf;
  size_t cap;
  size_t used = 0;
  bool overflow = false;

  void put(uint8_t type, const void* val, uint32_t len) {
    if (used + 5 + len > cap) {
      overflow = true;
      return;
    }
    buf[used] = type;
    memcpy(buf + used + 1, &len, 4);
    if (len && val) memcpy(buf + used + 5, val, len);
    used += 5 + len;
  }

  void put32(uint8_t type, uint32_t v) { put(type, &v, 4); }
};

// Serializes the XNU NECP client result TLV stream (verified against live arm64 XNU).
size_t build_necp_result(const NecpClient& cli, const HostNet& hn, uint8_t* out, size_t cap) {
  TlvWriter w{out, cap};
  const uint32_t ifidx = cli.is_local ? kIfIndexLo0 : kIfIndexEn0;
  const uint32_t mtu = cli.is_local ? 16384u : hn.mtu;

  // NECP_CLIENT_RESULT_FLAGS (7): SATISFIED (0x20) | HAS_IPV4 (0x04) [| HAS_IPV6 (0x08)].
  uint32_t flags = 0x0024u;
  if (cli.is_local) flags |= 0x0001u | 0x0002u | 0x0008u;  // IS_LOCAL | IS_DIRECT | HAS_IPV6
  else if (hn.has_ipv6) flags |= 0x0008u;
  if (cli.has_flow) flags |= 0x0040u | 0x0080u;            // FLOW_ASSIGNED | FLOW_VIABLE
  w.put32(7, flags);

  // NECP_CLIENT_RESULT_CLIENT_ID (1): uuid_t.
  w.put(1, cli.id, 16);
  // NECP_CLIENT_RESULT_POLICY_RESULT (2): NECP_POLICY_RESULT_PASS (1).
  w.put32(2, 1);
  // NECP_CLIENT_RESULT_POLICY_RESULT_PARAMETER (3): 1.
  w.put32(3, 1);
  // NECP_CLIENT_RESULT_ROUTING_INTERFACE (5): routed interface index.
  w.put32(5, ifidx);
  // NECP_CLIENT_RESULT_EFFECTIVE_MTU (10).
  w.put32(10, mtu);

  // NECP_CLIENT_RESULT_GATEWAY (212): 28-byte sockaddr slot for en0.
  if (!cli.is_local) {
    uint8_t gw_sa[28] = {};
    fill_darwin_sin(gw_sa, hn.gw);
    w.put(212, gw_sa, sizeof gw_sa);
  }

  // NECP_CLIENT_RESULT_INTERFACE (8): {uint32_t generation; uint32_t index;}.
  uint32_t iface_pair[2] = {1u, ifidx};
  w.put(8, iface_pair, 8);

  // NECP_CLIENT_RESULT_INTERFACE_OPTION (9): {index, generation, zero nexus_agent[16]}.
  // Zero nexus_agent directs Network.framework to BSD sockets (connectx) instead of Skywalk.
  struct {
    uint32_t index;
    uint32_t generation;
    uint8_t nexus_agent[16];
  } opt{ifidx, 1u, {}};
  w.put(9, &opt, sizeof opt);

  // NECP_CLIENT_RESULT_INTERFACE_TIME_DELTA (17): uptime in seconds.
  uint32_t delta = static_cast<uint32_t>(mono_sec() > 10 ? mono_sec() : 10);
  w.put32(17, delta);

  // NECP_CLIENT_RESULT_FLOW (11): nested TLVs when a flow was registered via ADD_FLOW.
  if (cli.has_flow) {
    uint8_t fbuf[128];
    TlvWriter fw{fbuf, sizeof fbuf};
    fw.put(16 /* NECP_CLIENT_RESULT_FLOW_ID */, cli.flow_id, 16);
    fw.put32(7 /* NECP_CLIENT_RESULT_FLAGS */, flags | 0x0040u | 0x0080u);
    fw.put(8 /* NECP_CLIENT_RESULT_INTERFACE */, iface_pair, 8);
    w.put(11, fbuf, static_cast<uint32_t>(fw.used));
  }

  return w.overflow ? 0 : w.used;
}

// Exact 116-byte struct necp_interface_details (verified against live arm64 XNU).
void fill_necp_interface_details(uint32_t ifidx, const HostNet& hn, uint8_t out[116]) {
  memset(out, 0, 116);
  const bool lo = (ifidx == kIfIndexLo0);
  snprintf(reinterpret_cast<char*>(out), 24, "%s", lo ? "lo0" : "en0");
  uint32_t index = ifidx;
  uint32_t gen = 1;
  uint32_t ftype = lo ? kDIfrTypeLoopback : kDIfrTypeWifiInfra;
  uint32_t del_idx = 0;
  // en0 flags: IPV4_ROUTABLE (0x1000) | HAS_DNS (0x0400) | SUPPORTS_MULTICAST (0x0200) |
  // HAS_NETMASK/BROADCAST (0x0086) [| IPV6_ROUTABLE (0x2000)].
  uint32_t flags = lo ? 0x0280u : (0x1686u | (hn.has_ipv6 ? 0x2000u : 0u));
  uint32_t mtu = lo ? 16384u : hn.mtu;
  memcpy(out + 0x18, &index, 4);
  memcpy(out + 0x1c, &gen, 4);
  memcpy(out + 0x20, &ftype, 4);
  memcpy(out + 0x24, &del_idx, 4);
  memcpy(out + 0x28, &flags, 4);
  memcpy(out + 0x2c, &mtu, 4);
  if (!lo) {
    // ipv4_signature (20 bytes at 0x30 + signature_len at 0x44).
    memcpy(out + 0x30, hn.mac, 6);
    memcpy(out + 0x36, &hn.ipv4, 4);
    memcpy(out + 0x3a, &hn.gw, 4);
    out[0x44] = 20;
  }
  uint32_t netmask = lo ? htonl(0xff000000u) : hn.mask;
  uint32_t bcast = lo ? 0u : hn.bcast;
  memcpy(out + 0x5c, &netmask, 4);
  memcpy(out + 0x60, &bcast, 4);
  out[0x73] = 100;  // link quality: good
}

// ---- NET_RT_* serialization helpers ----------------------------------------------------

struct BufWriter {
  uint8_t* buf;
  size_t cap;
  size_t used = 0;
  bool overflow = false;

  void append(const void* src, size_t n) {
    if (used + n > cap) {
      overflow = true;
      return;
    }
    memcpy(buf + used, src, n);
    used += n;
  }

  void append_zero(size_t n) {
    if (used + n > cap) {
      overflow = true;
      return;
    }
    memset(buf + used, 0, n);
    used += n;
  }
};

void emit_ifinfo(BufWriter& w, uint32_t ifidx, bool v2, const HostNet& hn) {
  const bool lo = (ifidx == kIfIndexLo0);
  const uint32_t hdr_size = v2 ? 160u : 112u;
  const uint16_t msglen = static_cast<uint16_t>(hdr_size + sizeof(DSockaddrDl));
  uint8_t hdr[160] = {};

  memcpy(hdr + 0, &msglen, 2);
  hdr[2] = kDRtmVersion;
  hdr[3] = v2 ? kDRtmIfInfo2 : kDRtmIfInfo;
  int32_t addrs = kDRtaIfp;
  int32_t flags = static_cast<int32_t>(lo ? kDLo0Flags : kDEn0Flags);
  uint16_t idx16 = static_cast<uint16_t>(ifidx);
  memcpy(hdr + 4, &addrs, 4);
  memcpy(hdr + 8, &flags, 4);
  memcpy(hdr + 12, &idx16, 2);

  // if_data (offset 16) vs if_data64 (offset 32).
  uint8_t* ifd = hdr + (v2 ? 32 : 16);
  ifd[0] = lo ? kDIftLoop : kDIftEther;       // ifi_type
  ifd[3] = lo ? 0 : 6;                        // ifi_addrlen
  ifd[4] = lo ? 0 : 14;                       // ifi_hdrlen
  uint32_t mtu = lo ? 16384u : hn.mtu;
  memcpy(ifd + 8, &mtu, 4);                   // ifi_mtu
  if (v2) {
    uint64_t baud = lo ? 0ull : 1000000000ull;
    memcpy(ifd + 16, &baud, 8);               // ifi_baudrate (u64)
  } else {
    uint32_t baud = lo ? 0u : 1000000000u;
    memcpy(ifd + 16, &baud, 4);               // ifi_baudrate (u32)
  }

  DSockaddrDl sdl{};
  fill_sockaddr_dl(&sdl, ifidx, hn);
  w.append(hdr, hdr_size);
  w.append(&sdl, sizeof sdl);
}

void emit_ifa_v4(BufWriter& w, uint32_t ifidx, uint32_t ip, uint32_t mask, uint32_t brd) {
  DIfaMsghdr hdr{};
  hdr.ifam_msglen = static_cast<uint16_t>(sizeof(DIfaMsghdr) + 16 + 16 + 16);
  hdr.ifam_version = kDRtmVersion;
  hdr.ifam_type = kDRtmNewAddr;
  hdr.ifam_addrs = kDRtaNetmask | kDRtaIfa | kDRtaBrd;
  hdr.ifam_flags = 1;
  hdr.ifam_index = static_cast<uint16_t>(ifidx);
  hdr.ifam_metric = 0;

  uint8_t sa_mask[16], sa_addr[16], sa_brd[16];
  fill_darwin_sin(sa_mask, mask);
  fill_darwin_sin(sa_addr, ip);
  fill_darwin_sin(sa_brd, brd);

  w.append(&hdr, sizeof hdr);
  w.append(sa_mask, 16);
  w.append(sa_addr, 16);
  w.append(sa_brd, 16);
}

void emit_ifa_v6(BufWriter& w, uint32_t ifidx, const uint8_t ip6[16], const uint8_t mask6[16]) {
  DIfaMsghdr hdr{};
  hdr.ifam_msglen = static_cast<uint16_t>(sizeof(DIfaMsghdr) + 28 + 28);
  hdr.ifam_version = kDRtmVersion;
  hdr.ifam_type = kDRtmNewAddr;
  hdr.ifam_addrs = kDRtaNetmask | kDRtaIfa;
  hdr.ifam_flags = 1;
  hdr.ifam_index = static_cast<uint16_t>(ifidx);
  hdr.ifam_metric = 0;

  uint8_t sa_mask[28], sa_addr[28];
  fill_darwin_sin6(sa_mask, mask6);
  fill_darwin_sin6(sa_addr, ip6);

  w.append(&hdr, sizeof hdr);
  w.append(sa_mask, 28);
  w.append(sa_addr, 28);
}

void emit_route_v4(BufWriter& w, bool v2, uint32_t ifidx, int32_t flags, uint32_t dst, uint32_t gw,
                   uint32_t mask, uint32_t ifa, bool zero_mask) {
  uint8_t hdr[92] = {};
  uint32_t mask_sz = zero_mask ? 4u : 16u;
  uint16_t msglen = static_cast<uint16_t>(92 + 16 + 16 + mask_sz + 16);
  memcpy(hdr + 0, &msglen, 2);
  hdr[2] = kDRtmVersion;
  hdr[3] = v2 ? kDRtmGet2 : kDRtmGet;
  uint16_t idx16 = static_cast<uint16_t>(ifidx);
  memcpy(hdr + 4, &idx16, 2);
  memcpy(hdr + 8, &flags, 4);
  int32_t addrs = kDRtaDst | kDRtaGateway | kDRtaNetmask | kDRtaIfa;
  memcpy(hdr + 12, &addrs, 4);

  uint8_t sa_dst[16], sa_gw[16], sa_mask[16], sa_ifa[16];
  fill_darwin_sin(sa_dst, dst);
  fill_darwin_sin(sa_gw, gw);
  fill_darwin_sin(sa_mask, mask);
  fill_darwin_sin(sa_ifa, ifa);

  w.append(hdr, 92);
  w.append(sa_dst, 16);
  w.append(sa_gw, 16);
  if (zero_mask) w.append_zero(4);
  else w.append(sa_mask, 16);
  w.append(sa_ifa, 16);
}

// ---- Interface lookup by name for SIOCGIF* ioctls --------------------------------------

bool resolve_ifname(const char* name, uint32_t* out_idx) {
  if (strncmp(name, "lo0", IFNAMSIZ) == 0) {
    *out_idx = kIfIndexLo0;
    return true;
  }
  if (strncmp(name, "en0", IFNAMSIZ) == 0) {
    *out_idx = kIfIndexEn0;
    return true;
  }
  return false;
}

}  // namespace

// ---- BSD socket syscalls ---------------------------------------------------------------

Sys socket(const uint64_t* a) {
  int dom = static_cast<int>(a[0]);
  int type = static_cast<int>(a[1]);
  int proto = static_cast<int>(a[2]);

  if (dom == kDAfSystem && proto == 1) {
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) return Sys::fail(d::err(errno));
    if (fd < kMaxTrackedFds) {
      Hold h(g_lock);
      if (FdMeta* m = fd_meta_ensure(fd)) {
        *m = {};
        m->kind = SockKind::kSysEvent;
        m->darwin_family = kDAfSystem;
        m->sock_type = static_cast<uint8_t>(type);
      }
    }
    return Sys::ok(static_cast<uint64_t>(fd));
  }

  if ((dom == kDAfSystem && proto == 2) || dom == kDAfRoute) {
    // Kernel control (SYSPROTO_CONTROL) or routing socket (PF_ROUTE): backed by an inert
    // datagram socketpair whose peer is kept open at a high fd so sends/kevent/poll succeed.
    int fds[2];
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds) != 0)
      return Sys::fail(d::err(errno));
    int keep = fcntl(fds[1], F_DUPFD_CLOEXEC, 900);
    close(fds[1]);
    if (keep < 0) {
      close(fds[0]);
      return Sys::fail(d::EMFILE_);
    }
    if (fds[0] < kMaxTrackedFds) {
      Hold h(g_lock);
      if (FdMeta* m = fd_meta_ensure(fds[0])) {
        *m = {};
        m->kind = (dom == kDAfRoute) ? SockKind::kRoute : SockKind::kSysControl;
        m->darwin_family = static_cast<uint8_t>(dom);
        m->sock_type = static_cast<uint8_t>(type);
      }
    }
    ILOG(kTrap, "  socket %s (inert) -> fd %d", dom == kDAfRoute ? "PF_ROUTE" : "PF_SYSTEM_CTL", fds[0]);
    return Sys::ok(static_cast<uint64_t>(fds[0]));
  }

  int ldom = -1;
  if (dom == kDAfUnix) ldom = AF_UNIX;
  else if (dom == kDAfInet) ldom = AF_INET;
  else if (dom == kDAfInet6) ldom = AF_INET6;
  else {
    ILOG(kMissing, "socket domain %d type %d protocol %d", dom, type, proto);
    return Sys::fail(d::EAFNOSUPPORT_);
  }

  int fd = ::socket(ldom, type, proto);
  if (fd < 0) return Sys::fail(d::err(errno));

  if (fd < kMaxTrackedFds) {
    Hold h(g_lock);
    if (FdMeta* m = fd_meta_ensure(fd)) {
      *m = {};
      m->kind = SockKind::kNormal;
      m->darwin_family = static_cast<uint8_t>(dom);
      m->sock_type = static_cast<uint8_t>(type);
    }
  }
  return Sys::ok(static_cast<uint64_t>(fd));
}

Sys socketpair(const uint64_t* a) {
  int dom = static_cast<int>(a[0]);
  int type = static_cast<int>(a[1]);
  int proto = static_cast<int>(a[2]);
  int ldom = dom == kDAfUnix ? AF_UNIX : dom == kDAfInet ? AF_INET : dom == kDAfInet6 ? AF_INET6 : -1;
  if (ldom < 0) return Sys::fail(d::EAFNOSUPPORT_);

  int fds[2];
  if (::socketpair(ldom, type, proto, fds) != 0) return Sys::fail(d::err(errno));
  if (!copy_to_guest(a[3], fds, sizeof fds)) {
    close(fds[0]);
    close(fds[1]);
    return Sys::fail(d::EFAULT_);
  }
  Hold h(g_lock);
  for (int i = 0; i < 2; ++i) {
    if (FdMeta* m = fd_meta_ensure(fds[i])) {
      *m = {};
      m->kind = SockKind::kNormal;
      m->darwin_family = static_cast<uint8_t>(dom);
      m->sock_type = static_cast<uint8_t>(type);
    }
  }
  return Sys::ok();
}

Sys bind(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  uint32_t dlen = static_cast<uint32_t>(a[2]);
  FdMeta m = meta_snapshot(fd);
  if (m.kind == SockKind::kSysControl || m.kind == SockKind::kRoute || m.kind == SockKind::kSysEvent)
    return Sys::ok();

  uint8_t dsa[256];
  if (!a[1] || dlen < 2 || dlen > sizeof dsa) return Sys::fail(d::EINVAL_);
  if (!copy_from_guest(dsa, a[1], dlen)) return Sys::fail(d::EFAULT_);

  struct sockaddr_storage lsa{};
  socklen_t llen = 0;
  ScopedDirFd dirfd;
  if (int e = darwin_to_linux_sockaddr(dsa, dlen, &lsa, &llen, &dirfd)) return Sys::fail(e);
  return host(::bind(fd, reinterpret_cast<const struct sockaddr*>(&lsa), llen));
}

Sys listen(const uint64_t* a) {
  return host(::listen(static_cast<int>(a[0]), static_cast<int>(a[1])));
}

Sys accept(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  struct sockaddr_storage lsa{};
  socklen_t llen = sizeof lsa;
  int cfd = ::accept(fd, a[1] ? reinterpret_cast<struct sockaddr*>(&lsa) : nullptr,
                     a[1] ? &llen : nullptr);
  if (cfd < 0) return Sys::fail(d::err(errno));

  FdMeta parent = meta_snapshot(fd);
  if (cfd < kMaxTrackedFds) {
    Hold h(g_lock);
    if (FdMeta* m = fd_meta_ensure(cfd)) {
      *m = {};
      m->kind = SockKind::kNormal;
      m->darwin_family = parent.darwin_family;
      m->sock_type = parent.sock_type;
      m->nosigpipe = parent.nosigpipe;
    }
  }

  if (a[1] && a[2]) {
    if (!write_darwin_sockaddr_to_guest(&lsa, llen, a[1], a[2])) {
      close(cfd);
      on_close(cfd);
      return Sys::fail(d::EFAULT_);
    }
  }
  return Sys::ok(static_cast<uint64_t>(cfd));
}

Sys connect(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  uint32_t dlen = static_cast<uint32_t>(a[2]);
  uint8_t dsa[256];
  if (!a[1] || dlen < 2 || dlen > sizeof dsa) return Sys::fail(d::EINVAL_);
  if (!copy_from_guest(dsa, a[1], dlen)) return Sys::fail(d::EFAULT_);

  FdMeta m = meta_snapshot(fd);
  if (dsa[1] == kDAfSystem || m.kind == SockKind::kSysControl || m.kind == SockKind::kRoute ||
      m.kind == SockKind::kSysEvent) {
    return Sys::ok();
  }

  struct sockaddr_storage lsa{};
  socklen_t llen = 0;
  ScopedDirFd dirfd;
  if (int e = darwin_to_linux_sockaddr(dsa, dlen, &lsa, &llen, &dirfd)) return Sys::fail(e);

  if (lsa.ss_family == AF_UNSPEC && fd >= 0 && fd < kMaxTrackedFds) {
    if (g_fds_any.load(std::memory_order_acquire)) {
      Hold h(g_lock);
      if (FdMeta* m = fd_meta_get(fd)) m->dns_redirected = false;
    }
  } else {
    maybe_redirect_dns_outbound(fd, &lsa, &llen);
  }
  return host(::connect(fd, reinterpret_cast<const struct sockaddr*>(&lsa), llen));
}

Sys connectx(const uint64_t* a) {
  // connectx(fd, endpoints*, associd, flags, iov*, iovcnt, len*, connid*)
  int fd = static_cast<int>(a[0]);
  if (!a[1]) return Sys::fail(d::EINVAL_);
  DSaEndpoints ep{};
  if (!copy_from_guest(&ep, a[1], sizeof ep)) return Sys::fail(d::EFAULT_);

  if (ep.sae_srcif && fd >= 0 && fd < kMaxTrackedFds) {
    Hold h(g_lock);
    if (FdMeta* m = fd_meta_ensure(fd)) m->bound_if = ep.sae_srcif;
  }

  // Optional source bind.
  if (ep.sae_srcaddr && ep.sae_srcaddrlen >= 2) {
    uint8_t sbuf[256];
    if (ep.sae_srcaddrlen > sizeof sbuf) return Sys::fail(d::EINVAL_);
    if (!copy_from_guest(sbuf, ep.sae_srcaddr, ep.sae_srcaddrlen)) return Sys::fail(d::EFAULT_);
    struct sockaddr_storage lsrc{};
    socklen_t lsrclen = 0;
    ScopedDirFd dirfd;
    if (int e = darwin_to_linux_sockaddr(sbuf, ep.sae_srcaddrlen, &lsrc, &lsrclen, &dirfd))
      return Sys::fail(e);
    if (::bind(fd, reinterpret_cast<const struct sockaddr*>(&lsrc), lsrclen) != 0)
      return Sys::fail(d::err(errno));
  }

  if (!ep.sae_dstaddr || ep.sae_dstaddrlen < 2) return Sys::fail(d::EINVAL_);
  uint8_t dbuf[256];
  if (ep.sae_dstaddrlen > sizeof dbuf) return Sys::fail(d::EINVAL_);
  if (!copy_from_guest(dbuf, ep.sae_dstaddr, ep.sae_dstaddrlen)) return Sys::fail(d::EFAULT_);

  struct sockaddr_storage ldst{};
  socklen_t ldstlen = 0;
  ScopedDirFd dirfd;
  if (int e = darwin_to_linux_sockaddr(dbuf, ep.sae_dstaddrlen, &ldst, &ldstlen, &dirfd))
    return Sys::fail(e);
  maybe_redirect_dns_outbound(fd, &ldst, &ldstlen);

  int rc = ::connect(fd, reinterpret_cast<const struct sockaddr*>(&ldst), ldstlen);
  int cerr = rc < 0 ? errno : 0;

  if (a[7]) {
    uint32_t cid = 1;
    copy_to_guest(a[7], &cid, 4);
  }

  size_t sent = 0;
  if (rc == 0 && a[4] && a[5] > 0) {
    struct msghdr lmsg{};
    lmsg.msg_iov = gp<struct iovec>(a[4]);
    lmsg.msg_iovlen = static_cast<size_t>(a[5]);
    ssize_t wr = ::sendmsg(fd, &lmsg, MSG_NOSIGNAL);
    if (wr > 0) sent = static_cast<size_t>(wr);
  }
  if (a[6]) copy_to_guest(a[6], &sent, 8);

  if (rc < 0) return Sys::fail(d::err(cerr));
  return Sys::ok(0);
}

Sys disconnectx(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  int r = ::shutdown(fd, SHUT_RDWR);
  if (r < 0 && errno == ENOTCONN) return Sys::ok(0);
  return host(r);
}

Sys sendto(const uint64_t* a) {
  // sendto(fd, buf, len, flags, to, tolen)
  int fd = static_cast<int>(a[0]);
  int lflags = darwin_msg_flags_to_linux(static_cast<int>(a[3]), true);
  FdMeta m = meta_snapshot(fd);
  if (m.kind == SockKind::kSysControl || m.kind == SockKind::kRoute)
    return host(::send(fd, gp<const void>(a[1]), a[2], MSG_NOSIGNAL | MSG_DONTWAIT));

  if (!a[4] || !a[5]) return host(::send(fd, gp<const void>(a[1]), a[2], lflags));

  uint32_t dlen = static_cast<uint32_t>(a[5]);
  uint8_t dsa[256];
  if (dlen < 2 || dlen > sizeof dsa) return Sys::fail(d::EINVAL_);
  if (!copy_from_guest(dsa, a[4], dlen)) return Sys::fail(d::EFAULT_);

  struct sockaddr_storage lsa{};
  socklen_t llen = 0;
  ScopedDirFd dirfd;
  if (int e = darwin_to_linux_sockaddr(dsa, dlen, &lsa, &llen, &dirfd)) return Sys::fail(e);
  maybe_redirect_dns_outbound(fd, &lsa, &llen);

  return host(::sendto(fd, gp<const void>(a[1]), a[2], lflags,
                       reinterpret_cast<const struct sockaddr*>(&lsa), llen));
}

Sys recvfrom(const uint64_t* a) {
  // recvfrom(fd, buf, len, flags, from, fromlen*)
  int fd = static_cast<int>(a[0]);
  int lflags = darwin_msg_flags_to_linux(static_cast<int>(a[3]), false);

  struct sockaddr_storage lsa{};
  socklen_t llen = sizeof lsa;
  bool want_from = (a[4] != 0 && a[5] != 0);

  ssize_t r = ::recvfrom(fd, gp<void>(a[1]), a[2], lflags,
                         want_from ? reinterpret_cast<struct sockaddr*>(&lsa) : nullptr,
                         want_from ? &llen : nullptr);
  if (r < 0 && errno == EFAULT && memobj::prepare_write(a[1], a[2])) {
    llen = sizeof lsa;
    r = ::recvfrom(fd, gp<void>(a[1]), a[2], lflags,
                   want_from ? reinterpret_cast<struct sockaddr*>(&lsa) : nullptr,
                   want_from ? &llen : nullptr);
  }
  if (r < 0) return Sys::fail(d::err(errno));

  if (want_from) {
    if (llen > 0) {
      maybe_restore_dns_inbound(fd, &lsa, &llen);
      if (!write_darwin_sockaddr_to_guest(&lsa, llen, a[4], a[5])) return Sys::fail(d::EFAULT_);
    } else {
      uint32_t zero = 0;
      copy_to_guest(a[5], &zero, 4);
    }
  } else if (a[5]) {
    uint32_t zero = 0;
    copy_to_guest(a[5], &zero, 4);
  }
  return Sys::ok(static_cast<uint64_t>(r));
}

Sys sendmsg(const uint64_t* a) {
  // sendmsg(fd, msghdr*, flags)
  int fd = static_cast<int>(a[0]);
  DMsghdr dmsg{};
  if (!copy_from_guest(&dmsg, a[1], sizeof dmsg)) return Sys::fail(d::EFAULT_);
  if (dmsg.msg_iovlen < 0 || dmsg.msg_iovlen > 1024) return Sys::fail(kDEmsgSize);

  int lflags = darwin_msg_flags_to_linux(static_cast<int>(a[2]), true);
  struct msghdr lmsg{};
  lmsg.msg_iov = dmsg.msg_iov ? gp<struct iovec>(dmsg.msg_iov) : nullptr;
  lmsg.msg_iovlen = static_cast<size_t>(dmsg.msg_iovlen);

  struct sockaddr_storage lsa{};
  socklen_t llen = 0;
  ScopedDirFd dirfd;
  if (dmsg.msg_name && dmsg.msg_namelen >= 2) {
    uint8_t dsa[256];
    if (dmsg.msg_namelen > sizeof dsa) return Sys::fail(d::EINVAL_);
    if (!copy_from_guest(dsa, dmsg.msg_name, dmsg.msg_namelen)) return Sys::fail(d::EFAULT_);
    if (int e = darwin_to_linux_sockaddr(dsa, dmsg.msg_namelen, &lsa, &llen, &dirfd))
      return Sys::fail(e);
    maybe_redirect_dns_outbound(fd, &lsa, &llen);
    lmsg.msg_name = &lsa;
    lmsg.msg_namelen = llen;
  }

  alignas(8) uint8_t lctrl[2048];
  if (dmsg.msg_control && dmsg.msg_controllen > 0) {
    uint8_t dctrl[1024];
    uint32_t dclen = dmsg.msg_controllen < sizeof dctrl ? dmsg.msg_controllen : sizeof dctrl;
    if (!copy_from_guest(dctrl, dmsg.msg_control, dclen)) return Sys::fail(d::EFAULT_);
    size_t lclen = darwin_cmsg_to_linux(dctrl, dclen, lctrl, sizeof lctrl);
    if (lclen > 0) {
      lmsg.msg_control = lctrl;
      lmsg.msg_controllen = lclen;
    }
  }

  return host(::sendmsg(fd, &lmsg, lflags));
}

Sys recvmsg(const uint64_t* a) {
  // recvmsg(fd, msghdr*, flags)
  int fd = static_cast<int>(a[0]);
  DMsghdr dmsg{};
  if (!copy_from_guest(&dmsg, a[1], sizeof dmsg)) return Sys::fail(d::EFAULT_);
  if (dmsg.msg_iovlen < 0 || dmsg.msg_iovlen > 1024) return Sys::fail(kDEmsgSize);

  int lflags = darwin_msg_flags_to_linux(static_cast<int>(a[2]), false);
  struct sockaddr_storage lsa{};
  alignas(8) uint8_t lctrl[2048];

  auto setup_lmsg = [&](struct msghdr& lmsg) {
    lmsg = {};
    lmsg.msg_iov = dmsg.msg_iov ? gp<struct iovec>(dmsg.msg_iov) : nullptr;
    lmsg.msg_iovlen = static_cast<size_t>(dmsg.msg_iovlen);
    if (dmsg.msg_name && dmsg.msg_namelen > 0) {
      lmsg.msg_name = &lsa;
      lmsg.msg_namelen = sizeof lsa;
    }
    if (dmsg.msg_control && dmsg.msg_controllen > 0) {
      lmsg.msg_control = lctrl;
      lmsg.msg_controllen = sizeof lctrl;
    }
  };

  struct msghdr lmsg{};
  setup_lmsg(lmsg);
  ssize_t r = ::recvmsg(fd, &lmsg, lflags);
  if (r < 0 && errno == EFAULT && dmsg.msg_iov && dmsg.msg_iovlen > 0) {
    const auto* iov = gp<struct iovec>(dmsg.msg_iov);
    bool hit = false;
    for (int i = 0; i < dmsg.msg_iovlen; ++i)
      hit |= memobj::prepare_write(reinterpret_cast<uint64_t>(iov[i].iov_base), iov[i].iov_len);
    if (hit) {
      setup_lmsg(lmsg);
      r = ::recvmsg(fd, &lmsg, lflags);
    }
  }
  if (r < 0) return Sys::fail(d::err(errno));

  if (dmsg.msg_name && dmsg.msg_namelen > 0) {
    if (lmsg.msg_namelen > 0) {
      socklen_t llen = lmsg.msg_namelen;
      maybe_restore_dns_inbound(fd, &lsa, &llen);
      uint8_t tmp[128];
      uint32_t cap = dmsg.msg_namelen < sizeof tmp ? dmsg.msg_namelen : sizeof tmp;
      uint32_t full = linux_to_darwin_sockaddr(&lsa, llen, tmp, cap);
      uint32_t n = dmsg.msg_namelen < full ? dmsg.msg_namelen : full;
      if (!copy_to_guest(dmsg.msg_name, tmp, n)) return Sys::fail(d::EFAULT_);
      dmsg.msg_namelen = full;
    } else {
      dmsg.msg_namelen = 0;
    }
  }

  bool ctrunc = false;
  if (dmsg.msg_control && dmsg.msg_controllen > 0) {
    uint8_t dctrl[2048];
    uint32_t dcap = dmsg.msg_controllen < sizeof dctrl ? dmsg.msg_controllen : sizeof dctrl;
    FdMeta meta = meta_snapshot(fd);
    uint32_t outlen = linux_cmsg_to_darwin(lmsg, meta, dctrl, dcap, &ctrunc);
    if (outlen > 0 && !copy_to_guest(dmsg.msg_control, dctrl, outlen)) return Sys::fail(d::EFAULT_);
    dmsg.msg_controllen = outlen;
  }

  dmsg.msg_flags = linux_msg_flags_to_darwin(lmsg.msg_flags) | (ctrunc ? kDMsgCtrunc : 0);
  if (!copy_to_guest(a[1], &dmsg, sizeof dmsg)) return Sys::fail(d::EFAULT_);
  return Sys::ok(static_cast<uint64_t>(r));
}

Sys getsockname(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  struct sockaddr_storage lsa{};
  socklen_t llen = sizeof lsa;
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&lsa), &llen) != 0)
    return Sys::fail(d::err(errno));
  if (!write_darwin_sockaddr_to_guest(&lsa, llen, a[1], a[2])) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys getpeername(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  struct sockaddr_storage lsa{};
  socklen_t llen = sizeof lsa;
  if (::getpeername(fd, reinterpret_cast<struct sockaddr*>(&lsa), &llen) != 0)
    return Sys::fail(d::err(errno));
  maybe_restore_dns_inbound(fd, &lsa, &llen);
  if (!write_darwin_sockaddr_to_guest(&lsa, llen, a[1], a[2])) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys shutdown(const uint64_t* a) {
  return host(::shutdown(static_cast<int>(a[0]), static_cast<int>(a[1])));
}

// ---- getsockopt / setsockopt -----------------------------------------------------------

Sys setsockopt(const uint64_t* a) {
  // setsockopt(fd, level, name, val, len)
  int fd = static_cast<int>(a[0]);
  int level = static_cast<int>(a[1]);
  int name = static_cast<int>(a[2]);
  uint64_t val = a[3];
  uint32_t len = static_cast<uint32_t>(a[4]);

  FdMeta meta = meta_snapshot(fd);
  if (meta.kind == SockKind::kSysEvent || meta.kind == SockKind::kSysControl ||
      meta.kind == SockKind::kRoute) {
    return Sys::ok();
  }

  auto read_int = [&](int* out) -> bool {
    if (!val || len < 4) return false;
    return copy_from_guest(out, val, 4);
  };

  if (level == kDSolSocket) {
    switch (name) {
      case kDSoNoSigPipe: {
        int v = 0;
        if (read_int(&v) && fd >= 0 && fd < kMaxTrackedFds) {
          Hold h(g_lock);
          if (FdMeta* m = fd_meta_ensure(fd)) m->nosigpipe = (v != 0);
        }
        return Sys::ok();
      }
      case kDSoSndTimeo:
      case kDSoRcvTimeo: {
        if (!val || len < 16) return Sys::fail(d::EINVAL_);
        struct { int64_t sec; int32_t usec; int32_t pad; } dtv{};
        if (!copy_from_guest(&dtv, val, sizeof dtv)) return Sys::fail(d::EFAULT_);
        struct timeval ltv{dtv.sec, dtv.usec};
        int lname = (name == kDSoSndTimeo) ? SO_SNDTIMEO : SO_RCVTIMEO;
        return host(::setsockopt(fd, SOL_SOCKET, lname, &ltv, sizeof ltv));
      }
      case kDSoLingerTicks:
      case kDSoLingerSec: {
        if (!val || len < sizeof(struct linger)) return Sys::fail(d::EINVAL_);
        struct linger lg{};
        if (!copy_from_guest(&lg, val, sizeof lg)) return Sys::fail(d::EFAULT_);
        if (name == kDSoLingerTicks && lg.l_linger > 0) lg.l_linger = (lg.l_linger + 99) / 100;
        return host(::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg));
      }
      case kDSoDebug:     return host(::setsockopt(fd, SOL_SOCKET, SO_DEBUG, gp<const void>(val), len));
      case kDSoReuseAddr: return host(::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, gp<const void>(val), len));
      case kDSoKeepAlive: return host(::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, gp<const void>(val), len));
      case kDSoDontRoute: return host(::setsockopt(fd, SOL_SOCKET, SO_DONTROUTE, gp<const void>(val), len));
      case kDSoBroadcast: return host(::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, gp<const void>(val), len));
      case kDSoOobInline: return host(::setsockopt(fd, SOL_SOCKET, SO_OOBINLINE, gp<const void>(val), len));
      case kDSoReusePort: return host(::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, gp<const void>(val), len));
      case kDSoTimestamp: return host(::setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, gp<const void>(val), len));
      case kDSoSndBuf:    return host(::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, gp<const void>(val), len));
      case kDSoRcvBuf:    return host(::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, gp<const void>(val), len));
      case kDSoSndLowat:  return host(::setsockopt(fd, SOL_SOCKET, SO_SNDLOWAT, gp<const void>(val), len));
      case kDSoRcvLowat:  return host(::setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, gp<const void>(val), len));
      default:
        // Apple-specific advisory SOL_SOCKET options (SO_NECP_*, SO_NET_SERVICE_TYPE,
        // SO_REUSESHAREUID, SO_TRAFFIC_CLASS, SO_DEFUNCTOK, ...): accept cleanly.
        ILOG(kMissing, "setsockopt SOL_SOCKET name %#x (accepted)", name);
        return Sys::ok();
    }
  }

  if (level == kDIpProtoTcp) {
    int lname = -1;
    switch (name) {
      case kDTcpNoDelay:       lname = TCP_NODELAY; break;
      case kDTcpMaxSeg:        lname = TCP_MAXSEG; break;
      case kDTcpNoPush:        lname = TCP_CORK; break;
      case kDTcpKeepAlive:     lname = TCP_KEEPIDLE; break;
      case kDTcpKeepIntvl:     lname = TCP_KEEPINTVL; break;
      case kDTcpKeepCnt:       lname = TCP_KEEPCNT; break;
      case kDTcpNotSentLowat:  lname = TCP_NOTSENT_LOWAT; break;
      default:
        ILOG(kMissing, "setsockopt IPPROTO_TCP name %#x (accepted)", name);
        return Sys::ok();
    }
    int r = ::setsockopt(fd, IPPROTO_TCP, lname, gp<const void>(val), len);
    if (r < 0 && (errno == ENOPROTOOPT || errno == EOPNOTSUPP)) return Sys::ok();
    return host(r);
  }

  if (level == kDIpProtoIp) {
    switch (name) {
      case kDIpHdrIncl:       return host(::setsockopt(fd, IPPROTO_IP, IP_HDRINCL, gp<const void>(val), len));
      case kDIpTos:           return host(::setsockopt(fd, IPPROTO_IP, IP_TOS, gp<const void>(val), len));
      case kDIpTtl:           return host(::setsockopt(fd, IPPROTO_IP, IP_TTL, gp<const void>(val), len));
      case kDIpMcastIf:       return host(::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, gp<const void>(val), len));
      case kDIpMcastTtl:      return host(::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, gp<const void>(val), len));
      case kDIpMcastLoop:     return host(::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, gp<const void>(val), len));
      case kDIpAddMembership: return host(::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, gp<const void>(val), len));
      case kDIpDropMembership:return host(::setsockopt(fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, gp<const void>(val), len));
      case kDIpRecvTtl:       return host(::setsockopt(fd, IPPROTO_IP, IP_RECVTTL, gp<const void>(val), len));
      case kDIpRecvIf:
      case kDIpPktInfo:
      case kDIpRecvDstAddr: {
        int on = 0;
        if (!read_int(&on)) return Sys::fail(d::EINVAL_);
        if (fd >= 0 && fd < kMaxTrackedFds) {
          Hold h(g_lock);
          if (FdMeta* m = fd_meta_ensure(fd)) {
            if (name == kDIpRecvIf) m->ip_recvif = (on != 0);
            if (name == kDIpPktInfo) m->ip_pktinfo = (on != 0);
          }
        }
        int enable = (on != 0) ? 1 : 0;
        return host(::setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &enable, sizeof enable));
      }
      case kDIpBoundIf: {
        int ifidx = 0;
        if (read_int(&ifidx) && fd >= 0 && fd < kMaxTrackedFds) {
          Hold h(g_lock);
          if (FdMeta* m = fd_meta_ensure(fd)) m->bound_if = static_cast<uint32_t>(ifidx);
        }
        return Sys::ok();
      }
      default:
        ILOG(kMissing, "setsockopt IPPROTO_IP name %#x (accepted)", name);
        return Sys::ok();
    }
  }

  if (level == kDIpProtoIpv6) {
    switch (name) {
      case kDIpv6UnicastHops: return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, gp<const void>(val), len));
      case kDIpv6McastHops:   return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, gp<const void>(val), len));
      case kDIpv6McastLoop:   return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, gp<const void>(val), len));
      case kDIpv6V6Only:      return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, gp<const void>(val), len));
      case kDIpv6TClass:      return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, gp<const void>(val), len));
      case kDIpv6RecvTClass:  return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, gp<const void>(val), len));
      case kDIpv6RecvHopLimit:return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, gp<const void>(val), len));
      case kDIpv6McastIf: {
        int ifidx = 0;
        if (!read_int(&ifidx)) return Sys::fail(d::EINVAL_);
        HostNet hn = get_host_net();
        uint32_t lidx = darwin_ifindex_to_linux(static_cast<uint32_t>(ifidx), hn);
        return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &lidx, sizeof lidx));
      }
      case kDIpv6JoinGroup:
      case kDIpv6LeaveGroup: {
        if (!val || len < sizeof(struct ipv6_mreq)) return Sys::fail(d::EINVAL_);
        struct ipv6_mreq mr{};
        if (!copy_from_guest(&mr, val, sizeof mr)) return Sys::fail(d::EFAULT_);
        HostNet hn = get_host_net();
        mr.ipv6mr_interface = darwin_ifindex_to_linux(mr.ipv6mr_interface, hn);
        int lname = (name == kDIpv6JoinGroup) ? IPV6_ADD_MEMBERSHIP : IPV6_DROP_MEMBERSHIP;
        return host(::setsockopt(fd, IPPROTO_IPV6, lname, &mr, sizeof mr));
      }
      case kDIpv6RecvPktInfo: {
        int on = 0;
        if (!read_int(&on)) return Sys::fail(d::EINVAL_);
        if (fd >= 0 && fd < kMaxTrackedFds) {
          Hold h(g_lock);
          if (FdMeta* m = fd_meta_ensure(fd)) m->ipv6_recv_pktinfo = (on != 0);
        }
        return host(::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof on));
      }
      case kDIpv6BoundIf: {
        int ifidx = 0;
        if (read_int(&ifidx) && fd >= 0 && fd < kMaxTrackedFds) {
          Hold h(g_lock);
          if (FdMeta* m = fd_meta_ensure(fd)) m->bound_if = static_cast<uint32_t>(ifidx);
        }
        return Sys::ok();
      }
      default:
        ILOG(kMissing, "setsockopt IPPROTO_IPV6 name %#x (accepted)", name);
        return Sys::ok();
    }
  }

  ILOG(kMissing, "setsockopt level %d name %#x (accepted)", level, name);
  return Sys::ok();
}

Sys getsockopt(const uint64_t* a) {
  // getsockopt(fd, level, name, val, len*)
  int fd = static_cast<int>(a[0]);
  int level = static_cast<int>(a[1]);
  int name = static_cast<int>(a[2]);
  uint64_t val = a[3];
  uint64_t lenp = a[4];

  uint32_t cap = 0;
  if (lenp && !copy_from_guest(&cap, lenp, 4)) return Sys::fail(d::EFAULT_);

  auto write_val = [&](const void* src, uint32_t n) -> Sys {
    uint32_t out_n = cap < n ? cap : n;
    if (val && out_n && !copy_to_guest(val, src, out_n)) return Sys::fail(d::EFAULT_);
    if (lenp && !copy_to_guest(lenp, &out_n, 4)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  };

  auto forward = [&](int llevel, int lname) -> Sys {
    uint8_t buf[256] = {};
    socklen_t llen = cap < sizeof buf ? cap : sizeof buf;
    if (::getsockopt(fd, llevel, lname, buf, &llen) != 0) return Sys::fail(d::err(errno));
    return write_val(buf, static_cast<uint32_t>(llen));
  };

  FdMeta meta = meta_snapshot(fd);
  if (meta.kind == SockKind::kSysEvent || meta.kind == SockKind::kSysControl ||
      meta.kind == SockKind::kRoute) {
    uint8_t z[256] = {};
    uint32_t zn = cap < sizeof z ? cap : sizeof z;
    return write_val(z, zn);
  }

  if (level == kDSolSocket) {
    switch (name) {
      case kDSoError: {
        int lerr = 0;
        socklen_t llen = sizeof lerr;
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &lerr, &llen) != 0)
          return Sys::fail(d::err(errno));
        int derr = lerr ? d::err(lerr) : 0;
        return write_val(&derr, 4);
      }
      case kDSoType:      return forward(SOL_SOCKET, SO_TYPE);
      case kDSoDebug:     return forward(SOL_SOCKET, SO_DEBUG);
      case kDSoAcceptConn:return forward(SOL_SOCKET, SO_ACCEPTCONN);
      case kDSoReuseAddr: return forward(SOL_SOCKET, SO_REUSEADDR);
      case kDSoKeepAlive: return forward(SOL_SOCKET, SO_KEEPALIVE);
      case kDSoDontRoute: return forward(SOL_SOCKET, SO_DONTROUTE);
      case kDSoBroadcast: return forward(SOL_SOCKET, SO_BROADCAST);
      case kDSoOobInline: return forward(SOL_SOCKET, SO_OOBINLINE);
      case kDSoReusePort: return forward(SOL_SOCKET, SO_REUSEPORT);
      case kDSoTimestamp: return forward(SOL_SOCKET, SO_TIMESTAMP);
      case kDSoSndBuf:    return forward(SOL_SOCKET, SO_SNDBUF);
      case kDSoRcvBuf:    return forward(SOL_SOCKET, SO_RCVBUF);
      case kDSoSndLowat:  return forward(SOL_SOCKET, SO_SNDLOWAT);
      case kDSoRcvLowat:  return forward(SOL_SOCKET, SO_RCVLOWAT);
      case kDSoNRead: {
        int avail = 0;
        if (ioctl(fd, FIONREAD, &avail) != 0) return Sys::fail(d::err(errno));
        return write_val(&avail, 4);
      }
      case kDSoNoSigPipe: {
        int v = meta.nosigpipe ? 1 : 0;
        return write_val(&v, 4);
      }
      case kDSoSndTimeo:
      case kDSoRcvTimeo: {
        struct timeval ltv{};
        socklen_t llen = sizeof ltv;
        int lname = (name == kDSoSndTimeo) ? SO_SNDTIMEO : SO_RCVTIMEO;
        if (::getsockopt(fd, SOL_SOCKET, lname, &ltv, &llen) != 0) return Sys::fail(d::err(errno));
        struct { int64_t sec; int32_t usec; int32_t pad; } dtv{ltv.tv_sec, static_cast<int32_t>(ltv.tv_usec), 0};
        return write_val(&dtv, sizeof dtv);
      }
      case kDSoLingerTicks:
      case kDSoLingerSec: {
        struct linger lg{};
        socklen_t llen = sizeof lg;
        if (::getsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, &llen) != 0) return Sys::fail(d::err(errno));
        if (name == kDSoLingerTicks) lg.l_linger *= 100;
        return write_val(&lg, sizeof lg);
      }
      default: {
        uint8_t z[256] = {};
        uint32_t zn = cap < sizeof z ? cap : sizeof z;
        ILOG(kMissing, "getsockopt SOL_SOCKET name %#x: zeroes", name);
        return write_val(z, zn);
      }
    }
  }

  // SOL_LOCAL (0) on AF_UNIX: LOCAL_PEERCRED (1), LOCAL_PEERPID (2), LOCAL_PEEREPID (3).
  if (level == 0 && meta.darwin_family == kDAfUnix) {
    if (name == 2 || name == 3) {
      int32_t pid = proc::self_pid();
      return write_val(&pid, 4);
    }
    if (name == 1) {
      uint8_t xucred[76] = {};
      uint32_t uid = proc::cred().euid;
      int16_t ngrp = 1;
      uint32_t gid = proc::cred().egid;
      memcpy(xucred + 4, &uid, 4);
      memcpy(xucred + 8, &ngrp, 2);
      memcpy(xucred + 12, &gid, 4);
      return write_val(xucred, sizeof xucred);
    }
  }

  if (level == kDIpProtoTcp) {
    switch (name) {
      case kDTcpNoDelay:      return forward(IPPROTO_TCP, TCP_NODELAY);
      case kDTcpMaxSeg:       return forward(IPPROTO_TCP, TCP_MAXSEG);
      case kDTcpNoPush:       return forward(IPPROTO_TCP, TCP_CORK);
      case kDTcpKeepAlive:    return forward(IPPROTO_TCP, TCP_KEEPIDLE);
      case kDTcpKeepIntvl:    return forward(IPPROTO_TCP, TCP_KEEPINTVL);
      case kDTcpKeepCnt:      return forward(IPPROTO_TCP, TCP_KEEPCNT);
      case kDTcpNotSentLowat: return forward(IPPROTO_TCP, TCP_NOTSENT_LOWAT);
      default: break;
    }
  }

  if (level == kDIpProtoIp) {
    switch (name) {
      case kDIpTos:       return forward(IPPROTO_IP, IP_TOS);
      case kDIpTtl:       return forward(IPPROTO_IP, IP_TTL);
      case kDIpMcastTtl:  return forward(IPPROTO_IP, IP_MULTICAST_TTL);
      case kDIpMcastLoop: return forward(IPPROTO_IP, IP_MULTICAST_LOOP);
      case kDIpBoundIf:   return write_val(&meta.bound_if, 4);
      case kDIpPktInfo:   { int v = meta.ip_pktinfo ? 1 : 0; return write_val(&v, 4); }
      case kDIpRecvIf:    { int v = meta.ip_recvif ? 1 : 0; return write_val(&v, 4); }
      default: break;
    }
  }

  if (level == kDIpProtoIpv6) {
    switch (name) {
      case kDIpv6UnicastHops: return forward(IPPROTO_IPV6, IPV6_UNICAST_HOPS);
      case kDIpv6McastHops:   return forward(IPPROTO_IPV6, IPV6_MULTICAST_HOPS);
      case kDIpv6McastLoop:   return forward(IPPROTO_IPV6, IPV6_MULTICAST_LOOP);
      case kDIpv6V6Only:      return forward(IPPROTO_IPV6, IPV6_V6ONLY);
      case kDIpv6TClass:      return forward(IPPROTO_IPV6, IPV6_TCLASS);
      case kDIpv6RecvPktInfo: { int v = meta.ipv6_recv_pktinfo ? 1 : 0; return write_val(&v, 4); }
      case kDIpv6BoundIf:     return write_val(&meta.bound_if, 4);
      default: break;
    }
  }

  uint8_t z[256] = {};
  uint32_t zn = cap < sizeof z ? cap : sizeof z;
  ILOG(kMissing, "getsockopt level %d name %#x: zeroes", level, name);
  return write_val(z, zn);
}

// ---- Socket / interface ioctls ---------------------------------------------------------

bool ioctl_call(int fd, uint32_t req, uint64_t arg, Sys* out) {
  (void)fd;
  switch (req) {
    case 0xc00c6924u: {  // SIOCGIFCONF (packed 12-byte struct ifconf: i32 len, u64 buf)
      int32_t buf_len = 0;
      uint64_t buf_ptr = 0;
      if (!copy_from_guest(&buf_len, arg, 4) || !copy_from_guest(&buf_ptr, arg + 4, 8)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      HostNet hn = get_host_net();
      uint8_t recs[2][32] = {};
      memcpy(recs[0], "lo0", 3);
      fill_darwin_sin(recs[0] + 16, htonl(INADDR_LOOPBACK));
      memcpy(recs[1], "en0", 3);
      fill_darwin_sin(recs[1] + 16, hn.ipv4);

      if (!buf_ptr) {
        int32_t total = 64;
        copy_to_guest(arg, &total, 4);
        *out = Sys::ok();
        return true;
      }
      int32_t count = buf_len / 32;
      if (count > 2) count = 2;
      if (count < 0) count = 0;
      int32_t written = count * 32;
      if (written > 0 && !copy_to_guest(buf_ptr, recs, static_cast<size_t>(written))) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      copy_to_guest(arg, &written, 4);
      *out = Sys::ok();
      return true;
    }
    case 0xc0206911u:    // SIOCGIFFLAGS
    case 0x80206910u:    // SIOCSIFFLAGS
    case 0xc0206921u:    // SIOCGIFADDR
    case 0xc0206922u:    // SIOCGIFDSTADDR
    case 0xc0206923u:    // SIOCGIFBRDADDR
    case 0xc0206925u:    // SIOCGIFNETMASK
    case 0xc0206917u:    // SIOCGIFMETRIC
    case 0xc0206933u:    // SIOCGIFMTU
    case 0xc0206944u:    // SIOCGIFDEVMTU
    case 0xc020695bu:    // SIOCGIFCAP
    case 0xc02069adu:    // SIOCGIFFUNCTIONALTYPE
    case 0x8933u: {      // SIOCGIFINDEX (compat)
      uint8_t ifr[32];
      if (!copy_from_guest(ifr, arg, sizeof ifr)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      char name[IFNAMSIZ + 1];
      memcpy(name, ifr, IFNAMSIZ);
      name[IFNAMSIZ] = 0;
      uint32_t idx = 0;
      if (!resolve_ifname(name, &idx)) {
        *out = Sys::fail(d::ENXIO_);
        return true;
      }
      HostNet hn = get_host_net();
      const bool lo = (idx == kIfIndexLo0);
      memset(ifr + 16, 0, 16);
      switch (req) {
        case 0xc0206911u: {  // SIOCGIFFLAGS
          uint16_t fl = static_cast<uint16_t>(lo ? kDLo0Flags : kDEn0Flags);
          memcpy(ifr + 16, &fl, 2);
          break;
        }
        case 0x80206910u:  // SIOCSIFFLAGS
          *out = Sys::ok();
          return true;
        case 0xc0206921u:  // SIOCGIFADDR
          fill_darwin_sin(ifr + 16, lo ? htonl(INADDR_LOOPBACK) : hn.ipv4);
          break;
        case 0xc0206922u:  // SIOCGIFDSTADDR
          if (!lo) { *out = Sys::fail(kDEaddrNotAvail); return true; }
          fill_darwin_sin(ifr + 16, htonl(INADDR_LOOPBACK));
          break;
        case 0xc0206923u:  // SIOCGIFBRDADDR
          if (lo) { *out = Sys::fail(kDEaddrNotAvail); return true; }
          fill_darwin_sin(ifr + 16, hn.bcast);
          break;
        case 0xc0206925u:  // SIOCGIFNETMASK
          fill_darwin_sin(ifr + 16, lo ? htonl(0xff000000u) : hn.mask);
          break;
        case 0xc0206917u:  // SIOCGIFMETRIC
          break;  // 0
        case 0xc0206933u: {  // SIOCGIFMTU
          int32_t mtu = static_cast<int32_t>(lo ? 16384u : hn.mtu);
          memcpy(ifr + 16, &mtu, 4);
          break;
        }
        case 0xc0206944u: {  // SIOCGIFDEVMTU
          int32_t mtu = static_cast<int32_t>(lo ? 16384u : hn.mtu);
          int32_t vals[3] = {mtu, 68, mtu};
          memcpy(ifr + 16, vals, 12);
          break;
        }
        case 0xc020695bu:  // SIOCGIFCAP
          break;  // zeroes
        case 0xc02069adu: {  // SIOCGIFFUNCTIONALTYPE
          uint32_t ft = lo ? kDIfrTypeLoopback : kDIfrTypeWifiInfra;
          memcpy(ifr + 16, &ft, 4);
          break;
        }
        case 0x8933u: {  // SIOCGIFINDEX
          memcpy(ifr + 16, &idx, 4);
          break;
        }
      }
      if (!copy_to_guest(arg, ifr, sizeof ifr)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      *out = Sys::ok();
      return true;
    }
    case 0xc02c6938u:  // SIOCGIFMEDIA
    case 0xc02c6948u: {  // SIOCGIFXMEDIA
      uint8_t mr[44];
      if (!copy_from_guest(mr, arg, sizeof mr)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      char name[IFNAMSIZ + 1];
      memcpy(name, mr, IFNAMSIZ);
      name[IFNAMSIZ] = 0;
      uint32_t idx = 0;
      if (!resolve_ifname(name, &idx)) {
        *out = Sys::fail(d::ENXIO_);
        return true;
      }
      if (idx == kIfIndexLo0) {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      // IFM_ETHER (0x20) | IFM_1000_T (0x10) | IFM_FDX (0x100000)
      int32_t active = 0x100030;
      int32_t mask = 0;
      int32_t status = 3;  // IFM_AVALID | IFM_ACTIVE
      int32_t in_count = 0;
      uint64_t ulist = 0;
      memcpy(&in_count, mr + 32, 4);
      memcpy(&ulist, mr + 36, 8);
      if (in_count > 0 && ulist) copy_to_guest(ulist, &active, 4);
      int32_t out_count = 1;
      memcpy(mr + 16, &active, 4);
      memcpy(mr + 20, &mask, 4);
      memcpy(mr + 24, &status, 4);
      memcpy(mr + 28, &active, 4);
      memcpy(mr + 32, &out_count, 4);
      if (!copy_to_guest(arg, mr, sizeof mr)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      *out = Sys::ok();
      return true;
    }
    case 0xc1206949u:  // SIOCGIFAFLAG_IN6
    case 0xc1206951u: {  // SIOCGIFALIFETIME_IN6
      // Leave flags/lifetimes zero (valid, non-deprecated, non-tentative IPv6 address).
      *out = Sys::ok();
      return true;
    }
    default:
      return false;
  }
}

// ---- CTL_NET sysctls -------------------------------------------------------------------

bool sysctl_net(const int* name, unsigned namelen, uint64_t oldp, uint64_t oldlenp,
                uint64_t newp, uint64_t newlen, Sys* out) {
  (void)newp;
  (void)newlen;
  if (namelen < 2 || name[0] != kDCtlNet) return false;
  // {CTL_NET, PF_LINK (18), NETLINK_GENERIC (0), IFMIB_SYSTEM (1), IFMIB_IFCOUNT (1)}
  if (name[1] == kDAfLink && namelen == 5 && name[2] == 0 && name[3] == 1 && name[4] == 1) {
    if (!oldlenp) { *out = Sys::ok(); return true; }
    uint64_t cap = 0;
    if (!copy_from_guest(&cap, oldlenp, 8)) { *out = Sys::fail(d::EFAULT_); return true; }
    uint64_t len = 4;
    if (oldp) {
      if (cap < 4) { *out = Sys::fail(d::ENOMEM_); return true; }
      int32_t cnt = 2;
      if (!copy_to_guest(oldp, &cnt, 4)) { *out = Sys::fail(d::EFAULT_); return true; }
    }
    copy_to_guest(oldlenp, &len, 8);
    *out = Sys::ok();
    return true;
  }
  if (name[1] != kDAfRoute || namelen < 6) return false;

  int af = name[3];
  int op = name[4];
  HostNet hn = get_host_net();

  alignas(8) uint8_t buf[4096];
  BufWriter w{buf, sizeof buf};

  if (op == kDNetRtIfList || op == kDNetRtIfList2) {
    bool v2 = (op == kDNetRtIfList2);
    static const uint8_t kLo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t kMask128[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    static const uint8_t kMask64[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                        0, 0, 0, 0, 0, 0, 0, 0};

    // lo0 (index 1)
    emit_ifinfo(w, kIfIndexLo0, v2, hn);
    if (af == 0 || af == kDAfInet) {
      emit_ifa_v4(w, kIfIndexLo0, htonl(INADDR_LOOPBACK), htonl(0xff000000u), htonl(INADDR_LOOPBACK));
    }
    if (af == 0 || af == kDAfInet6) {
      emit_ifa_v6(w, kIfIndexLo0, kLo6, kMask128);
    }

    // en0 (index 2)
    emit_ifinfo(w, kIfIndexEn0, v2, hn);
    if (af == 0 || af == kDAfInet) {
      emit_ifa_v4(w, kIfIndexEn0, hn.ipv4, hn.mask, hn.bcast);
    }
    if ((af == 0 || af == kDAfInet6) && hn.has_ipv6) {
      emit_ifa_v6(w, kIfIndexEn0, hn.ipv6, kMask64);
    }
  } else if (op == kDNetRtDump || op == kDNetRtFlags || op == kDNetRtDump2) {
    bool v2 = (op == kDNetRtDump2);
    if (af == 0 || af == kDAfInet) {
      // Default route 0.0.0.0/0 -> gateway via en0.
      emit_route_v4(w, v2, kIfIndexEn0, kDRtfUp | kDRtfGateway | kDRtfStatic | kDRtfGlobal,
                    0, hn.gw, 0, hn.ipv4, true);
      // Loopback host route 127.0.0.1 via lo0.
      emit_route_v4(w, v2, kIfIndexLo0, kDRtfUp | kDRtfHost | kDRtfLocal,
                    htonl(INADDR_LOOPBACK), htonl(INADDR_LOOPBACK), htonl(0xffffffffu),
                    htonl(INADDR_LOOPBACK), false);
    }
  } else if (op == kDNetRtStat) {
    w.append_zero(12);  // struct rtstat
  } else {
    return false;
  }

  if (!oldlenp) {
    *out = Sys::ok();
    return true;
  }
  uint64_t cap = 0;
  if (!copy_from_guest(&cap, oldlenp, 8)) {
    *out = Sys::fail(d::EFAULT_);
    return true;
  }
  uint64_t total = w.used;
  if (!oldp) {
    copy_to_guest(oldlenp, &total, 8);
    *out = Sys::ok();
    return true;
  }
  if (cap < total) {
    copy_to_guest(oldlenp, &total, 8);
    *out = Sys::fail(d::ENOMEM_);
    return true;
  }
  if (total && !copy_to_guest(oldp, buf, total)) {
    *out = Sys::fail(d::EFAULT_);
    return true;
  }
  copy_to_guest(oldlenp, &total, 8);
  *out = Sys::ok();
  return true;
}

// ---- NECP syscalls ---------------------------------------------------------------------

Sys necp_open(const uint64_t* a) {
  (void)a;
  int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (fd < 0) return Sys::fail(d::err(errno));

  Hold h(g_lock);
  if (!g_necp) {
    g_necp = static_cast<NecpFd*>(calloc(kMaxNecpFds, sizeof(NecpFd)));
    if (!g_necp) {
      close(fd);
      return Sys::fail(d::ENOMEM_);
    }
  }
  int slot = -1;
  for (int i = 0; i < kMaxNecpFds; ++i) {
    if (!g_necp[i].used) {
      slot = i;
      break;
    }
  }
  if (slot < 0) {
    close(fd);
    return Sys::fail(d::ENOMEM_);
  }
  if (fd < kMaxTrackedFds) {
    FdMeta* m = fd_meta_ensure(fd);
    if (!m) {
      close(fd);
      return Sys::fail(d::ENOMEM_);
    }
    *m = {};
    m->kind = SockKind::kNecp;
    m->necp_slot_p1 = static_cast<uint8_t>(slot + 1);
  }
  g_necp[slot].used = true;
  g_necp[slot].refs = 1;
  for (auto& c : g_necp[slot].clients) c.used = false;
  return Sys::ok(static_cast<uint64_t>(fd));
}

Sys necp_client_action(const uint64_t* a) {
  // necp_client_action(necp_fd, action, client_id, client_id_len, buffer, buffer_size)
  int fd = static_cast<int>(a[0]);
  uint32_t action = static_cast<uint32_t>(a[1]);
  uint64_t cid_ptr = a[2];
  size_t cid_len = static_cast<size_t>(a[3]);
  uint64_t buf_ptr = a[4];
  size_t buf_size = static_cast<size_t>(a[5]);

  int slot = -1;
  if (g_fds_any.load(std::memory_order_acquire)) {
    Hold h(g_lock);
    if (g_necp) {
      if (FdMeta* m = fd_meta_get(fd); m && m->kind == SockKind::kNecp && m->necp_slot_p1 > 0)
        slot = static_cast<int>(m->necp_slot_p1) - 1;
    }
  }
  if (slot < 0 || slot >= kMaxNecpFds) return Sys::fail(d::EBADF_);

  // Action 9 (COPY_INTERFACE) does not need an existing client; client_id carries uint32_t ifindex.
  if (action == 9) {
    if (!cid_ptr || cid_len < 4) return Sys::fail(d::EINVAL_);
    uint32_t ifidx = 0;
    if (!copy_from_guest(&ifidx, cid_ptr, 4)) return Sys::fail(d::EFAULT_);
    if (ifidx != kIfIndexLo0 && ifidx != kIfIndexEn0) return Sys::fail(d::ENOENT_);
    HostNet hn = get_host_net();
    uint8_t details[116];
    fill_necp_interface_details(ifidx, hn, details);
    size_t n = buf_size < sizeof details ? buf_size : sizeof details;
    if (buf_ptr && n && !copy_to_guest(buf_ptr, details, n)) return Sys::fail(d::EFAULT_);
    return Sys::ok(0);
  }

  switch (action) {
    case 1: {  // NECP_CLIENT_ACTION_ADD
      if (!cid_ptr || cid_len != 16) return Sys::fail(d::EINVAL_);
      uint8_t params[kMaxNecpParams];
      uint32_t plen = 0;
      if (buf_ptr && buf_size > 0) {
        plen = static_cast<uint32_t>(buf_size < kMaxNecpParams ? buf_size : kMaxNecpParams);
        if (!copy_from_guest(params, buf_ptr, plen)) return Sys::fail(d::EFAULT_);
      }
      uint8_t new_id[16];
      generate_uuid(new_id);
      bool local = necp_params_want_local(params, plen);
      {
        Hold h(g_lock);
        NecpFd& nf = g_necp[slot];
        int ci = -1;
        for (int i = 0; i < kMaxNecpClients; ++i) {
          if (!nf.clients[i].used) { ci = i; break; }
        }
        if (ci < 0) return Sys::fail(d::ENOMEM_);
        NecpClient& c = nf.clients[ci];
        c.used = true;
        memcpy(c.id, new_id, 16);
        if (plen) memcpy(c.params, params, plen);
        c.params_len = plen;
        c.is_local = local;
        c.result_dirty = true;
        c.has_flow = false;
        memset(c.flow_id, 0, 16);
      }
      if (!copy_to_guest(cid_ptr, new_id, 16)) return Sys::fail(d::EFAULT_);
      return Sys::ok(0);
    }
    case 2: {  // NECP_CLIENT_ACTION_REMOVE
      if (!cid_ptr || cid_len != 16) return Sys::fail(d::EINVAL_);
      uint8_t cid[16];
      if (!copy_from_guest(cid, cid_ptr, 16)) return Sys::fail(d::EFAULT_);
      Hold h(g_lock);
      NecpFd& nf = g_necp[slot];
      for (auto& c : nf.clients) {
        if (c.used && memcmp(c.id, cid, 16) == 0) {
          c.used = false;
          return Sys::ok(0);
        }
      }
      return Sys::fail(d::ENOENT_);
    }
    case 3: {  // NECP_CLIENT_ACTION_COPY_PARAMETERS
      if (!cid_ptr || cid_len != 16) return Sys::fail(d::EINVAL_);
      uint8_t cid[16];
      if (!copy_from_guest(cid, cid_ptr, 16)) return Sys::fail(d::EFAULT_);
      uint8_t params[kMaxNecpParams];
      uint32_t plen = 0;
      bool found = false;
      {
        Hold h(g_lock);
        for (auto& c : g_necp[slot].clients) {
          if (c.used && memcmp(c.id, cid, 16) == 0) {
            plen = c.params_len;
            if (plen) memcpy(params, c.params, plen);
            found = true;
            break;
          }
        }
      }
      if (!found) return Sys::fail(d::ENOENT_);
      if (buf_size < plen) return Sys::fail(d::ENOMEM_);
      if (plen && (!buf_ptr || !copy_to_guest(buf_ptr, params, plen))) return Sys::fail(d::EFAULT_);
      return Sys::ok(plen);
    }
    case 4:    // NECP_CLIENT_ACTION_COPY_RESULT
    case 16: { // NECP_CLIENT_ACTION_COPY_UPDATED_RESULT
      if (!cid_ptr || cid_len != 16) return Sys::fail(d::EINVAL_);
      uint8_t cid[16];
      if (!copy_from_guest(cid, cid_ptr, 16)) return Sys::fail(d::EFAULT_);
      NecpClient snap{};
      bool found = false;
      {
        Hold h(g_lock);
        for (auto& c : g_necp[slot].clients) {
          if (c.used && memcmp(c.id, cid, 16) == 0) {
            snap = c;
            if (action == 16 && !c.result_dirty) return Sys::ok(0);
            c.result_dirty = false;
            found = true;
            break;
          }
        }
      }
      if (!found) return Sys::fail(d::ENOENT_);
      HostNet hn = get_host_net();
      uint8_t res[512];
      size_t rlen = build_necp_result(snap, hn, res, sizeof res);
      if (buf_size < rlen) return Sys::fail(d::ENOMEM_);
      if (!buf_ptr || !copy_to_guest(buf_ptr, res, rlen)) return Sys::fail(d::EFAULT_);
      return Sys::ok(rlen);
    }
    case 5: {  // NECP_CLIENT_ACTION_COPY_LIST
      uint8_t out[4 + kMaxNecpClients * 16];
      uint32_t count = 0;
      {
        Hold h(g_lock);
        for (auto& c : g_necp[slot].clients) {
          if (c.used) {
            memcpy(out + 4 + count * 16, c.id, 16);
            ++count;
          }
        }
      }
      memcpy(out, &count, 4);
      size_t need = 4 + static_cast<size_t>(count) * 16;
      size_t n = buf_size < need ? buf_size : need;
      if (buf_ptr && n && !copy_to_guest(buf_ptr, out, n)) return Sys::fail(d::EFAULT_);
      return Sys::ok(n);
    }
    case 6:    // NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE (no Skywalk nexus -> BSD sockets)
    case 8:    // NECP_CLIENT_ACTION_COPY_AGENT
      return Sys::fail(d::ENOENT_);
    case 13:   // NECP_CLIENT_ACTION_MAP_SYSCTLS
      return Sys::fail(d::ENOTSUP_);
    case 15:   // NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE
      return Sys::fail(d::EAGAIN_);
    case 17: { // NECP_CLIENT_ACTION_ADD_FLOW
      if (!cid_ptr || cid_len != 16) return Sys::fail(d::EINVAL_);
      uint8_t cid[16];
      if (!copy_from_guest(cid, cid_ptr, 16)) return Sys::fail(d::EFAULT_);
      uint8_t flow_id[16] = {};
      if (buf_ptr && buf_size >= 32) {
        // struct necp_client_add_flow: agent_uuid[16] at 0, registration_id[16] at 16.
        if (!copy_from_guest(flow_id, buf_ptr + 16, 16)) return Sys::fail(d::EFAULT_);
      }
      bool all_zero = true;
      for (uint8_t b : flow_id)
        if (b) { all_zero = false; break; }
      if (all_zero) {
        generate_uuid(flow_id);
        if (buf_ptr && buf_size >= 32) copy_to_guest(buf_ptr + 16, flow_id, 16);
      }
      Hold h(g_lock);
      for (auto& c : g_necp[slot].clients) {
        if (c.used && memcmp(c.id, cid, 16) == 0) {
          c.has_flow = true;
          memcpy(c.flow_id, flow_id, 16);
          c.result_dirty = true;
          return Sys::ok(0);
        }
      }
      return Sys::fail(d::ENOENT_);
    }
    case 18: { // NECP_CLIENT_ACTION_REMOVE_FLOW
      if (cid_ptr && cid_len == 16) {
        uint8_t cid[16];
        if (copy_from_guest(cid, cid_ptr, 16)) {
          Hold h(g_lock);
          for (auto& c : g_necp[slot].clients) {
            if (c.used && memcmp(c.id, cid, 16) == 0) {
              c.has_flow = false;
              break;
            }
          }
        }
      }
      return Sys::ok(0);
    }
    case 7:    // NECP_CLIENT_ACTION_AGENT
    case 10:   // NECP_CLIENT_ACTION_SET_STATISTICS
    case 12:   // NECP_CLIENT_ACTION_AGENT_USE
    case 14:   // NECP_CLIENT_ACTION_UPDATE_CACHE
    case 19:   // NECP_CLIENT_ACTION_CLAIM
      return Sys::ok(0);
    case 11:   // NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS
    case 20: { // NECP_CLIENT_ACTION_SIGN
      if (buf_ptr && buf_size > 0) {
        uint8_t z[256] = {};
        size_t n = buf_size < sizeof z ? buf_size : sizeof z;
        copy_to_guest(buf_ptr, z, n);
      }
      return Sys::ok(0);
    }
    default:
      ILOG(kMissing, "necp_client_action op %u", action);
      return Sys::ok(0);
  }
}

Sys necp_match_policy(const uint64_t* a) {
  // necp_match_policy(parameters*, parameters_size, necp_aggregate_result*)
  constexpr size_t kAggSize = 688;  // verified against live arm64 XNU
  if (!a[2]) return Sys::fail(d::EINVAL_);
  uint8_t res[kAggSize] = {};
  uint32_t routing_result = 1;  // NECP_KERNEL_POLICY_RESULT_PASS
  uint32_t routing_param = 0;
  uint32_t routed_if = kIfIndexEn0;
  uint32_t policy_id = 1;
  memcpy(res + 0x00, &routing_result, 4);
  memcpy(res + 0x04, &routing_param, 4);
  memcpy(res + 0x10, &routed_if, 4);
  memcpy(res + 0x14, &policy_id, 4);
  if (!copy_to_guest(a[2], res, sizeof res)) return Sys::fail(d::EFAULT_);
  return Sys::ok(0);
}

Sys necp_session_open(const uint64_t* a) {
  (void)a;
  int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (fd < 0) return Sys::fail(d::err(errno));
  if (fd < kMaxTrackedFds) {
    Hold h(g_lock);
    if (FdMeta* m = fd_meta_ensure(fd)) {
      *m = {};
      m->kind = SockKind::kNecpSession;
    }
  }
  return Sys::ok(static_cast<uint64_t>(fd));
}

Sys necp_session_action(const uint64_t* a) {
  // necp_session_action(fd, action, in_buf, in_len, out_buf, out_len)
  uint32_t action = static_cast<uint32_t>(a[1]);
  uint64_t out_ptr = a[4];
  size_t out_len = static_cast<size_t>(a[5]);
  if (action == 1 /* ADD */ && out_ptr && out_len >= 4) {
    uint32_t id = g_necp_policy_id.fetch_add(1, std::memory_order_relaxed) + 1;
    if (!copy_to_guest(out_ptr, &id, 4)) return Sys::fail(d::EFAULT_);
  } else if ((action == 5 /* LIST_ALL */ || action == 11 /* DUMP_ALL */) && out_ptr && out_len >= 4) {
    uint32_t zero = 0;
    if (!copy_to_guest(out_ptr, &zero, 4)) return Sys::fail(d::EFAULT_);
  }
  return Sys::ok(0);
}

// ---- Lifecycle hooks -------------------------------------------------------------------

void on_close(int fd) {
  if (fd < 0 || fd >= kMaxTrackedFds || !g_fds_any.load(std::memory_order_acquire)) return;
  Hold h(g_lock);
  FdMeta* mp = fd_meta_get(fd);
  if (!mp) return;
  FdMeta& m = *mp;
  if (g_necp && m.kind == SockKind::kNecp && m.necp_slot_p1 > 0 && m.necp_slot_p1 <= kMaxNecpFds) {
    NecpFd& nf = g_necp[m.necp_slot_p1 - 1];
    if (nf.used && --nf.refs <= 0) {
      nf.used = false;
      nf.refs = 0;
      for (auto& c : nf.clients) c.used = false;
    }
  }
  m = {};
}

void on_dup(int oldfd, int newfd) {
  if (newfd < 0 || newfd >= kMaxTrackedFds) return;
  if (oldfd == newfd) return;
  if (!g_fds_any.load(std::memory_order_acquire)) return;
  on_close(newfd);
  if (oldfd < 0 || oldfd >= kMaxTrackedFds) return;
  Hold h(g_lock);
  FdMeta* src = fd_meta_get(oldfd);
  if (!src) return;
  if (src->kind == SockKind::kNone && !src->nosigpipe && !src->ip_recvif && !src->ip_pktinfo &&
      !src->ipv6_recv_pktinfo && !src->dns_redirected && !src->bound_if)
    return;
  FdMeta* dst = fd_meta_ensure(newfd);
  if (!dst) return;
  *dst = *src;
  if (g_necp && dst->kind == SockKind::kNecp && dst->necp_slot_p1 > 0 &&
      dst->necp_slot_p1 <= kMaxNecpFds) {
    g_necp[dst->necp_slot_p1 - 1].refs++;
  }
}

void reset_after_fork() {
  new (&g_lock) Lock();
}

}  // namespace idroid::net
