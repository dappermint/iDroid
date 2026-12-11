// SPDX-License-Identifier: GPL-3.0-or-later

#include "loader.h"
#include "identity.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <alloca.h>
#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "gpu.h"
#include "log.h"
#include "path.h"
#include "signals.h"
#include "trap.h"
#include "vm.h"

namespace idroid::loader {

SharedCache g_cache;

namespace {

struct CacheMapping { uint64_t addr, size, file_off; uint32_t max_prot, init_prot; };

// Pre-parsed shared cache layout captured during the first full map_shared_cache() and
// inherited across fork(). Read-only/RX subcache segments + the read-only dynamic region
// stay mapped across exec_image(); only the writable segments (3 .dylddata files on iOS
// 27) are remapped fresh per process.
constexpr int kMaxWrFiles = 64;
constexpr int kMaxWrMaps = 256;
constexpr int kMaxRoRanges = 256;

struct WrMap {
  uint64_t addr, size, file_off;
  uint32_t init_prot;
  int file_idx;
};

char g_cache_dir[256];

// The cache's main file as the guest names it: in g_cache_dir, wherever that is.
const char* cache_guest_path() {
  static char p[320];
  snprintf(p, sizeof p, "%s/dyld_shared_cache_arm64e", g_cache_dir);
  return p;
}
char g_wr_files[kMaxWrFiles][path::kMax];
int g_nwr_files = 0;
WrMap g_wr_maps[kMaxWrMaps];
int g_nwr_maps = 0;
vm::Range g_ro_ranges[kMaxRoRanges];
int g_nro_ranges = 0;
bool g_cache_ready = false;
bool g_cache_overflow = false;

template <typename T>
T rd(const uint8_t* p) {
  T v;
  memcpy(&v, p, sizeof v);
  return v;
}

bool is_cache_file(const char* name) {
  static const char kPrefix[] = "dyld_shared_cache_arm64e";
  if (strncmp(name, kPrefix, sizeof kPrefix - 1) != 0) return false;
  const char* dot = strrchr(name, '.');
  if (!dot) return true;
  return strcmp(dot, ".atlas") != 0 && strcmp(dot, ".symbols") != 0 &&
         strcmp(dot, ".map") != 0 && strcmp(dot, ".json") != 0;
}

int to_host_prot(uint32_t p) {
  int r = 0;
  if (p & 1) r |= PROT_READ;
  if (p & 2) r |= PROT_WRITE;
  if (p & 4) r |= PROT_EXEC;
  return r;
}

void map_cache_file(const char* host_path, bool first) {
  int fd = open(host_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) fatal("open %s: %s", host_path, strerror(errno));
  uint8_t hdr[0x200];
  if (pread(fd, hdr, sizeof hdr, 0) != sizeof hdr || memcmp(hdr, "dyld_v1", 7) != 0) {
    close(fd);
    return;
  }
  int wr_file_idx = -1;
  uint32_t moff = rd<uint32_t>(hdr + 0x10), mcount = rd<uint32_t>(hdr + 0x14);
  for (uint32_t i = 0; i < mcount; ++i) {
    uint8_t m[32];
    if (pread(fd, m, sizeof m, moff + i * 32) != sizeof m) fatal("short read %s", host_path);
    CacheMapping cm{rd<uint64_t>(m), rd<uint64_t>(m + 8), rd<uint64_t>(m + 16),
                    rd<uint32_t>(m + 24), rd<uint32_t>(m + 28)};
    if (!vm::range_in_guest(cm.addr, cm.size)) fatal("cache mapping %#llx outside the guest", (unsigned long long)cm.addr);
    // __TPRO_CONST and __DATA_CONST start read-only; dyld makes them writable with
    // mprotect when it must. TPRO hardware is not there: dyld is told so (no
    // dyld_hw_tpro in apple[]).
    void* r = mmap(reinterpret_cast<void*>(cm.addr), cm.size, to_host_prot(cm.init_prot),
                   MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(cm.file_off));
    if (r == MAP_FAILED) fatal("map %s @%#llx: %s", host_path, (unsigned long long)cm.addr, strerror(errno));
    vm::mark(cm.addr, cm.size, true);
    if (first && (!g_cache.base || cm.addr < g_cache.base)) g_cache.base = cm.addr;
    if ((cm.addr & (vm::kPage - 1)) || (cm.size & (vm::kPage - 1))) {
      g_cache_overflow = true;
    } else if ((cm.max_prot & 2) || (cm.init_prot & 2)) {
      if (wr_file_idx < 0) {
        if (g_nwr_files < kMaxWrFiles) {
          wr_file_idx = g_nwr_files++;
          snprintf(g_wr_files[wr_file_idx], sizeof g_wr_files[0], "%s", host_path);
        } else {
          g_cache_overflow = true;
        }
      }
      if (wr_file_idx >= 0 && g_nwr_maps < kMaxWrMaps) {
        g_wr_maps[g_nwr_maps++] = {cm.addr, cm.size, cm.file_off, cm.init_prot, wr_file_idx};
      } else {
        g_cache_overflow = true;
      }
    } else {
      if (g_nro_ranges < kMaxRoRanges) {
        g_ro_ranges[g_nro_ranges++] = {cm.addr, cm.addr + vm::round_up(cm.size)};
      } else {
        g_cache_overflow = true;
      }
    }
    ILOG(kLoad, "cache %s: %#llx+%#llx prot %u", strrchr(host_path, '/') + 1,
         (unsigned long long)cm.addr, (unsigned long long)cm.size, cm.init_prot);
  }
  if (first) {
    memcpy(g_cache.uuid, hdr + 0x58, 16);
    // dyldInCacheMH / dyldInCacheEntry (dyld_cache_header offsets 0x78/0x80, dyld-1378)
    g_cache.dyld_mh = rd<uint64_t>(hdr + 0x78);
    g_cache.dyld_entry = rd<uint64_t>(hdr + 0x80);
    g_cache.size = rd<uint64_t>(hdr + 0xE8);  // sharedRegionSize
    g_cache.dynamic_offset = rd<uint64_t>(hdr + 0x1F0);
    g_cache.dynamic_size = rd<uint64_t>(hdr + 0x1F8);
    struct stat st;
    fstat(fd, &st);
    // As the guest's stat reports it: dyld compares the two.
    g_cache.dev = static_cast<uint32_t>(trap::volume_dev(host_path));
    g_cache.ino = st.st_ino;
  }
  close(fd);
}

// The cache's dynamic region: on iOS launchd's dyld builds it and the kernel copies it
// next to the cache. Layout (dyld-1378 DynamicRegion, v3): magic[16], FileIdTuple
// {fsid_t, fsobj_id_t}, u32 osCryptexPathOffset, u32 cachePathOffset, u64 pad,
// u128 systemWideFunctionVariantFlags, u128 processorFunctionVariantFlags; strings after.
void make_dynamic_region(const char* guest_dir) {
  if (!g_cache.dynamic_offset || !g_cache.dynamic_size) return;
  uint64_t addr = g_cache.base + g_cache.dynamic_offset;
  uint64_t len = vm::round_up(g_cache.dynamic_size);
  if (mmap(reinterpret_cast<void*>(addr), len, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
    fatal("dynamic region: %s", strerror(errno));
  vm::mark(addr, len, true);
  auto* p = reinterpret_cast<uint8_t*>(addr);
  memcpy(p, "dyld_data    v3", 16);
  uint32_t fsid[2] = {static_cast<uint32_t>(g_cache.dev), 0};
  uint32_t objid[2] = {static_cast<uint32_t>(g_cache.ino), static_cast<uint32_t>(g_cache.ino >> 32)};
  memcpy(p + 16, fsid, 8);
  memcpy(p + 24, objid, 8);
  // The OS cryptex's path is empty where the cache is on the System volume (watchOS).
  static const char kCryptex[] = "/System/Cryptexes/OS";
  bool cryptex = strncmp(guest_dir, kCryptex, sizeof kCryptex - 1) == 0;
  uint32_t cryptex_off = 80;
  memcpy(p + 32, &cryptex_off, 4);
  strcpy(reinterpret_cast<char*>(p + cryptex_off), cryptex ? kCryptex : "");
  uint32_t cache_off = 256;
  memcpy(p + 36, &cache_off, 4);
  strcpy(reinterpret_cast<char*>(p + cache_off), cache_guest_path());
  mprotect(p, len, PROT_READ);
  register_file(g_cache.dev, g_cache.ino, cache_guest_path());
}

// Where there is a GPU, the window server composites with Metal as it does on a phone:
// the two functions of QuartzCore that fwprep turned to the CPU renderer in the cache's
// file (codePatches in tools/fwprep/cache.go) get their first instructions back, in this
// process's copy of the pages. A word that is neither the patch's nor the original's is
// another cache: left alone.
void restore_metal_compositor() {
  struct Word { uint64_t addr; uint32_t patched, original; };
  static const Word kWords[] = {
      {0x184301BB4, 0x140DBE09, 0xD503237F},  // AccelServer::renderer: b sw_renderer / pacibsp
      {0x1846BA540, 0xD2800000, 0xD503237F},  // CAMetalContextCreate: mov x0, #0 / pacibsp
      {0x1846BA544, 0xD65F03C0, 0xA9BE4FF4},  //   ret / stp x20, x19, [sp, #-0x20]!
  };
  for (const Word& w : kWords) {
    auto* p = reinterpret_cast<uint32_t*>(w.addr);
    if (!vm::range_in_guest(w.addr, 4) || (*p != w.patched && *p != w.original)) {
      logf("ikernel: the cache's QuartzCore is not the one known: the window server stays on the CPU");
      return;
    }
  }
  for (const Word& w : kWords)
    if (*reinterpret_cast<uint32_t*>(w.addr) != w.original && !vm::write_code(w.addr, &w.original, 4))
      fatal("cache code at %#llx: %s", (unsigned long long)w.addr, strerror(errno));
}

// The same for a cache whose patches fwprep keeps a list of its own for (a watch's: the
// window server's two, and the face gallery left empty): fwprep wrote what its patches
// replaced into a file beside the cache when it prepared this firmware (restoreFile in
// tools/fwprep/cache.go: "uuid HEX", then "ADDRESS WORD" a line), and those words go back, in
// this process's copy of the pages. Nothing of the firmware is in ikernel for it. The file
// must be this cache's, by the UUID in the cache's header; a root without one (prepared
// before fwprep kept it) stays as it is, drawn on the CPU. Where the window server is kept
// from the GPU (--gpu-not backboardd: a GPU that draws for the apps alone), the words are
// those of fwprep's second file, which has all but the window server's (appsRestoreFile).
void restore_replaced_words(const char* host_dir) {
  char p[path::kMax];
  snprintf(p, sizeof p, "%s/%s", host_dir,
           gpu::kept_from("backboardd") ? "idroid-restore-apps" : "idroid-restore");
  int fd = open(p, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    logf("ikernel: no %s: the window server stays on the CPU", p);
    return;
  }
  char text[4096];
  ssize_t n = read(fd, text, sizeof text - 1);
  close(fd);
  if (n <= 0) return;
  text[n] = 0;
  static const char kHex[] = "0123456789abcdef";
  char uuid[40] = "uuid ";
  for (int i = 0; i < 16; i++) {
    uuid[5 + 2 * i] = kHex[g_cache.uuid[i] >> 4];
    uuid[6 + 2 * i] = kHex[g_cache.uuid[i] & 15];
  }
  uuid[37] = '\n';
  uuid[38] = 0;
  if (strncmp(text, uuid, 38) != 0) {
    logf("ikernel: %s is another cache's: the window server stays on the CPU", p);
    return;
  }
  struct Word { uint64_t addr; uint32_t word; };
  Word words[64];
  int count = 0;
  for (char* line = text + 38; *line && count < 64;) {
    char* end;
    uint64_t addr = strtoull(line, &end, 16);
    if (end == line || *end != ' ') break;
    char* word = end + 1;
    uint64_t w = strtoull(word, &end, 16);
    if (end == word || (*end != '\n' && *end != 0) || w > 0xFFFFFFFFull) break;
    if (!vm::range_in_guest(addr, 4) || (addr & 3)) {
      logf("ikernel: %s names %#llx, which is not the cache's code: nothing restored", p,
           (unsigned long long)addr);
      return;
    }
    words[count++] = {addr, static_cast<uint32_t>(w)};
    line = *end ? end + 1 : end;
  }
  for (int i = 0; i < count; i++)
    if (*reinterpret_cast<uint32_t*>(words[i].addr) != words[i].word &&
        !vm::write_code(words[i].addr, &words[i].word, 4))
      fatal("cache code at %#llx: %s", (unsigned long long)words[i].addr, strerror(errno));
  logf("ikernel: %d words of the cache restored for the GPU (%s)", count, p);
}

// Every iPhone's counter runs at 24 MHz, and the firmware's audio libraries were built
// knowing it: they turn mach_absolute_time() into seconds with a constant, 1/24000000, where
// other code asks mach_timebase_info. Where the guest's clock has another rate (the host's
// counter: 13, 19.2, 24, 38.4 or 1000 MHz) the two disagree. The haptic synthesizer takes its own
// time from the constant and an event's from the timebase: at 13 MHz every event is in its
// future, and none ever plays. The constants, literals each library keeps one of, get the
// clock's rate, in this process's copy of the pages (its children inherit it). The addresses
// are the known cache's, the literals of these values that the code next to them converts a
// time with; where one holds another value the cache is another, and none is touched. Not a
// patch of fwprep's (codePatches): the value is the device's that runs the system, and a
// cache may be prepared on another machine.
void set_counter_rate() {
  constexpr double kPhoneRate = 24000000.0;
  const double rate = static_cast<double>(commpage::frequency());
  if (rate == kPhoneRate) return;
  static const uint64_t kSecondsPerTick[] = {
      0x19F1C62F0,  // AudioToolboxCore
      0x1B2551B70,  // AudioToolbox (the haptic server and its synthesizer)
      0x1C1260F88,  // AVFAudio
      0x206EEF170,  // libAudioDSP
      0x20DB734B0,  // PHASE
      0x2265294A8,  // libEmbeddedSystemAUs
      0x22BEA84B8,  // CoreAudio
      0x22C2318F8,  // VoiceProcessor
      0x22C306EC0,  // CoreHaptics
      0x24BC61C90,  // CoreMIDI
      0x2833A3D10,  // GameControllerServer
      0x2C69B7320,  // libAudioDSPCore
  };
  static const uint64_t kTicksPerSecond[] = {
      0x19F1C5EF0,  // AudioToolboxCore
      0x1B2551A20,  // AudioToolbox
      0x1C1260F90,  // AVFAudio
      0x206EEFDD0,  // libAudioDSP
      0x2070822E8,  // AudioDSPGraph
      0x20DB73500,  // PHASE
      0x226528FE8,  // libEmbeddedSystemAUs
      0x22BEA82F8,  // CoreAudio
      0x22C231B98,  // VoiceProcessor
      0x2C0DB7CD8,  // caulk
  };
  auto holds = [](uint64_t addr, double v) {
    return vm::range_in_guest(addr, sizeof v) && !vm::is_free(addr, sizeof v) &&
           memcmp(reinterpret_cast<void*>(addr), &v, sizeof v) == 0;
  };
  bool known = true;
  for (uint64_t a : kSecondsPerTick) known = known && holds(a, 1 / kPhoneRate);
  for (uint64_t a : kTicksPerSecond) known = known && holds(a, kPhoneRate);
  if (!known) {
    logf("ikernel: the cache's audio libraries are not the ones known: their clock stays at 24 MHz");
    return;
  }
  auto put = [](uint64_t addr, double v) {
    if (!vm::write_code(addr, &v, sizeof v))
      fatal("cache constant at %#llx: %s", (unsigned long long)addr, strerror(errno));
  };
  for (uint64_t a : kSecondsPerTick) put(a, 1 / rate);
  for (uint64_t a : kTicksPerSecond) put(a, rate);
}

constexpr uint32_t kSvcInsn = 0xD4001001u;           // svc #0x80
constexpr uint32_t kMrsTpidrMask = 0xFFFFFFE0u;
constexpr uint32_t kMrsTpidrEl0 = 0xD53BD040u;       // mrs xN, tpidr_el0
constexpr uint32_t kMovFromXzr = 0xAA1F03E0u;        // mov xN, xzr

bool encode_b(uint64_t from, uint64_t to, uint32_t* out) {
  int64_t delta = static_cast<int64_t>(to - from);
  if ((delta & 3) != 0) return false;
  int64_t rel = delta >> 2;
  if (rel < -(1LL << 25) || rel >= (1LL << 25)) return false;
  *out = 0x14000000u | (static_cast<uint32_t>(rel) & 0x03FFFFFFu);
  return true;
}

// Heuristic to distinguish real `svc #0x80` instructions from accidental 0xD4001001 data
// words in __TEXT: matches only genuine Darwin arm64 syscall follower instructions.
bool is_safe_svc_next(uint32_t next) {
  return next == 0xD65F03C0u ||                      // ret
         next == 0xD65F0FFFu ||                      // retab
         next == 0xD65F0BFFu ||                      // retaa
         next == 0xD503201Fu ||                      // nop
         (next & 0xFF00001Fu) == 0x54000003u ||      // b.lo / b.cc
         (next & 0xFF00001Fu) == 0x54000002u ||      // b.hs / b.cs
         (next & 0xFFF80000u) == 0x14000000u ||      // b +<near (< 2 MiB)>
         (next & 0xFFF80000u) == 0x17F80000u ||      // b -<near (< 2 MiB)>
         (next & 0x7E00001Eu) == 0x34000000u ||      // cbz/cbnz x0/w0/x1/w1
         (next & 0x7FFFFFE0u) == 0x2A0003E0u ||      // mov xN/wN, x0/w0
         (next & 0x3F8003FFu) == 0x3100001Fu ||      // cmp/cmn x0/w0, #imm12
         (next & 0xFFC07FFFu) == 0xA8C07BFDu ||      // ldp x29, x30, [sp], #imm
         (next & 0xFFC07FFFu) == 0xA9407BFDu;        // ldp x29, x30, [sp, #imm]
}

// Atomically reserves a free guest range of `len` bytes in [min_base, vm::kNestingStart)
// within ARM64 `b` range (±120 MiB) of every site in [site_lo, site_hi), without
// overlapping [avoid_lo, avoid_hi). Returns 0 if no range fits; caller must release/unmark
// if emit_svc_trampoline() fails.
uint64_t alloc_trampoline_near(uint64_t site_lo, uint64_t site_hi, uint64_t len,
                               uint64_t min_base = vm::kSharedRegionBase,
                               uint64_t avoid_lo = 0, uint64_t avoid_hi = 0) {
  constexpr uint64_t kMaxSpan = 0x07800000ull;  // 120 MiB (< 128 MiB B limit)
  if (site_hi <= site_lo || site_hi - site_lo >= kMaxSpan) return 0;
  if (!avoid_lo || avoid_lo > site_lo) avoid_lo = site_lo;
  if (avoid_hi < site_hi) avoid_hi = site_hi;

  auto try_range = [&](uint64_t start, uint64_t limit) -> uint64_t {
    if (start < min_base) start = min_base;
    if (limit > vm::kNestingStart) limit = vm::kNestingStart;
    if (start + len > limit) return 0;
    uint64_t hint = start;
    if ((hint == vm::kAllocHint || hint == vm::kHeapRangeLo) && hint + vm::kPage + len <= limit)
      hint += vm::kPage;
    uint64_t a = vm::allocate(len, hint);
    if (!a) return 0;
    if (a >= start && a + len <= limit) return a;
    vm::mark(a, len, false);
    return 0;
  };

  if (uint64_t a = try_range(vm::round_up(avoid_hi), site_lo + kMaxSpan)) return a;
  uint64_t dn_end = site_hi > kMaxSpan ? site_hi - kMaxSpan : min_base;
  if (dn_end < min_base) dn_end = min_base;
  if (uint64_t a = try_range(dn_end, vm::round_down(avoid_lo))) return a;
  return 0;
}

void collect_svc_sites_in_range(uint64_t addr, uint64_t len, std::vector<uint64_t>& sites) {
  if (len < 8) return;
  const auto* w = reinterpret_cast<const uint32_t*>(addr);
  uint64_t nw = len / 4;
  for (uint64_t i = 0; i + 1 < nw; ++i) {
    if (w[i] == kSvcInsn && is_safe_svc_next(w[i + 1])) sites.push_back(addr + i * 4);
  }
}

void collect_segment_svc_sites(const uint8_t* seg_cmd, uint32_t cmd_size, uint64_t slide,
                               uint64_t seg_vmaddr, uint64_t seg_filesize,
                               std::vector<uint64_t>& sites) {
  uint32_t nsects = cmd_size >= 72 ? rd<uint32_t>(seg_cmd + 64) : 0;
  if (nsects == 0) {
    collect_svc_sites_in_range(seg_vmaddr, seg_filesize, sites);
    return;
  }
  uint64_t seg_end = seg_vmaddr + seg_filesize;
  for (uint32_t s = 0; s < nsects && 72 + (s + 1) * 80ull <= cmd_size; ++s) {
    const uint8_t* sect = seg_cmd + 72 + s * 80;
    uint32_t sflags = rd<uint32_t>(sect + 64);
    if (!(sflags & 0x80000400u)) continue;
    uint64_t saddr = rd<uint64_t>(sect + 32) + slide;
    uint64_t ssize = rd<uint64_t>(sect + 40);
    if (saddr < seg_vmaddr || saddr >= seg_end) continue;
    if (ssize > seg_end - saddr) ssize = seg_end - saddr;
    collect_svc_sites_in_range(saddr, ssize & ~3ull, sites);
  }
}

void rewrite_tpidr_only(uint64_t addr, uint64_t len) {
  // mrs xN, tpidrro_el0 -> mov xN, x18 (guest thread pointer lives in x18);
  // mrs xN, tpidr_el0   -> mov xN, xzr (guest CPU 0; TPIDR_EL0 holds ThreadHost*).
  auto* w = reinterpret_cast<uint32_t*>(addr);
  uint64_t n = len / 4, hits = 0;
  for (uint64_t i = 0; i < n; ++i) {
    if ((w[i] & 0xFFFFFFE0u) == 0xD53BD060u) {
      w[i] = 0xAA1203E0u | (w[i] & 31);
      ++hits;
    } else if ((w[i] & kMrsTpidrMask) == kMrsTpidrEl0) {
      w[i] = kMovFromXzr | (w[i] & 31);
      ++hits;
    }
  }
  if (hits) {
    __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
    ILOG(kLoad, "rewrote %llu tpidr reads at %#llx", (unsigned long long)hits, (unsigned long long)addr);
  }
}

// Builds a userspace fast-svc trampoline page at `tramp` (size `tramp_len`) for `sites`.
// Layout:
//   +0x00..+0x17: shared 6-insn dispatcher (saves x15, loads pc_table[i] into fast_uc.pc, br host)
//   +0x18..+0x1F: .quad &idroid_fast_svc_entry
//   +0x20..      : N * 16-byte per-site thunks (mrs x17,tpidr_el0; str x16,[x17,#72]; movz x16,#i; b +0)
//   +pc_table_off: N * 8-byte return PCs (sites[i] + 4)
bool emit_svc_trampoline(uint64_t tramp, uint64_t tramp_len, const std::vector<uint64_t>& sites) {
  if (sites.empty() || sites.size() > 65535) return false;
  uint64_t pc_table_off = 0x20 + sites.size() * 16;
  uint64_t need = pc_table_off + sites.size() * 8;
  if (need > tramp_len || pc_table_off - 4 >= (1ull << 20)) return false;

  void* mem = mmap(reinterpret_cast<void*>(tramp), tramp_len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (mem == MAP_FAILED) return false;

  auto* w = reinterpret_cast<uint32_t*>(tramp);
  constexpr uint32_t kOffTmp15 = static_cast<uint32_t>(__builtin_offsetof(ThreadHost, tmp_x15));
  constexpr uint32_t kOffTmp16 = static_cast<uint32_t>(__builtin_offsetof(ThreadHost, tmp_x16));
  constexpr uint32_t kOffFastPc = static_cast<uint32_t>(__builtin_offsetof(ThreadHost, fast_uc) +
                                                        __builtin_offsetof(ucontext_t, uc_mcontext) +
                                                        __builtin_offsetof(mcontext_t, pc));
  uint32_t imm_adr = static_cast<uint32_t>(pc_table_off - 4);
  w[0] = 0xF9000000u | ((kOffTmp15 / 8) << 10) | (17u << 5) | 15u;  // str x15, [x17, #TH_TMP15]
  w[1] = 0x10000000u | ((imm_adr & 3u) << 29) | (((imm_adr >> 2) & 0x7FFFFu) << 5) | 15u;  // adr x15, pc_table
  w[2] = 0xF87079F0u;  // ldr x16, [x15, x16, lsl #3]
  w[3] = 0xF9000000u | ((kOffFastPc / 8) << 10) | (17u << 5) | 16u;  // str x16, [x17, #TH_FAST_PC]
  w[4] = 0x58000000u | (2u << 5) | 16u;  // ldr x16, [pc, #8] (+0x18)
  w[5] = 0xD61F0200u;  // br x16
  uint64_t host_entry = reinterpret_cast<uint64_t>(&idroid_fast_svc_entry);
  memcpy(reinterpret_cast<void*>(tramp + 0x18), &host_entry, 8);

  for (size_t i = 0; i < sites.size(); ++i) {
    uint64_t t_addr = tramp + 0x20 + i * 16;
    uint32_t* tw = reinterpret_cast<uint32_t*>(t_addr);
    tw[0] = kMrsTpidrEl0 | 17u;  // mrs x17, tpidr_el0
    tw[1] = 0xF9000000u | ((kOffTmp16 / 8) << 10) | (17u << 5) | 16u;  // str x16, [x17, #TH_TMP16]
    tw[2] = 0xD2800000u | (static_cast<uint32_t>(i) << 5) | 16u;  // movz x16, #i
    if (!encode_b(t_addr + 12, tramp, &tw[3])) {
      mmap(mem, tramp_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
      return false;
    }
    uint64_t ret_pc = sites[i] + 4;
    memcpy(reinterpret_cast<void*>(tramp + pc_table_off + i * 8), &ret_pc, 8);
  }

  __builtin___clear_cache(reinterpret_cast<char*>(tramp), reinterpret_cast<char*>(tramp + tramp_len));
  if (mprotect(mem, tramp_len, PROT_READ | PROT_EXEC) != 0) {
    mmap(mem, tramp_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
    return false;
  }
  vm::mark(tramp, tramp_len, true);
  return true;
}

void patch_pages_words(std::vector<std::pair<uint64_t, uint32_t>>& patches) {
  if (patches.empty()) return;
  std::sort(patches.begin(), patches.end());
  uint8_t page_buf[vm::kPage];
  for (size_t i = 0; i < patches.size();) {
    uint64_t page = vm::round_down(patches[i].first);
    memcpy(page_buf, reinterpret_cast<const void*>(page), vm::kPage);
    size_t j = i;
    while (j < patches.size() && vm::round_down(patches[j].first) == page) {
      uint64_t off = patches[j].first - page;
      memcpy(page_buf + off, &patches[j].second, 4);
      ++j;
    }
    if (!vm::write_code(page, page_buf, vm::kPage))
      fatal("fast-svc patch page %#llx: %s", (unsigned long long)page, strerror(errno));
    i = j;
  }
}

// Rewrites `mrs xN, tpidr_el0` -> `mov xN, xzr` (so TPIDR_EL0 can hold ThreadHost* in
// guest mode) and redirects `svc #0x80` in libsystem_kernel.dylib and in-cache dyld to
// userspace trampolines, bypassing seccomp/SIGSYS on >99% of guest traps.
void patch_shared_cache_fast_svc() {
  const uint64_t base = g_cache.base;
  if (!base) return;
  uint32_t images[2];  // imagesOffset, imagesCount
  memcpy(images, reinterpret_cast<const void*>(base + 0x1c0), sizeof images);
  if (images[1] > 20000) return;

  std::vector<std::pair<uint64_t, uint32_t>> word_patches;
  size_t total_svc = 0, total_tpidr = 0;

  for (uint32_t idx = 0; idx < images[1]; ++idx) {
    struct { uint64_t address, mod_time, inode; uint32_t path_offset, pad; } info;
    memcpy(&info, reinterpret_cast<const void*>(base + images[0] + idx * sizeof info), sizeof info);
    const char* name = reinterpret_cast<const char*>(base + info.path_offset);
    bool do_svc = (strcmp(name, "/usr/lib/system/libsystem_kernel.dylib") == 0 ||
                   strcmp(name, "/usr/lib/dyld") == 0);
    bool do_tpidr = do_svc ||
                    strcmp(name, "/usr/lib/system/libsystem_malloc.dylib") == 0 ||
                    strcmp(name, "/usr/lib/system/libdispatch.dylib") == 0 ||
                    strcmp(name, "/usr/lib/system/libsystem_pthread.dylib") == 0;
    if (!do_svc && !do_tpidr) continue;

    uint32_t mh[8];
    memcpy(mh, reinterpret_cast<const void*>(info.address), sizeof mh);
    if (mh[0] != 0xFEEDFACF || mh[5] > (1u << 20)) continue;
    const uint8_t* cmds = reinterpret_cast<const uint8_t*>(info.address + 32);

    std::vector<uint64_t> svc_sites;
    for (uint32_t at = 0, k = 0; k < mh[4] && at + 8 <= mh[5]; ++k) {
      uint32_t cmd = rd<uint32_t>(cmds + at), len = rd<uint32_t>(cmds + at + 4);
      if (len < 8 || len > mh[5] - at) break;
      if (cmd == 0x19 && len >= 72) {  // LC_SEGMENT_64
        uint32_t initprot = rd<uint32_t>(cmds + at + 60);
        uint32_t nsects = rd<uint32_t>(cmds + at + 64);
        if (initprot & 4) {
          for (uint32_t s = 0; s < nsects && 72 + (s + 1) * 80ull <= len; ++s) {
            const uint8_t* sect = cmds + at + 72 + s * 80;
            uint64_t saddr = rd<uint64_t>(sect + 32);
            uint64_t ssize = rd<uint64_t>(sect + 40);
            uint32_t sflags = rd<uint32_t>(sect + 64);
            if (!(sflags & 0x80000400u) || ssize < 4) continue;
            const auto* w = reinterpret_cast<const uint32_t*>(saddr);
            uint64_t nw = ssize / 4;
            for (uint64_t i = 0; i < nw; ++i) {
              uint32_t insn = w[i];
              if (do_tpidr && (insn & kMrsTpidrMask) == kMrsTpidrEl0) {
                word_patches.emplace_back(saddr + i * 4, kMovFromXzr | (insn & 31u));
                ++total_tpidr;
              } else if (do_svc && insn == kSvcInsn && i + 1 < nw && is_safe_svc_next(w[i + 1])) {
                svc_sites.push_back(saddr + i * 4);
              }
            }
          }
        }
      }
      at += len;
    }

    if (!svc_sites.empty()) {
      std::sort(svc_sites.begin(), svc_sites.end());
      uint64_t tramp_len = vm::round_up(0x20 + svc_sites.size() * 24);
      uint64_t tramp = alloc_trampoline_near(svc_sites.front(), svc_sites.back() + 4, tramp_len,
                                             vm::kSharedRegionBase);
      if (tramp) {
        if (emit_svc_trampoline(tramp, tramp_len, svc_sites)) {
          if (g_nro_ranges < kMaxRoRanges) {
            g_ro_ranges[g_nro_ranges++] = {tramp, tramp + tramp_len};
          } else {
            g_cache_overflow = true;
          }
          for (size_t i = 0; i < svc_sites.size(); ++i) {
            uint32_t b_insn = 0;
            if (encode_b(svc_sites[i], tramp + 0x20 + i * 16, &b_insn)) {
              word_patches.emplace_back(svc_sites[i], b_insn);
              ++total_svc;
            }
          }
        } else {
          vm::mark(tramp, tramp_len, false);
        }
      }
    }
  }

  patch_pages_words(word_patches);
  ILOG(kLoad, "fast-svc: patched %zu svc + %zu tpidr_el0 sites in shared cache", total_svc, total_tpidr);
}

}  // namespace

namespace {
struct KnownFile { uint64_t dev, ino; char path[256]; };
KnownFile g_known[16];
int g_nknown;
}  // namespace

void register_file(uint64_t dev, uint64_t ino, const char* guest_path) {
  if (g_nknown < 16) {
    g_known[g_nknown] = {dev, ino, {}};
    snprintf(g_known[g_nknown].path, sizeof g_known[0].path, "%s", guest_path);
    ++g_nknown;
  }
}

const char* known_path(uint64_t dev, uint64_t ino) {
  for (int i = 0; i < g_nknown; ++i)
    if (static_cast<uint32_t>(g_known[i].dev) == static_cast<uint32_t>(dev) && g_known[i].ino == ino)
      return g_known[i].path;
  return nullptr;
}

const char* shared_cache_dir() {
  // iOS keeps the cache in the OS cryptex; watchOS has none and keeps it on the System volume.
  static const char* const kDirs[] = {"/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
                                      "/System/Library/Caches/com.apple.dyld"};
  static const char* found = nullptr;
  if (found) return found;
  for (const char* d : kDirs) {
    char guest[path::kMax], host[path::kMax];
    snprintf(guest, sizeof guest, "%s/dyld_shared_cache_arm64e", d);
    if (path::resolve(guest, true, host) == 0 && access(host, R_OK) == 0) return found = d;
  }
  return found = kDirs[0];
}

void map_shared_cache(const char* guest_dir) {
  g_nknown = 0;
  g_cache = SharedCache{};
  g_nwr_files = 0;
  g_nwr_maps = 0;
  g_nro_ranges = 0;
  g_cache_ready = false;
  g_cache_overflow = false;
  snprintf(g_cache_dir, sizeof g_cache_dir, "%s", guest_dir);
  char host[path::kMax];
  if (path::resolve(guest_dir, true, host) != 0) fatal("cache dir %s", guest_dir);
  DIR* d = opendir(host);
  if (!d) fatal("cache dir %s: %s", host, strerror(errno));
  char main_path[path::kMax];
  snprintf(main_path, sizeof main_path, "%s/dyld_shared_cache_arm64e", host);
  map_cache_file(main_path, true);
  if (!g_cache.base) fatal("no shared cache at %s", main_path);
  while (dirent* e = readdir(d)) {
    if (!is_cache_file(e->d_name) || strcmp(e->d_name, "dyld_shared_cache_arm64e") == 0) continue;
    char p[path::kMax];
    snprintf(p, sizeof p, "%s/%s", host, e->d_name);
    map_cache_file(p, false);
  }
  closedir(d);
  if (gpu::present()) {
    if (identity::phone()) restore_metal_compositor(); else restore_replaced_words(host);
  }
  if (identity::phone()) set_counter_rate();
  patch_shared_cache_fast_svc();
  make_dynamic_region(guest_dir);
  if (g_cache.dynamic_offset && g_cache.dynamic_size) {
    uint64_t daddr = g_cache.base + g_cache.dynamic_offset;
    uint64_t dlen = vm::round_up(g_cache.dynamic_size);
    if ((daddr & (vm::kPage - 1)) == 0 && g_nro_ranges < kMaxRoRanges) {
      g_ro_ranges[g_nro_ranges++] = {daddr, daddr + dlen};
    } else {
      g_cache_overflow = true;
    }
  }
  if (!g_cache_overflow && g_nro_ranges > 0) {
    std::sort(g_ro_ranges, g_ro_ranges + g_nro_ranges,
              [](const vm::Range& a, const vm::Range& b) { return a.lo < b.lo; });
    int merged = 0;
    for (int i = 0; i < g_nro_ranges; ++i) {
      if (merged > 0 && g_ro_ranges[i].lo <= g_ro_ranges[merged - 1].hi) {
        if (g_ro_ranges[i].hi > g_ro_ranges[merged - 1].hi)
          g_ro_ranges[merged - 1].hi = g_ro_ranges[i].hi;
      } else {
        g_ro_ranges[merged++] = g_ro_ranges[i];
      }
    }
    g_nro_ranges = merged;
    bool overlap = false;
    for (int m = 0; m < g_nwr_maps && !overlap; ++m) {
      uint64_t mlo = g_wr_maps[m].addr, mhi = mlo + vm::round_up(g_wr_maps[m].size);
      for (int r = 0; r < g_nro_ranges; ++r) {
        if (mlo < g_ro_ranges[r].hi && g_ro_ranges[r].lo < mhi) { overlap = true; break; }
      }
    }
    if (!overlap) {
      vm::set_ro_cache_ranges(g_ro_ranges, g_nro_ranges);
      g_cache_ready = true;
    }
  }
  ILOG(kLoad, "shared cache base %#llx size %#llx dyld %#llx entry %#llx (ro %d ranges, wr %d maps/%d files)",
       (unsigned long long)g_cache.base, (unsigned long long)g_cache.size,
       (unsigned long long)g_cache.dyld_mh, (unsigned long long)g_cache.dyld_entry,
       g_nro_ranges, g_nwr_maps, g_nwr_files);
}

void reset_and_map_shared_cache(const char* guest_dir) {
  if (g_cache_ready && !vm::ro_cache_dirty() && strcmp(guest_dir, g_cache_dir) == 0) {
    vm::reset_keeping(g_ro_ranges, g_nro_ranges);
    g_nknown = 0;
    register_file(g_cache.dev, g_cache.ino, cache_guest_path());
    for (int f = 0; f < g_nwr_files; ++f) {
      int fd = open(g_wr_files[f], O_RDONLY | O_CLOEXEC);
      if (fd < 0) fatal("open %s: %s", g_wr_files[f], strerror(errno));
      for (int m = 0; m < g_nwr_maps; ++m) {
        if (g_wr_maps[m].file_idx != f) continue;
        const WrMap& wm = g_wr_maps[m];
        void* r = mmap(reinterpret_cast<void*>(wm.addr), wm.size, to_host_prot(wm.init_prot),
                       MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(wm.file_off));
        if (r == MAP_FAILED)
          fatal("remap %s @%#llx: %s", g_wr_files[f], (unsigned long long)wm.addr, strerror(errno));
        vm::mark(wm.addr, wm.size, true);
      }
      close(fd);
    }
    ILOG(kLoad, "shared cache reused (%d ro ranges kept, %d wr maps from %d files)",
         g_nro_ranges, g_nwr_maps, g_nwr_files);
    return;
  }
  vm::reset();
  vm::clear_ro_cache_dirty();
  map_shared_cache(guest_dir);
}

void rewrite_tpidrro(uint64_t addr, uint64_t len) {
  rewrite_tpidr_only(addr, len);
  // Also rewrite svc #0x80 sites in dlopen'd Mach-O __TEXT segments mapped via mmap(PROT_EXEC)
  // while the segment is writable, avoiding the slow SIGSYS path for standalone dylibs.
  if (len < 32) return;
  const auto* base = reinterpret_cast<const uint8_t*>(addr);
  if (rd<uint32_t>(base) != 0xFEEDFACFu || rd<uint32_t>(base + 4) != 0x0100000Cu) return;
  uint32_t ncmds = rd<uint32_t>(base + 16), sizeofcmds = rd<uint32_t>(base + 20);
  if (sizeofcmds > (1u << 20) || 32ull + sizeofcmds > len) return;
  const uint8_t* cmds = base + 32;

  uint64_t text_vmaddr = 0;
  bool have_text = false;
  for (uint32_t at = 0, k = 0; k < ncmds && at + 8 <= sizeofcmds; ++k) {
    uint32_t cmd = rd<uint32_t>(cmds + at), csize = rd<uint32_t>(cmds + at + 4);
    if (csize < 8 || csize > sizeofcmds - at) break;
    if (cmd == 0x19 && csize >= 72 && rd<uint64_t>(cmds + at + 40) == 0 && rd<uint64_t>(cmds + at + 48) > 0) {
      text_vmaddr = rd<uint64_t>(cmds + at + 24);
      have_text = true;
      break;
    }
    at += csize;
  }
  if (!have_text) return;
  uint64_t slide = addr - text_vmaddr;
  uint64_t image_hi = addr + len;
  std::vector<uint64_t> svc_sites;
  for (uint32_t at = 0, k = 0; k < ncmds && at + 8 <= sizeofcmds; ++k) {
    uint32_t cmd = rd<uint32_t>(cmds + at), csize = rd<uint32_t>(cmds + at + 4);
    if (csize < 8 || csize > sizeofcmds - at) break;
    if (cmd == 0x19 && csize >= 72) {
      const uint8_t* c = cmds + at;
      uint64_t seg_vm = rd<uint64_t>(c + 24) + slide;
      uint64_t seg_sz = rd<uint64_t>(c + 32);
      uint32_t initprot = rd<uint32_t>(c + 60);
      if (seg_sz && seg_vm >= addr && seg_vm + seg_sz > image_hi) image_hi = seg_vm + seg_sz;
      if ((initprot & 4) && seg_vm >= addr && seg_vm < addr + len) {
        uint64_t avail = std::min(rd<uint64_t>(c + 48), addr + len - seg_vm);
        collect_segment_svc_sites(c, csize, slide, seg_vm, avail, svc_sites);
      }
    }
    at += csize;
  }
  if (svc_sites.empty() || svc_sites.size() > 65530) return;
  std::sort(svc_sites.begin(), svc_sites.end());
  uint64_t tramp_len = vm::round_up(0x20 + svc_sites.size() * 24);
  uint64_t tramp = alloc_trampoline_near(svc_sites.front(), svc_sites.back() + 4, tramp_len,
                                         vm::kGuestLo, addr, image_hi);
  if (!tramp) return;
  if (!emit_svc_trampoline(tramp, tramp_len, svc_sites)) {
    vm::mark(tramp, tramp_len, false);
    return;
  }
  size_t patched = 0;
  for (size_t k = 0; k < svc_sites.size(); ++k) {
    uint32_t b_insn = 0;
    if (encode_b(svc_sites[k], tramp + 0x20 + k * 16, &b_insn)) {
      *reinterpret_cast<uint32_t*>(svc_sites[k]) = b_insn;
      ++patched;
    }
  }
  if (patched) {
    __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
    ILOG(kLoad, "fast-svc: patched %zu/%zu svc sites in mapped Mach-O %#llx @%#llx", patched,
         svc_sites.size(), (unsigned long long)addr, (unsigned long long)tramp);
  }
}

static int map_macho(const char* guest_path, uint32_t filetype, Image* out) {
  char host[path::kMax];
  if (int e = path::resolve(guest_path, true, host)) return e;
  int fd = open(host, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return darwin::err(errno);
  struct stat st;
  fstat(fd, &st);
  uint8_t hdr[32];
  if (pread(fd, hdr, 32, 0) != 32 || rd<uint32_t>(hdr) != 0xFEEDFACF ||
      rd<uint32_t>(hdr + 4) != 0x0100000C || rd<uint32_t>(hdr + 12) != filetype) {
    close(fd);
    return 8;  // ENOEXEC
  }
  uint32_t ncmds = rd<uint32_t>(hdr + 16), sizeofcmds = rd<uint32_t>(hdr + 20);
  uint8_t* cmds = static_cast<uint8_t*>(alloca(sizeofcmds));
  if (pread(fd, cmds, sizeofcmds, 32) != static_cast<ssize_t>(sizeofcmds)) { close(fd); return 8; }
  uint64_t mh = 0, entry = 0;
  const long host_page = sysconf(_SC_PAGESIZE);
  // dyld is linked at 0: slide it to a free range above the executable, as XNU does.
  uint64_t slide = 0, dyld_tramp = 0;
  if (filetype == 7) {
    uint64_t total = 0;
    for (uint32_t i = 0, off = 0; i < ncmds; ++i) {
      if (rd<uint32_t>(cmds + off) == 0x19) {
        uint64_t end = rd<uint64_t>(cmds + off + 24) + rd<uint64_t>(cmds + off + 32);
        if (end > total) total = end;
      }
      off += rd<uint32_t>(cmds + off + 4);
    }
    uint64_t aligned_total = vm::round_up(total);
    slide = vm::allocate(aligned_total + vm::kPage, 0x104000000ull);
    if (!slide) { close(fd); return 12; }
    dyld_tramp = slide + aligned_total;
  }
  struct ExecSeg { uint64_t vmaddr, mapped; int prot; };
  std::vector<ExecSeg> exec_segs;
  std::vector<uint64_t> svc_sites;
  for (uint32_t i = 0, off = 0; i < ncmds; ++i) {
    uint32_t cmd = rd<uint32_t>(cmds + off), size = rd<uint32_t>(cmds + off + 4);
    if (cmd == 0x5 /* LC_UNIXTHREAD */ && rd<uint32_t>(cmds + off + 8) == 6 /* ARM_THREAD_STATE64 */) {
      entry = rd<uint64_t>(cmds + off + 16 + 32 * 8) + slide;  // pc after x0..x28, fp, lr, sp
    }
    if (cmd == 0x19 /* LC_SEGMENT_64 */) {
      const uint8_t* c = cmds + off;
      char name[17] = {};
      memcpy(name, c + 8, 16);
      uint64_t vmaddr = rd<uint64_t>(c + 24) + slide, vmsize = rd<uint64_t>(c + 32);
      uint64_t fileoff = rd<uint64_t>(c + 40), filesize = rd<uint64_t>(c + 48);
      uint32_t initprot = rd<uint32_t>(c + 60);
      if (vmsize && vmaddr >= vm::kGuestLo) {
        if (!vm::range_in_guest(vmaddr, vmsize)) { close(fd); return 8; }
        uint64_t mapped = 0;
        if (filesize) {
          mapped = (filesize + host_page - 1) & ~(host_page - 1);
          int prot = to_host_prot(initprot) | (initprot ? PROT_READ : 0);
          void* r = mmap(reinterpret_cast<void*>(vmaddr), mapped, prot | PROT_WRITE,
                         MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(fileoff));
          if (r == MAP_FAILED) { close(fd); return darwin::err(errno); }
          if (mapped > filesize) memset(reinterpret_cast<void*>(vmaddr + filesize), 0, mapped - filesize);
          if (initprot & 4) {
            rewrite_tpidr_only(vmaddr, filesize);
            collect_segment_svc_sites(c, size, slide, vmaddr, filesize, svc_sites);
            exec_segs.push_back({vmaddr, mapped, prot});
          } else {
            mprotect(r, mapped, prot);
          }
          if (fileoff == 0) mh = vmaddr;
        }
        if (vmsize > mapped) {
          void* r = mmap(reinterpret_cast<void*>(vmaddr + mapped), vmsize - mapped,
                         to_host_prot(initprot), MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
          if (r == MAP_FAILED) { close(fd); return darwin::err(errno); }
        }
        vm::mark(vmaddr, vmsize, true);
        ILOG(kLoad, "exe %s %#llx+%#llx prot %u", name, (unsigned long long)vmaddr,
             (unsigned long long)vmsize, initprot);
      }
    }
    off += size;
  }
  close(fd);
  if (!svc_sites.empty() && svc_sites.size() <= 65530) {
    std::sort(svc_sites.begin(), svc_sites.end());
    uint64_t tramp_len = vm::round_up(0x20 + svc_sites.size() * 24);
    uint64_t tramp = 0;
    bool used_dyld_tramp = false;
    if (filetype == 7 && dyld_tramp && tramp_len <= vm::kPage) {
      tramp = dyld_tramp;
      tramp_len = vm::kPage;
      used_dyld_tramp = true;
    } else {
      // All image segments are already vm::mark()'ed above, so alloc_trampoline_near
      // cannot collide with __DATA/__LINKEDIT.
      tramp = alloc_trampoline_near(svc_sites.front(), svc_sites.back() + 4, tramp_len, vm::kGuestLo);
    }
    if (tramp) {
      if (emit_svc_trampoline(tramp, tramp_len, svc_sites)) {
        size_t patched = 0;
        for (size_t k = 0; k < svc_sites.size(); ++k) {
          uint32_t b_insn = 0;
          if (encode_b(svc_sites[k], tramp + 0x20 + k * 16, &b_insn)) {
            *reinterpret_cast<uint32_t*>(svc_sites[k]) = b_insn;
            ++patched;
          }
        }
        for (const ExecSeg& es : exec_segs) {
          __builtin___clear_cache(reinterpret_cast<char*>(es.vmaddr),
                                  reinterpret_cast<char*>(es.vmaddr + es.mapped));
        }
        ILOG(kLoad, "fast-svc: patched %zu/%zu svc sites in %s @%#llx", patched, svc_sites.size(),
             guest_path, (unsigned long long)tramp);
        if (used_dyld_tramp) dyld_tramp = 0;
      } else if (!used_dyld_tramp) {
        vm::mark(tramp, tramp_len, false);
      }
    }
  }
  if (dyld_tramp) vm::mark(dyld_tramp, vm::kPage, false);
  for (const ExecSeg& es : exec_segs) {
    mprotect(reinterpret_cast<void*>(es.vmaddr), es.mapped, es.prot);
  }
  if (!mh) return 8;
  out->mh = mh;
  out->entry = entry;
  const uint32_t dev = static_cast<uint32_t>(trap::volume_dev(host));
  register_file(dev, st.st_ino, guest_path);
  out->dev = dev;
  out->ino = st.st_ino;
  return 0;
}

int map_executable(const char* guest_path, Image* out) { return map_macho(guest_path, 2, out); }
int map_dylinker(const char* guest_path, Image* out) { return map_macho(guest_path, 7, out); }

uint64_t build_stack(const Image& exe, const char* guest_path, int argc, const char* const* argv,
                     const char* const* envp, uint64_t* stack_lo, uint64_t* stack_hi, uint32_t main_thread_port) {
  // iOS: a 1 MiB main stack just below the shared region's neighbourhood; we take 8 MiB.
  constexpr uint64_t kSize = 8 << 20;
  constexpr uint64_t kTop = 0x170000000ull;
  uint64_t lo = kTop - kSize;
  if (!vm::is_free(lo - vm::kPage, kSize + vm::kPage)) fatal("stack range taken");
  vm::mark(lo - vm::kPage, kSize + vm::kPage, true);  // guard page stays PROT_NONE
  if (mmap(reinterpret_cast<void*>(lo), kSize, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
    fatal("stack: %s", strerror(errno));
  *stack_lo = lo;
  *stack_hi = kTop;

  uint64_t rnd[6];
  if (getrandom(rnd, sizeof rnd, 0) < 0) memset(rnd, 0, sizeof rnd);
  char apple[12][160];
  int napple = 0;
  snprintf(apple[napple++], 160, "executable_path=%s", guest_path);
  snprintf(apple[napple++], 160, "ptr_munge=0x%llx", (unsigned long long)rnd[0]);
  snprintf(apple[napple++], 160, "main_stack=0x%llx,0x%llx,0x%llx,0x%llx",
           (unsigned long long)kTop, (unsigned long long)kSize, (unsigned long long)lo, 0ull);
  snprintf(apple[napple++], 160, "executable_file=0x%llx,0x%llx", (unsigned long long)exe.dev,
           (unsigned long long)exe.ino);
  snprintf(apple[napple++], 160, "dyld_file=0x%llx,0x%llx", (unsigned long long)g_cache.dev,
           (unsigned long long)g_cache.ino);
  snprintf(apple[napple++], 160, "executable_cdhash=%040llx", 0ull);
  snprintf(apple[napple++], 160, "executable_boothash=%040llx", 0ull);
  snprintf(apple[napple++], 160, "arm64e_abi=os");
  snprintf(apple[napple++], 160, "th_port=0x%x", main_thread_port);
  snprintf(apple[napple++], 160, "stack_guard=0x%llx", (unsigned long long)(rnd[1] & ~0xFFull));
  snprintf(apple[napple++], 160, "malloc_entropy=0x%llx,0x%llx", (unsigned long long)rnd[2],
           (unsigned long long)rnd[3]);

  int nenv = 0;
  while (envp && envp[nenv]) ++nenv;

  // Strings at the top, then the pointer block below them.
  uint64_t sp = kTop;
  auto push_str = [&](const char* s) {
    size_t n = strlen(s) + 1;
    sp -= n;
    memcpy(reinterpret_cast<void*>(sp), s, n);
    return sp;
  };
  uint64_t* ptrs = static_cast<uint64_t*>(alloca(sizeof(uint64_t) * (argc + nenv + napple + 8)));
  int np = 0;
  ptrs[np++] = exe.mh;
  ptrs[np++] = static_cast<uint64_t>(argc);
  for (int i = 0; i < argc; ++i) ptrs[np++] = push_str(argv[i]);
  ptrs[np++] = 0;
  for (int i = 0; i < nenv; ++i) ptrs[np++] = push_str(envp[i]);
  ptrs[np++] = 0;
  for (int i = 0; i < napple; ++i) ptrs[np++] = push_str(apple[i]);
  ptrs[np++] = 0;
  sp &= ~15ull;
  sp -= np * 8;
  sp &= ~15ull;
  memcpy(reinterpret_cast<void*>(sp), ptrs, np * 8);
  return sp;
}

}  // namespace idroid::loader
