// SPDX-License-Identifier: GPL-3.0-or-later

// The link between ikernel and the GPU's host process (--gpu SOCKET): a guest process's calls
// on reims-vgpu's accelerator client, carried as they are to the process that holds the device
// and does the accelerator kext's part for it (the control ring, the region's blocks, the
// queues' wakes). Plain C++ with no header of ikernel's, so the host builds it too.
//
// A SOCK_SEQPACKET unix socket, one request and one reply a packet, little-endian. A guest
// process holds as many connections as it has calls in flight: its first opens its client
// (kOpen), the others join it (kAttach). The client lives until one of its connections ends,
// which is the process's close of it, or its death.
#pragma once
#include <atomic>
#include <cstdint>

namespace idroid::gpulink {

inline constexpr uint32_t kMagic = 0x4b4c4749;  // "IGLK"
inline constexpr uint32_t kScalars = 16;
inline constexpr uint32_t kStructMax = 64 * 1024;
inline constexpr uint32_t kDoorbellRingSize = 128;
inline constexpr uint32_t kDoorbellRingMask = kDoorbellRingSize - 1;
inline constexpr uint32_t kClientShmSize = 4096;

struct DoorbellSlot {
  uint32_t ring_id;
  uint32_t pad;
  uint64_t ts_ns;  // CLOCK_MONOTONIC timestamp for strict cross-client causal ordering
};
static_assert(sizeof(DoorbellSlot) == 16, "DoorbellSlot must be 16 bytes");

enum Op : uint32_t {
  // The device, before any client: the reply's bytes are a device record (kernel/gpu.cpp).
  kHello = 1,
  // A new client. The reply carries its number and key, and the region's file as SCM_RIGHTS.
  kOpen = 2,
  // This connection is `client`'s too, where `key` is its key.
  kAttach = 3,
  // A call of the client's: `selector`, the scalars in, the struct in after the request.
  kMethod = 4,

  // Shared events across processes, as reims-vgpu's kext carries them: a port of the kext's
  // (its 'RGSE' user client) that a process opens for an event of its own, which names the
  // event device-wide (Export) and of which any process that holds the port makes an event of
  // its own (Import). The port is ikernel's; its name is the host's.
  //
  // A new port: out[0] its name, which no other port has. Of no client.
  kEventPort = 5,
  // The port's Export, a call of the client's: in[0] the port's name, then the context, the
  // event's id and the listen queue's, as the kext's selector 10 takes them; out[0] the
  // device's status.
  kEventExport = 6,
  // The port's Import, a call of the client's: in as Export's (the kext's selector 11);
  // out[0] the device's status, out[1] the event's value.
  kEventImport = 7,
  // No process holds the port in[0] names. Of no client.
  kEventUnname = 8,

  // The display's part in a swap, which a phone's framebuffer driver does with the events its
  // swap names: it waits for one to reach a value before it shows the swap's surface, and
  // sets one once the surface is off the glass. Of no client; the host holds the events.
  //
  // Returns once the event of port in[0] is at least in[1], or after in[2] milliseconds
  // (kIOReturnTimeout): out[0] its value.
  kEventWait = 9,
  // Sets the event of port in[0] to in[1].
  kEventSignal = 10,
  // Shows the surface in[0] names (an IOSurface's id, as the textures made of it name it) on
  // the display, from the GPU's own picture of it, with no copy (kernel/display_link.h).
  // kIOReturnUnsupported where nothing takes the host's pictures now: the caller shows the
  // surface's pages itself. out[0] is 1 where the picture is in the display's own buffer as
  // the call returns (the host's window drew it, a copy on the GPU, ordered before any work
  // on the surface that comes after): the display reads the surface no more, so it may be
  // drawn into again at once, while this picture is still on the screen.
  kPresent = 11,

  // Surfaces in place: the GPU works on an IOSurface's own pages (reims-vgpu's surface blocks,
  // cached), which then are bytes of one file of the host's, the surface RAM, that ikernel
  // allocates every surface from. A surface block's call (kMethod, the kext's selector 0x109 in
  // its six-input form) then carries two inputs more: in[6] the offset of the surface's pixels
  // in the surface RAM and in[7] their length, both whole 16 KiB pages.
  //
  // The surface RAM: out[0] its size in bytes, the file as SCM_RIGHTS. kIOReturnUnsupported
  // where the device uses no surface in place. Of no client.
  kSurfaceRam = 12,
  // A CPU's lock of the surface in[0] (an IOSurface's id), in[1] nonzero for one that only
  // reads: returns once the surface's pages hold what the GPU drew, and has the GPU read them
  // again after a lock that writes. Of no client; at once for a surface with no block.
  kSurfaceLock = 13,
  // The surface in[0] is gone from every process: returns once no block names its pages, so
  // they may be another surface's. kIOReturnTimeout where one still does. Of no client.
  kSurfaceGone = 14,

  // Per-client shared-memory fast-path page (4 KiB memfd returned via SCM_RIGHTS): holds the
  // host-updated completion wake counter/futex and a lock-free guest->host doorbell ring so
  // WaitCompletions and Doorbell avoid Unix socket round-trips. Backwards-compatible: an older
  // host answers kIOReturnUnsupported and ikernel falls back to kMethod over the socket.
  kClientShm = 15,
};

// One 4 KiB page shared between ikernel and gpu-host per client, cache-line separated so
// completion wakes (host->guest) and doorbells (guest->host) never false-share.
// Futexes on wake_seq and bell_seq are process-shared (FUTEX_WAIT / FUTEX_WAKE).
struct ClientShm {
  // Cache line 0: host -> guest completion wake state.
  std::atomic<uint64_t> wakes;
  std::atomic<uint32_t> wake_seq;
  std::atomic<uint32_t> closed;
  uint8_t pad0[48];

  // Cache line 1: guest -> host doorbell producer state.
  std::atomic<uint32_t> bell_prod;
  std::atomic<uint32_t> bell_seq;
  uint8_t pad1[56];

  // Cache line 2: host doorbell consumer state.
  std::atomic<uint32_t> bell_cons;
  std::atomic<uint32_t> bell_sleeping;
  uint8_t pad2[56];

  // Lock-free doorbell ring payload (ring ids + CLOCK_MONOTONIC timestamps, never RGFX_CONTROL_RING_ID).
  DoorbellSlot bell_ring[kDoorbellRingSize];

  uint8_t pad3[kClientShmSize - 192 - kDoorbellRingSize * sizeof(DoorbellSlot)];
};
static_assert(sizeof(ClientShm) == kClientShmSize, "ClientShm must fill one 4 KiB page");
static_assert(sizeof(std::atomic<uint32_t>) == 4 && alignof(std::atomic<uint32_t>) == 4,
              "futex words must be 4-byte aligned");
static_assert(std::atomic<uint64_t>::is_always_lock_free, "wakes must be lock-free");
static_assert(std::atomic<uint32_t>::is_always_lock_free, "futex/ring atomics must be lock-free");

struct Request {
  uint32_t magic;
  uint32_t op;
  uint64_t client;
  uint64_t key;
  uint32_t selector;
  uint32_t scalars_in;
  uint32_t scalars_out;     // how many the caller asks for
  uint32_t struct_in_size;  // the bytes after this
  uint64_t struct_out_max;
  uint64_t in[kScalars];
};

struct Reply {
  int32_t result;  // an IOReturn
  uint32_t scalars_out;
  uint32_t struct_out_size;  // the bytes after this
  uint32_t reserved;
  uint64_t client;
  uint64_t key;
  // A block of the region the client now holds, to map at its window's base + the offset;
  // a size of 0 is none. On Android when the host allocates the block from `/dev/dma_heap/system`,
  // the reply also carries that dma-buf fd via SCM_RIGHTS (mapped at offset 0); otherwise the
  // client maps from the region file at `map_offset`.
  uint64_t map_offset;
  uint64_t map_size;
  uint64_t out[kScalars];
};

}  // namespace idroid::gpulink
