// SPDX-License-Identifier: GPL-3.0-or-later

// mach_vm_copy from a file's mapping that reaches past the end of the file: the copy's
// answer, and what a read of each part of the destination meets.
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "abi.h"

// The iOS SDK's mach_vm.h declares nothing.
extern kern_return_t mach_vm_copy(vm_map_t task, uint64_t source, uint64_t size, uint64_t dest);

enum { kSize = 256 * 1024, kHalf = kSize / 2 };
static volatile unsigned char *g_src, *g_dst;
static volatile unsigned char g_sink;

static void read_source_tail(void) { g_sink = g_src[kHalf]; }
static void read_copy_head(void) { _exit(g_dst[0] == 0x53 && g_dst[kHalf - 1] == 0x53 ? 0 : 1); }
static void read_copy_tail(void) { _exit(g_dst[kHalf] == 0 ? 0 : g_dst[kHalf] == 0x6a ? 2 : 3); }
static void write_copy_tail(void) { g_dst[kHalf] = 1; }

int main(void) {
  char file[] = "/tmp/idroid-abi-vmcopy.XXXXXX";
  int fd = mkstemp(file);
  unlink(file);
  REC("file of half the mapping", "r=%d", fd < 0 ? -1 : ftruncate(fd, kHalf));
  g_src = mmap(NULL, kSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  g_dst = mmap(NULL, kSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  REC("mappings", "%d %d", g_src != MAP_FAILED, g_dst != MAP_FAILED);
  memset((void*)g_src, 0x53, kHalf);
  memset((void*)g_dst, 0x6a, kSize);

  abi_child("read the source past the end", read_source_tail);
  REC("copy of the whole mapping", "kr=%d",
      mach_vm_copy(mach_task_self(), (uint64_t)g_src, kSize, (uint64_t)g_dst));
  abi_child("read the copy's first half", read_copy_head);
  abi_child("read the copy past the end", read_copy_tail);
  abi_child("write the copy past the end", write_copy_tail);

  // The file grows afterwards.
  REC("file grown to the whole", "r=%d", ftruncate(fd, kSize));
  abi_child("read the source's second half now", read_source_tail);
  abi_child("read the copy's second half now", read_copy_tail);
  ABI_END();
  return 0;
}
