// SPDX-License-Identifier: GPL-3.0-or-later

// mincore: pages touched and not, nothing mapped, and an address no process can have.
#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>

#include "abi.h"

int main(void) {
  size_t page = (size_t)getpagesize();
  REC("page size", "%zu", page);
  char* m = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  m[0] = 1;
  char vec[3] = {9, 9, 9};
  errno = 0;
  int r = mincore(m, 3 * page, vec);
  REC("three pages, the first touched", "r=%d errno=%d in core %d %d %d", r, r ? errno : 0, vec[0] & MINCORE_INCORE,
      vec[1] & MINCORE_INCORE, vec[2] & MINCORE_INCORE);

  char one = 9;
  errno = 0;
  r = mincore((void*)main, 8, &one);
  REC("this program's code", "r=%d errno=%d in core %d", r, r ? errno : 0, one & MINCORE_INCORE);

  // Where nothing is mapped any more.
  munmap(m, 3 * page);
  one = 9;
  errno = 0;
  r = mincore(m + page, page, &one);
  REC("unmapped", "r=%d errno=%d byte %d", r, r ? errno : 0, one);

  one = 9;
  errno = 0;
  r = mincore((void*)0xffffff8000000000ull, 8, &one);
  REC("above every user address", "r=%d errno=%d byte %d", r, r ? errno : 0, one);

  errno = 0;
  r = mincore(m, page, NULL);
  REC("no vector", "r=%d errno=%d", r, r ? errno : 0);

  // A vector that cannot be written: read-only memory, and none at all. The page asked
  // about is mapped, then not.
  char* q = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  q[0] = 1;
  char* readonly = q + page;
  mprotect(readonly, page, PROT_READ);
  char* nothing = q + 2 * page;
  munmap(nothing, page);
  errno = 0;
  r = mincore(q, page, readonly);
  REC("read-only vector, mapped page", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = mincore(q, page, nothing);
  REC("unmapped vector, mapped page", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = mincore(m, page, readonly);
  REC("read-only vector, unmapped page", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = mincore((void*)0xffffff8000000000ull, 8, readonly);
  REC("read-only vector, above every user address", "r=%d errno=%d", r, r ? errno : 0);

  // Ranges whose end wraps around the address space: by the length, and by the rounding
  // of the end to a page.
  one = 9;
  errno = 0;
  r = mincore(q, (size_t)0 - (size_t)(uintptr_t)q + page, &one);
  REC("length that wraps past zero", "r=%d errno=%d byte %d", r, r ? errno : 0, one);
  one = 9;
  errno = 0;
  r = mincore((void*)((uintptr_t)0 - page), page, &one);
  REC("the last page of all", "r=%d errno=%d byte %d", r, r ? errno : 0, one);
  one = 9;
  errno = 0;
  r = mincore((void*)((uintptr_t)0 - page), page - 1, &one);
  REC("the last page of all, less a byte", "r=%d errno=%d byte %d", r, r ? errno : 0, one);
  one = 9;
  errno = 0;
  r = mincore(q, 0, &one);
  REC("no length", "r=%d errno=%d byte %d", r, r ? errno : 0, one);
  ABI_END();
  return 0;
}
