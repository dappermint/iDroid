// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

extern ssize_t __pwritev_nocancel(int, const struct iovec *, int, off_t);

int main(void) {
  char name[] = "/tmp/idroid_pwritev_XXXXXX";
  int fd = mkstemp(name);
  if (fd < 0 || unlink(name) || write(fd, "abcdefgh", 8) != 8) return 1;
  struct iovec pieces[] = {{"X", 1}, {"", 0}, {"YZ", 2}};
  char result[8];
  if (pwritev(fd, pieces, 3, 1) != 3 || __pwritev_nocancel(fd, pieces, 3, 5) != 3 ||
      lseek(fd, 0, SEEK_CUR) != 8 || pread(fd, result, sizeof result, 0) != sizeof result ||
      memcmp(result, "aXYZeXYZ", sizeof result)) return 1;
  if (pwritev(-1, pieces, 3, 0) != -1 || errno != EBADF) return 1;
  close(fd);
  puts("done");
  return 0;
}
