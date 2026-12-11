// SPDX-License-Identifier: GPL-3.0-or-later

// getattrlist of a volume's attributes: which ones the call knows, the size of each one,
// and the order they are packed in, which is not the order of their bits. The order is
// found from pairs: each attribute's bytes when asked alone are looked for at both places
// of the two, so no value has to be the same on two machines.
#include <errno.h>
#include <string.h>
#include <sys/attr.h>

#include "abi.h"

static const char* const kPath = "/private/var";
static unsigned char g_buf[4096];

// The call's answer for `vol`: the buffer's length, or -errno.
static int ask(attrgroup_t vol) {
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.volattr = ATTR_VOL_INFO | vol;
  memset(g_buf, 0xAA, sizeof g_buf);
  if (getattrlist(kPath, &al, g_buf, sizeof g_buf, 0) != 0) return -errno;
  unsigned len;
  memcpy(&len, g_buf, 4);
  return (int)len;
}

static int is_name(int bit) { return bit == 12 || bit == 13 || bit == 15 || bit == 20; }

// Whether a reference to the string `want` is at `off` of the buffer.
static int reference_to(unsigned off, unsigned len, const char* want) {
  attrreference_t r;
  if (off + sizeof r > len) return 0;
  memcpy(&r, g_buf + off, sizeof r);
  size_t n = strlen(want) + 1;
  if (r.attr_dataoffset < (int)sizeof r || r.attr_length != n) return 0;
  unsigned start = off + (unsigned)r.attr_dataoffset;
  return start + n <= len && memcmp(g_buf + start, want, n) == 0;
}

// The fixed part's bytes of attribute `bit` asked alone, and its string when it is a name.
static unsigned char g_alone[31][64];
static char g_string[31][256];
static int g_size[31];

// Whether `x` is packed before `y` when both are asked for: 1, 0, or -1 when their values
// do not tell (the same bytes in both, or a value that changed between the calls).
static int before(int x, int y) {
  for (int tries = 0; tries < 3; ++tries) {
    int len = ask((1u << x) | (1u << y));
    if (len < 0) return -1;
    const unsigned char *first = g_buf + 4, *second_xy = g_buf + 4 + g_size[x], *second_yx = g_buf + 4 + g_size[y];
    int xy, yx;
    if (is_name(x) && is_name(y)) {
      // Two references: the first one's string says whose it is.
      attrreference_t r;
      memcpy(&r, first, sizeof r);
      const char* s = (const char*)first + r.attr_dataoffset;
      xy = strcmp(s, g_string[x]) == 0;
      yx = strcmp(s, g_string[y]) == 0;
    } else if (is_name(x) || is_name(y)) {
      // A name and a fixed one: by where the name's reference is, the one to its own
      // string. No value of the fixed one is looked at (the space left moves with every
      // write to the disk).
      int name = is_name(x) ? x : y, fixed = is_name(x) ? y : x;
      int name_first = reference_to(4, (unsigned)len, g_string[name]);
      int name_second = reference_to(4 + (unsigned)g_size[fixed], (unsigned)len, g_string[name]);
      if (name_first == name_second) return -1;
      return name == x ? name_first : name_second;
    } else {
      xy = !memcmp(first, g_alone[x], (size_t)g_size[x]) && !memcmp(second_xy, g_alone[y], (size_t)g_size[y]);
      yx = !memcmp(first, g_alone[y], (size_t)g_size[y]) && !memcmp(second_yx, g_alone[x], (size_t)g_size[x]);
    }
    if (xy != yx) return xy;
    if (xy) return -1;  // the same bytes either way
    // Neither: a value moved (free space does). Read the two alone again.
    for (int k = 0; k < 2; ++k) {
      int b = k ? y : x;
      if (ask(1u << b) >= 4 + g_size[b]) memcpy(g_alone[b], g_buf + 4, (size_t)g_size[b]);
    }
  }
  return -1;
}

// Whether `steady`, a fixed attribute whose value stays, is packed before `other`, a fixed
// one whose value may change at any time: 1, 0, or -1 when its bytes are at both places.
static int steady_first(int steady, int other) {
  if (ask((1u << steady) | (1u << other)) < 0) return -1;
  int first = memcmp(g_buf + 4, g_alone[steady], (size_t)g_size[steady]) == 0;
  int second = memcmp(g_buf + 4 + g_size[other], g_alone[steady], (size_t)g_size[steady]) == 0;
  return first == second ? -1 : first;
}

int main(void) {
  // Each attribute alone: whether the call knows it, and its fixed part's size.
  char key[64];
  for (int b = 0; b < 31; ++b) {
    int len = ask(1u << b);
    snprintf(key, sizeof key, "bit %d alone", b);
    if (len < 0) { REC(key, "errno=%d", -len); continue; }
    g_size[b] = is_name(b) ? 8 : len - 4;
    if (g_size[b] > (int)sizeof g_alone[b]) { REC(key, "%d bytes, more than expected", g_size[b]); return 1; }
    memcpy(g_alone[b], g_buf + 4, (size_t)g_size[b]);
    if (is_name(b)) {
      attrreference_t r;
      memcpy(&r, g_buf + 4, sizeof r);
      int ok = r.attr_dataoffset == 8 && r.attr_length > 0 && 12 + r.attr_length <= (unsigned)len &&
               g_buf[12 + r.attr_length - 1] == 0;
      if (ok) strlcpy(g_string[b], (const char*)g_buf + 12, sizeof g_string[b]);
      REC(key, "a name: reference of 8 bytes, its string right after %d, padded to %d", ok, (len - 12) % 4 == 0);
    } else {
      REC(key, "%d bytes", g_size[b]);
    }
  }
  // Where each one is packed among the names when asked for together. A name against any
  // other can always be told (a reference is never the other's bytes).
  for (int n = 0; n < 31; ++n) {
    if (!is_name(n) || !g_size[n]) continue;
    char first[128] = "", untold[128] = "";
    for (int b = 0; b < 31; ++b) {
      if (b == n || !g_size[b]) continue;
      int r = before(b, n);
      char one[8];
      snprintf(one, sizeof one, " %d", b);
      if (r < 0) strlcat(untold, one, sizeof untold);
      else if (r) strlcat(first, one, sizeof first);
    }
    snprintf(key, sizeof key, "packed before bit %d", n);
    REC(key, "%s; not told:%s", first, untold[0] ? untold : " none");
  }
  // Two fixed ones can be told apart only by their values. The one out of its bit's place
  // among the first, the space used (23), is placed by two that do not change while this
  // runs, the volume's size (2) and its allocation unit (5): only their bytes are looked
  // for, so neither the space used nor what is written to the disk meanwhile matters. (The
  // others between two names are not recorded: equal values, zeroes mostly, say nothing.)
  REC("bit 2 before bit 23", "%d", steady_first(2, 23));
  REC("bit 5 before bit 23", "%d", steady_first(5, 23));
  ABI_END();
  return 0;
}
