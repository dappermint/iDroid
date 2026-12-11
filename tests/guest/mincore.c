// SPDX-License-Identifier: GPL-3.0-or-later

// mincore as XNU answers it: mapped and touched memory is in core, a hole succeeds and
// is not in core, and no address is refused (tests/abi/mincore.c has XNU's own answers). And what depends on it:
// libsqlite3 checks an FTS tokenizer's function pointers with mincore before it takes
// the module (fts3_tokenizer(name, pointer)), and traps if the call fails.
#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
  int bad = 0;
  size_t page = (size_t)getpagesize();
  char* m = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  m[0] = 1;                       // page 0 touched, page 1 not
  munmap(m + 2 * page, page);     // page 2 a hole
  char vec[3] = {9, 9, 9};
  int r = mincore(m, 3 * page, vec);
  printf("mapped range: %d; touched %d, hole %d\n", r, vec[0] & MINCORE_INCORE, vec[2] & MINCORE_INCORE);
  bad += r != 0 || !(vec[0] & MINCORE_INCORE) || (vec[2] & MINCORE_INCORE);

  char one = 9;
  r = mincore((void*)main, 8, &one);
  printf("code: %d, in core %d\n", r, one & MINCORE_INCORE);
  bad += r != 0 || !(one & MINCORE_INCORE);

  errno = 0;
  r = mincore((void*)0xffffff8000000000ull, 8, &one);
  printf("outside the user range: %d errno %d\n", r, errno);
  bad += r != 0;  // XNU refuses no address (tests/abi/mincore.c)

  // The FTS3 tokenizer registration the system's databases do at open (this sqlite takes
  // the arguments only as bound parameters).
  sqlite3* db = NULL;
  sqlite3_open(":memory:", &db);
  sqlite3_stmt* st = NULL;
  const void* module = NULL;
  if (sqlite3_prepare_v2(db, "SELECT fts3_tokenizer(?)", -1, &st, NULL) == SQLITE_OK) {
    sqlite3_bind_text(st, 1, "simple", -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) == sizeof module)
      memcpy(&module, sqlite3_column_blob(st, 0), sizeof module);
  }
  sqlite3_finalize(st);
  int reg = -1;
  if (module && sqlite3_prepare_v2(db, "SELECT fts3_tokenizer(?, ?)", -1, &st, NULL) == SQLITE_OK) {
    sqlite3_bind_text(st, 1, "mine", -1, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, &module, sizeof module, SQLITE_STATIC);
    reg = sqlite3_step(st);  // traps inside libsqlite3 if mincore fails
    sqlite3_finalize(st);
  }
  int made = sqlite3_exec(db, "CREATE VIRTUAL TABLE t USING fts3(body, tokenize=mine)", NULL, NULL, NULL);
  printf("fts3_tokenizer: module %s, registered %s, table %s\n", module ? "found" : "missing",
         reg == SQLITE_ROW ? "yes" : "no", made == SQLITE_OK ? "created" : "failed");
  bad += !module || reg != SQLITE_ROW || made != SQLITE_OK;
  sqlite3_close(db);

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}
