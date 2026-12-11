// SPDX-License-Identifier: GPL-3.0-or-later

// What the ABI tests (tests/abi/*.c) write their observations with. A test asserts nothing:
// it does something to the kernel and records what came back, one line per observation,
//   @ key: value
// The same source is built for macOS and run on the Mac's own XNU, whose lines are kept in
// tests/abi/expected/NAME.txt, and for iOS and run under ikernel, whose lines have to be
// the same (scripts/test-abi.sh; tests/abi/README.md has the rules for writing one).
#pragma once

#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

// One observation. Keys are unique within a test; values hold only what every run on every
// machine repeats (no port names, addresses, pids, times).
#define REC(key, fmt, ...) (printf("@ %s: " fmt "\n", key, ##__VA_ARGS__), fflush(stdout))

// The last line of every test: a record without it was cut short.
#define ABI_END() REC("end", "reached")

// Runs `fn` in a child of its own and records how it ended, "exit N" or "signal N": for
// what the kernel answers with a signal.
static inline void abi_child(const char* key, void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  if (pid < 0 || waitpid(pid, &st, 0) != pid) REC(key, "no child");
  else if (WIFSIGNALED(st)) REC(key, "signal %d", WTERMSIG(st));
  else REC(key, "exit %d", WEXITSTATUS(st));
}
