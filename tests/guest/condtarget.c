// SPDX-License-Identifier: GPL-3.0-or-later

// SwiftUI hands a render lock between two threads with directed condition signals.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

enum { kRounds = 4000, kQueuedRounds = 200 };
static pthread_mutex_t lock;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static pthread_t threads[2];
static int turn;
static int rounds;
static int bystander_ready;
static int bystander_done;

static void check(int err) {
  if (err) {
    fprintf(stderr, "pthread handoff failed, error %d\n", err);
    exit(1);
  }
}

static void* bystander(void* arg) {
  (void)arg;
  const struct timespec limit = {10, 0};
  check(pthread_mutex_lock(&lock));
  bystander_ready = 1;
  check(pthread_cond_broadcast(&changed));
  while (!bystander_done)
    check(pthread_cond_timedwait_relative_np(&changed, &lock, &limit));
  check(pthread_mutex_unlock(&lock));
  return NULL;
}

static void* exchange(void* arg) {
  int side = *(int*)arg;
  const struct timespec limit = {2, 0};
  for (int i = 0; i < rounds; ++i) {
    check(pthread_mutex_lock(&lock));
    while (turn != side)
      check(pthread_cond_timedwait_relative_np(&changed, &lock, &limit));
    turn = 1 - side;
    check(pthread_cond_signal_thread_np(&changed, threads[turn]));
    check(pthread_mutex_unlock(&lock));
  }
  return NULL;
}

static void run_handoffs(int n) {
  int main_side = 0, other_side = 1;
  turn = 0;
  rounds = n;
  threads[0] = pthread_self();
  check(pthread_create(&threads[1], NULL, exchange, &other_side));
  exchange(&main_side);
  check(pthread_join(threads[1], NULL));
}

int main(void) {
  pthread_mutexattr_t attr;
  check(pthread_mutexattr_init(&attr));
  check(pthread_mutexattr_setpolicy_np(&attr, PTHREAD_MUTEX_POLICY_FAIRSHARE_NP));
  check(pthread_mutex_init(&lock, &attr));
  check(pthread_mutexattr_destroy(&attr));
  run_handoffs(kRounds);

  // Also exercise directed signals while another waiter is already queued on the condvar.
  pthread_t extra;
  check(pthread_create(&extra, NULL, bystander, NULL));
  check(pthread_mutex_lock(&lock));
  while (!bystander_ready)
    check(pthread_cond_wait(&changed, &lock));
  check(pthread_mutex_unlock(&lock));
  run_handoffs(kQueuedRounds);
  check(pthread_mutex_lock(&lock));
  bystander_done = 1;
  check(pthread_cond_broadcast(&changed));
  check(pthread_mutex_unlock(&lock));
  check(pthread_join(extra, NULL));
  puts("done");
  return 0;
}
