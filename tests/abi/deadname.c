// SPDX-License-Identifier: GPL-3.0-or-later

// The user references of a name whose port died, with and without a dead-name request on
// it: the request's notification takes a reference of its own.
#include <mach/mach.h>
#include <mach/notify.h>

#include "abi.h"

static mach_port_t target(void) {
  mach_port_t p = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
  mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
  return p;
}

static mach_port_t receiver(void) {
  mach_port_t p = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
  return p;
}

// What is left of `name` once its port is gone.
static void refs(const char* key, mach_port_t name) {
  mach_port_urefs_t dead = 99, send = 99;
  mach_port_type_t type = 0;
  kern_return_t kd = mach_port_get_refs(mach_task_self(), name, MACH_PORT_RIGHT_DEAD_NAME, &dead);
  kern_return_t ks = mach_port_get_refs(mach_task_self(), name, MACH_PORT_RIGHT_SEND, &send);
  kern_return_t kt = mach_port_type(mach_task_self(), name, &type);
  REC(key, "dead kr=%d refs=%u, send kr=%d refs=%u, type kr=%d %#x", kd, dead, ks, send, kt, type);
}

// The notification waiting on `port`, if any: its id and whether it names `name`.
static void notification(const char* key, mach_port_t port, mach_port_t name) {
  struct {
    mach_msg_header_t h;
    NDR_record_t ndr;
    mach_port_name_t name;
    mach_msg_trailer_t t;
  } m = {0};
  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 500, MACH_PORT_NULL);
  if (kr) REC(key, "kr=%#x", kr);
  else REC(key, "id=%d size=%u names it %d", m.h.msgh_id, m.h.msgh_size, m.name == name);
}

static kern_return_t request(mach_port_t name, int what, mach_port_t notify, mach_port_t* prev) {
  *prev = MACH_PORT_NULL;
  return mach_port_request_notification(mach_task_self(), name, what, 0, notify,
                                        notify ? MACH_MSG_TYPE_MAKE_SEND_ONCE : MACH_MSG_TYPE_MOVE_SEND_ONCE, prev);
}

static void die(mach_port_t name) { mach_port_mod_refs(mach_task_self(), name, MACH_PORT_RIGHT_RECEIVE, -1); }

int main(void) {
  mach_port_t self = mach_task_self(), prev;

  mach_port_t t = target();
  die(t);
  refs("no request", t);
  REC("deallocate", "kr=%d", mach_port_deallocate(self, t));
  refs("no request, after deallocate", t);

  t = target();
  mach_port_t n = receiver();
  kern_return_t kr = request(t, MACH_NOTIFY_DEAD_NAME, n, &prev);  // before `prev` is read
  REC("request dead-name", "kr=%d prev null %d", kr, prev == MACH_PORT_NULL);
  die(t);
  refs("dead-name request", t);
  notification("dead-name's notification", n, t);
  refs("dead-name request, notification taken", t);
  mach_port_deallocate(self, t);
  refs("dead-name request, one deallocate", t);
  mach_port_deallocate(self, t);

  t = target();
  n = receiver();
  REC("request send-possible", "kr=%d", request(t, MACH_NOTIFY_SEND_POSSIBLE, n, &prev));
  die(t);
  refs("send-possible request", t);
  notification("send-possible's notification", n, t);
  mach_port_deallocate(self, t);
  mach_port_deallocate(self, t);

  // The port the notification would go to dies first.
  t = target();
  n = receiver();
  request(t, MACH_NOTIFY_DEAD_NAME, n, &prev);
  die(n);
  die(t);
  refs("request whose port died first", t);
  mach_port_deallocate(self, t);
  mach_port_deallocate(self, t);

  // The request is taken back before the port dies.
  t = target();
  n = receiver();
  request(t, MACH_NOTIFY_DEAD_NAME, n, &prev);
  kr = request(t, MACH_NOTIFY_DEAD_NAME, MACH_PORT_NULL, &prev);
  REC("cancel", "kr=%d prev valid %d", kr, MACH_PORT_VALID(prev));
  die(t);
  refs("cancelled request", t);
  notification("no notification of it", n, t);

  // Taking a request back once the port has died: one that was there, and none.
  t = target();
  n = receiver();
  request(t, MACH_NOTIFY_DEAD_NAME, n, &prev);
  die(t);
  kr = request(t, MACH_NOTIFY_DEAD_NAME, MACH_PORT_NULL, &prev);
  REC("cancel after the port died", "kr=%d prev null %d", kr, prev == MACH_PORT_NULL);
  refs("cancelled after the port died", t);
  t = target();
  die(t);
  kr = request(t, MACH_NOTIFY_DEAD_NAME, MACH_PORT_NULL, &prev);
  REC("cancel dead-name on a dead name", "kr=%d prev null %d", kr, prev == MACH_PORT_NULL);
  kr = request(t, MACH_NOTIFY_SEND_POSSIBLE, MACH_PORT_NULL, &prev);
  REC("cancel send-possible on a dead name", "kr=%d prev null %d", kr, prev == MACH_PORT_NULL);
  refs("dead name after the two", t);

  // A request on a name that is dead already, by kind and by `sync`: what it answers, what
  // comes of the references, and what its port is sent.
  static const struct { const char* what; int id; int sync; } asks[] = {
      {"dead-name, sync 0", MACH_NOTIFY_DEAD_NAME, 0}, {"dead-name, sync 1", MACH_NOTIFY_DEAD_NAME, 1},
      {"send-possible, sync 0", MACH_NOTIFY_SEND_POSSIBLE, 0}, {"send-possible, sync 1", MACH_NOTIFY_SEND_POSSIBLE, 1}};
  for (unsigned i = 0; i < sizeof asks / sizeof asks[0]; ++i) {
    char key[96];
    t = target();
    n = receiver();
    die(t);
    prev = MACH_PORT_NULL;
    kr = mach_port_request_notification(self, t, asks[i].id, (mach_port_mscount_t)asks[i].sync, n,
                                                      MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    snprintf(key, sizeof key, "on a dead name, %s", asks[i].what);
    REC(key, "kr=%d prev null %d", kr, prev == MACH_PORT_NULL);
    snprintf(key, sizeof key, "on a dead name, %s, the name", asks[i].what);
    refs(key, t);
    snprintf(key, sizeof key, "on a dead name, %s, its port gets", asks[i].what);
    notification(key, n, t);
  }
  ABI_END();
  return 0;
}
