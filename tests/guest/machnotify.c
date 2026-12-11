// SPDX-License-Identifier: GPL-3.0-or-later

// Mach port notifications:
// - MACH_NOTIFY_SEND_POSSIBLE with sync=0 arms dead-name detection (used by
//   libdispatch's DISPATCH_SOURCE_TYPE_MACH_SEND, which launchd uses to wait for
//   a killed service's dynamically registered endpoints to quiesce).
// - Replacing or cancelling notifications returns the previous send-once right,
//   or MACH_PORT_DEAD if the notify port died (even after its slot is recycled).
// - Send-once targets deliver MACH_NOTIFY_DEAD_NAME when their receiver dies.
// - Deleting a name with an armed notification delivers MACH_NOTIFY_PORT_DELETED.
// - A task exiting with the last send right to a handle-backed kernel object
//   (memory entry) sends only one PORT_DELETED notification, not DEAD_NAME too.
// - A killed task holding both receive and send rights on a port with
//   MACH_NOTIFY_PORT_DESTROYED still drops its send rights on exit.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach/notify.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
  mach_msg_header_t h;
  NDR_record_t ndr;
  mach_port_name_t name;
  mach_msg_trailer_t trailer;
} notify_msg_t;

typedef struct {
  mach_msg_header_t h;
  mach_msg_body_t body;
  mach_msg_port_descriptor_t port;
  mach_msg_trailer_t trailer;
} port_msg_t;

static int recv_notify(mach_port_t port, mach_msg_id_t want_id, mach_port_name_t want_name,
                       mach_msg_timeout_t ms) {
  notify_msg_t m = {0};
  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, ms, MACH_PORT_NULL);
  if (kr != KERN_SUCCESS) {
    printf("  recv_notify want id %d: kr=%#x\n", want_id, kr);
    return 1;
  }
  if (m.h.msgh_id != want_id) {
    printf("  recv_notify want id %d got %d\n", want_id, m.h.msgh_id);
    return 1;
  }
  if (want_name != MACH_PORT_NULL && m.name != want_name) {
    printf("  recv_notify id %d want name %#x got %#x\n", want_id, want_name, m.name);
    return 1;
  }
  return 0;
}

static int expect_empty(mach_port_t port, mach_msg_timeout_t ms) {
  notify_msg_t m = {0};
  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, ms, MACH_PORT_NULL);
  if (kr != MACH_RCV_TIMED_OUT) {
    printf("  expect_empty got kr=%#x id=%d\n", kr, m.h.msgh_id);
    return 1;
  }
  return 0;
}

// Spawn a child that owns a fresh receive right and sends a right (MAKE_SEND or MAKE_SEND_ONCE) back.
static pid_t spawn_peer_right(mach_msg_type_name_t disp, mach_port_t* right_out) {
  mach_port_t self = mach_task_self();
  mach_port_t chan = MACH_PORT_NULL, old_boot = MACH_PORT_NULL;
  if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &chan) != KERN_SUCCESS) return -1;
  if (mach_port_insert_right(self, chan, chan, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
    mach_port_destruct(self, chan, 0, 0);
    return -1;
  }
  task_get_special_port(self, TASK_BOOTSTRAP_PORT, &old_boot);
  task_set_special_port(self, TASK_BOOTSTRAP_PORT, chan);

  pid_t pid = fork();
  if (pid == 0) {
    mach_port_t cself = mach_task_self();
    mach_port_t to_parent = MACH_PORT_NULL, ep = MACH_PORT_NULL;
    task_get_special_port(cself, TASK_BOOTSTRAP_PORT, &to_parent);
    mach_port_allocate(cself, MACH_PORT_RIGHT_RECEIVE, &ep);
    struct {
      mach_msg_header_t h;
      mach_msg_body_t body;
      mach_msg_port_descriptor_t port;
    } msg = {0};
    msg.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    msg.h.msgh_size = sizeof msg;
    msg.h.msgh_remote_port = to_parent;
    msg.h.msgh_id = 0x1001;
    msg.body.msgh_descriptor_count = 1;
    msg.port.name = ep;
    msg.port.disposition = disp;
    msg.port.type = MACH_MSG_PORT_DESCRIPTOR;
    mach_msg(&msg.h, MACH_SEND_MSG, sizeof msg, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    while (1) pause();
    _exit(0);
  }

  task_set_special_port(self, TASK_BOOTSTRAP_PORT, old_boot);
  if (old_boot != MACH_PORT_NULL) mach_port_deallocate(self, old_boot);
  if (pid < 0) {
    mach_port_destruct(self, chan, -1, 0);
    return -1;
  }

  port_msg_t rm = {0};
  kern_return_t kr = mach_msg(&rm.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof rm, chan, 5000, MACH_PORT_NULL);
  mach_port_destruct(self, chan, -1, 0);
  if (kr != KERN_SUCCESS) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  *right_out = rm.port.name;
  return pid;
}

static pid_t spawn_peer_port(mach_port_t* send_out) {
  return spawn_peer_right(MACH_MSG_TYPE_MAKE_SEND, send_out);
}

int main(void) {
  int bad = 0;
  mach_port_t self = mach_task_self();

  // 1. Recycled notify-port slot must not return a live right to an unrelated port or
  //    deliver notifications to it (run first while port_free_q is near-empty).
  {
    int ok = 1;
    mach_port_t t1 = MACH_PORT_NULL, t2 = MACH_PORT_NULL, t3 = MACH_PORT_NULL, t4 = MACH_PORT_NULL;
    mach_port_t np1 = MACH_PORT_NULL, np2 = MACH_PORT_NULL, np3 = MACH_PORT_NULL, np4 = MACH_PORT_NULL;
    mach_port_t prev = MACH_PORT_NULL;
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &t1);
    mach_port_insert_right(self, t1, t1, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &t2);
    mach_port_insert_right(self, t2, t2, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &t3);
    mach_port_insert_right(self, t3, t3, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &t4);
    mach_port_insert_right(self, t4, t4, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np1);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np2);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np3);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np4);

    if (mach_port_request_notification(self, t1, MACH_NOTIFY_SEND_POSSIBLE, 0, np1,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) ok = 0;
    if (mach_port_request_notification(self, t2, MACH_NOTIFY_SEND_POSSIBLE, 0, np2,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) ok = 0;
    if (mach_port_request_notification(self, t3, MACH_NOTIFY_NO_SENDERS, 0, np3,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) ok = 0;
    if (mach_port_request_notification(self, t4, MACH_NOTIFY_SEND_POSSIBLE, 0, np4,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) ok = 0;
    mach_port_destruct(self, np1, 0, 0);
    mach_port_destruct(self, np2, 0, 0);
    mach_port_destruct(self, np3, 0, 0);
    mach_port_destruct(self, np4, 0, 0);

    // Exhaust fresh port slots so the next batch pops np1/np2/np3 from the FIFO free queue.
    for (int i = 0; i < 65000; ++i) {
      mach_port_t tmp = MACH_PORT_NULL;
      if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &tmp) != KERN_SUCCESS) { ok = 0; break; }
      mach_port_destruct(self, tmp, 0, 0);
    }
    enum { kKept = 700 };
    static mach_port_t kept[kKept];
    int nkept = 0;
    for (int i = 0; i < kKept; ++i) {
      if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &kept[i]) != KERN_SUCCESS) { ok = 0; break; }
      ++nkept;
    }

    // Cancelling after slot reuse must still return MACH_PORT_DEAD, not a right to a kept port.
    prev = MACH_PORT_NULL;
    if (mach_port_request_notification(self, t1, MACH_NOTIFY_SEND_POSSIBLE, 0, MACH_PORT_NULL,
                                       MACH_MSG_TYPE_MOVE_SEND_ONCE, &prev) != KERN_SUCCESS ||
        prev != MACH_PORT_DEAD) {
      printf("  recycled dn cancel prev=%#x\n", prev);
      ok = 0;
    }
    prev = MACH_PORT_NULL;
    if (mach_port_request_notification(self, t3, MACH_NOTIFY_NO_SENDERS, 0, MACH_PORT_NULL,
                                       MACH_MSG_TYPE_MOVE_SEND_ONCE, &prev) != KERN_SUCCESS ||
        prev != MACH_PORT_DEAD) {
      printf("  recycled ns cancel prev=%#x\n", prev);
      ok = 0;
    }
    // Destroying t2 (PORT_DELETED path) and t4's receive right (DEAD_NAME path) must not
    // deliver notifications to any recycled kept port. t4's name still gets the reference
    // of the notification that was asked for, though its port is gone (tests/abi/deadname.c).
    mach_port_destruct(self, t2, -1, 0);
    mach_port_destruct(self, t4, 0, 0);
    mach_port_urefs_t t4_refs = 0;
    if (mach_port_get_refs(self, t4, MACH_PORT_RIGHT_DEAD_NAME, &t4_refs) != KERN_SUCCESS || t4_refs != 2) {
      printf("  recycled t4 dead_refs=%u\n", t4_refs);
      ok = 0;
    }
    mach_port_deallocate(self, t4);
    mach_port_deallocate(self, t4);
    for (int i = 0; i < nkept; ++i) {
      if (expect_empty(kept[i], 0) != 0) { ok = 0; break; }
    }
    for (int i = 0; i < nkept; ++i) mach_port_destruct(self, kept[i], 0, 0);
    mach_port_destruct(self, t1, -1, 0);
    mach_port_destruct(self, t3, -1, 0);
    printf("recycled notify slot aba: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 2. MACH_NOTIFY_SEND_POSSIBLE with sync=0 arms dead-name notification on SIGKILL.
  {
    int ok = 1;
    mach_port_t peer = MACH_PORT_NULL, np = MACH_PORT_NULL, prev = MACH_PORT_NULL;
    pid_t pid = spawn_peer_port(&peer);
    if (pid <= 0) {
      ok = 0;
    } else if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np) != KERN_SUCCESS) {
      ok = 0;
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      mach_port_deallocate(self, peer);
    } else {
      kern_return_t kr = mach_port_request_notification(
          self, peer, MACH_NOTIFY_SEND_POSSIBLE, 0, np, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
      if (kr != KERN_SUCCESS || prev != MACH_PORT_NULL) ok = 0;
      if (expect_empty(np, 50) != 0) ok = 0;
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      if (recv_notify(np, MACH_NOTIFY_DEAD_NAME, peer, 2000) != 0) ok = 0;
      mach_port_urefs_t refs = 0;
      if (mach_port_get_refs(self, peer, MACH_PORT_RIGHT_DEAD_NAME, &refs) != KERN_SUCCESS || refs != 2) ok = 0;
      if (mach_port_deallocate(self, peer) != KERN_SUCCESS) ok = 0;
      if (mach_port_deallocate(self, peer) != KERN_SUCCESS) ok = 0;
      mach_port_destruct(self, np, 0, 0);
    }
    printf("send_possible sync=0 dead_name: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 3. Send-once target with MACH_NOTIFY_SEND_POSSIBLE (sync=0) receives DEAD_NAME
  //    when the receiver dies, and PORT_DELETED when deallocated live.
  {
    int ok = 1;
    mach_port_t so = MACH_PORT_NULL, np = MACH_PORT_NULL, prev = MACH_PORT_NULL;
    pid_t pid = spawn_peer_right(MACH_MSG_TYPE_MAKE_SEND_ONCE, &so);
    if (pid <= 0) {
      ok = 0;
    } else if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np) != KERN_SUCCESS) {
      ok = 0;
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      mach_port_deallocate(self, so);
    } else {
      kern_return_t kr = mach_port_request_notification(
          self, so, MACH_NOTIFY_SEND_POSSIBLE, 0, np, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
      if (kr != KERN_SUCCESS || prev != MACH_PORT_NULL) ok = 0;
      if (expect_empty(np, 50) != 0) ok = 0;
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      if (recv_notify(np, MACH_NOTIFY_DEAD_NAME, so, 2000) != 0) ok = 0;
      mach_port_urefs_t refs = 0;
      if (mach_port_get_refs(self, so, MACH_PORT_RIGHT_DEAD_NAME, &refs) != KERN_SUCCESS || refs != 2) ok = 0;
      if (mach_port_deallocate(self, so) != KERN_SUCCESS) ok = 0;
      if (mach_port_deallocate(self, so) != KERN_SUCCESS) ok = 0;
      mach_port_destruct(self, np, 0, 0);
    }

    // Live send-once target: deallocate while armed delivers PORT_DELETED.
    mach_port_t so2 = MACH_PORT_NULL, np2 = MACH_PORT_NULL;
    pid_t pid2 = spawn_peer_right(MACH_MSG_TYPE_MAKE_SEND_ONCE, &so2);
    if (pid2 <= 0) {
      ok = 0;
    } else if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np2) != KERN_SUCCESS) {
      ok = 0;
      kill(pid2, SIGKILL);
      waitpid(pid2, NULL, 0);
      mach_port_deallocate(self, so2);
    } else {
      prev = MACH_PORT_NULL;
      if (mach_port_request_notification(self, so2, MACH_NOTIFY_SEND_POSSIBLE, 0, np2,
                                         MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS ||
          prev != MACH_PORT_NULL) ok = 0;
      if (mach_port_deallocate(self, so2) != KERN_SUCCESS) ok = 0;
      if (recv_notify(np2, MACH_NOTIFY_PORT_DELETED, so2, 1000) != 0) ok = 0;
      kill(pid2, SIGKILL);
      waitpid(pid2, NULL, 0);
      if (expect_empty(np2, 50) != 0) ok = 0;
      mach_port_destruct(self, np2, 0, 0);
    }
    printf("send_once target dead_name+deleted: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 4. Replacing/cancelling notifications returns previous send-once right, and
  //    MACH_NOTIFY_SEND_POSSIBLE with sync=1 fires immediately.
  {
    int ok = 1;
    mach_port_t target = MACH_PORT_NULL, np1 = MACH_PORT_NULL, np2 = MACH_PORT_NULL, prev = MACH_PORT_NULL;
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &target);
    mach_port_insert_right(self, target, target, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np1);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np2);

    kern_return_t kr = mach_port_request_notification(
        self, target, MACH_NOTIFY_SEND_POSSIBLE, 0, np1, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    if (kr != KERN_SUCCESS || prev != MACH_PORT_NULL) ok = 0;

    kr = mach_port_request_notification(
        self, target, MACH_NOTIFY_SEND_POSSIBLE, 1, np2, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    if (kr != KERN_SUCCESS || prev == MACH_PORT_NULL) ok = 0;
    if (recv_notify(np2, MACH_NOTIFY_SEND_POSSIBLE, target, 1000) != 0) ok = 0;
    if (prev != MACH_PORT_NULL) {
      if (mach_port_deallocate(self, prev) != KERN_SUCCESS) ok = 0;
      if (recv_notify(np1, MACH_NOTIFY_SEND_ONCE, MACH_PORT_NULL, 1000) != 0) ok = 0;
    }

    // NO_SENDERS replace/cancel also returns previous send-once right.
    prev = MACH_PORT_NULL;
    kr = mach_port_request_notification(
        self, target, MACH_NOTIFY_NO_SENDERS, 0, np1, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    if (kr != KERN_SUCCESS || prev != MACH_PORT_NULL) ok = 0;
    kr = mach_port_request_notification(
        self, target, MACH_NOTIFY_NO_SENDERS, 0, MACH_PORT_NULL, MACH_MSG_TYPE_MOVE_SEND_ONCE, &prev);
    if (kr != KERN_SUCCESS || prev == MACH_PORT_NULL) ok = 0;
    if (prev != MACH_PORT_NULL) {
      if (mach_port_deallocate(self, prev) != KERN_SUCCESS) ok = 0;
      if (recv_notify(np1, MACH_NOTIFY_SEND_ONCE, MACH_PORT_NULL, 1000) != 0) ok = 0;
    }

    mach_port_destruct(self, target, -1, 0);
    mach_port_destruct(self, np1, 0, 0);
    mach_port_destruct(self, np2, 0, 0);
    printf("replace+sync1+previous: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 5. Deleting a name with an armed notification delivers MACH_NOTIFY_PORT_DELETED.
  {
    int ok = 1;
    mach_port_t peer = MACH_PORT_NULL, np = MACH_PORT_NULL, prev = MACH_PORT_NULL;
    pid_t pid = spawn_peer_port(&peer);
    if (pid <= 0) {
      ok = 0;
    } else if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np) != KERN_SUCCESS) {
      ok = 0;
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      mach_port_deallocate(self, peer);
    } else {
      kern_return_t kr = mach_port_request_notification(
          self, peer, MACH_NOTIFY_SEND_POSSIBLE, 0, np, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
      if (kr != KERN_SUCCESS || prev != MACH_PORT_NULL) ok = 0;
      if (mach_port_deallocate(self, peer) != KERN_SUCCESS) ok = 0;
      if (recv_notify(np, MACH_NOTIFY_PORT_DELETED, peer, 1000) != 0) ok = 0;
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      mach_port_destruct(self, np, 0, 0);
    }
    printf("port_deleted on dealloc: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 6. Task exiting with the last send right to a handle-backed kernel object (memory
  //    entry) with an armed notification sends ONLY one PORT_DELETED, never DEAD_NAME too.
  {
    int ok = 1;
    mach_port_t chan = MACH_PORT_NULL, np = MACH_PORT_NULL, old_boot = MACH_PORT_NULL;
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &chan);
    mach_port_insert_right(self, chan, chan, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np);
    task_get_special_port(self, TASK_BOOTSTRAP_PORT, &old_boot);
    task_set_special_port(self, TASK_BOOTSTRAP_PORT, chan);

    pid_t pid = fork();
    if (pid == 0) {
      mach_port_t cself = mach_task_self();
      mach_port_t to_parent = MACH_PORT_NULL, inbox = MACH_PORT_NULL;
      task_get_special_port(cself, TASK_BOOTSTRAP_PORT, &to_parent);
      mach_port_allocate(cself, MACH_PORT_RIGHT_RECEIVE, &inbox);
      mach_msg_header_t req = {0};
      req.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
      req.msgh_size = sizeof req;
      req.msgh_remote_port = to_parent;
      req.msgh_local_port = inbox;
      req.msgh_id = 0x3001;
      mach_msg(&req, MACH_SEND_MSG, sizeof req, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);

      port_msg_t got = {0};
      if (mach_msg(&got.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof got, inbox, 5000, MACH_PORT_NULL) !=
          KERN_SUCCESS) _exit(2);
      memory_object_size_t sz = 16384;
      mach_port_t entry = MACH_PORT_NULL, prev = MACH_PORT_NULL;
      if (mach_make_memory_entry_64(cself, &sz, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE,
                                    &entry, MACH_PORT_NULL) != KERN_SUCCESS) _exit(4);
      if (mach_port_request_notification(cself, entry, MACH_NOTIFY_SEND_POSSIBLE, 0, got.port.name,
                                         MACH_MSG_TYPE_MOVE_SEND_ONCE, &prev) != KERN_SUCCESS) _exit(5);
      // Exit immediately while holding the last send right to the memory entry.
      _exit(0);
    }

    task_set_special_port(self, TASK_BOOTSTRAP_PORT, old_boot);
    if (old_boot != MACH_PORT_NULL) mach_port_deallocate(self, old_boot);

    if (pid < 0) {
      ok = 0;
    } else {
      struct { mach_msg_header_t h; mach_msg_trailer_t t; } req = {0};
      if (mach_msg(&req.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof req, chan, 5000, MACH_PORT_NULL) !=
          KERN_SUCCESS) {
        ok = 0;
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
      } else {
        struct {
          mach_msg_header_t h;
          mach_msg_body_t body;
          mach_msg_port_descriptor_t port;
        } reply = {0};
        reply.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0) | MACH_MSGH_BITS_COMPLEX;
        reply.h.msgh_size = sizeof reply;
        reply.h.msgh_remote_port = req.h.msgh_remote_port;
        reply.h.msgh_id = 0x3002;
        reply.body.msgh_descriptor_count = 1;
        reply.port.name = np;
        reply.port.disposition = MACH_MSG_TYPE_MAKE_SEND_ONCE;
        reply.port.type = MACH_MSG_PORT_DESCRIPTOR;
        if (mach_msg(&reply.h, MACH_SEND_MSG, sizeof reply, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) != KERN_SUCCESS) {
          ok = 0;
        }
        int st = 0;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) ok = 0;
        if (recv_notify(np, MACH_NOTIFY_PORT_DELETED, MACH_PORT_NULL, 2000) != 0) ok = 0;
        if (expect_empty(np, 100) != 0) ok = 0;
      }
    }
    mach_port_destruct(self, chan, -1, 0);
    mach_port_destruct(self, np, 0, 0);
    printf("task_exit handle_object single notify: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 7. Killed task holding BOTH receive and send rights on a port with
  //    MACH_NOTIFY_PORT_DESTROYED drops its send right so NO_SENDERS fires.
  {
    int ok = 1;
    mach_port_t chan = MACH_PORT_NULL, pd = MACH_PORT_NULL, svc = MACH_PORT_NULL, ns = MACH_PORT_NULL;
    mach_port_t prev = MACH_PORT_NULL, old_boot = MACH_PORT_NULL;
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &chan);
    mach_port_insert_right(self, chan, chan, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &pd);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &svc);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &ns);
    if (mach_port_request_notification(self, svc, MACH_NOTIFY_PORT_DESTROYED, 0, pd,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) {
      ok = 0;
    }

    task_get_special_port(self, TASK_BOOTSTRAP_PORT, &old_boot);
    task_set_special_port(self, TASK_BOOTSTRAP_PORT, chan);
    pid_t pid = fork();
    if (pid == 0) {
      mach_port_t cself = mach_task_self();
      mach_port_t to_parent = MACH_PORT_NULL, inbox = MACH_PORT_NULL;
      task_get_special_port(cself, TASK_BOOTSTRAP_PORT, &to_parent);
      mach_port_allocate(cself, MACH_PORT_RIGHT_RECEIVE, &inbox);
      mach_msg_header_t req = {0};
      req.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
      req.msgh_size = sizeof req;
      req.msgh_remote_port = to_parent;
      req.msgh_local_port = inbox;
      req.msgh_id = 0x2001;
      mach_msg(&req, MACH_SEND_MSG, sizeof req, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);

      struct {
        mach_msg_header_t h;
        mach_msg_body_t body;
        mach_msg_port_descriptor_t rdesc;
        mach_msg_port_descriptor_t sdesc;
        mach_msg_trailer_t trailer;
      } got = {0};
      if (mach_msg(&got.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof got, inbox, 5000, MACH_PORT_NULL) ==
          KERN_SUCCESS) {
        // Confirm child holds both receive + send right, notify parent, then sleep until SIGKILL.
        mach_msg_header_t ack = {0};
        ack.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
        ack.msgh_size = sizeof ack;
        ack.msgh_remote_port = to_parent;
        ack.msgh_id = 0x2002;
        mach_msg(&ack, MACH_SEND_MSG, sizeof ack, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
      }
      while (1) pause();
      _exit(0);
    }

    task_set_special_port(self, TASK_BOOTSTRAP_PORT, old_boot);
    if (old_boot != MACH_PORT_NULL) mach_port_deallocate(self, old_boot);

    if (pid < 0) {
      ok = 0;
      mach_port_destruct(self, svc, 0, 0);
    } else {
      struct { mach_msg_header_t h; mach_msg_trailer_t t; } req = {0};
      if (mach_msg(&req.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof req, chan, 5000, MACH_PORT_NULL) != KERN_SUCCESS) {
        ok = 0;
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        mach_port_destruct(self, svc, 0, 0);
      } else {
        // Transfer both a send right (MAKE_SEND) and the receive right (MOVE_RECEIVE) of svc to child.
        struct {
          mach_msg_header_t h;
          mach_msg_body_t body;
          mach_msg_port_descriptor_t sdesc;
          mach_msg_port_descriptor_t rdesc;
        } handoff = {0};
        handoff.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0) | MACH_MSGH_BITS_COMPLEX;
        handoff.h.msgh_size = sizeof handoff;
        handoff.h.msgh_remote_port = req.h.msgh_remote_port;
        handoff.h.msgh_id = 0x2003;
        handoff.body.msgh_descriptor_count = 2;
        handoff.sdesc.name = svc;
        handoff.sdesc.disposition = MACH_MSG_TYPE_MAKE_SEND;
        handoff.sdesc.type = MACH_MSG_PORT_DESCRIPTOR;
        handoff.rdesc.name = svc;
        handoff.rdesc.disposition = MACH_MSG_TYPE_MOVE_RECEIVE;
        handoff.rdesc.type = MACH_MSG_PORT_DESCRIPTOR;
        if (mach_msg(&handoff.h, MACH_SEND_MSG, sizeof handoff, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) != KERN_SUCCESS) {
          ok = 0;
        }
        struct { mach_msg_header_t h; mach_msg_trailer_t t; } ack = {0};
        if (mach_msg(&ack.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof ack, chan, 5000, MACH_PORT_NULL) !=
                KERN_SUCCESS ||
            ack.h.msgh_id != 0x2002) {
          ok = 0;
        }
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);

        port_msg_t pdm = {0};
        if (mach_msg(&pdm.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof pdm, pd, 2000, MACH_PORT_NULL) != KERN_SUCCESS ||
            pdm.h.msgh_id != MACH_NOTIFY_PORT_DESTROYED) {
          printf("  port_destroyed not received: id=%d\n", pdm.h.msgh_id);
          ok = 0;
        } else {
          mach_port_t rescued = pdm.port.name;
          prev = MACH_PORT_NULL;
          if (mach_port_request_notification(self, rescued, MACH_NOTIFY_NO_SENDERS, 0, ns,
                                             MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) {
            ok = 0;
          }
          // Must fire immediately: dead child's send right was dropped on task_destroy.
          if (recv_notify(ns, MACH_NOTIFY_NO_SENDERS, MACH_PORT_NULL, 1000) != 0) ok = 0;
          mach_port_destruct(self, rescued, 0, 0);
        }
      }
    }
    mach_port_destruct(self, chan, -1, 0);
    mach_port_destruct(self, pd, 0, 0);
    mach_port_destruct(self, ns, 0, 0);
    printf("port_destroyed drops send_urefs: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 8. mach_port_deallocate accepts NULL/DEAD, and cancelling after notify port died returns DEAD.
  {
    int ok = 1;
    if (mach_port_deallocate(self, MACH_PORT_NULL) != KERN_SUCCESS) ok = 0;
    if (mach_port_deallocate(self, MACH_PORT_DEAD) != KERN_SUCCESS) ok = 0;

    mach_port_t target = MACH_PORT_NULL, np = MACH_PORT_NULL, prev = MACH_PORT_NULL;
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &target);
    mach_port_insert_right(self, target, target, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &np);
    if (mach_port_request_notification(self, target, MACH_NOTIFY_SEND_POSSIBLE, 0, np,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev) != KERN_SUCCESS) ok = 0;
    mach_port_destruct(self, np, 0, 0);
    if (mach_port_request_notification(self, target, MACH_NOTIFY_SEND_POSSIBLE, 0, MACH_PORT_NULL,
                                       MACH_MSG_TYPE_MOVE_SEND_ONCE, &prev) != KERN_SUCCESS) ok = 0;
    if (prev != MACH_PORT_DEAD) {
      printf("  dead previous want %#x got %#x\n", MACH_PORT_DEAD, prev);
      ok = 0;
    }
    if (mach_port_deallocate(self, prev) != KERN_SUCCESS) ok = 0;
    mach_port_destruct(self, target, -1, 0);
    printf("dealloc null/dead + dead previous: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  // 9. DISPATCH_SOURCE_TYPE_MACH_SEND fires DISPATCH_MACH_SEND_DEAD on SIGKILL,
  //    and cancelling a live source cleans up cleanly.
  //    (Pre-spawn both peers before spinning up libdispatch worker threads.)
  {
    int ok = 1;
    mach_port_t peer = MACH_PORT_NULL, live = MACH_PORT_NULL;
    pid_t pid = spawn_peer_port(&peer);
    pid_t live_pid = spawn_peer_port(&live);
    if (pid <= 0 || live_pid <= 0) {
      ok = 0;
      if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); mach_port_deallocate(self, peer); }
      if (live_pid > 0) { kill(live_pid, SIGKILL); waitpid(live_pid, NULL, 0); mach_port_deallocate(self, live); }
    } else {
      dispatch_queue_t q = dispatch_queue_create("machnotify.dead", DISPATCH_QUEUE_SERIAL);
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);
      __block unsigned long got_data = 0;
      dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_SEND, peer, DISPATCH_MACH_SEND_DEAD, q);
      dispatch_source_set_event_handler(src, ^{
        got_data = dispatch_source_get_data(src);
        dispatch_semaphore_signal(sem);
      });
      dispatch_resume(src);
      usleep(50 * 1000);
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) != 0 ||
          !(got_data & DISPATCH_MACH_SEND_DEAD)) {
        printf("  dispatch mach_send dead: got_data=%#lx\n", got_data);
        ok = 0;
      }
      dispatch_semaphore_t csem = dispatch_semaphore_create(0);
      dispatch_source_set_cancel_handler(src, ^{ dispatch_semaphore_signal(csem); });
      dispatch_source_cancel(src);
      if (dispatch_semaphore_wait(csem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) != 0) ok = 0;
      mach_port_deallocate(self, peer);

      // Cancel a live source (exercises previous send-once return on unregister).
      dispatch_queue_t cq = dispatch_queue_create("machnotify.cancel", DISPATCH_QUEUE_SERIAL);
      dispatch_semaphore_t lcsem = dispatch_semaphore_create(0);
      dispatch_source_t lsrc =
          dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_SEND, live, DISPATCH_MACH_SEND_DEAD, cq);
      dispatch_source_set_event_handler(lsrc, ^{});
      dispatch_source_set_cancel_handler(lsrc, ^{ dispatch_semaphore_signal(lcsem); });
      dispatch_resume(lsrc);
      usleep(50 * 1000);
      dispatch_source_cancel(lsrc);
      if (dispatch_semaphore_wait(lcsem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) != 0) ok = 0;
      kill(live_pid, SIGKILL);
      waitpid(live_pid, NULL, 0);
      mach_port_deallocate(self, live);
    }
    printf("dispatch mach_send dead+cancel: %s\n", ok ? "ok" : "FAIL");
    bad += !ok;
  }

  printf(bad ? "FAILED\n" : "done\n");
  return bad ? 1 : 0;
}
