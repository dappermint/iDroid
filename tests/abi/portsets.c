// SPDX-License-Identifier: GPL-3.0-or-later

// A port's membership of port sets: what the calls answer, and what the port's receive
// status says of it (mps_pset).
#include <mach/mach.h>

#include "abi.h"

static void pset(const char* key, mach_port_t port) {
  mach_port_status_t st = {0};
  mach_msg_type_number_t n = MACH_PORT_RECEIVE_STATUS_COUNT;
  kern_return_t kr = mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n);
  REC(key, "kr=%d count=%u mps_pset=%u", kr, n, st.mps_pset);
}

int main(void) {
  mach_port_t self = mach_task_self(), port, other, a, b, c;
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &port);
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &other);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &a);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &b);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &c);

  pset("status in no set", port);
  REC("insert into a", "kr=%d", mach_port_insert_member(self, port, a));
  pset("status in one set", port);
  REC("insert into b", "kr=%d", mach_port_insert_member(self, port, b));
  pset("status in two sets", port);
  REC("insert into b again", "kr=%d", mach_port_insert_member(self, port, b));
  REC("insert into a port", "kr=%d", mach_port_insert_member(self, port, other));
  REC("insert a set into a set", "kr=%d", mach_port_insert_member(self, a, b));

  REC("extract from b", "kr=%d", mach_port_extract_member(self, port, b));
  REC("extract from b again", "kr=%d", mach_port_extract_member(self, port, b));
  pset("status after extract", port);

  mach_port_insert_member(self, port, b);
  REC("move to c", "kr=%d", mach_port_move_member(self, port, c));
  pset("status after move", port);
  REC("move to none", "kr=%d", mach_port_move_member(self, port, MACH_PORT_NULL));
  pset("status after move to none", port);
  REC("move to none again", "kr=%d", mach_port_move_member(self, port, MACH_PORT_NULL));

  // A set that goes away takes no member with it.
  mach_port_insert_member(self, port, b);
  REC("destroy b", "kr=%d", mach_port_mod_refs(self, b, MACH_PORT_RIGHT_PORT_SET, -1));
  pset("status after its set went", port);
  ABI_END();
  return 0;
}
