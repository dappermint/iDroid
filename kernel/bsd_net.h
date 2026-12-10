// SPDX-License-Identifier: GPL-3.0-or-later

// Host-shared networking for iOS on Android: Darwin <-> Linux BSD socket translation,
// socket/interface ioctls, CTL_NET PF_ROUTE sysctls (getifaddrs / routing table),
// NECP path evaluation (Network.framework / NSURLSession), and transparent DNS port-53
// bridging to NetLink.
#pragma once
#include <cstddef>
#include <cstdint>

#include "trap.h"

namespace idroid::net {

// BSD socket syscalls.
trap::Sys socket(const uint64_t* a);
trap::Sys socketpair(const uint64_t* a);
trap::Sys bind(const uint64_t* a);
trap::Sys listen(const uint64_t* a);
trap::Sys accept(const uint64_t* a);
trap::Sys connect(const uint64_t* a);
trap::Sys connectx(const uint64_t* a);
trap::Sys disconnectx(const uint64_t* a);
trap::Sys sendto(const uint64_t* a);
trap::Sys recvfrom(const uint64_t* a);
trap::Sys sendmsg(const uint64_t* a);
trap::Sys recvmsg(const uint64_t* a);
trap::Sys getsockname(const uint64_t* a);
trap::Sys getpeername(const uint64_t* a);
trap::Sys shutdown(const uint64_t* a);
trap::Sys getsockopt(const uint64_t* a);
trap::Sys setsockopt(const uint64_t* a);

// NECP (Network Extension Control Policy) syscalls used by Network.framework / NSURLSession.
trap::Sys necp_open(const uint64_t* a);
trap::Sys necp_client_action(const uint64_t* a);
trap::Sys necp_match_policy(const uint64_t* a);
trap::Sys necp_session_open(const uint64_t* a);
trap::Sys necp_session_action(const uint64_t* a);

// Socket/interface ioctls (SIOCGIF*, etc.). Returns true if req was handled.
bool ioctl_call(int fd, uint32_t req, uint64_t arg, trap::Sys* out);

// CTL_NET sysctls (PF_ROUTE NET_RT_IFLIST / NET_RT_IFLIST2 / NET_RT_DUMP / NET_RT_DUMP2).
// Returns true if the MIB was handled.
bool sysctl_net(const int* name, unsigned namelen, uint64_t oldp, uint64_t oldlenp,
                uint64_t newp, uint64_t newlen, trap::Sys* out);

// Descriptor lifecycle hooks (called from close/dup2 and fork).
void on_close(int fd);
void on_dup(int oldfd, int newfd);
void reset_after_fork();

}  // namespace idroid::net
