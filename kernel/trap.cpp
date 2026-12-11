// SPDX-License-Identifier: GPL-3.0-or-later

#include "trap.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <linux/futex.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "commpage.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "ipc.h"
#include "log.h"
#include "proc.h"
#include "signals.h"
#include "vm.h"

namespace idroid {
extern bool g_probes_on;
extern std::atomic<uint32_t> g_probe_traps;
extern int g_npokes;
}  // namespace idroid

namespace idroid::trap {
namespace {

// Set once probe_tick() runs with g_probes_on == true and leaves g_probe_traps == 0
// (proving neither --probe nor --poke was configured, since both are parsed only in main()).
uint8_t g_no_probes_ever = 0;

__attribute__((always_inline, target("+nofp,+nosimd")))
inline bool leaf_range_in_guest(uint64_t a, uint64_t len) {
  return a >= vm::kGuestLo && a <= vm::kGuestHi && len <= vm::kGuestHi - a;
}

__attribute__((always_inline, target("+nofp,+nosimd")))
inline long leaf_syscall0(long nr) {
  register long x8 asm("x8") = nr;
  register long x0 asm("x0");
  asm volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
  return x0;
}

__attribute__((always_inline, target("+nofp,+nosimd")))
inline long leaf_syscall6(long nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                          uint64_t a5) {
  register long x8 asm("x8") = nr;
  register uint64_t x0 asm("x0") = a0;
  register uint64_t x1 asm("x1") = a1;
  register uint64_t x2 asm("x2") = a2;
  register uint64_t x3 asm("x3") = a3;
  register uint64_t x4 asm("x4") = a4;
  register uint64_t x5 asm("x5") = a5;
  asm volatile("svc #0"
               : "+r"(x0)
               : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
               : "memory");
  return static_cast<long>(x0);
}

// Pure-GPR equivalent of signals.cpp::park() so blocking leaf syscalls (ulock_wait) still
// cooperate with thread_suspend_port without spilling q0..q31 or touching libc/errno.
__attribute__((noinline, target("+nofp,+nosimd")))
void leaf_park(ThreadHost* th, ucontext_t* uc) {
  for (;;) {
    th->stopped_uc = uc;
    __atomic_store_n(&th->stopped, 1, __ATOMIC_SEQ_CST);
    leaf_syscall6(SYS_futex, reinterpret_cast<uint64_t>(&th->stopped), FUTEX_WAKE_PRIVATE,
                  INT32_MAX, 0, 0, 0);
    for (int32_t c; (c = __atomic_load_n(&th->suspend_count, __ATOMIC_SEQ_CST)) > 0;) {
      leaf_syscall6(SYS_futex, reinterpret_cast<uint64_t>(&th->suspend_count), FUTEX_WAIT_PRIVATE,
                    static_cast<uint32_t>(c), 0, 0, 0);
    }
    __atomic_store_n(&th->stopped, 0, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&th->suspend_count, __ATOMIC_SEQ_CST) == 0) break;
  }
}

__attribute__((always_inline, target("+nofp,+nosimd")))
inline int leaf_bsd_ok(ucontext_t* uc, uint64_t* x, uint64_t v0, uint64_t v1 = 0) {
  constexpr uint64_t kCarry = 1ull << 29;
  x[0] = v0;
  x[1] = v1;
  uc->uc_mcontext.pstate &= ~kCarry;
  return 1;
}

__attribute__((always_inline, target("+nofp,+nosimd")))
inline int leaf_bsd_err(ucontext_t* uc, uint64_t* x, int err) {
  constexpr uint64_t kCarry = 1ull << 29;
  x[0] = static_cast<uint64_t>(err);
  uc->uc_mcontext.pstate |= kCarry;
  return 1;
}

__attribute__((always_inline, target("+nofp,+nosimd")))
inline int leaf_ulock_res(ucontext_t* uc, uint64_t* x, uint32_t op, int err, uint64_t value = 0) {
  if (!err) return leaf_bsd_ok(uc, x, value);
  if (op & 0x01000000u) return leaf_bsd_ok(uc, x, static_cast<uint64_t>(-static_cast<int64_t>(err)));
  return leaf_bsd_err(uc, x, err);
}

__attribute__((noinline, target("+nofp,+nosimd")))
int leaf_ulock_wait(ThreadHost* th, ucontext_t* uc, uint64_t* x, bool is_wait2) {
  uint32_t op = static_cast<uint32_t>(x[0]);
  uint32_t type = op & 0xFF;
  // type == 2 (UL_UNFAIR_LOCK) maintains per-process waiter counts in bsd.cpp.
  if (type != 1 && type != 3 && type != 4 && type != 5 && type != 6) return 0;
  uint64_t addr = x[1];
  uint64_t value = x[2];
  uint64_t timeout_ns = is_wait2 ? x[3] : (x[3] * 1000ull);
  bool shared = (type == 3 || type == 4 || type == 6);
  bool is64 = (type == 4 || type == 5 || type == 6);
  bool unfair = (type == 4);
  if (!leaf_range_in_guest(addr, is64 ? 8 : 4)) return leaf_ulock_res(uc, x, op, darwin::EFAULT_);
  if (is64) {
    uint64_t cur = 0;
    __builtin_memcpy(&cur, reinterpret_cast<const void*>(addr), 8);
    if (cur != value) return leaf_ulock_res(uc, x, op, 0);
  }
  struct timespec ts;
  struct timespec* tp = nullptr;
  if (timeout_ns) {
    ts.tv_sec = static_cast<time_t>(timeout_ns / 1000000000ull);
    ts.tv_nsec = static_cast<long>(timeout_ns % 1000000000ull);
    tp = &ts;
  }
  if (th) {
    th->in_call = uc;
    __atomic_store_n(&th->call_state, 1, __ATOMIC_SEQ_CST);
  }
  long r = leaf_syscall6(SYS_futex, addr, shared ? FUTEX_WAIT : FUTEX_WAIT_PRIVATE,
                         static_cast<uint32_t>(value), reinterpret_cast<uint64_t>(tp), 0, 0);
  int lerr = r < 0 ? static_cast<int>(-r) : 0;
  int handled = 1;
  if (lerr == ETIMEDOUT) handled = leaf_ulock_res(uc, x, op, darwin::ETIMEDOUT_);
  else if (lerr == EINTR) handled = leaf_ulock_res(uc, x, op, darwin::EINTR_);
  else if (lerr && lerr != EAGAIN) {
    int derr = (lerr == EFAULT)   ? darwin::EFAULT_
               : (lerr == EACCES) ? darwin::EACCES_
                                  : darwin::EINVAL_;
    handled = leaf_ulock_res(uc, x, op, derr);
  } else {
    handled = unfair ? leaf_bsd_ok(uc, x, 1) : leaf_ulock_res(uc, x, op, 0);
  }
  if (th) {
    int32_t was = __atomic_exchange_n(&th->call_state, 0, __ATOMIC_SEQ_CST);
    if (__builtin_expect(was == 2 || __atomic_load_n(&th->suspend_count, __ATOMIC_SEQ_CST) > 0, 0)) {
      leaf_park(th, uc);
    }
    th->in_call = nullptr;
  }
  return handled;
}

__attribute__((always_inline, target("+nofp,+nosimd")))
inline bool leaf_fast_enabled() {
  constexpr uint32_t kTraceMask =
      static_cast<uint32_t>(Log::kTrap) | static_cast<uint32_t>(Log::kEnter);
  if (__builtin_expect((g_log_mask & kTraceMask) != 0, 0)) return false;
  if (__builtin_expect(g_probes_on && !__atomic_load_n(&g_no_probes_ever, __ATOMIC_RELAXED), 0))
    return false;
  return true;
}

// The guest's return addresses: lr, then the frame-pointer chain (frames are in guest
// memory, which is this process's memory).
void log_frames(int tid, const ucontext_t* uc) {
  char buf[1024];
  int n = snprintf(buf, sizeof buf, "[%d]   from %#llx lr %#llx", tid, (unsigned long long)uc->uc_mcontext.pc,
                   (unsigned long long)uc->uc_mcontext.regs[30]);
  uint64_t fp = uc->uc_mcontext.regs[29];
  for (int i = 0; i < 24 && !(fp & 7) && vm::range_in_guest(fp, 16); ++i) {
    uint64_t f[2];
    memcpy(f, reinterpret_cast<void*>(fp), 16);
    if (f[1] == 0) break;
    n += snprintf(buf + n, sizeof buf - n, " %#llx", (unsigned long long)(f[1] & 0xffffffffffull));
    if (n >= static_cast<int>(sizeof buf) - 24 || f[0] <= fp) break;
    fp = f[0];
  }
  logf("%s", buf);
}

}  // namespace

const char* bsd_name(int n) {
  if (n >= 0 && n < static_cast<int>(sizeof gen::kBsd / sizeof gen::kBsd[0]) && gen::kBsd[n].name)
    return gen::kBsd[n].name;
  return "?";
}
const char* mach_name(int n) {
  if (n >= 0 && n < static_cast<int>(sizeof gen::kMach / sizeof gen::kMach[0]) && gen::kMach[n].name)
    return gen::kMach[n].name;
  return "?";
}

void dispatch(ucontext_t* uc) {
  // Probes go in once the program is past its start (dyld maps over the cache's pages).
  probe_tick();
  if (__builtin_expect(!__atomic_load_n(&g_no_probes_ever, __ATOMIC_RELAXED), 0)) {
    if (g_probes_on && g_probe_traps.load(std::memory_order_relaxed) == 0 && g_npokes == 0) {
      __atomic_store_n(&g_no_probes_ever, 1, __ATOMIC_RELAXED);
    }
  }
  Ctx c{uc, current_thread()};
  uint64_t* x = c.x();
  uint64_t num = x[16];
  // The ARM time traps use a 32-bit call number in w16. The guest never sleeps.
  // XNU osfmk/mach/arm/traps.h: MACH_ARM_TRAP_ABSTIME and MACH_ARM_TRAP_CONTTIME.
  constexpr int32_t kArmAbsTime = -3, kArmContTime = -4;
  if (static_cast<int32_t>(num) == kArmAbsTime || static_cast<int32_t>(num) == kArmContTime) {
    x[0] = commpage::absolute_time();
    return;
  }
  if (num == 0x80000000ull) {  // platform call
    switch (static_cast<uint32_t>(x[3])) {
      case 2:  // set cthread: the guest's TPIDRRO_EL0, which its code reads from x18
        if (c.th) c.th->tsd = x[0];
        x[18] = x[0];
        break;
      case 3:
        x[0] = c.th ? c.th->tsd : x[18];
        break;
      default:
        ILOG(kMissing, "platform call %llu", (unsigned long long)x[3]);
        break;
    }
    return;
  }
  if (static_cast<int64_t>(num) < 0) {
    int n = static_cast<int>(-static_cast<int64_t>(num));
    uint64_t a[9];
    for (int i = 0; i < 9; ++i) a[i] = x[i];
    ILOG(kEnter, "[%d] > mach %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)", c.th ? c.th->host_tid : 0, mach_name(n),
         (unsigned long long)x[0], (unsigned long long)x[1], (unsigned long long)x[2],
         (unsigned long long)x[3], (unsigned long long)x[4], (unsigned long long)x[5]);
    if (log_on(Log::kTrap) && log_on(Log::kCaller)) log_frames(c.th ? c.th->host_tid : 0, uc);
    uint64_t kr = mach(c, n, a);
    ILOG(kTrap, "[%d] mach %s(%#llx, %#llx, %#llx, %#llx) = %#llx", c.th ? c.th->host_tid : 0,
         mach_name(n), (unsigned long long)a[0], (unsigned long long)a[1],
         (unsigned long long)a[2], (unsigned long long)a[3], (unsigned long long)kr);
    x[0] = kr;
    return;
  }
  int n = static_cast<int>(num);
  uint64_t a[9];
  if (n == 0) {
    n = static_cast<int>(x[0]);
    for (int i = 0; i < 8; ++i) a[i] = x[i + 1];
    a[8] = 0;
  } else {
    for (int i = 0; i < 9; ++i) a[i] = x[i];
  }
  ILOG(kEnter, "[%d] > %s(%#llx, %#llx, %#llx, %#llx)", c.th ? c.th->host_tid : 0, bsd_name(n),
       (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2], (unsigned long long)a[3]);
  if (log_on(Log::kTrap) && log_on(Log::kCaller)) log_frames(c.th ? c.th->host_tid : 0, uc);
  Sys r = bsd(c, n, a);
  ILOG(kTrap, "[%d] %s(%#llx, %#llx, %#llx, %#llx) = %s%#llx", c.th ? c.th->host_tid : 0,
       bsd_name(n), (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2],
       (unsigned long long)a[3], r.err ? "errno " : "",
       (unsigned long long)(r.err ? static_cast<uint64_t>(r.err) : r.v0));
  constexpr uint64_t kCarry = 1ull << 29;
  if (r.err) {
    x[0] = static_cast<uint64_t>(r.err);
    uc->uc_mcontext.pstate |= kCarry;
  } else {
    x[0] = r.v0;
    x[1] = r.v1;
    uc->uc_mcontext.pstate &= ~kCarry;
  }
}

void guest_crashed(int sig) {
  logf("ikernel: guest process ends on signal %d", sig);
  proc::on_exit(proc::linux_signal_to_darwin(sig));
  signal(sig, SIG_DFL);
  raise(sig);  // the parent's wait sees the signal
  _exit(128 + sig);
}

}  // namespace idroid::trap

extern "C" __attribute__((target("+nofp,+nosimd"))) bool idroid_fast_leaf_enabled() {
  return idroid::trap::leaf_fast_enabled();
}

// Pure-GPR fast path invoked from entry.S before spilling guest q0..q31 (1 KiB saved per
// trivial leaf trap). Compiled with +nofp,+nosimd and uses only raw inline svc #0 or pure-GPR
// helpers so guest SIMD/FP registers are guaranteed untouched. Returns 1 if handled, 0 to fall
// back to full q0..q31 save + idroid_fast_svc_dispatch().
extern "C" __attribute__((noinline, target("+nofp,+nosimd")))
int idroid_leaf_svc_dispatch(idroid::ThreadHost* th, ucontext_t* uc) {
  if (__builtin_expect(!idroid::trap::leaf_fast_enabled(), 0)) return 0;

  uint64_t* x = reinterpret_cast<uint64_t*>(uc->uc_mcontext.regs);
  uint64_t num = x[16];

  if (__builtin_expect(num == 0x80000000ull, 0)) {  // platform call
    uint32_t op = static_cast<uint32_t>(x[3]);
    if (op == 2) {  // set cthread (TPIDRRO_EL0 / x18)
      if (th) th->tsd = x[0];
      x[18] = x[0];
      return 1;
    }
    if (op == 3) {  // get cthread
      x[0] = th ? th->tsd : x[18];
      return 1;
    }
    return 0;
  }

  if (static_cast<int64_t>(num) < 0) {  // Mach trap: return value in x[0], carry untouched
    uint64_t neg = 0ull - num;
    switch (neg) {
      case idroid::gen::M_task_self_trap:
        x[0] = idroid::ipc::kTaskName;
        return 1;
      case idroid::gen::M_host_self_trap:
        x[0] = idroid::ipc::kHostName;
        return 1;
      case idroid::gen::M_swtch_pri:
      case idroid::gen::M_swtch:
      case idroid::gen::M_thread_switch:
        idroid::trap::leaf_syscall0(SYS_sched_yield);
        x[0] = 0;
        return 1;
      case idroid::gen::M_mach_timebase_info_trap: {
        uint64_t dst = x[0];
        if (!idroid::trap::leaf_range_in_guest(dst, 8)) return 0;
        uint32_t numer = static_cast<uint32_t>(idroid::commpage::kTimebaseNumer);
        uint32_t denom = static_cast<uint32_t>(idroid::commpage::kTimebaseDenom);
        __builtin_memcpy(reinterpret_cast<void*>(dst), &numer, 4);
        __builtin_memcpy(reinterpret_cast<void*>(dst + 4), &denom, 4);
        x[0] = 0;
        return 1;
      }
      case idroid::gen::M_pid_for_task: {
        if (static_cast<uint32_t>(x[0]) != idroid::ipc::kTaskName) return 0;
        uint64_t dst = x[1];
        if (!idroid::trap::leaf_range_in_guest(dst, 4)) return 0;
        int32_t pid = idroid::proc::self_pid();
        __builtin_memcpy(reinterpret_cast<void*>(dst), &pid, 4);
        x[0] = 0;
        return 1;
      }
      default:
        return 0;
    }
  }

  // Positive x16: BSD syscalls.
  switch (num) {
    case idroid::gen::B_getpid:
      return idroid::trap::leaf_bsd_ok(uc, x, static_cast<uint64_t>(idroid::proc::self_pid()));
    case idroid::gen::B_getppid: {
      idroid::trap::Sys r = idroid::proc::getppid();
      return idroid::trap::leaf_bsd_ok(uc, x, r.v0, r.v1);
    }
    case idroid::gen::B_getuid:
      return idroid::trap::leaf_bsd_ok(uc, x, idroid::proc::cred().ruid);
    case idroid::gen::B_geteuid:
      return idroid::trap::leaf_bsd_ok(uc, x, idroid::proc::cred().euid);
    case idroid::gen::B_getgid:
      return idroid::trap::leaf_bsd_ok(uc, x, idroid::proc::cred().rgid);
    case idroid::gen::B_getegid:
      return idroid::trap::leaf_bsd_ok(uc, x, idroid::proc::cred().egid);
    case idroid::gen::B_issetugid:
      return idroid::trap::leaf_bsd_ok(uc, x, 0);
    case idroid::gen::B_thread_selfid: {
      uint64_t tid = (th && th->host_tid > 0)
                         ? static_cast<uint64_t>(static_cast<int64_t>(th->host_tid))
                         : static_cast<uint64_t>(idroid::trap::leaf_syscall0(SYS_gettid));
      return idroid::trap::leaf_bsd_ok(uc, x, tid);
    }
    case idroid::gen::B_kdebug_trace64:
    case idroid::gen::B_kdebug_trace:
    case idroid::gen::B_kdebug_trace_string:
    case idroid::gen::B_bsdthread_ctl:
    case idroid::gen::B_psynch_cvclrprepost:
    case idroid::gen::B_workq_open:
    case idroid::gen::B_minherit:
    case idroid::gen::B_mlock:
    case idroid::gen::B_munlock:
      return idroid::trap::leaf_bsd_ok(uc, x, 0);
    case idroid::gen::B_kdebug_typefilter:
      return idroid::trap::leaf_bsd_err(uc, x, idroid::darwin::EINVAL_);
    case idroid::gen::B_ulock_wake: {
      uint32_t op = static_cast<uint32_t>(x[0]);
      uint64_t addr = x[1];
      uint32_t type = op & 0xFF;
      bool shared = (type == 3 || type == 4 || type == 6);
      bool all = (op & 0x100) != 0;
      long r = idroid::trap::leaf_syscall6(SYS_futex, addr, shared ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE,
                                           all ? 0x7fffffffu : 1u, 0, 0, 0);
      if (r < 0) return 0;  // unusual kernel error -> slow path translates errno
      if (r == 0) return idroid::trap::leaf_ulock_res(uc, x, op, idroid::darwin::ENOENT_);
      return idroid::trap::leaf_ulock_res(uc, x, op, 0);
    }
    case idroid::gen::B_ulock_wait:
      return idroid::trap::leaf_ulock_wait(th, uc, x, false);
    case idroid::gen::B_ulock_wait2:
      return idroid::trap::leaf_ulock_wait(th, uc, x, true);
    default:
      return 0;
  }
}
