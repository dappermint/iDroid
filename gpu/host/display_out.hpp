// SPDX-License-Identifier: GPL-3.0-or-later

// The host's end of the display link (kernel/display_link.h): the window the library presents
// the panel's pictures into, and each picture's way to the app as the buffer it was drawn in.
//
// The window is an AImageReader's: a buffer queue this process consumes. The library's swapchain
// on it gives each presented frame as an image whose AHardwareBuffer goes to the app, which
// sets it on its panel layer and says when it is off the screen; then the image goes back to
// the queue. Nothing reads or copies a pixel here.
//
// When running as the app's own UID, `relay` is "direct" (or "@name" for an abstract socket
// name, defaulting to IDROID_DISPLAY_LINK_NAME) and this process connects directly to the app's
// socket without a relay process. For a host of another user (adb's shell), `relay` is the
// relay's command line, to which the number of the inherited socket is appended.
#pragma once
#include <android/hardware_buffer.h>
#include <android/native_window.h>
#include <media/NdkImage.h>
#include <media/NdkImageReader.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>

#include "display_link.h"

class DisplayOut {
 public:
  // `say` writes a line of the host's log.
  explicit DisplayOut(void (*say)(const char* fmt, ...)) : say_(say) {}
  ~DisplayOut() { stop(); }

  bool start(uint32_t width, uint32_t height, const std::string& relay) {
    std::string direct_name;
    if (is_direct(relay, &direct_name) &&
        (direct_name.empty() || 1 + direct_name.size() > sizeof(sockaddr_un::sun_path))) {
      say_("the display: bad abstract socket name '%s'", relay.c_str());
      return false;
    }
    width_ = width, height_ = height, relay_ = relay;
    const uint64_t usage = AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY;
    media_status_t r = AImageReader_newWithUsage(static_cast<int32_t>(width), static_cast<int32_t>(height),
                                                 AIMAGE_FORMAT_RGBA_8888, usage, kImages, &reader_);
    if (r != AMEDIA_OK || !reader_) {
      say_("the display: no image reader (%d)", r);
      return false;
    }
    AImageReader_ImageListener listener = {this, [](void* ctx, AImageReader*) {
                                             static_cast<DisplayOut*>(ctx)->image_available();
                                           }};
    AImageReader_setImageListener(reader_, &listener);
    if (AImageReader_getWindow(reader_, &window_) != AMEDIA_OK || !window_) {
      say_("the display: the image reader has no window");
      return false;
    }
    {
      std::lock_guard<std::mutex> hold(lock_);
      stop_ = false;
    }
    link_thread_ = std::thread([this] { link_loop(); });
    return true;
  }

  void stop() {
    {
      std::lock_guard<std::mutex> hold(lock_);
      stop_ = true;
      if (link_ >= 0) shutdown(link_, SHUT_RDWR);
      if (relay_pid_ > 0) kill(relay_pid_, SIGTERM);
    }
    stop_cv_.notify_all();
    if (link_thread_.joinable() && link_thread_.get_id() != std::this_thread::get_id())
      link_thread_.join();
  }

  ANativeWindow* window() const { return window_; }
  uint32_t width() const { return width_; }
  uint32_t height() const { return height_; }

  // Whether the app shows what is presented now.
  bool showing() {
    std::lock_guard<std::mutex> hold(lock_);
    return link_ >= 0 && showing_;
  }

  // How many pictures the library has drawn into the window so far.
  uint64_t drawn() {
    std::lock_guard<std::mutex> hold(lock_);
    return drawn_;
  }

  // Waits until more than `before` are, `ms` at most: whether one came.
  bool wait_drawn(uint64_t before, int ms) {
    std::unique_lock<std::mutex> hold(lock_);
    return drawn_changed_.wait_for(hold, std::chrono::milliseconds(ms), [&] { return drawn_ > before; });
  }

  // A second's count, for the log: frames sent, and since the start.
  void note_presented() {
    std::lock_guard<std::mutex> hold(lock_);
    ++presented_;
  }

 private:
  // 120 Hz presentation with async release-fence feedback can legitimately keep 5-6 images
  // in flight at once (app/jni/display.c caches up to kBuffers = 16).
  static constexpr int32_t kImages = 8;

  static double now() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
  }

  // The reader's thread: a frame the library presented.
  void image_available() {
    std::lock_guard<std::mutex> hold(lock_);
    AImage* image = nullptr;
    int fence = -1;
    media_status_t r = AImageReader_acquireNextImageAsync(reader_, &image, &fence);
    if (r == AMEDIA_IMGREADER_MAX_IMAGES_ACQUIRED && !held_.empty()) {
      // The app holds every image: the oldest goes back, whatever shows it.
      AImage_delete(held_.begin()->second);
      held_.erase(held_.begin());
      ++forced_;
      r = AImageReader_acquireNextImageAsync(reader_, &image, &fence);
    }
    if (r != AMEDIA_OK || !image) {
      if (++failures_ <= 5) say_("the display: no image of a presented frame (%d)", r);
      return;
    }
    ++drawn_;
    drawn_changed_.notify_all();
    AHardwareBuffer* buffer = nullptr;
    if (link_ < 0 || !showing_ || AImage_getHardwareBuffer(image, &buffer) != AMEDIA_OK || !buffer) {
      if (fence >= 0) close(fence);
      AImage_delete(image);
      ++dropped_;
      return;
    }
    uint64_t id = 0;
    AHardwareBuffer_getId(buffer, &id);
    bool ok = true;
    if (!sent_.count(id)) {
      AHardwareBuffer_Desc d = {};
      AHardwareBuffer_describe(buffer, &d);
      DisplayPacket p = {kDisplayBuffer, static_cast<uint32_t>(id), static_cast<uint32_t>(id >> 32), d.width,
                         d.height};
      ok = send(link_, &p, sizeof p, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof p) &&
           AHardwareBuffer_sendHandleToUnixSocket(buffer, link_) == 0;
      if (ok) sent_.insert(id);
    }
    const uint32_t seq = ++seq_;
    if (ok) {
      DisplayPacket p = {kDisplayFrame, static_cast<uint32_t>(id), static_cast<uint32_t>(id >> 32), seq,
                         fence >= 0 ? 1u : 0u};
      iovec iov = {&p, sizeof p};
      msghdr msg = {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
      if (fence >= 0) {
        msg.msg_control = control;
        msg.msg_controllen = sizeof control;
        cmsghdr* cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &fence, sizeof(int));
      }
      ok = sendmsg(link_, &msg, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof p);
    }
    if (fence >= 0) close(fence);
    if (!ok) {
      AImage_delete(image);
      ++dropped_;
      return;
    }
    held_[seq] = image;
    ++frames_;
    const double t = now();
    if (!since_) since_ = t;
    if (t - since_ >= 1.0) {
      say_("the display: %u frames to the app in %.2f s (%u presents asked, %u released, %u dropped, %u taken "
          "back, %zu held)",
          frames_, t - since_, presented_, released_, dropped_, forced_, held_.size());
      since_ = t, frames_ = presented_ = released_ = dropped_ = forced_ = 0;
    }
  }

  void forget_link() {  // lock_ held
    for (auto& [seq, image] : held_) AImage_delete(image);
    held_.clear();
    sent_.clear();
    showing_ = false;
  }

  static bool is_direct(const std::string& relay, std::string* name) {
    if (relay == "direct") {
      *name = IDROID_DISPLAY_LINK_NAME;
      return true;
    }
    if (!relay.empty() && relay[0] == '@') {
      *name = relay.substr(1);
      return true;
    }
    return false;
  }

  void drain_link(int fd) {
    for (;;) {
      DisplayPacket p;
      iovec iov = {&p, sizeof p};
      alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
      msghdr msg = {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      msg.msg_control = control;
      msg.msg_controllen = sizeof control;
      ssize_t n;
      do n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
      while (n < 0 && errno == EINTR);
      int release_fence = -1;
      if (n >= 0) {
        for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
          if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS) continue;
          const int count = static_cast<int>((cm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
          for (int i = 0; i < count; ++i) {
            int got = -1;
            memcpy(&got, CMSG_DATA(cm) + i * sizeof(int), sizeof got);
            if (release_fence < 0) release_fence = got;
            else close(got);
          }
        }
      }
      if (n != static_cast<ssize_t>(sizeof p)) {
        if (release_fence >= 0) close(release_fence);
        break;
      }
      AImage* to_delete = nullptr;
      int delete_fence = -1;
      {
        std::lock_guard<std::mutex> hold(lock_);
        if (p.magic == kDisplayReleased) {
          auto it = held_.find(p.a);
          if (it != held_.end()) {
            to_delete = it->second;
            held_.erase(it);
            ++released_;
            delete_fence = release_fence;
            release_fence = -1;
          }
        } else if (p.magic == kDisplayShowing) {
          const bool showing = p.a != 0;
          if (showing != showing_) say_("the display: the app %s", showing ? "shows it" : "has no surface");
          if (!showing) forget_link();  // (its buffers stay known to it, but cost little to send again)
          showing_ = showing;
        }
      }
      if (to_delete) {
        if (delete_fence >= 0) AImage_deleteAsync(to_delete, delete_fence);
        else AImage_delete(to_delete);
      }
      if (release_fence >= 0) close(release_fence);
    }
  }

  // The link, for as long as it lives, again and again: the app may come and go.
  void link_loop() {
    std::string direct_name;
    if (is_direct(relay_, &direct_name)) {
      sockaddr_un sa = {};
      sa.sun_family = AF_UNIX;
      memcpy(sa.sun_path + 1, direct_name.data(), direct_name.size());
      const socklen_t sa_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + direct_name.size());
      for (;;) {
        {
          std::lock_guard<std::mutex> hold(lock_);
          if (stop_) return;
        }
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
          say_("the display: no socket (%s)", strerror(errno));
          return;
        }
        if (connect(fd, reinterpret_cast<const sockaddr*>(&sa), sa_len) != 0) {
          const int why = errno;
          close(fd);
          if (why != ECONNREFUSED && why != ENOENT && why != EAGAIN && why != EINTR) {
            say_("the display: connect @%s: %s", direct_name.c_str(), strerror(why));
            return;
          }
          std::unique_lock<std::mutex> hold(lock_);
          if (stop_cv_.wait_for(hold, std::chrono::milliseconds(200), [&] { return stop_; })) return;
          continue;
        }
        {
          std::lock_guard<std::mutex> hold(lock_);
          if (stop_) {
            close(fd);
            return;
          }
          link_ = fd;
        }
        say_("the display: connected directly to @%s", direct_name.c_str());
        drain_link(fd);
        bool stopping = false;
        {
          std::lock_guard<std::mutex> hold(lock_);
          if (showing_) say_("the display: the app is gone");
          link_ = -1;
          forget_link();
          stopping = stop_;
        }
        close(fd);
        if (stopping) return;
        std::unique_lock<std::mutex> hold(lock_);
        if (stop_cv_.wait_for(hold, std::chrono::milliseconds(200), [&] { return stop_; })) return;
      }
    }

    for (;;) {
      {
        std::lock_guard<std::mutex> hold(lock_);
        if (stop_) return;
      }
      int sv[2];
      if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
        say_("the display: no socket pair (%s)", strerror(errno));
        return;
      }
      const std::string command = "exec " + relay_ + " " + std::to_string(sv[1]);
      const pid_t pid = fork();
      if (pid == 0) {
        fcntl(sv[1], F_SETFD, 0);
        for (int fd = 3; fd < 1024; ++fd)
          if (fd != sv[1]) close(fd);
        execl("/system/bin/sh", "sh", "-c", command.c_str(), static_cast<char*>(nullptr));
        _exit(127);
      }
      close(sv[1]);
      if (pid < 0) {
        close(sv[0]);
        say_("the display: no relay (%s)", strerror(errno));
        return;
      }
      bool stopping = false;
      {
        std::lock_guard<std::mutex> hold(lock_);
        if (stop_) {
          stopping = true;
        } else {
          link_ = sv[0];
          relay_pid_ = pid;
        }
      }
      if (stopping) {
        close(sv[0]);
        kill(pid, SIGTERM);
        int status = 0;
        waitpid(pid, &status, 0);
        return;
      }
      drain_link(sv[0]);
      {
        std::lock_guard<std::mutex> hold(lock_);
        if (showing_) say_("the display: the app is gone");
        link_ = -1;
        relay_pid_ = -1;
        forget_link();
        stopping = stop_;
      }
      close(sv[0]);
      int status = 0;
      waitpid(pid, &status, 0);
      if (stopping) return;
      // The relay ends with 0 (this end closed) or 3 (the app went); anything else is a relay
      // that cannot run, or run-as refusing the package.
      if (!WIFEXITED(status) || (WEXITSTATUS(status) != 0 && WEXITSTATUS(status) != 3)) {
        say_("the display: the relay cannot run (%s: status %#x); frames go the panel link's way", relay_.c_str(),
            status);
        return;
      }
      std::unique_lock<std::mutex> hold(lock_);
      if (stop_cv_.wait_for(hold, std::chrono::milliseconds(500), [&] { return stop_; })) return;
    }
  }

  void (*say_)(const char* fmt, ...);
  uint32_t width_ = 0, height_ = 0;
  std::string relay_;
  AImageReader* reader_ = nullptr;
  ANativeWindow* window_ = nullptr;
  std::thread link_thread_;

  std::mutex lock_;  // all below
  std::condition_variable drawn_changed_;
  std::condition_variable stop_cv_;
  bool stop_ = false;
  pid_t relay_pid_ = -1;
  uint64_t drawn_ = 0;  // images the library queued
  int link_ = -1;
  bool showing_ = false;
  std::set<uint64_t> sent_;          // the buffers this link's app knows
  std::map<uint32_t, AImage*> held_;  // the frames the app has, by sequence
  uint32_t seq_ = 0;
  double since_ = 0;
  uint32_t frames_ = 0, presented_ = 0, released_ = 0, dropped_ = 0, forced_ = 0, failures_ = 0;
};
