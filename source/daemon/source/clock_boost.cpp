/*
Copyright (C) 2026 gasb07 and NeoEnabler contributors
Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation, version 3.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.

The clock requests and the policy around them come from NeoEnabler's
gpu_control.h, cpu_control.h and manager.c (GPL-3.0-only).
*/

#include "config.h"
#include "daemon.h"
#include "errors.h"
#include "log.h"
#include "process.h"
#include "shellui.h"
#include "system.h"
#include "system_includes.h"

#ifdef __PROSPERO__

#include <sys/ioctl.h>

namespace {

constexpr const char *kClockDevice = "/dev/mp1";
constexpr unsigned long kGpuQueryOld = 0x4068ae01UL;
constexpr unsigned long kGpuQuery = 0x406cae01UL;
constexpr unsigned long kGpuSet = 0x8004ae17UL;
constexpr unsigned long kCpuQuery = 0xc00cae1eUL;
constexpr unsigned long kCpuSet = 0x8008ae1dUL;

constexpr unsigned kOldestFirmware = 0x100;
constexpr unsigned kLastOldQuery = 0x860;
constexpr unsigned kNewestFirmware = 0x1442;

constexpr unsigned kGpuWords = 27;
constexpr unsigned kGpuClockWord = 21;
constexpr unsigned kGpuReadMin = 400;
constexpr unsigned kGpuReadMax = 2380;
constexpr unsigned kGpuResetMhz = 1800;
constexpr unsigned kGpuBaseMax = 2200;
constexpr unsigned kGpuResetPolls = 2;
constexpr unsigned kGpuRecoveries = 10;

constexpr unsigned kCores = 8;
constexpr unsigned kFastest = 0;
constexpr unsigned kStateUnknown = UINT32_MAX;
constexpr unsigned kStateMax = 63;
constexpr unsigned kCpuReadMin = 400;
constexpr unsigned kCpuReadMax = 4000;
constexpr unsigned kCpuResetPolls = 1;
constexpr unsigned kCpuRecoveries = 60;
constexpr int kCpuSettleTries = 100;
constexpr int kCpuRestoreTries = 10;
constexpr useconds_t kCpuSettleUs = 20000;

constexpr unsigned kStablePolls = 10;
constexpr unsigned kPollSeconds = 2;

constexpr unsigned kGpuTargets[] = {0,    1900, 2000, 2100,
                                    2200, 2250, 2300, 2350};

static_assert(std::size(kGpuTargets) == SHELLUI_GPU_BOOST_CHOICES,
              "GPU boost choices");

struct boost_policy {
  bool applied = false;
  bool saved = false;
  bool blocked = false;
  bool unread = false;
  pid_t owner = 0;
  unsigned resets = 0;
  unsigned recoveries = 0;
  unsigned stable = 0;

  void forget() { *this = {}; }

  void request_again() {
    applied = blocked = unread = false;
    resets = recoveries = stable = 0;
  }

  void follow(pid_t game) {
    if (game >= 0 && owner && game != owner)
      forget();
  }

  bool keep(bool slowed, bool held, unsigned polls, unsigned limit) {
    if (applied && slowed) {
      stable = 0;

      if (++resets < polls)
        return true;

      resets = 0;

      if (recoveries >= limit)
        return false;

      ++recoveries;
      applied = false;
      return true;
    }

    resets = 0;

    if (!applied || !held)
      stable = 0;
    else if (++stable >= kStablePolls)
      recoveries = stable = 0;

    return true;
  }
};

struct cpu_reading {
  unsigned slowest = 0;
  unsigned states[kCores] = {};

  unsigned slowed() const {
    unsigned count = 0;

    for (unsigned state : states)
      count += state != kStateUnknown && state != kFastest;

    return count;
  }
};

struct clock_device {
  int fd;

  explicit clock_device(int flags) : fd(open(kClockDevice, flags)) {}
  clock_device(const clock_device &) = delete;
  clock_device &operator=(const clock_device &) = delete;

  ~clock_device() {
    if (fd >= 0)
      close(fd);
  }
};

std::mutex clock_mutex;
std::atomic_bool clocks_paused{false};
boost_policy gpu_policy, cpu_policy;
unsigned gpu_target = 0, gpu_before = 0;
bool cpu_wanted = false;
unsigned cpu_before[kCores];

unsigned firmware() {
  static unsigned known = 0;

  if (!known) {
    uint32_t raw = 0;
    size_t size = sizeof(raw);

    if (!sysctlbyname("machdep.upd_version", &raw, &size, nullptr, 0) &&
        size == sizeof(raw))
      known = raw >> 16;
  }

  return known;
}

bool firmware_supported() {
  return firmware() >= kOldestFirmware && firmware() <= kNewestFirmware;
}

bool console_is_pro() {
  char model[64]{};
  size_t size = sizeof(model) - 1;

  return !sysctlbyname("machdep.icc.hw_model", model, &size, nullptr, 0) &&
         strstr(model, "CFI-7");
}

unsigned wanted_gpu(const config_map &settings) {
  static const bool pro = console_is_pro();
  const int choice = config_number(settings, "clocks.gpu_boost", 0);

  if (choice <= 0 || choice >= (int)std::size(kGpuTargets))
    return 0;

  return pro ? kGpuTargets[choice] : std::min(kGpuTargets[choice], kGpuBaseMax);
}

bool read_gpu(unsigned &mhz) {
  const clock_device device(O_RDONLY);
  uint32_t values[kGpuWords]{};

  if (device.fd < 0 ||
      ioctl(device.fd, firmware() <= kLastOldQuery ? kGpuQueryOld : kGpuQuery,
            values) ||
      values[kGpuClockWord] < kGpuReadMin ||
      values[kGpuClockWord] > kGpuReadMax)
    return false;

  mhz = values[kGpuClockWord];
  return true;
}

bool set_gpu(unsigned mhz) {
  const clock_device device(O_RDWR);
  uint32_t value = mhz;

  return device.fd >= 0 && !ioctl(device.fd, kGpuSet, &value);
}

bool read_core(int fd, unsigned core, unsigned &state, unsigned &mhz) {
  uint32_t query[3] = {core, 0, 0};

  state = kStateUnknown;

  if (ioctl(fd, kCpuQuery, query))
    return false;

  if (query[1] <= kStateMax)
    state = query[1];

  mhz = query[2];
  return true;
}

bool set_core(int fd, unsigned core, unsigned state) {
  uint32_t request[2] = {1u << core, state};

  return !ioctl(fd, kCpuSet, request);
}

bool read_cpu(cpu_reading &reading) {
  const clock_device device(O_RDONLY);
  cpu_reading fresh;

  if (device.fd < 0)
    return false;

  fresh.slowest = UINT32_MAX;

  for (unsigned core = 0; core < kCores; ++core) {
    unsigned mhz = 0;

    if (!read_core(device.fd, core, fresh.states[core], mhz) ||
        mhz < kCpuReadMin || mhz > kCpuReadMax)
      return false;

    fresh.slowest = std::min(fresh.slowest, mhz);
  }

  reading = fresh;
  return true;
}

bool raise_cpu() {
  const clock_device device(O_RDWR);

  if (device.fd < 0)
    return false;

  for (unsigned core = 0; core < kCores; ++core) {
    unsigned state = 0, mhz = 0;

    if (read_core(device.fd, core, state, mhz) && state == kFastest)
      continue;

    if (!set_core(device.fd, core, kFastest))
      return false;
  }

  return true;
}

bool lower_core(int fd, unsigned core, unsigned before) {
  unsigned state = 0, mhz = 0;

  if (before == kStateUnknown ||
      (read_core(fd, core, state, mhz) && state == before))
    return true;

  if (!set_core(fd, core, before))
    return false;

  for (int attempt = 0; attempt < kCpuRestoreTries; ++attempt) {
    usleep(kCpuSettleUs);

    if (!read_core(fd, core, state, mhz) || state == before)
      break;
  }

  return state == kStateUnknown || state <= before ||
         set_core(fd, core, kFastest);
}

bool restore_cpu() {
  const clock_device device(O_RDWR);
  bool restored = device.fd >= 0;

  for (unsigned core = 0; device.fd >= 0 && core < kCores; ++core)
    restored &= lower_core(device.fd, core, cpu_before[core]);

  return restored;
}

void release_gpu() {
  if (gpu_policy.saved) {
    if (set_gpu(gpu_before) || set_gpu(gpu_before))
      hen_log(INFO, "[Clocks] GPU boost is off; asked for %u MHz again",
              gpu_before);
    else
      hen_log(WARN,
              "[Clocks] The GPU clock could not be put back (%s); it returns "
              "to normal when the game closes",
              sce_error(errno).c_str());
  }

  gpu_policy.forget();
}

void release_cpu() {
  if (cpu_policy.saved) {
    if (restore_cpu() || restore_cpu())
      hen_log(INFO, "[Clocks] CPU boost is off; asked for the earlier state "
                    "of each core again");
    else
      hen_log(WARN,
              "[Clocks] The CPU clock could not be put back (%s); it returns "
              "to normal when the game closes",
              sce_error(errno).c_str());
  }

  cpu_policy.forget();
}

void block(boost_policy &policy, pid_t game, const char *what,
           const char *why) {
  policy.forget();
  policy.owner = game;
  policy.blocked = true;

  hen_log(ERROR, "[Clocks] %s boost stopped for this game: %s", what, why);
  notify("%s boost stopped for this game", what);
}

void note_unread(boost_policy &policy, const char *what) {
  if (!policy.unread)
    hen_log(WARN, "[Clocks] The %s clock could not be read; not changing it",
            what);

  policy.unread = true;
  policy.resets = 0;
}

void hold_gpu(pid_t game, const std::string &tid) {
  unsigned mhz = 0;

  if (!gpu_target || gpu_policy.blocked)
    return;

  if (!read_gpu(mhz)) {
    note_unread(gpu_policy, "GPU");
    return;
  }

  gpu_policy.unread = false;

  if (!gpu_policy.keep(mhz == kGpuResetMhz, mhz > kGpuResetMhz, kGpuResetPolls,
                       kGpuRecoveries)) {
    release_gpu();
    block(gpu_policy, game, "GPU", "the console keeps resetting the clock");
    return;
  }

  if (gpu_policy.applied)
    return;

  if (!gpu_policy.saved) {
    gpu_before = mhz;
    gpu_policy.saved = true;
    gpu_policy.owner = game;
  }

  if (!set_gpu(gpu_target)) {
    const std::string error = sce_error(errno);

    release_gpu();
    block(gpu_policy, game, "GPU", error.c_str());
    return;
  }

  const unsigned before = mhz;

  gpu_policy.applied = true;
  read_gpu(mhz);
  hen_log(INFO,
          "[Clocks] Asked for a %u MHz GPU for %s (PID %d); it read %u MHz "
          "before and %u MHz now",
          gpu_target, tid.c_str(), (int)game, before, mhz);
}

void hold_cpu(pid_t game, const std::string &tid) {
  cpu_reading reading;

  if (!cpu_wanted || cpu_policy.blocked)
    return;

  if (!read_cpu(reading)) {
    note_unread(cpu_policy, "CPU");
    return;
  }

  cpu_policy.unread = false;

  if (!cpu_policy.keep(reading.slowed(), true, kCpuResetPolls,
                       kCpuRecoveries)) {
    release_cpu();
    block(cpu_policy, game, "CPU", "the console keeps lowering the cores");
    return;
  }

  if (cpu_policy.applied)
    return;

  const unsigned before = reading.slowest;

  if (!cpu_policy.saved) {
    memcpy(cpu_before, reading.states, sizeof(cpu_before));
    cpu_policy.saved = true;
    cpu_policy.owner = game;
  }

  if (!raise_cpu()) {
    const std::string error = sce_error(errno);

    release_cpu();
    block(cpu_policy, game, "CPU", error.c_str());
    return;
  }

  cpu_policy.applied = true;

  for (int attempt = 0; attempt < kCpuSettleTries && !clocks_paused;
       ++attempt) {
    usleep(kCpuSettleUs);

    if (read_cpu(reading) && !reading.slowed())
      break;
  }

  hen_log(INFO,
          "[Clocks] Asked for the fastest CPU state for %s (PID %d); the "
          "slowest core read %u MHz before and %u MHz now",
          tid.c_str(), (int)game, before, reading.slowest);
}

bool ps4_graphics(pid_t pid) {
  static constexpr const char *drivers[] = {"libSceGnmDriverForNeoMode.sprx",
                                            "libSceGnmDriver.sprx",
                                            "libSceGnmDriverCompat1.sprx"};

  for (const char *driver : drivers) {
    uint32_t handle = 0;

    if (!kernel_dynlib_handle(pid, driver, &handle))
      return true;
  }

  return false;
}

pid_t running_ps4_game(std::string &tid) {
  const std::vector<process_info> processes = proc_list_light();
  pid_t game = 0;
  bool launched = false;

  tid.clear();

  if (processes.empty())
    return -1;

  for (const process_info &process : processes) {
    const bool eboot = process.name == "eboot.bin";

    if (process.process_id == getpid() ||
        (!eboot && process.name.starts_with("Sce")))
      continue;

    const std::string title = proc_tid(process.process_id);

    if (title.empty()) {
      if (eboot)
        return -1;

      continue;
    }

    if ((!eboot && title.starts_with("NPXS")) ||
        !ps4_graphics(process.process_id))
      continue;

    if (tid.empty())
      tid = title;
    else if (tid != title)
      return -1;

    if (!game || (!eboot && !launched)) {
      game = process.process_id;
      launched = !eboot;
    } else if (launched == !eboot) {
      return -1;
    }
  }

  return game;
}

void update_clocks() {
  const config_map settings = read_config();
  const std::lock_guard<std::mutex> guard(clock_mutex);

  if (clocks_paused)
    return;

  const unsigned target = wanted_gpu(settings);
  const bool cpu = config_flag(settings, "clocks.cpu_boost");

  if (!target && !cpu && !gpu_policy.owner && !cpu_policy.owner) {
    gpu_target = 0;
    cpu_wanted = false;
    return;
  }

  if (!firmware_supported()) {
    static bool reported = false;

    if (!reported) {
      reported = true;
      hen_log(WARN, "[Clocks] Clock boost does not know firmware %x.%02x",
              firmware() >> 8, firmware() & 0xff);
      notify("Clock boost does not support this firmware");
    }

    return;
  }

  std::string tid;
  const pid_t game = running_ps4_game(tid);

  gpu_policy.follow(game);
  cpu_policy.follow(game);

  if (target != gpu_target) {
    gpu_target = target;

    if (target)
      gpu_policy.request_again();
    else
      release_gpu();
  }

  if (cpu != cpu_wanted) {
    cpu_wanted = cpu;

    if (cpu)
      cpu_policy.request_again();
    else
      release_cpu();
  }

  if (game > 0) {
    hold_gpu(game, tid);
    hold_cpu(game, tid);
  } else {
    gpu_policy.resets = cpu_policy.resets = 0;
  }
}

void forget_clocks() {
  const std::lock_guard<std::mutex> guard(clock_mutex);

  gpu_policy.forget();
  cpu_policy.forget();
}

} // namespace

void pause_clock_boost() {
  clocks_paused = true;

  const std::lock_guard<std::mutex> guard(clock_mutex);

  release_gpu();
  release_cpu();
}

void resume_clock_boost() { clocks_paused = false; }

void *clock_boost_thread(void *) {
  while (true) {
    if (rest_pending() || rest_active())
      forget_clocks();
    else
      update_clocks();

    sleep(kPollSeconds);
  }

  return nullptr;
}

#endif
