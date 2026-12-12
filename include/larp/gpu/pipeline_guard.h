// The AMD line's guard against the driver's shader compiler crashing on a pipeline worker: the AMD line's
// pipeline/make.rs (larp #208, with the fixes of 470523ce), in the AMD flavor (flavor::kAmd) only.
//
// AMD's D3D12 compiler (amdxc64.dll) crashes under parallel load, and not on the same pipelines in every run: an
// access of the first pages, at amdxc64.dll+0x861b9f on an RX 9070 XT. A vectored handler catches such an access
// violation on a pipeline worker inside a compile, at an instruction of amdxc64.dll (`caught`); the worker sleeps
// for good there. A watcher thread then notes the pipeline in `warm-bad.txt` beside the blobs, says it is not
// made, gives back the worker's counts and queue slot and starts another worker. A first crash of a pipeline is
// only a strike (a comment line); a second one under the same fingerprint, in a later run, lists it, and later
// runs pass over a listed pipeline until the fingerprint (the translator, the build, the vendor, the driver's
// version) changes. After a crash, pipelines in the making with none created or loaded for kStuckAfterCrashS end
// the run as a host failure (`stall_step`); so does a crash past kMaxReplacements. The default worker count is
// capped at kAmdWorkerCap on an AMD card (`capped_workers`). The title's own threads (make_here) are not guarded.
//
// LARP_COMPILER_GUARD=0: nothing is caught. LARP_WARM_BAD=0: the list is not read (crashes are still noted).
//
// What decides is here, testable anywhere; the handler, the watcher and the workers are pipeline_make_win.cpp's.
#pragma once

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

#include "larp/core/base.h"

namespace larp::gpu::pipeline::make::guard {

// The list, beside the pipeline blobs.
inline constexpr std::string_view kWarmBadFile = "warm-bad.txt";
// The faults caught: an access below this address (the first pages).
inline constexpr u64 kFaultBelow = 0x10000;
// STATUS_ACCESS_VIOLATION.
inline constexpr u32 kAccessViolation = 0xC0000005u;
// Worker threads the guard tells apart over a run (the AMD line's MAX_SLOTS).
inline constexpr usize kMaxSlots = 128;
// How long pipelines may be in the making with none created or loaded since a crash before the run is ended
// (the longest compiles seen took 14 s).
inline constexpr u64 kStuckAfterCrashS = 120;
// How often the watcher looks while a crash is recent, in ms (otherwise it waits for the next crash).
inline constexpr u32 kWatchEveryMs = 5000;
// Workers replaced in one run; a crash past them ends the run (each parked worker keeps what the driver allocated
// for its compile, hundreds of MB).
inline constexpr u64 kMaxReplacements = 4;
// The default worker count's cap on an AMD card.
inline constexpr usize kAmdWorkerCap = 8;

// LARP_COMPILER_GUARD and LARP_WARM_BAD: off only for `0` (trimmed).
[[nodiscard]] bool switched_off(std::optional<std::string_view> value);

// Whether `s` is `len` hex digits (either case).
[[nodiscard]] bool is_hex(std::string_view s, usize len);

// What a warm-bad entry depends on besides the title: BLAKE3 of the translator's sources (each as its length,
// little-endian u64, and its bytes), the build's name, whether the host is AMD's (one byte) and the driver's
// user-mode version (CheckInterfaceSupport, i64 little-endian; 0 when not told), as 16 lowercase hex digits.
[[nodiscard]] std::string fingerprint(std::span<const std::string_view> sources, std::string_view build, bool amd,
                                      i64 driver_version);

// An entry: the key in column one (so an older reader still passes over it), then `fp=<fingerprint>`, then the
// reason if any.
[[nodiscard]] std::string format_bad_entry(std::string_view key, std::string_view fingerprint,
                                           std::string_view reason);
// The keys of `text` that apply under `fingerprint`. Blank lines and `#` comments are passed over. An entry with
// a fingerprint (`<key> fp=<16 hex> ...`, or the older `<16 hex fp> <32 hex key> ...`) applies only under that
// fingerprint; any other line (`<key> ...`, a bare key) applies under every fingerprint.
[[nodiscard]] std::unordered_set<std::string> parse_bad_keys(std::string_view text, std::string_view fingerprint);
// A first crash of `key`'s pipeline under `fingerprint`: a comment, so it leaves nothing out by itself.
[[nodiscard]] std::string strike_line(std::string_view key, std::string_view fingerprint, std::string_view shaders);
// Whether `listed` holds a strike for `key` under `fingerprint`.
[[nodiscard]] bool has_strike(std::string_view listed, std::string_view key, std::string_view fingerprint);
// The line a crash of `key` adds to the list as it is (`listed`): the entry if it has a strike for it under
// `fingerprint` already, else a strike.
[[nodiscard]] std::string crash_line(std::string_view listed, std::string_view key, std::string_view fingerprint,
                                     std::string_view shaders);

// The worker counts (steady, while held) after the AMD cap: on an AMD card in the AMD flavor, unless the count was
// asked for (LARP_PRELOAD_THREADS / LARP_PRELOAD_CPU), each is capped at kAmdWorkerCap.
[[nodiscard]] constexpr std::pair<usize, usize> capped_workers(usize workers, usize while_held, bool asked,
                                                               bool amd_flavor, bool amd_host) noexcept {
  if (asked || !amd_flavor || !amd_host) return {workers, while_held};
  return {workers < kAmdWorkerCap ? workers : kAmdWorkerCap,
          while_held < kAmdWorkerCap ? while_held : kAmdWorkerCap};
}

// What the vectored handler sees of a fault, and whether the fault is the guard's to catch: an access violation
// with its address told (two parameters or more) below kFaultBelow, on a worker with a slot the guard tells apart
// (`slot` < kMaxSlots) while it compiles, at an instruction inside amdxc64.dll ([base, end); an empty range
// catches nothing). No allocation, no lock: the handler calls it as the fault left the thread.
struct Fault {
  u32 code = 0;
  u32 parameters = 0;
  u64 address = 0;  // ExceptionInformation[1]
  u64 rip = 0;
  bool compiling = false;
  usize slot = ~usize{0};
};
[[nodiscard]] constexpr bool caught(const Fault& f, u64 base, u64 end) noexcept {
  return f.code == kAccessViolation && f.parameters >= 2 && f.address < kFaultBelow && f.compiling &&
         f.rip >= base && f.rip < end && f.slot < kMaxSlots;
}

// The watcher's clock after a crash: when it was armed (ms) and the driver's creations and loads then.
struct Armed {
  u64 at_ms = 0;
  u64 created = 0;
  friend bool operator==(const Armed&, const Armed&) = default;
};
struct Step {
  std::optional<Armed> armed;
  bool stuck = false;  // the run ends as a host failure
  friend bool operator==(const Step&, const Step&) = default;
};
// One look of the watcher, at `now_ms` with `created` creations and loads so far and `making` pipelines in the
// making. Disarmed only by the driver creating or loading a pipeline again (the crashed worker was already taken
// out of the busy count, so nothing in the making right after a crash says nothing of the driver); while nothing
// is in the making the clock starts again, so a later compile that never returns (the crash left a driver lock
// held) still ends the run; past kStuckAfterCrashS it is stuck.
[[nodiscard]] constexpr Step stall_step(std::optional<Armed> armed, u64 now_ms, u64 created, u64 making) noexcept {
  if (!armed) return {};
  if (created != armed->created) return {};
  if (making == 0) return {Armed{now_ms, armed->created}, false};
  const u64 elapsed = now_ms > armed->at_ms ? now_ms - armed->at_ms : 0;
  return {armed, elapsed >= kStuckAfterCrashS * 1000};
}
// Whether the run ends after the `caught`th worker lost in it, instead of replacing it.
[[nodiscard]] constexpr bool ends_run_after(u64 caught) noexcept { return caught > kMaxReplacements; }

// A drill of the handler and the watcher's signal, on Windows only (pipeline_make_win.cpp), for the test that
// LARP_TEST_GUARD_DRILL runs: the handler is put in place, a thread on the last slot meets an access of the first
// page inside a compile, and what the handler noted is returned; the handler is taken out again. The thread stays
// asleep for the rest of the process. Not for a run of the title. A real read (`raised` false) is judged against
// this program's own range in place of amdxc64.dll's; a raised one (RaiseException with an access violation's code
// and address: Wine under an x86-64 translator delivers no real one) against the whole address space.
struct Drill {
  bool signalled = false;  // the handler signalled the watcher's event within 10 s
  bool crashed = false;    // and marked the slot crashed
  u64 address = 0;         // the address it noted
  bool rip_inside = false; // and the instruction it noted is in the range
};
[[nodiscard]] Drill drill(bool raised);

}  // namespace larp::gpu::pipeline::make::guard
