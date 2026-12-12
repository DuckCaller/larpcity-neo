// gpu/pipeline_guard.h: the AMD line's pipeline/make.rs tests of the compiler guard
// (warm_bad_list_expires_with_fingerprint_and_skips_comments, warm_fingerprint_is_stable_and_versioned,
// a_first_compiler_crash_is_a_strike_that_leaves_nothing_out), and the guard's other decisions: the switches, the
// worker cap, the fault the handler catches, the watcher's clock and the replacements' bound. In both flavors: the
// decisions take the flavor as an argument.
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>

#include "check.h"
#include "larp/core/flavor.h"
#include "larp/gpu/pipeline_guard.h"

namespace guard = larp::gpu::pipeline::make::guard;
using larp::u64;
using larp::usize;
using Keys = std::unordered_set<std::string>;

TEST(gpu_pipeline_guard_warm_bad_list_expires_with_fingerprint_and_skips_comments) {
  const std::string k_stale(32, 'a'), k_warm(32, 'b'), k_no_reason(32, 'c'), k_tab(32, 'd'), k_fp_first(32, 'e'),
      k_legacy(32, 'f'), k_bare(32, '1'), k_bad_tag(32, '2');

  const std::string warm_line = guard::format_bad_entry(k_warm, "8899aabbccddeeff", "hung for 180 s");
  CHECK(warm_line.substr(0, warm_line.find(' ')) == k_warm);
  const std::string stale_line = guard::format_bad_entry(k_stale, "0011223344556677", "exit code: 0xc0000005");
  const std::string no_reason_line = guard::format_bad_entry(k_no_reason, "8899aabbccddeeff", "");
  CHECK(no_reason_line == k_no_reason + " fp=8899aabbccddeeff");

  const std::string text = "\n   \n# comment\n   # indented comment\n" + stale_line + "\n" + warm_line + "\n" +
                           no_reason_line + "\n\t" + k_tab + "\tfp=8899aabbccddeeff\tended the compiler\n" +
                           "8899aabbccddeeff " + k_fp_first + " legacy fp-first\n" + k_legacy + " legacy crash\n" +
                           k_bare + "\nmanual-skip-key reason\n" + k_bad_tag + " fp=nothex reason\n";

  CHECK(guard::parse_bad_keys(text, "8899aabbccddeeff") ==
        Keys({k_warm, k_no_reason, k_tab, k_fp_first, k_legacy, k_bare, "manual-skip-key", k_bad_tag}));
  CHECK(guard::parse_bad_keys(text, "0011223344556677") ==
        Keys({k_stale, k_legacy, k_bare, "manual-skip-key", k_bad_tag}));
  CHECK(guard::parse_bad_keys(text, "ffffffffffffffff") == Keys({k_legacy, k_bare, "manual-skip-key", k_bad_tag}));
  // Windows line ends read as the Rust's lines() reads them.
  CHECK(guard::parse_bad_keys(warm_line + "\r\n" + k_bare + "\r\n", "8899aabbccddeeff") == Keys({k_warm, k_bare}));
  CHECK(guard::parse_bad_keys("", "8899aabbccddeeff").empty());
}

TEST(gpu_pipeline_guard_warm_fingerprint_is_stable_and_versioned) {
  const std::array<std::string_view, 2> sources = {"fn a() {}", "fn b() {}"};
  const std::string a = guard::fingerprint(sources, "neo-t7", true, 0x0020'0001'0000'1234);
  CHECK(a.size() == 16);
  CHECK(guard::is_hex(a, 16));
  CHECK(a == guard::fingerprint(sources, "neo-t7", true, 0x0020'0001'0000'1234));
  // Each part counts: the translator, the build, the vendor and the driver.
  const std::array<std::string_view, 2> changed = {"fn a() {}", "fn b() { }"};
  CHECK(a != guard::fingerprint(changed, "neo-t7", true, 0x0020'0001'0000'1234));
  CHECK(a != guard::fingerprint(sources, "neo-t8", true, 0x0020'0001'0000'1234));
  CHECK(a != guard::fingerprint(sources, "neo-t7", false, 0x0020'0001'0000'1234));
  CHECK(a != guard::fingerprint(sources, "neo-t7", true, 0x0020'0001'0000'1235));
  // The sources are length-prefixed: their bytes moved from one to the next are another translator.
  const std::array<std::string_view, 2> moved = {"fn a() {}fn", " b() {}"};
  CHECK(a != guard::fingerprint(moved, "neo-t7", true, 0x0020'0001'0000'1234));
}

TEST(gpu_pipeline_guard_a_first_compiler_crash_is_a_strike_that_leaves_nothing_out) {
  const std::string key = "0123456789abcdef0123456789abcdef";
  const std::string fp = "8899aabbccddeeff";
  const std::string strike = guard::strike_line(key, fp, "[\"aa\", \"bb\"]");
  CHECK(strike == "# strike " + key + " fp=" + fp + " ended the compiler once: [\"aa\", \"bb\"]");
  // A strike alone quarantines nothing, for this reader and older ones.
  CHECK(guard::parse_bad_keys(strike, fp).empty());
  CHECK(guard::has_strike(strike, key, fp));
  CHECK(guard::has_strike("  " + strike, key, fp));
  // Another fingerprint or key: not the same strike.
  CHECK(!guard::has_strike(strike, key, "0011223344556677"));
  CHECK(!guard::has_strike(strike, "ffffffffffffffffffffffffffffffff", fp));
  // The second crash's entry, with the strike before it, lists the key.
  const std::string both = strike + "\n" + guard::format_bad_entry(key, fp, "ended the compiler in two runs") + "\n";
  CHECK(guard::parse_bad_keys(both, fp) == Keys({key}));
}

TEST(gpu_pipeline_guard_a_crash_writes_a_strike_first_and_the_entry_second) {
  const std::string key = "0123456789abcdef0123456789abcdef";
  const std::string fp = "8899aabbccddeeff";
  const std::string first = guard::crash_line("", key, fp, "[aa]");
  CHECK(first == guard::strike_line(key, fp, "[aa]"));
  CHECK(guard::parse_bad_keys(first + "\n", fp).empty());
  const std::string listed = first + "\n";
  const std::string second = guard::crash_line(listed, key, fp, "[aa]");
  CHECK(second == key + " fp=" + fp + " ended the compiler in two runs: [aa]");
  CHECK(guard::parse_bad_keys(listed + second + "\n", fp) == Keys({key}));
  // A strike under the fingerprint before (a driver update since) is only a strike again.
  CHECK(guard::crash_line(listed, key, "0011223344556677", "[aa]") ==
        guard::strike_line(key, "0011223344556677", "[aa]"));
  // And the entry applies only under its own fingerprint.
  CHECK(guard::parse_bad_keys(listed + second + "\n", "0011223344556677").empty());
}

TEST(gpu_pipeline_guard_switches_are_off_only_for_zero) {
  CHECK(!guard::switched_off(std::nullopt));
  CHECK(guard::switched_off("0"));
  CHECK(guard::switched_off(" 0 "));
  CHECK(!guard::switched_off("1"));
  CHECK(!guard::switched_off(""));
  CHECK(!guard::switched_off("off"));
  CHECK(!guard::switched_off("00"));
}

TEST(gpu_pipeline_guard_the_worker_cap_is_the_amd_flavors_on_an_amd_card_unless_asked) {
  using P = std::pair<usize, usize>;
  // AMD flavor, AMD card, nothing asked: both counts capped at 8; below it unchanged.
  CHECK(guard::capped_workers(18, 24, false, true, true) == P(8, 8));
  CHECK(guard::capped_workers(6, 12, false, true, true) == P(6, 8));
  CHECK(guard::capped_workers(4, 4, false, true, true) == P(4, 4));
  // LARP_PRELOAD_THREADS set still wins.
  CHECK(guard::capped_workers(24, 24, true, true, true) == P(24, 24));
  // Another card in the AMD flavor: no cap.
  CHECK(guard::capped_workers(18, 24, false, true, false) == P(18, 24));
  // The NVIDIA flavor never caps, whatever the card.
  CHECK(guard::capped_workers(18, 24, false, false, true) == P(18, 24));
  CHECK(guard::capped_workers(18, 24, false, false, false) == P(18, 24));
  // As this build calls it.
  CHECK(guard::capped_workers(18, 24, false, larp::flavor::kAmd, true) ==
        (larp::flavor::kAmd ? P(8, 8) : P(18, 24)));
}

TEST(gpu_pipeline_guard_only_a_first_pages_fault_of_amdxc64_on_a_compiling_worker_is_caught) {
  constexpr u64 base = 0x7ff8'1000'0000, end = 0x7ff8'1200'0000;
  guard::Fault f;
  f.code = guard::kAccessViolation;
  f.parameters = 2;
  f.address = 0x18;
  f.rip = base + 0x861b9f;
  f.compiling = true;
  f.slot = 3;
  CHECK(guard::caught(f, base, end));
  {
    guard::Fault g = f;
    g.address = 0xffff;
    CHECK(guard::caught(g, base, end));
    g.address = 0x10000;
    CHECK(!guard::caught(g, base, end));
  }
  {
    guard::Fault g = f;
    g.code = 0xC0000094u;  // an integer division by zero
    CHECK(!guard::caught(g, base, end));
    g = f;
    g.parameters = 1;
    CHECK(!guard::caught(g, base, end));
  }
  {
    // A title thread (make_here) or a worker outside its compile.
    guard::Fault g = f;
    g.compiling = false;
    CHECK(!guard::caught(g, base, end));
    g = f;
    g.slot = ~usize{0};
    CHECK(!guard::caught(g, base, end));
    g.slot = guard::kMaxSlots;
    CHECK(!guard::caught(g, base, end));
    g.slot = guard::kMaxSlots - 1;
    CHECK(guard::caught(g, base, end));
  }
  {
    // Another module's code: left to its own handlers.
    guard::Fault g = f;
    g.rip = base - 1;
    CHECK(!guard::caught(g, base, end));
    g.rip = end;
    CHECK(!guard::caught(g, base, end));
    g.rip = end - 1;
    CHECK(guard::caught(g, base, end));
    g.rip = base;
    CHECK(guard::caught(g, base, end));
    // amdxc64.dll not loaded: nothing.
    CHECK(!guard::caught(f, 0, 0));
  }
}

TEST(gpu_pipeline_guard_after_a_crash_only_a_creation_disarms_and_120_s_stuck_ends_the_run) {
  using guard::Armed;
  using guard::Step;
  // Not armed: nothing.
  CHECK(guard::stall_step(std::nullopt, 500'000, 10, 3) == Step{});
  const Armed armed{1'000, 10};
  // A creation or a load since: disarmed.
  CHECK(guard::stall_step(armed, 2'000, 11, 3) == Step{});
  CHECK(guard::stall_step(armed, 200'000, 11, 0) == Step{});
  // In the making, none created: armed until 120 s, then stuck.
  CHECK(guard::stall_step(armed, 1'000 + 119'999, 10, 1) == (Step{armed, false}));
  CHECK(guard::stall_step(armed, 1'000 + 120'000, 10, 1) == (Step{armed, true}));
  // Nothing in the making: not disarmed, the clock starts again from now.
  CHECK(guard::stall_step(armed, 50'000, 10, 0) == (Step{Armed{50'000, 10}, false}));
  CHECK(guard::stall_step(Armed{50'000, 10}, 50'000 + 119'000, 10, 2) == (Step{Armed{50'000, 10}, false}));
  CHECK(guard::stall_step(Armed{50'000, 10}, 50'000 + 120'000, 10, 2) == (Step{Armed{50'000, 10}, true}));
  // A clock read before the arming (never, but not a wrap): not stuck.
  CHECK(guard::stall_step(armed, 0, 10, 1) == (Step{armed, false}));
}

TEST(gpu_pipeline_guard_four_workers_are_replaced_and_the_fifth_crash_ends_the_run) {
  CHECK(!guard::ends_run_after(1));
  CHECK(!guard::ends_run_after(4));
  CHECK(guard::ends_run_after(5));
  CHECK(guard::kMaxReplacements == 4);
  CHECK(guard::kStuckAfterCrashS == 120);
  CHECK(guard::kAmdWorkerCap == 8);
  CHECK(guard::kWarmBadFile == "warm-bad.txt");
}
