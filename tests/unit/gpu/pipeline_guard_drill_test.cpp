// gpu/pipeline_guard.h's drill (Windows only): the compiler guard's handler for real. A thread is left asleep for
// good and a vectored handler is added and taken out, so these do nothing unless LARP_TEST_GUARD_DRILL asks: never
// in an ordinary run of larp_unit or ctest. LARP_TEST_GUARD_DRILL=1: a real read of the first page, this program
// standing for amdxc64.dll (Windows; Wine under an x86-64 translator cannot deliver it). LARP_TEST_GUARD_DRILL=raised:
// the same access raised by RaiseException (Wine too). The AMD line's pipeline/make.rs has no such drill; a crash of
// the real compiler is only seen on an AMD card.
#include <cstdio>
#include <cstdlib>
#include <string_view>

#include "check.h"
#include "larp/gpu/pipeline_guard.h"

namespace guard = larp::gpu::pipeline::make::guard;

namespace {
bool asked(std::string_view mode) {
  const char* on = std::getenv("LARP_TEST_GUARD_DRILL");
  if (on != nullptr && std::string_view(on) == mode) return true;
  std::printf("  skipped: LARP_TEST_GUARD_DRILL=%.*s runs it\n", static_cast<int>(mode.size()), mode.data());
  return false;
}
}  // namespace

TEST(gpu_pipeline_guard_drill_a_first_page_read_in_a_compile_is_caught_and_signalled) {
  if (!asked("1")) return;
  const guard::Drill drill = guard::drill(false);
  CHECK(drill.signalled);
  CHECK(drill.crashed);
  CHECK(drill.address == 0x100);
  CHECK(drill.rip_inside);
}

TEST(gpu_pipeline_guard_drill_a_raised_first_page_access_in_a_compile_is_caught_and_signalled) {
  if (!asked("raised")) return;
  const guard::Drill drill = guard::drill(true);
  CHECK(drill.signalled);
  CHECK(drill.crashed);
  CHECK(drill.address == 0x100);
  CHECK(drill.rip_inside);
}
