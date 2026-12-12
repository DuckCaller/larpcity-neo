// The AMD line's pipeline/make.rs (larp #208, 470523ce): what decides in the guard against the driver's compiler
// crashing on a worker (gpu/pipeline_guard.h). warm_fingerprint, format_bad_entry, parse_bad_keys, strike_line and
// has_strike are the Rust's of the same names; crash_line is the choice in `lost`.
#include "larp/gpu/pipeline_guard.h"

#include <array>

#include "larp/core/hash.h"

namespace larp::gpu::pipeline::make::guard {
namespace {

// (Rust's str::trim, for ASCII.)
std::string_view trim(std::string_view text) {
  const auto is_space = [](char ch) { return ch == ' ' || (ch >= '\t' && ch <= '\r'); };
  while (!text.empty() && is_space(text.front())) text.remove_prefix(1);
  while (!text.empty() && is_space(text.back())) text.remove_suffix(1);
  return text;
}
std::string_view trim_start(std::string_view text) {
  const auto is_space = [](char ch) { return ch == ' ' || (ch >= '\t' && ch <= '\r'); };
  while (!text.empty() && is_space(text.front())) text.remove_prefix(1);
  return text;
}

// Rust's split_whitespace over one line: the next word of `rest`, empty when there is none.
std::string_view next_word(std::string_view& rest) {
  rest = trim_start(rest);
  usize n = 0;
  while (n < rest.size() && !(rest[n] == ' ' || (rest[n] >= '\t' && rest[n] <= '\r'))) ++n;
  const std::string_view word = rest.substr(0, n);
  rest.remove_prefix(n);
  return word;
}

// Rust's str::lines: split at '\n', a '\r' before it dropped, no last empty line.
template <class F>
void each_line(std::string_view text, F&& f) {
  while (!text.empty()) {
    const usize nl = text.find('\n');
    std::string_view line = text.substr(0, nl);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    f(line);
    if (nl == std::string_view::npos) break;
    text.remove_prefix(nl + 1);
  }
}

}  // namespace

bool switched_off(std::optional<std::string_view> value) { return value && trim(*value) == "0"; }

bool is_hex(std::string_view s, usize len) {
  if (s.size() != len) return false;
  for (const char c : s)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
  return true;
}

std::string fingerprint(std::span<const std::string_view> sources, std::string_view build, bool amd,
                        i64 driver_version) {
  Blake3 h;
  const auto le = [&h](u64 v) {
    std::array<u8, 8> b{};
    for (usize i = 0; i < 8; ++i) b[i] = static_cast<u8>(v >> (8 * i));
    h.update(std::span<const u8>(b));
  };
  for (const std::string_view source : sources) {
    le(static_cast<u64>(source.size()));
    h.update(source.data(), source.size());
  }
  h.update(build.data(), build.size());
  const u8 vendor = amd ? 1 : 0;
  h.update(&vendor, 1);
  le(static_cast<u64>(driver_version));
  const std::array<u8, 32> digest = h.finish256();
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  for (usize i = 0; i < 8; ++i) {
    out += kDigits[digest[i] >> 4];
    out += kDigits[digest[i] & 15];
  }
  return out;
}

std::string format_bad_entry(std::string_view key, std::string_view fingerprint, std::string_view reason) {
  std::string line(key);
  line += " fp=";
  line += fingerprint;
  if (!reason.empty()) {
    line += ' ';
    line += reason;
  }
  return line;
}

std::unordered_set<std::string> parse_bad_keys(std::string_view text, std::string_view fingerprint) {
  std::unordered_set<std::string> keys;
  each_line(text, [&](std::string_view line) {
    line = trim_start(line);
    if (line.empty() || line.front() == '#') return;
    std::string_view rest = line;
    const std::string_view first = next_word(rest);
    if (first.empty()) return;
    const std::string_view second = next_word(rest);
    if (!second.empty()) {
      if (second.starts_with("fp=") && is_hex(second.substr(3), 16)) {
        if (second.substr(3) == fingerprint) keys.emplace(first);
        return;
      }
      if (is_hex(first, 16) && is_hex(second, 32)) {
        if (first == fingerprint) keys.emplace(second);
        return;
      }
    }
    keys.emplace(first);
  });
  return keys;
}

std::string strike_line(std::string_view key, std::string_view fingerprint, std::string_view shaders) {
  std::string line = "# strike ";
  line += key;
  line += " fp=";
  line += fingerprint;
  line += " ended the compiler once: ";
  line += shaders;
  return line;
}

bool has_strike(std::string_view listed, std::string_view key, std::string_view fingerprint) {
  const std::string tag = "fp=" + std::string(fingerprint);
  bool found = false;
  each_line(listed, [&](std::string_view line) {
    line = trim_start(line);
    if (found || !line.starts_with("# strike ")) return;
    std::string_view rest = line.substr(9);
    const std::string_view k = next_word(rest);
    const std::string_view fp = next_word(rest);
    found = k == key && fp == tag;
  });
  return found;
}

std::string crash_line(std::string_view listed, std::string_view key, std::string_view fingerprint,
                       std::string_view shaders) {
  if (has_strike(listed, key, fingerprint))
    return format_bad_entry(key, fingerprint, "ended the compiler in two runs: " + std::string(shaders));
  return strike_line(key, fingerprint, shaders);
}

}  // namespace larp::gpu::pipeline::make::guard
