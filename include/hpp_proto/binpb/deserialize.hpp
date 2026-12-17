// MIT License
//
// Copyright (c) Huang-Ming Huang
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include <hpp_proto/binpb/concepts.hpp>
#include <hpp_proto/binpb/meta.hpp>
#include <hpp_proto/binpb/utf8.hpp>
#include <hpp_proto/binpb/util.hpp>
#include <hpp_proto/binpb/varint.hpp>
#include <hpp_proto/recursion.hpp>

// NOLINTBEGIN(bugprone-easily-swappable-parameters)
namespace hpp_proto {
namespace concepts {
template <typename T>
concept is_padded_input_context = is_pb_context<T> && requires { typename T::padded_input; };
}; // namespace concepts

namespace pb_serializer {
inline constexpr std::size_t max_varint_bytes = 10;
inline constexpr std::size_t packed_varint_count_chunk_bytes = sizeof(std::uint64_t);
inline constexpr std::uint64_t packed_varint_terminator_mask = 0x8080808080808080ULL;
inline constexpr std::size_t unknown_enum_buffer_size = max_varint_bytes + max_varint_bytes;
inline constexpr std::size_t fixed_64_size = sizeof(std::uint64_t);
inline constexpr std::size_t fixed_32_size = sizeof(std::uint32_t);

constexpr void materialize_for_search(auto &range) {
  if constexpr (requires { range.reserve(range.size()); }) {
    range.reserve(range.size());
  }
}

// Keep the slot complete when Clang with libstdc++ checks whether
// optional::emplace can default-construct the array.
struct repeated_view_slot {
  const void *field = nullptr;
  detail::arena_vector_storage storage;
};

// A singular child can be merged by several recursive calls. Keep the table
// for one top-level decode and share it across input splits and groups.
struct repeated_view_cache {
  // Siblings reuse one scope. Only a revisited field needs capacity records,
  // which the element shares with its singular descendants until it is complete.
  using element_slots = std::optional<std::array<repeated_view_slot, 2>>;

  struct element_scope {
    element_slots slots;
    repeated_view_cache *cache;
    element_slots *parent;

    constexpr explicit element_scope(repeated_view_cache *owner) noexcept
        : cache(owner), parent(owner != nullptr ? std::exchange(owner->current, &slots) : nullptr) {}
    constexpr ~element_scope() {
      if (cache != nullptr) {
        cache->current = parent;
      }
    }
    constexpr void reset() noexcept { slots.reset(); }
    element_scope(const element_scope &) = delete;
    element_scope &operator=(const element_scope &) = delete;
    element_scope(element_scope &&) = delete;
    element_scope &operator=(element_scope &&) = delete;
  };

  // Initialize only the cache metadata. GCC otherwise clears the entire
  // disengaged fallback buffer even when no field is revisited.
  explicit repeated_view_cache(std::pmr::memory_resource *mr = nullptr) noexcept : resource(mr) {}

  element_slots *current = nullptr;
  std::pmr::memory_resource *resource;
  std::optional<default_cache_memory_resource<>> fallback;
  std::optional<std::pmr::map<const void *, detail::arena_vector_storage>> fields;

  detail::arena_vector_storage &get(const void *field) {
    if (current != nullptr) {
      if (!current->has_value()) {
        auto &entry = current->emplace().front();
        entry.field = field;
        return entry.storage;
      }
      for (auto &entry : **current) {
        if (entry.field == nullptr || entry.field == field) {
          entry.field = field;
          return entry.storage;
        }
      }
    }
    // Keep overflow records stable while nested elements decode.
    if (!fields) {
      if (resource == nullptr) {
        resource = &fallback.emplace().memory_resource();
      }
      fields.emplace(resource);
    }
    return (*fields)[field];
  }
};

// A singular descendant can merge repeated views into the current element.
// Visit each message type once, even across cycles and shared submessages.
struct element_slot_check {
  template <typename>
  static constexpr char type_tag{};
  std::vector<const char *> visited;

  template <typename Element, typename Meta>
  using field_type = std::remove_cvref_t<decltype(Meta::get(std::declval<Element &>()))>;

  template <typename Element, typename Meta>
  constexpr bool check_field() {
    if constexpr (concepts::is_oneof_field_meta<Meta>) {
      using field = field_type<Element, Meta>;
      // Alternative zero is the unset state.
      return [&]<std::size_t... I>(std::index_sequence<I...>) {
        return (check<std::remove_cvref_t<decltype(std::get<I + 1>(std::declval<field &>()))>>() && ...);
      }(std::make_index_sequence<std::tuple_size_v<typename Meta::alternatives_meta>>{});
    } else if constexpr (Meta::number == UINT32_MAX) {
      return true; // unknown fields are handled separately
    } else {
      return check<field_type<Element, Meta>>();
    }
  }

  template <typename T>
  constexpr bool check() {
    if constexpr (concepts::singular<T>) {
      return true;
    } else if constexpr (concepts::optional<T> || concepts::indirect<T> || concepts::indirect_view<T>) {
      return check<typename T::value_type>();
    } else if constexpr (concepts::has_meta<T>) {
      if (std::ranges::find(visited, &type_tag<T>) != visited.end()) {
        return true;
      }
      visited.push_back(&type_tag<T>);
      using fields = util::meta_of<T>::type;
      return [&]<std::size_t... I>(std::index_sequence<I...>) {
        return (check_field<T, std::tuple_element_t<I, fields>>() && ...);
      }(std::make_index_sequence<std::tuple_size_v<fields>>{});
    }
    return false; // repeated fields and unrecognized types
  }

  // MSVC rejects the temporary traversal in the requires expression below.
  // Finish its construction and destruction inside constant evaluation.
  template <typename Element>
  static consteval bool evaluate() {
    element_slot_check traversal;
    return traversal.check<Element>();
  }
};

template <typename Element>
consteval bool can_skip_element_slots() {
  // Keep slots if a large schema exceeds the compiler's constant evaluation
  // limits. The optimization requires a successful, true constant expression.
  return requires { typename std::enable_if_t<element_slot_check::evaluate<Element>()>; };
}

template <typename Element, typename Context>
concept needs_element_slots =
    concepts::has_memory_resource<Context> && concepts::has_meta<Element> && (!can_skip_element_slots<Element>());

template <typename Element>
constexpr auto make_element_scope(auto &archive) {
  if constexpr (needs_element_slots<Element, decltype(archive.context)>) {
    return repeated_view_cache::element_scope{archive.view_cache};
  } else {
    struct no_slots {
      static constexpr void reset() noexcept {}
    };
    return no_slots{};
  }
}

template <typename T>
struct input_span {
  using value_type = T;
  const value_type *_begin = nullptr;
  const value_type *_end = nullptr;

  // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  constexpr input_span() = default;
  constexpr input_span(const value_type *b, const value_type *e) : _begin(b), _end(e) {}
  constexpr input_span(const value_type *b, std::size_t n) : _begin(b), _end(b + n) {}
  [[nodiscard]] constexpr const value_type *data() const { return _begin; }
  [[nodiscard]] constexpr std::size_t size() const { return static_cast<std::size_t>(_end - _begin); }
  [[nodiscard]] constexpr bool empty() const { return _begin == _end; }

  [[nodiscard]] constexpr const value_type *begin() const { return _begin; }
  [[nodiscard]] constexpr const value_type *end() const { return _end; }

  constexpr const value_type &operator[](std::size_t n) const { return *(_begin + n); }
  constexpr const value_type &next() { return *_begin++; }
  [[nodiscard]] constexpr input_span<T> subspan(std::size_t offset, std::size_t count) const {
    return {_begin + offset, _begin + offset + count};
  }

  [[nodiscard]] constexpr std::pair<input_span<value_type>, input_span<T>> split(std::size_t n) const {
    return std::make_pair(input_span<value_type>{_begin, _begin + n}, input_span<value_type>{_begin + n, _end});
  }

  constexpr input_span<T> consume(std::size_t n) {
    const T *old_begin = _begin;
    _begin += n;
    return {old_begin, _begin};
  }

  template <typename U, std::size_t N>
  constexpr void consume(std::array<U, N> &arr) {
    std::copy(_begin, _begin + N, arr.data());
    _begin += N;
  }

  void revert(std::size_t n) { _begin -= n; }
  // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)

  constexpr void advance_to(const value_type *new_pos) { _begin = new_pos; }
};

constexpr static std::size_t slope_size = 16;
constexpr static std::size_t patch_buffer_size = 2 * slope_size;
inline constexpr std::size_t stack_segment_threshold = 8;

template <typename Byte>
struct input_buffer_region : input_span<Byte> {
  const Byte *_slope_begin = nullptr;
  constexpr input_buffer_region() = default;
  constexpr input_buffer_region(input_span<Byte> range, const Byte *s) : input_span<Byte>{range}, _slope_begin(s) {}
  constexpr explicit input_buffer_region(std::span<const Byte> bytes)
      : input_span<Byte>{bytes.data(), bytes.size()}, _slope_begin(nullptr) {}

  [[nodiscard]] constexpr std::ptrdiff_t slope_distance() const { return this->_begin - _slope_begin; }
  [[nodiscard]] constexpr bool has_next_region() const { return this->_end > _slope_begin; }

  constexpr input_span<Byte> consume_packed_varints(std::size_t max_size) {
    if (this->size() >= max_size) {
      return this->consume(max_size);
    }
    if (has_next_region()) {
      // find the last position where a varint terminated in the slope area. If the position is not found,
      // we have at least a non-terminated varint, just return a empty range to indicate error.
      auto slope_area = std::span{_slope_begin, this->_end};
      auto it = std::ranges::find_if(slope_area | std::views::reverse,
                                     [](auto v) { return std::bit_cast<std::int8_t>(v) >= 0; });
      if (it == slope_area.rend()) {
        return {};
      }
      const auto bytes_after_terminator = static_cast<std::size_t>(std::distance(slope_area.rbegin(), it));
      if (bytes_after_terminator > this->size()) {
        return {};
      }
      return this->consume(this->size() - bytes_after_terminator);
    }
    return {};
  }
};

///
/// We adopt the same optimization technique as
/// [EpsCopyInputStream](https://github.com/protocolbuffers/protobuf/blob/main/src/google/protobuf/parse_context.h)
/// for protobuf deserialization. Input buffers are structured into a sequence of overlapping regions, where
/// each consecutive region overlaps by slope_size bytes. For a sequence of input buffers (b_1, b_2, ..., b_n), patch
/// buffers are inserted between chunks to create a new sequence (b_1, p_1, b_2, p_2, ..., b_n, p_n). Each patch
/// buffer p_i contains the last slope_size bytes of b_i and the first slope_size bytes of b_{i+1}.
///

// NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
template <typename Byte, typename Context, bool Contiguous>
struct basic_in {
  using byte_type = Byte;
  input_buffer_region<Byte> current;
  input_span<input_buffer_region<Byte>> rest;
  ptrdiff_t size_exclude_current = 0; // the remaining size excluding those in current region without slope area
  Context &context;                   // NOLINT(cppcoreguidelines-avoid-const-or-ref-data-members)

  repeated_view_cache *view_cache = nullptr;

  constexpr static bool endian_swapped = std::endian::little != std::endian::native;

  constexpr void set_current_region(const input_buffer_region<Byte> &next_region) {
    current._begin = next_region._begin;
    if (size_exclude_current + next_region.slope_distance() > 0) {
      current._end = next_region._end;
      size_exclude_current += next_region.slope_distance();
      current._slope_begin = std::min(next_region._slope_begin, current._end);
    } else {
      current._end = current._begin + size_exclude_current;
      current._slope_begin = std::min(next_region._slope_begin, current._end);
      size_exclude_current = std::distance(current._slope_begin, current._end);
    }
  }

  constexpr void maybe_advance_region() {
    if constexpr (!concepts::is_padded_input_context<Context>) {
      std::ptrdiff_t offset = 0;
      while ((offset = current.slope_distance()) > 0 && !rest.empty()) {
        [[maybe_unused]] auto current_in_avail = in_avail();
        set_current_region(rest.next());
        current.consume(static_cast<std::size_t>(offset));
        if (!std::is_constant_evaluated()) {
          assert(current_in_avail == in_avail());
        }
      }
    }
  }

  using is_basic_in = void;
  constexpr static bool is_padded_input = concepts::is_padded_input_context<Context>;
  constexpr static bool contiguous = Contiguous;
  [[nodiscard]] constexpr ptrdiff_t region_size() const { return current._end - current._begin; }
  [[nodiscard]] constexpr ptrdiff_t in_avail() const {
    if constexpr (contiguous) {
      return region_size();
    } else {
      return size_exclude_current - current.slope_distance();
    }
  }
  [[nodiscard]] constexpr const byte_type *data() const { return current.data(); }

  constexpr basic_in(input_buffer_region<Byte> cur, input_span<input_buffer_region<Byte>> rest,
                     ptrdiff_t size_exclude_current, Context &ctx)
      : current(cur), rest(rest), size_exclude_current(size_exclude_current), context(ctx) {}

  constexpr basic_in(std::span<input_buffer_region<Byte>> regions, std::span<Byte> patch_buffer_cache, Context &ctx)
      : context(ctx) {
    // pre (std::size(source) > 0 && regions.size() == std::size(source) * 2)
    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    Byte *patch_buffer = patch_buffer_cache.data();
    std::size_t region_index = 0;
    bool first_segment = true;
    auto source = regions.subspan(regions.size() / 2);
    for (const auto &segment : source) {
      const auto segment_size = segment.size();
      if (!first_segment && segment_size == 0) {
        continue;
      }
      size_exclude_current += static_cast<std::ptrdiff_t>(segment_size);
      if (segment_size <= slope_size) {
        auto &seg_region = regions[region_index];
        if (first_segment) {
          seg_region._begin = patch_buffer;
        }
        patch_buffer = std::copy(segment.begin(), segment.end(), patch_buffer);
        seg_region._slope_begin = patch_buffer;
      } else {
        if (!first_segment) {
          patch_buffer = std::copy_n(segment.begin(), slope_size, patch_buffer);
          regions[region_index]._end = patch_buffer;
          ++region_index;
        }
        auto &seg_region = regions[region_index];
        seg_region._begin = segment.data();
        seg_region._end = seg_region._begin + segment_size;
        seg_region._slope_begin = seg_region._end - slope_size;

        auto &patch_region = regions[++region_index];
        patch_region._begin = patch_buffer;
        patch_buffer = std::copy(seg_region._slope_begin, seg_region._end, patch_buffer);
        patch_region._slope_begin = patch_buffer;
      }
      first_segment = false;
    }
    if (!regions.empty()) {
      // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
      regions[region_index]._end = patch_buffer;
      regions[region_index]._slope_begin = patch_buffer;
      std::fill_n(patch_buffer, slope_size, Byte{0});
      rest = input_span{regions.data(), region_index + 1};
      auto &next_region = rest.next();
      current._begin = next_region._begin;
      current._end = next_region._end;
      size_exclude_current += (next_region.slope_distance());
      current._slope_begin = std::min(next_region._slope_begin, current._end);
    }
  }

  basic_in(const basic_in &) = default;
  basic_in(basic_in &&) = default;
  basic_in &operator=(const basic_in &) = default;
  basic_in &operator=(basic_in &&) = default;
  ~basic_in() = default;

  [[nodiscard]] basic_in copy() const { return *this; }

  constexpr status deserialize(bool &item) {
    if (auto p = unchecked_parse_bool(current, item); p <= current._end) [[likely]] {
      current.advance_to(p);
      return {};
    }
    return std::errc::bad_message;
  }

  constexpr status deserialize(boolean &item) { return deserialize(item.value); }

  template <concepts::byte_deserializable T>
  constexpr status deserialize(T &item) {
    std::array<std::remove_const_t<byte_type>, sizeof(item)> value = {};
    if constexpr (endian_swapped) {
      std::ranges::reverse_copy(current.consume(sizeof(item)), value.begin());
    } else {
      std::ranges::copy(current.consume(sizeof(item)), value.begin());
    }
    item = std::bit_cast<T>(value);
    return {};
  }

  template <concepts::varint T>
  constexpr status deserialize(T &item) {
    if (auto p = unchecked_parse_varint(current, item); p <= current._end) [[likely]] {
      current.advance_to(p);
      return {};
    }
    return std::errc::bad_message;
  }

  // Helper: append raw data path for packed deserialization (no byte-swap required)
  template <typename ValueType>
  constexpr status do_deserialize_packed_append_raw(std::size_t n, auto &item, std::size_t nbytes,
                                                    std::size_t new_size) {
    item.reserve(new_size);
    if constexpr (contiguous) {
      item.append_raw_data(current.consume(nbytes));
      return {};
    } else {
      while (n > 0) {
        maybe_advance_region();
        auto k = std::min<std::ptrdiff_t>(n, region_size() / static_cast<std::ptrdiff_t>(sizeof(ValueType)));
        item.append_raw_data(current.consume(static_cast<std::size_t>(k) * sizeof(ValueType)));
        n -= k;
      }
      return {};
    }
  }

  // Helper: resize-and-copy path for packed deserialization (handles byte-swap and constant evaluation)
  template <typename ValueType>
  constexpr status do_deserialize_packed_resize(std::size_t n, auto &item, std::size_t old_size, std::size_t new_size,
                                                std::size_t nbytes) {
    item.resize(new_size);
    auto target = std::span{item.data() + old_size, n};
    constexpr bool requires_byteswap = (sizeof(ValueType) > 1 && endian_swapped);
    if (std::is_constant_evaluated() || requires_byteswap) {
      std::array<byte_type, sizeof(ValueType)> v{};
      // NOLINTNEXTLINE(misc-const-correctness)
      for (auto &elem : target) {
        maybe_advance_region();
        current.consume(v);
        if constexpr (requires_byteswap) {
          std::ranges::reverse(v);
        }
        elem = std::bit_cast<ValueType>(v);
      }
    } else {
      void *ptr = target.data();
      if constexpr (contiguous) {
        std::memcpy(ptr, current.consume(nbytes).data(), nbytes);
      } else {
        while (nbytes > 0) {
          maybe_advance_region();
          const std::size_t k = std::min(nbytes, static_cast<std::size_t>(region_size()));
          std::memcpy(ptr, current.consume(k).data(), k);
          ptr = static_cast<char *>(ptr) + k;
          nbytes -= k;
        }
      }
    }
    return {};
  }

  constexpr status deserialize_packed(std::size_t n, auto &&item) {
    using value_type = std::remove_cvref_t<decltype(item)>::value_type;
    const std::size_t nbytes = n * sizeof(value_type);
    if (std::cmp_less(in_avail(), nbytes)) [[unlikely]] {
      return std::errc::bad_message;
    }
    constexpr bool requires_byteswap = (sizeof(value_type) > 1 && endian_swapped);

    auto old_size = item.size();
    auto new_size = old_size + n;
    // For contiguous fixed-width values, resize and copy once. Appending
    // separate regions still benefits from reserving the entire run first.
    constexpr bool direct_copy = contiguous && requires {
      item.resize(new_size);
      { item.data() } -> std::same_as<value_type *>;
    };
    if constexpr (requires { item.append_raw_data(std::span<byte_type>{}); } && !requires_byteswap && !direct_copy) {
      return do_deserialize_packed_append_raw<value_type>(n, item, nbytes, new_size);
    } else {
      return do_deserialize_packed_resize<value_type>(n, item, old_size, new_size, nbytes);
    }
  }

#if defined(__x86_64__) || defined(_M_AMD64) // x64
  // workaround for C++20 doesn't support static in constexpr function
  static bool has_bmi2() {
    auto check = [] {
#if defined(_MSC_VER) && !defined(__clang__)
      int cpuInfo[4];
      __cpuidex(cpuInfo, 7, 0);
      return (cpuInfo[1] & (1 << 8)) != 0; // Check BMI2 bit
#elif defined(__GNUC__) || defined(__clang__)
      return __builtin_cpu_supports("bmi2");
#else
      return false;
#endif
    };
    static bool result = check();
    return result;
  }
#endif // x64
  template <typename Item>
  constexpr status deserialize_packed_boolean(std::size_t size, Item &item) {
    auto old_size = item.size();
    item.resize(old_size + size);
    std::span new_region{item.begin() + static_cast<std::ptrdiff_t>(old_size), item.end()};
    for (auto &v : new_region) {
      if constexpr (!contiguous) {
        maybe_advance_region();
      }
      if (auto r = deserialize(v); !r.ok()) [[unlikely]] {
        return r;
      }
    }
    return {};
  }

  template <concepts::varint T>
  constexpr status parse_packed_varints_in_a_region(auto current, auto &&it, auto last) {
    using value_type = std::decay_t<decltype(*it)>;
    while (current.size()) {
      if (it == last) [[unlikely]] {
        return std::errc::bad_message;
      }
      T underlying;
      auto p = unchecked_parse_varint(current, underlying);
      if (p > current._end) [[unlikely]] {
        return std::errc::bad_message;
      }
      current.advance_to(p);
      *it = static_cast<value_type>(underlying.value);
      ++it;
    }
    return std::errc{};
  };

  template <concepts::varint T>
  constexpr status parse_packed_varints_in_regions(std::uint32_t bytes_count, auto &item) {
    auto it = item.data();
    const auto last = item.data() + item.size();
    while (bytes_count > 0) {
      maybe_advance_region();
      auto data = current.consume_packed_varints(bytes_count);
      if (data.empty()) [[unlikely]] {
        return std::errc::bad_message;
      }
      bytes_count -= static_cast<std::uint32_t>(data.size());
      if (auto result = parse_packed_varints_in_a_region<T>(data, it, last); !result.ok()) [[unlikely]] {
        return result;
      }
    }
    return {};
  }

  template <concepts::varint T, typename Item>
  constexpr status deserialize_packed_varint([[maybe_unused]] std::uint32_t bytes_count, std::size_t size, Item &item) {
    auto old_size = static_cast<std::ptrdiff_t>(item.size());
    item.resize(item.size() + size);
    const std::span new_region{std::next(item.begin(), old_size), item.end()};
    if constexpr (contiguous) {
      return parse_packed_varints_in_a_region<T>(current.consume(bytes_count), new_region.data(),
                                                 new_region.data() + new_region.size());
    } else {
      return parse_packed_varints_in_regions<T>(bytes_count, new_region);
    }
  }

  constexpr status skip_varint() {
    // varint must terminated in 10 bytes
    const auto *last = std::min(current.begin() + max_varint_bytes, current.end());
    const auto *pos = std::find_if(current.begin(), last, [](auto v) { return static_cast<int8_t>(v) >= 0; });
    if (pos == last) [[unlikely]] {
      return std::errc::bad_message;
    }
    current.advance_to(pos + 1);
    return {};
  }

  constexpr status skip_length_delimited() {
    vuint32_t len;
    if (auto result = deserialize(len); !result.ok()) [[unlikely]] {
      return result;
    }
    return skip(len.value);
  }

  constexpr status skip(std::size_t length) {
    if (std::cmp_less(in_avail(), length)) [[unlikely]] {
      return std::errc::bad_message;
    }
    current.consume(length);
    return {};
  }

  // split the object at the specified length;
  // return the first half and set the current
  // object as the second half.
  constexpr auto split(std::size_t length) {
    assert(std::cmp_greater_equal(in_avail(), length));
    auto new_begin = current._begin;
    const Byte *new_end = nullptr;
    const Byte *new_slope_begin = nullptr;
    std::ptrdiff_t new_size_exclude_current = 0;

    if (current.size() >= length) {
      new_end = current._begin + length;
      new_slope_begin = std::min(new_end, current._slope_begin);
      new_size_exclude_current = std::distance(new_slope_begin, new_end);
    } else {
      new_end = current._end;
      new_slope_begin = current._slope_begin;
      new_size_exclude_current = static_cast<std::ptrdiff_t>(length) + current.slope_distance();
    }

    current.consume(length);
    auto new_region = input_buffer_region<Byte>{{new_begin, new_end}, new_slope_begin};
    auto result = basic_in<byte_type, Context, contiguous>{new_region, rest, new_size_exclude_current, context};
    result.view_cache = view_cache;
    if (!std::is_constant_evaluated()) {
      assert(std::cmp_equal(result.in_avail(), length));
    }
    return result;
  }

  template <concepts::non_owning_bytes T>
  constexpr status read_bytes(uint32_t length, T &item) {
    assert(std::cmp_greater_equal(region_size(), length));
    auto data = current.consume(length);
    using value_type = T::value_type;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    item = T{reinterpret_cast<const value_type *>(data.data()), length};
    return {};
  }

  constexpr auto unwind_tag(uint32_t tag) {
    auto tag_len = varint_size<varint_encoding::normal>(tag);
    basic_in<byte_type, Context, contiguous> dup(*this);
    dup.current.revert(tag_len);
    return dup;
  }

  constexpr status operator()(auto &&...item) {
    status result;
    (void)(((result = deserialize(item)).ok()) && ...);
    return result;
  }

  constexpr std::size_t count_number_of_varints_in_region(std::size_t n) {
    auto [data, remaining] = current.subspan(0, n).split(n - (n % packed_varint_count_chunk_bytes));

    std::size_t result = 0;
    auto popcount = [](uint64_t v) -> int {
#if defined(__x86_64__) && defined(__GNUC__) && !defined(__clang__)
      if (!std::is_constant_evaluated()) {
        if (__builtin_cpu_supports("popcnt")) {
          int64_t count;
          __asm__("popcntq %1, %0" : "=r"(count) : "rm"(v));
          return count;
        }
      }
#endif
      return std::popcount(v);
    };

    while (data.size()) {
      uint64_t v = 0;
      auto bytes = data.consume(sizeof(v));
      std::memcpy(&v, bytes.data(), sizeof(v));
      result += static_cast<std::size_t>(popcount(~v & packed_varint_terminator_mask));
    }

    if (remaining.size()) {
      uint64_t v = UINT64_MAX;
      std::memcpy(&v, remaining.data(), remaining.size());
      result += static_cast<std::size_t>(popcount(~v & packed_varint_terminator_mask));
    }
    return result;
  }

  // Given the fact that the next n bytes are all variable length integers,
  // find the number of integers in the range.
  constexpr std::optional<std::size_t> number_of_varints(std::uint32_t bytes_count) {
    // NOLINTNEXTLINE(misc-const-correctness)
    std::ptrdiff_t num_bytes = bytes_count;
    if (region_size() >= num_bytes) [[likely]] {
      if (std::bit_cast<int8_t>(current[bytes_count - 1]) < 0) [[unlikely]] {
        // if the last element is unterminated, just return empty to indicate error
        return {};
      }
      return count_number_of_varints_in_region(bytes_count);
    }
    if (num_bytes <= in_avail()) {
      if constexpr (!contiguous) {
        basic_in archive(*this);
        std::size_t result = 0;
        while (num_bytes > 0 && archive.in_avail() > 0) {
          archive.maybe_advance_region();
          if (num_bytes > archive.region_size()) {
            auto n = archive.region_size();
            result += archive.count_number_of_varints_in_region(static_cast<std::size_t>(n));
            archive.current.consume(static_cast<std::size_t>(n));
            num_bytes -= static_cast<uint32_t>(n);
          } else {
            const auto remaining = static_cast<std::size_t>(num_bytes);
            if (std::bit_cast<int8_t>(archive.current[remaining - 1]) < 0) [[unlikely]] {
              // if the last element is unterminated, just return empty to indicate error
              return {};
            }
            return result + archive.count_number_of_varints_in_region(remaining);
          }
        }
      }
    }
    return {};
  }

  constexpr std::uint32_t read_tag() {
    maybe_advance_region();
    // Safety invariant: input regions provide at least 10 readable bytes (slope/patch buffer).
    std::int64_t res; // NOLINT(cppcoreguidelines-init-variables)
    if (auto p = shift_mix_parse_varint<std::uint32_t, 4>(current, res); p <= current._end) {
      current.advance_to(p);
      return static_cast<std::uint32_t>(res);
    }
    return 0;
  }

  constexpr bool match_tag(std::uint32_t tag) {
    maybe_advance_region();
    std::int64_t res; // NOLINT(cppcoreguidelines-init-variables)
    if (auto p = shift_mix_parse_varint<std::uint32_t, 4>(current, res); p <= current._end) {
      if (std::cmp_equal(res, tag)) {
        current.advance_to(p);
        return true;
      }
    }
    return false;
  }
};
// NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)

constexpr status deserialize_unknown_fields(concepts::associative_container auto &unknown_fields, uint32_t field_num,
                                            std::size_t field_len, concepts::is_basic_in auto &archive) {
  return archive.deserialize_packed(field_len, unknown_fields[field_num]);
}

constexpr status deserialize_unknown_fields(concepts::uint32_pair_contiguous_range auto &unknown_fields,
                                            uint32_t field_num, std::size_t field_len,
                                            concepts::is_basic_in auto &archive) {
  using fields_type = std::remove_cvref_t<decltype(unknown_fields)>;
  using bytes_type = fields_type::value_type::second_type;

  if (!unknown_fields.empty()) {
    materialize_for_search(unknown_fields);
    auto itr = std::find_if(unknown_fields.begin(), unknown_fields.end(),
                            [field_num](const auto &e) { return e.first == field_num; });
    if (itr != unknown_fields.end()) {
      // the extension with the same field number exists, append the content to the previously parsed.
      return archive.deserialize_packed(field_len,
                                        detail::as_modifiable(archive.context, const_cast<bytes_type &>(itr->second)));
    }
  }

  bytes_type field_span;
  if (auto result = archive.deserialize_packed(field_len, detail::as_modifiable(archive.context, field_span));
      !result.ok()) {
    return result;
  }
  unknown_fields.push_back({field_num, field_span});
  return {};
}

constexpr status deserialize_unknown_fields(concepts::contiguous_byte_range auto &unknown_fields, uint32_t /*unused*/,
                                            std::size_t field_len, concepts::is_basic_in auto &archive) {
  return archive.deserialize_packed(field_len, unknown_fields);
}

constexpr void deserialize_unknown_enum(auto &unknown_fields, uint32_t field_num, int64_t value,
                                        concepts::is_basic_in auto &archive) {
  std::array<std::byte, unknown_enum_buffer_size> data{};
  auto tag = make_tag(field_num, wire_type::varint);
  auto *p = unchecked_pack_varint(varint{tag}, data.data());
  p = unchecked_pack_varint(varint{value}, p);
  const std::span field_span{data.data(), static_cast<std::size_t>(p - data.data())};
  using unknown_fields_t = std::remove_cvref_t<decltype(unknown_fields)>;
  if constexpr (concepts::contiguous_byte_range<unknown_fields_t>) {
    util::append_range(unknown_fields, field_span);
  } else if constexpr (concepts::associative_container<unknown_fields_t>) {
    util::append_range(unknown_fields[field_num], field_span);
  } else if constexpr (concepts::uint32_pair_contiguous_range<unknown_fields_t>) {
    if (!unknown_fields.empty()) {
      materialize_for_search(unknown_fields);
      auto itr = std::find_if(unknown_fields.begin(), unknown_fields.end(),
                              [field_num](const auto &e) { return e.first == field_num; });
      if (itr != unknown_fields.end()) {
        using bytes_type = unknown_fields_t::value_type::second_type;
        decltype(auto) v = detail::as_modifiable(archive.context, const_cast<bytes_type &>(itr->second));
        util::append_range(v, field_span);
        return;
      }
    }
    using bytes_type = unknown_fields_t::value_type::second_type;
    bytes_type persisted_field;
    decltype(auto) v = detail::as_modifiable(archive.context, persisted_field);
    util::append_range(v, field_span);
    unknown_fields.push_back({field_num, persisted_field});
  }
}

template <typename T>
constexpr status skip_field(uint32_t tag, concepts::is_basic_in auto &archive, T &unknown_fields) {
  if constexpr (std::is_empty_v<T>) {
    return do_skip_field(tag, archive);
  } else {
    auto unwound_archive = archive.unwind_tag(tag);
    if (auto result = skip_fields_match_tag(tag, archive); !result.ok()) [[unlikely]] {
      return result;
    }

    auto field_len = static_cast<std::size_t>(unwound_archive.in_avail() - archive.in_avail());
    auto field_archive = unwound_archive.split(field_len);

    return deserialize_unknown_fields(unknown_fields, tag_number(tag), field_len, field_archive);
  }
}

constexpr status do_skip_field(uint32_t tag, concepts::is_basic_in auto &archive) {
  if (tag == 0) [[unlikely]] {
    return std::errc::bad_message;
  }
  switch (hpp_proto::tag_type(tag)) {
  case wire_type::varint:
    return archive.skip_varint();
  case wire_type::length_delimited:
    return archive.skip_length_delimited();
  case wire_type::fixed_64:
    return archive.skip(sizeof(std::uint64_t));
  case wire_type::sgroup:
    return do_skip_group(tag_number(tag), archive);
  case wire_type::fixed_32:
    return archive.skip(sizeof(std::uint32_t));
  default:
    return std::errc::bad_message;
  }
}

constexpr status skip_fields_match_tag(uint32_t tag, concepts::is_basic_in auto &archive) {
  if (auto result = do_skip_field(tag, archive); !result.ok()) {
    return result;
  }

  while (archive.match_tag(tag)) {
    if (auto result = do_skip_field(tag, archive); !result.ok()) {
      return result;
    }
  }
  return {};
}

constexpr status do_skip_group(uint32_t field_num, concepts::is_basic_in auto &archive) {
  const detail::recursion_scope recursion_scope{archive.context.recursion_depth,
                                                archive.context.get_max_recursion_depth()};
  if (!recursion_scope.ok()) {
    return std::errc::value_too_large; // maximum recursion reached
  }

  while (archive.in_avail() > 0) {
    auto tag = archive.read_tag();

    const uint32_t next_field_num = tag_number(tag);
    const wire_type next_type = hpp_proto::tag_type(tag);

    if (next_type == wire_type::egroup && field_num == next_field_num) {
      return {};
    }
    if (archive.in_avail() <= 0) [[unlikely]] {
      return std::errc::bad_message;
    }
    if (auto result = do_skip_field(tag, archive); !result.ok()) {
      return result;
    }
  }
  return std::errc::bad_message;
}

template <typename T>
constexpr std::optional<std::size_t> count_packed_elements(uint32_t length, concepts::is_basic_in auto &archive) {
  if constexpr (concepts::byte_deserializable<T>) {
    if (length % sizeof(T) == 0) [[likely]] {
      return length / sizeof(T);
    }
    return {};
  } else if constexpr (std::same_as<T, bool> || std::same_as<T, boolean> || concepts::is_enum<T> ||
                       concepts::varint<T>) {
    return archive.number_of_varints(length);
  } else {
    static_assert(!sizeof(T));
  }
}

// The first tag was already read. Return true only at the exact end of
// the message. Otherwise leave the current length for the general parser.
template <typename Byte, std::size_t N>
constexpr bool count_short_delimited_run(const std::array<Byte, N> &tag, std::size_t &count,
                                         input_buffer_region<Byte> &bytes) {
  while (!bytes.empty()) {
    const auto length = std::bit_cast<std::uint8_t>(*bytes.data());
    const auto width = std::size_t{length} + 1;
    if (length >= varint_continue_bit || bytes.size() < width) [[unlikely]] {
      break;
    }
    if (bytes.size() == width) [[unlikely]] {
      ++count;
      return true;
    }
    if (bytes.size() - width < N || !std::ranges::equal(bytes.subspan(width, N), tag)) [[unlikely]] {
      break;
    }
    ++count;
    bytes.consume(width + N);
  }
  return false;
}

// Dynamic schemas use the generic loop. Static schemas know the canonical
// tag bytes at compile time, including for multi-byte field numbers.
template <uint32_t ExpectedTag = 0, concepts::is_basic_in Archive>
constexpr status count_unpacked_elements(uint32_t input_tag, std::size_t &count, Archive &archive) {
  auto new_archive = archive.copy();
  if constexpr (Archive::contiguous && tag_type(ExpectedTag) == wire_type::length_delimited) {
    constexpr auto tag = [] {
      std::array<typename Archive::byte_type, varint_size(ExpectedTag)> bytes{};
      (void)unchecked_pack_varint(vuint32_t{ExpectedTag}, bytes.data());
      return bytes;
    }();
    if (count_short_delimited_run(tag, count, new_archive.current)) {
      return {};
    }
    // A skipped tag can end in the final region's unpadded tail.
    new_archive.maybe_advance_region();
  }
  // NOLINTNEXTLINE(cppcoreguidelines-avoid-do-while)
  do {
    if (auto result = do_skip_field(input_tag, new_archive); !result.ok()) {
      return result;
    }

    ++count;

    if (new_archive.in_avail() == 0) {
      return {};
    }
  } while (new_archive.read_tag() == input_tag);
  return {};
}

constexpr status count_groups(uint32_t input_tag, std::size_t &count, concepts::is_basic_in auto &archive) {
  auto new_archive = archive.copy();
  if (tag_type(input_tag) != wire_type::sgroup) {
    return std::errc::bad_message;
  }
  // NOLINTNEXTLINE(cppcoreguidelines-avoid-do-while)
  do {
    if (auto result = do_skip_group(tag_number(input_tag), new_archive); !result.ok()) {
      return result;
    }

    ++count;

    if (new_archive.in_avail() == 0) {
      return {};
    }
  } while (new_archive.read_tag() == input_tag);
  return {};
}

// Adapt the view only after selecting the wire encoding from the original
// field type. An empty field needs neither a lookup nor a cache allocation.
template <typename T>
constexpr decltype(auto) modifiable_repeated(T &item, auto &archive) {
  if constexpr (concepts::dynamic_sized_view<T> && !concepts::contiguous_byte_range<T>) {
    if (!item.empty() && archive.view_cache != nullptr) [[unlikely]] {
      return detail::arena_vector{item, archive.context, archive.view_cache->get(std::addressof(item))};
    }
  }
  return detail::as_modifiable(archive.context, item);
}

template <typename Meta, typename Archive, typename Item>
constexpr status deserialize_packed_repeated_padded(Meta meta, Item &item, Archive &archive, vuint32_t byte_count);

template <typename Meta, typename EncodeType, typename Archive, typename Item, typename UnknownFields>
constexpr status deserialize_packed_repeated_unpadded(Meta meta, Item &item, Archive &archive, vuint32_t byte_count,
                                                      UnknownFields &unknown_fields);

template <typename Meta, concepts::is_basic_in Archive>
constexpr status deserialize_packed_repeated(Meta meta, auto &&item, Archive &archive, auto &unknown_fields) {
  using type = std::remove_reference_t<decltype(item)>;
  using value_type = type::value_type;

  using encode_type =
      std::conditional_t<std::same_as<typename Meta::type, void> || concepts::char_or_byte<value_type> ||
                             std::same_as<typename Meta::type, type>,
                         value_type, typename Meta::type>;

  vuint32_t byte_count;
  if (auto result = archive(byte_count); !result.ok()) [[unlikely]] {
    return result;
  }

  if constexpr (Archive::is_padded_input && concepts::string_or_bytes_view<type>) {
    return deserialize_packed_repeated_padded(meta, item, archive, byte_count);
  } else {
    return deserialize_packed_repeated_unpadded<Meta, encode_type>(meta, item, archive, byte_count, unknown_fields);
  }
}

template <typename Meta, typename Archive, typename Item>
constexpr status deserialize_packed_repeated_padded(Meta meta, Item &item, Archive &archive, vuint32_t byte_count) {
  using type = std::remove_reference_t<Item>;
  auto result = archive.read_bytes(byte_count, item);
  if constexpr (concepts::basic_string_view<type>) {
    return !result.ok() || utf8_validation_failed(meta, item) ? std::errc::bad_message : std::errc{};
  }
  return result;
}

template <typename Meta, typename EncodeType, typename Archive, typename Item, typename UnknownFields>
constexpr status deserialize_packed_repeated_unpadded(Meta /*meta*/, Item &item, Archive &archive, vuint32_t byte_count,
                                                      UnknownFields &unknown_fields) {
  using type = std::remove_reference_t<Item>;
  using value_type = type::value_type;

  if (byte_count == 0) {
    if constexpr (concepts::char_or_byte<value_type>) {
      // for string or bytes, override existing value
      item = {};
    }
    return {};
  }

  // Keep the first packed run separate from the capacity lookup and growth
  // path. Closed enums still need the filtering pass below.
  if constexpr (concepts::dynamic_sized_view<Item> && !concepts::contiguous_byte_range<Item> && !Meta::closed_enum()) {
    if (item.empty()) [[likely]] {
      return deserialize_packed_repeated_with_byte_count<EncodeType>(detail::as_modifiable(archive.context, item),
                                                                     byte_count, archive);
    }
  }
  decltype(auto) v = modifiable_repeated(item, archive);
  if constexpr (requires { v.resize(1); }) {
    [[maybe_unused]] auto old_size = std::ssize(v);
    auto result = deserialize_packed_repeated_with_byte_count<EncodeType>(v, byte_count, archive);
    if constexpr (Meta::closed_enum()) {
      if (!result.ok()) [[unlikely]] {
        return result;
      }
      auto start_itr = std::next(v.begin(), old_size);            // NOLINT(readability-qualified-auto)
      auto itr = std::remove_if(start_itr, v.end(), [&](auto v) { // NOLINT(readability-qualified-auto)
        if (!Meta::valid_enum_value(v)) {
          deserialize_unknown_enum(unknown_fields, Meta::number, std::to_underlying(v), archive);
          return true;
        }
        return false;
      });
      v.resize(static_cast<std::size_t>(std::distance(v.begin(), itr)));
    }
    return result;
  } else {
    using context_t = std::decay_t<decltype(archive.context)>;
    static_assert(concepts::has_memory_resource<context_t>, "memory resource is required");
    return {};
  }
}

template <typename EncodeType>
constexpr status deserialize_packed_repeated_with_byte_count(concepts::resizable auto &&v, vuint32_t byte_count,
                                                             concepts::is_basic_in auto &archive) {
  // packed repeated vector,
  auto n = count_packed_elements<EncodeType>(static_cast<uint32_t>(byte_count), archive);
  if (!n.has_value()) {
    return std::errc::bad_message;
  }
  const std::size_t size = *n;
  if constexpr (std::same_as<EncodeType, boolean> || std::same_as<EncodeType, bool>) {
    return archive.deserialize_packed_boolean(size, v);
  } else if constexpr (concepts::char_or_byte<EncodeType>) {
    v.resize(0);
    return archive.deserialize_packed(size, v);
  } else if constexpr (concepts::byte_deserializable<EncodeType>) {
    return archive.deserialize_packed(size, v);
  } else if constexpr (concepts::is_enum<EncodeType>) {
    return archive.template deserialize_packed_varint<vint64_t>(byte_count, size, v);
  } else {
    static_assert(concepts::varint<EncodeType>);
    return archive.template deserialize_packed_varint<EncodeType>(byte_count, size, v);
  }
}

template <typename Meta, concepts::associative_container V>
constexpr status deserialize_unpacked_associative_element(Meta /*meta*/, V &v, auto &hint, auto &archive) {
  using type = std::remove_reference_t<V>;
  using value_type = type::value_type;
  using element_type = Meta::type::mutable_type;

  element_type element;
  if (auto result = deserialize_sized(element, archive); !result.ok()) {
    return result;
  }

  auto val = static_cast<value_type>(std::move(element));
  hint = v.insert_or_assign(hint, std::move(val.first), std::move(val.second));
  return {};
}

template <typename MetaType, typename ValueType>
struct deserialize_element_type {
  using type = ValueType;
};

template <concepts::is_map_entry MetaType, typename ValueType>
struct deserialize_element_type<MetaType, ValueType> {
  using type = MetaType::mutable_type;
};

template <typename Element, typename Meta, typename V, typename UnknownFields, typename Archive>
constexpr status deserialize_unpacked_sequence_element(Meta meta, uint32_t tag, V &v, std::size_t index,
                                                       UnknownFields &unknown_fields, Archive &archive) {
  using type = std::remove_reference_t<V>;
  using value_type = type::value_type;

  auto deserialize_element = [&](auto &element) {
    if constexpr (concepts::has_meta<Element>) {
      return deserialize_sized(element, archive);
    } else {
      return deserialize_field(element, meta, tag, archive, unknown_fields);
    }
  };

  if constexpr (std::same_as<Element, value_type> && !meta.closed_enum()) {
    if (auto result = deserialize_element(v[index]); !result.ok()) [[unlikely]] {
      return result;
    }
    return {};
  } else {
    Element element;
    if (auto result = deserialize_element(element); !result.ok()) [[unlikely]] {
      return result;
    }

    if constexpr (meta.closed_enum()) {
      if (meta.valid_enum_value(element)) {
        v.push_back(element);
      } else {
        deserialize_unknown_enum(unknown_fields, tag_number(tag), std::to_underlying(element), archive);
      }
    } else {
      v[index] = std::move(static_cast<value_type>(std::move(element)));
    }
    return {};
  }
}

// The counting pass already validated this tag. Check the actual wire byte
// because a small field number may also use a non-minimal encoding.
constexpr void consume_repeated_tag(concepts::is_basic_in auto &archive) {
  archive.maybe_advance_region();
  if (std::bit_cast<std::int8_t>(*archive.data()) >= 0) [[likely]] {
    archive.current.consume(1);
  } else {
    (void)archive.read_tag();
  }
}

template <typename Element, typename Meta>
constexpr status deserialize_unpacked_repeated_elements(Meta meta, uint32_t tag, auto &v, std::size_t old_size,
                                                        std::size_t new_size, auto &unknown_fields,
                                                        concepts::is_basic_in auto &archive) {
  auto scope = make_element_scope<Element>(archive);
  [[maybe_unused]] auto hint = v.end();
  for (auto i = old_size; i < new_size; ++i) {
    if constexpr (concepts::associative_container<decltype(v)>) {
      if (auto result = deserialize_unpacked_associative_element(meta, v, hint, archive); !result.ok()) {
        return result;
      }
    } else {
      if (auto result = deserialize_unpacked_sequence_element<Element>(meta, tag, v, i, unknown_fields, archive);
          !result.ok()) {
        return result;
      }
    }
    if (i < new_size - 1) {
      consume_repeated_tag(archive);
      scope.reset();
    }
  }
  return {};
}

template <typename Meta>
constexpr status deserialize_unpacked_repeated(Meta meta, uint32_t tag, auto &&item,
                                               concepts::is_basic_in auto &archive, auto &unknown_fields) {
  using value_type = std::remove_reference_t<decltype(item)>::value_type;

  decltype(auto) v = modifiable_repeated(item, archive);
  using encoding = std::conditional_t<std::same_as<typename Meta::type, void>, value_type, typename Meta::type>;
  constexpr auto expected_tag = make_tag<encoding>(meta).value;
  if (tag != expected_tag) {
    return std::errc::bad_message;
  }

  std::size_t count = 0;
  if (auto result = count_unpacked_elements<expected_tag>(tag, count, archive); !result.ok()) [[unlikely]] {
    return result;
  }
  auto old_size = item.size();
  const std::size_t new_size = item.size() + count;

  // A map view is filled through its sequence adapter, even if the view exposes a key_type.
  using container_type = std::remove_reference_t<decltype(v)>;
  if constexpr (concepts::associative_container<container_type>) {
    if constexpr (concepts::reservable_flat_map<container_type>) {
      reserve(v, new_size);
    } else if constexpr (requires { v.reserve(new_size); }) {
      v.reserve(new_size);
    }
    return deserialize_unpacked_repeated_elements<typename Meta::type::mutable_type>(meta, tag, v, old_size, new_size,
                                                                                     unknown_fields, archive);
  } else {
    if constexpr (meta.closed_enum()) {
      v.reserve(new_size);
    } else if constexpr (requires { v.resize(new_size); }) {
      v.resize(new_size);
    }
    using element_type = deserialize_element_type<typename Meta::type, value_type>::type;
    return deserialize_unpacked_repeated_elements<element_type>(meta, tag, v, old_size, new_size, unknown_fields,
                                                                archive);
  }
}

template <typename Meta>
constexpr status deserialize_repeated_group(Meta /*meta*/, uint32_t tag, auto &&item,
                                            concepts::is_basic_in auto &archive) {
  decltype(auto) v = modifiable_repeated(item, archive);

  std::size_t count = 0;
  if (auto result = count_groups(tag, count, archive); !result.ok()) [[unlikely]] {
    return result;
  }
  auto old_size = item.size();
  const std::size_t new_size = item.size() + count;

  v.resize(new_size);

  using element_type = std::remove_cvref_t<decltype(v[old_size])>;
  auto scope = make_element_scope<element_type>(archive);
  for (auto i = old_size; i < new_size; ++i) {
    if (auto result = deserialize_group(tag_number(tag), v[i], archive); !result.ok()) [[unlikely]] {
      return result;
    }
    if (i < new_size - 1) {
      consume_repeated_tag(archive);
      scope.reset();
    }
  }
  return {};
}

constexpr status deserialize_field(boolean &item, auto /*tag*/, uint32_t tag, concepts::is_basic_in auto &archive,
                                   auto & /*unknown_fields*/) {
  if (tag_type(tag) != wire_type::varint) [[unlikely]] {
    return std::errc::bad_message;
  }
  return archive(item.value);
}

template <typename Meta>
constexpr status deserialize_field(concepts::is_enum auto &item, Meta /*meta*/, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto &unknown_fields) {
  if (tag_type(tag) != wire_type::varint) [[unlikely]] {
    return std::errc::bad_message;
  }
  vint64_t value;
  if (auto result = archive(value); !result.ok()) [[unlikely]] {
    return result;
  }
  using enum_type = std::remove_reference_t<decltype(item)>;

  if constexpr (Meta::closed_enum() && Meta::explicit_presence()) {
    if (!Meta::valid_enum_value(static_cast<enum_type>(value.value))) [[unlikely]] {
      deserialize_unknown_enum(unknown_fields, Meta::number, value, archive);
      return std::errc::value_too_large;
    }
  }

  item = static_cast<enum_type>(value.value);

  return {};
}

constexpr status deserialize_field(concepts::optional_indirect_view auto &item, auto meta, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto &unknown_fields) {
  using context_t = std::decay_t<decltype(archive.context)>;
  static_assert(concepts::has_memory_resource<context_t>, "memory resource is required");
  using element_type = std::remove_cvref_t<decltype(*item)>;
  if (item.has_value()) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    return deserialize_field(const_cast<element_type &>(*item), meta, tag, archive, unknown_fields);
  }
  // NOLINTNEXTLINE(misc-const-correctness)
  void *buffer = archive.context.memory_resource().allocate(sizeof(element_type), alignof(element_type));
  auto loaded = new (buffer) element_type; // NOLINT(cppcoreguidelines-owning-memory)
  if (auto result = deserialize_field(*loaded, meta, tag, archive, unknown_fields); !result.ok()) [[unlikely]] {
    return result;
  }
  item = loaded;
  return {};
}

constexpr status deserialize_field(concepts::indirect auto &item, auto meta, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto &unknown_fields) {
  return deserialize_field(*item, meta, tag, archive, unknown_fields);
}

template <typename T>
constexpr status deserialize_field(indirect_view<T> &item, auto meta, uint32_t tag, concepts::is_basic_in auto &archive,
                                   auto &unknown_fields) {
  if (item.pointer() == nullptr) {
    // NOLINTNEXTLINE(misc-const-correctness)
    void *const buffer = archive.context.memory_resource().allocate(sizeof(T), alignof(T));
    item.reset(new (buffer) T); // NOLINT(cppcoreguidelines-owning-memory)
  }
  return deserialize_field(*item.pointer(), meta, tag, archive, unknown_fields);
}

constexpr status deserialize_field(bool_proxy item, auto meta, uint32_t tag, concepts::is_basic_in auto &archive,
                                   auto &unknown_fields) {
  bool v; // NOLINT(cppcoreguidelines-init-variables)
  if (auto result = deserialize_field(v, meta, tag, archive, unknown_fields); !result.ok()) [[unlikely]] {
    return result;
  }
  item = v;
  return {};
}

template <concepts::optional T>
  requires(!concepts::optional_indirect_view<T>)
constexpr status deserialize_field(T &item, auto meta, uint32_t tag, concepts::is_basic_in auto &archive,
                                   auto &unknown_fields) {
  status result;
  using type = std::remove_reference_t<T>;
  if constexpr (meta.closed_enum()) {
    typename type::value_type tmp;
    result = deserialize_field(tmp, meta, tag, archive, unknown_fields);
    if (result.ok()) [[likely]] {
      item = tmp;
    } else if (result == std::errc::value_too_large) {
      return {};
    }
  } else if constexpr (concepts::singular<typename type::value_type>) {
    result = deserialize_field(item.emplace(), meta, tag, archive, unknown_fields);
  } else if constexpr (requires { item.emplace(); }) {
    decltype(auto) value = item.has_value() ? *item : item.emplace();
    result = deserialize_field(value, meta, tag, archive, unknown_fields);
  } else {
    item = typename type::value_type{};
    result = deserialize_field(*item, meta, tag, archive, unknown_fields);
  }

  return result;
}

template <typename Meta>
constexpr status deserialize_field(concepts::oneof_type auto &item, Meta /*meta*/, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto &unknown_fields) {
  using type = std::remove_reference_t<decltype(item)>;
  static_assert(std::same_as<std::remove_cvref_t<decltype(std::get<0>(type{}))>, std::monostate>);
  return deserialize_oneof<0, typename Meta::alternatives_meta>(tag, item, archive, unknown_fields);
}

template <typename Meta>
constexpr status deserialize_field(concepts::arithmetic auto &item, Meta meta, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto &unknown_fields) {
  using type = std::remove_reference_t<decltype(item)>;
  using serialize_type = util::get_serialize_type<Meta, type>::type;
  if constexpr (!std::same_as<type, serialize_type>) {
    serialize_type value;
    if (auto result = deserialize_field(value, meta, tag, archive, unknown_fields); !result.ok()) [[unlikely]] {
      return result;
    }
    item = static_cast<type>(value);
    return {};
  } else {
    if (tag_type<type>() != tag_type(tag)) [[unlikely]] {
      return std::errc::bad_message;
    }
    return archive(item);
  }
}

constexpr status deserialize_field(concepts::has_meta auto &item, auto meta, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto & /* unknown_fields*/) {
  if constexpr (!meta.is_delimited()) {
    if (tag_type(tag) == wire_type::length_delimited) [[likely]] {
      return deserialize_sized(item, archive);
    }
    return std::errc::bad_message;
  } else {
    if (tag_type(tag) == wire_type::sgroup) [[likely]] {
      return deserialize_group(tag_number(tag), item, archive);
    }
    return std::errc::bad_message;
  }
}

template <typename Meta>
constexpr status deserialize_field(std::ranges::range auto &item, Meta meta, uint32_t tag,
                                   concepts::is_basic_in auto &archive, auto &unknown_fields)
    // std::optional is a range in C++26 (P3168); exclude it (and hpp_proto::optional)
    // here so a singular optional<message> field uses the optional overload above.
  requires(!concepts::optional<std::remove_reference_t<decltype(item)>>)
{
  using type = std::remove_reference_t<decltype(item)>;

  if constexpr (concepts::contiguous_byte_range<type>) {
    if (tag_type(tag) != wire_type::length_delimited) [[unlikely]] {
      return std::errc::bad_message;
    }
    if (auto result = deserialize_packed_repeated(meta, item, archive, unknown_fields); !result.ok()) {
      return result;
    }
    return utf8_validation_failed(meta, item) ? std::errc::bad_message : std::errc{};
  } else if constexpr (meta.is_delimited()) {
    // repeated group
    return deserialize_repeated_group(meta, tag, item, archive);
  } else { // repeated non-group
    if constexpr (concepts::maybe_packed_type<type>) {
      if (tag_type(tag) == wire_type::length_delimited) [[likely]] {
        return deserialize_packed_repeated(meta, item, archive, unknown_fields);
      }
    }
    return deserialize_unpacked_repeated(meta, tag, item, archive, unknown_fields);
  }
}

template <std::size_t Index, concepts::tuple Meta>
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
constexpr status deserialize_oneof(uint32_t tag, auto &&item, concepts::is_basic_in auto &archive,
                                   auto &unknown_fields) {
  if constexpr (Index < std::tuple_size_v<Meta>) {
    using meta = std::tuple_element_t<Index, Meta>;
    if (meta::number == tag_number(tag)) {
      if constexpr (meta::closed_enum()) {
        std::variant_alternative_t<Index + 1, std::decay_t<decltype(item)>> v;
        auto result = deserialize_field(v, meta{}, tag, archive, unknown_fields);
        if (result.ok()) [[likely]] {
          std::get<Index + 1>(item) = v;
          return {};
        }
        if (result == std::errc::value_too_large) {
          return {};
        }
        return result;
      } else if constexpr (requires { item.template emplace<Index + 1>(); }) {
        auto &v = (item.index() == Index + 1) ? std::get<Index + 1>(item) : item.template emplace<Index + 1>();
        return deserialize_field(v, meta{}, tag, archive, unknown_fields);
      } else {
        if (item.index() != Index + 1) {
          item = std::variant_alternative_t<Index + 1, std::decay_t<decltype(item)>>{};
        }
        return deserialize_field(std::get<Index + 1>(item), meta{}, tag, archive, unknown_fields);
      }
    } else {
      return deserialize_oneof<Index + 1, Meta>(tag, std::forward<decltype(item)>(item), archive, unknown_fields);
    }
  } else {
    std::unreachable();
    return {};
  }
}

template <std::uint32_t Index>
constexpr status deserialize_field_by_index(uint32_t tag, concepts::has_meta auto &item,
                                            concepts::is_basic_in auto &archive, auto &&unknown_fields) {
  if constexpr (Index != UINT32_MAX) {
    using type = std::remove_reference_t<decltype(item)>;
    using Meta = util::field_meta_of<type, Index>::type;
    return deserialize_field(Meta::get(item), Meta(), tag, archive, unknown_fields);
  } else if (archive.in_avail() > 0) {
    return skip_field(tag, archive, unknown_fields);
  } else {
    return std::errc::bad_message;
  }
}

constexpr status deserialize_field_by_tag(uint32_t tag, concepts::has_meta auto &item,
                                          concepts::is_basic_in auto &archive, auto &&unknown_fields) {
  using type = std::remove_cvref_t<decltype(item)>;
  using dispatcher_t = util::reverse_indices<type>;
  if (tag_number(tag) == 0) {
    return std::errc::bad_message;
  }
  return dispatcher_t::dispatch(tag_number(tag), [&](auto index) {
    return deserialize_field_by_index<decltype(index)::value>(tag, item, archive, unknown_fields);
  });
}

constexpr auto &get_unknown_fields(auto &item)
  requires requires { item.unknown_fields_.fields; }
{
  return item.unknown_fields_.fields;
}

constexpr auto &get_unknown_fields(auto &item)
  requires requires { item.extensions; }
{
  return item.extensions.fields;
}

constexpr std::monostate get_unknown_fields(auto & /*item*/) { return {}; }

constexpr status deserialize_group(uint32_t field_num, auto &&item, concepts::is_basic_in auto &archive) {
  const detail::recursion_scope recursion_scope{archive.context.recursion_depth,
                                                archive.context.get_max_recursion_depth()};
  if (!recursion_scope.ok()) {
    return std::errc::value_too_large; // maximum recursion reached
  }

  decltype(auto) unknown_fields = get_unknown_fields(item);
  decltype(auto) modifiable_unknown_fields = detail::as_modifiable(archive.context, unknown_fields);
  while (archive.in_avail() > 0) {
    auto tag = archive.read_tag();
    if (hpp_proto::tag_type(tag) == wire_type::egroup && field_num == tag_number(tag)) {
      return {};
    }
    if (auto result = deserialize_field_by_tag(tag, item, archive, modifiable_unknown_fields); !result.ok())
        [[unlikely]] {
      return result;
    }
  }

  return std::errc::bad_message;
}

constexpr status deserialize(auto &&item, concepts::is_basic_in auto &archive) {
  const detail::recursion_scope recursion_scope{archive.context.recursion_depth,
                                                archive.context.get_max_recursion_depth()};
  if (!recursion_scope.ok()) [[unlikely]] {
    return std::errc::value_too_large;
  }

  if constexpr (requires { item.is_map_entry(); }) {
    if (item.is_map_entry() && archive.in_avail() > 0) {
      // Map entries must start with field number 1 (the key), matching protobuf validation.
      auto tag = std::bit_cast<uint8_t>(*archive.data());
      if (tag_number(tag) != 1) {
        return std::errc::bad_message;
      }
    }
  }

  decltype(auto) unknown_fields = get_unknown_fields(item);
  decltype(auto) modifiable_unknown_fields = detail::as_modifiable(archive.context, unknown_fields);
  while (archive.in_avail() > 0) {
    auto tag = archive.read_tag();
    if (auto result = deserialize_field_by_tag(tag, item, archive, modifiable_unknown_fields); !result.ok()) {
      [[unlikely]] return result;
    }
  }

  return archive.in_avail() == 0 ? std::errc{} : std::errc::bad_message;
}

constexpr status deserialize_sized(auto &&item, concepts::is_basic_in auto &archive) {
  vuint32_t len;
  if (auto result = archive(len); !result.ok()) [[unlikely]] {
    return result;
  }
  if constexpr (requires { item.is_map_entry(); }) {
    if (len == 0 && item.is_map_entry()) [[unlikely]] {
      return std::errc::bad_message;
    }
  }

  if (len < archive.in_avail()) [[likely]] {
    auto new_archive = archive.split(len);
    return deserialize(item, new_archive);
  }
  if (len == archive.in_avail()) {
    return deserialize(item, archive);
  }
  return std::errc::bad_message;
}

constexpr status extract_length_delimited_field(uint32_t number, bytes_view &bytes, concepts::is_basic_in auto &archive)
  requires(std::remove_cvref_t<decltype(archive)>::contiguous)
{
  while (archive.in_avail() > 0) {
    auto tag = archive.read_tag();

    if (tag_number(tag) == number) {
      if (tag_type(tag) != wire_type::length_delimited) {
        return std::errc::bad_message;
      }
      vuint32_t len;
      if (auto result = archive(len); !result.ok() || len == 0) [[unlikely]] {
        return result;
      }

      if (len <= archive.in_avail()) [[likely]] {
        return archive.read_bytes(len, bytes);
      }
      return std::errc::bad_message;
    }
    if (auto result = do_skip_field(tag, archive); !result.ok()) {
      return result;
    }
  }
  return archive.in_avail() == 0 ? std::errc{} : std::errc::bad_message;
}

template <typename Byte>
struct contiguous_input_archive_base {
  std::array<Byte, patch_buffer_size> patch_buffer;
  std::array<input_buffer_region<Byte>, 2> regions = {};
  constexpr explicit contiguous_input_archive_base(const auto &buffer) {
    regions[1] = input_buffer_region<Byte>{std::span{std::ranges::data(buffer), std::ranges::size(buffer)}};
  }
};

template <concepts::is_pb_context Context, typename Byte>
// NOLINTNEXTLINE(misc-multiple-inheritance)
struct contiguous_input_archive : contiguous_input_archive_base<Byte>, basic_in<Byte, Context, true> {
  constexpr contiguous_input_archive(const auto &buffer, Context &context) noexcept
      : contiguous_input_archive_base<Byte>(buffer),
        basic_in<Byte, Context, true>(this->regions, this->patch_buffer, context) {}

  constexpr ~contiguous_input_archive() noexcept = default;
  contiguous_input_archive(const contiguous_input_archive &) = delete;
  contiguous_input_archive(contiguous_input_archive &&) = delete;
  contiguous_input_archive &operator=(const contiguous_input_archive &) = delete;
  contiguous_input_archive &operator=(contiguous_input_archive &&) = delete;
};

template <typename Byte>
struct padded_input_archive_base {
  input_buffer_region<Byte> region;
  constexpr explicit padded_input_archive_base(const auto &buffer)
      : region{input_span<Byte>{std::ranges::data(buffer), std::ranges::size(buffer)},
               std::next(std::ranges::data(buffer), static_cast<std::ptrdiff_t>(std::ranges::size(buffer)))} {}
};

template <concepts::is_padded_input_context Context, typename Byte>
// NOLINTNEXTLINE(misc-multiple-inheritance)
struct contiguous_input_archive<Context, Byte> : padded_input_archive_base<Byte>, basic_in<Byte, Context, true> {
  constexpr contiguous_input_archive(const auto &buffer, Context &context) noexcept
      : padded_input_archive_base<Byte>(buffer), basic_in<Byte, Context, true>(this->region, {}, 0, context) {
    // padded_input requires the first byte immediately past the logical buffer end to be zero.
    const auto *data = std::ranges::data(buffer);
    const auto size = std::ranges::size(buffer);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    assert(data[size] == Byte{0});
  }
};

template <concepts::contiguous_byte_range Buffer, concepts::is_pb_context Context>
contiguous_input_archive(const Buffer &, Context &)
    -> contiguous_input_archive<Context, std::ranges::range_value_t<Buffer>>;

status deserialize_with_view_cache(auto &item, auto &archive, std::pmr::memory_resource *resource) {
  repeated_view_cache cache{resource};
  archive.view_cache = &cache;
  const auto result = deserialize(item, archive);
  archive.view_cache = nullptr;
  return result;
}

constexpr status deserialize(auto &item, std::span<const std::byte> buffer, concepts::is_pb_context auto &context) {
  contiguous_input_archive archive{buffer, context};
  if constexpr (concepts::has_memory_resource<decltype(context)>) {
    if (!std::is_constant_evaluated()) {
      if constexpr (has_cache_memory_resource<decltype(context)>) {
        return deserialize_with_view_cache(item, archive, &context.cache_memory_resource());
      } else {
        return deserialize_with_view_cache(item, archive, nullptr);
      }
    }
  }
  return deserialize(item, archive);
}

constexpr status deserialize(auto &item, concepts::contiguous_byte_range auto const &buffer,
                             concepts::is_pb_context auto &context) {
  if (std::is_constant_evaluated()) {
    contiguous_input_archive archive{buffer, context};
    return deserialize(item, archive);
  }
  return deserialize(item, std::as_bytes(std::span{std::ranges::data(buffer), std::ranges::size(buffer)}), context);
}

status deserialize(auto &item, concepts::chunked_byte_range auto const &buffer, concepts::is_pb_context auto &context) {
  const auto num_segments = std::size(buffer);
  const auto num_regions = num_segments * 2;
  const auto patch_buffer_bytes_count = num_segments * patch_buffer_size;

  auto deserialize_with_cache_resource = [&](std::pmr::memory_resource &cache_mr) -> status {
    std::pmr::vector<std::byte> patch_buffer(patch_buffer_bytes_count, &cache_mr);
    std::pmr::vector<input_buffer_region<std::byte>> regions(num_regions, &cache_mr);

    std::ranges::transform(
        buffer, std::next(regions.begin(), static_cast<std::ptrdiff_t>(num_segments)), [](const auto &b) {
          return input_buffer_region<std::byte>{std::as_bytes(std::span{std::ranges::data(b), std::ranges::size(b)})};
        });

    constexpr bool is_contiguous = false;
    auto archive = basic_in<std::byte, std::decay_t<decltype(context)>, is_contiguous>(
        std::span{regions.data(), regions.size()}, std::span{patch_buffer.data(), patch_buffer.size()}, context);
    if constexpr (concepts::has_memory_resource<decltype(context)>) {
      return deserialize_with_view_cache(item, archive, &cache_mr);
    } else {
      return deserialize(item, archive);
    }
  };

  if constexpr (has_cache_memory_resource<decltype(context)>) {
    return deserialize_with_cache_resource(context.cache_memory_resource());
  } else {
    default_cache_memory_resource default_cache;
    return deserialize_with_cache_resource(default_cache.memory_resource());
  }
}

} // namespace pb_serializer
} // namespace hpp_proto
// NOLINTEND(bugprone-easily-swappable-parameters)
