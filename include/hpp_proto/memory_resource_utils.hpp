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
#include <cassert>
#include <concepts>
#include <cstring>
#include <functional>
#include <hpp_proto/field_types.hpp>
#include <hpp_proto/recursion.hpp>
#include <limits>
#include <memory_resource>
#include <ranges>
#include <span>
#include <string_view>

namespace hpp_proto {
namespace concepts {
inline constexpr std::size_t sample_allocation_size = 8;
inline constexpr std::size_t sample_allocation_alignment = 8;

template <typename T>
concept memory_resource = !std::copyable<T> && std::destructible<T> && requires(T &object) {
  { object.allocate(sample_allocation_size, sample_allocation_alignment) } -> std::same_as<void *>;
};

template <typename T>
concept has_memory_resource =
    requires(T &object) { requires memory_resource<std::remove_cvref_t<decltype(object.memory_resource())>>; };

template <typename T>
concept resizable = requires {
  std::declval<T &>().resize(std::size_t{1});
  std::declval<T>()[std::size_t{}];
};

template <typename T>
concept not_resizable = !resizable<T>;

template <typename T>
concept contiguous_byte_range = byte_type<typename std::ranges::range_value_t<T>> && std::ranges::contiguous_range<T>;

template <typename T>
concept contiguous_output_byte_range =
    contiguous_byte_range<T> && std::ranges::output_range<T, typename std::ranges::range_value_t<T>>;

template <typename T>
concept resizable_contiguous_byte_container = contiguous_byte_range<T> && resizable<T>;

template <typename T>
concept is_pb_context = requires { typename std::decay_t<T>::is_pb_context; };

template <typename T>
concept dynamic_sized_view =
    std::derived_from<T, std::span<typename T::element_type>> ||
    std::same_as<T, hpp_proto::equality_comparable_span<typename T::element_type>> || std::same_as<T, std::string_view>;

template <typename T>
concept byte_serializable =
    std::is_arithmetic_v<T> || std::same_as<hpp_proto::boolean, T> || std::same_as<std::byte, T>;
} // namespace concepts

template <concepts::memory_resource T>
class alloc_from {
  T *mr;

public:
  using option_type = alloc_from<T>;
  explicit alloc_from(T &m) : mr(&m) {}
  ~alloc_from() = default;
  alloc_from(const alloc_from &other) = default;
  alloc_from(alloc_from &&other) = default;
  alloc_from &operator=(const alloc_from &) = default;
  alloc_from &operator=(alloc_from &&) = default;
  [[nodiscard]] T &memory_resource() const { return *mr; }
};

class cache_alloc_from {
  std::pmr::memory_resource *mr;

public:
  using option_type = cache_alloc_from;
  explicit cache_alloc_from(std::pmr::memory_resource &m) : mr(&m) {}
  ~cache_alloc_from() = default;
  cache_alloc_from(const cache_alloc_from &other) = default;
  cache_alloc_from(cache_alloc_from &&other) = default;
  cache_alloc_from &operator=(const cache_alloc_from &) = default;
  cache_alloc_from &operator=(cache_alloc_from &&) = default;
  [[nodiscard]] std::pmr::memory_resource &cache_memory_resource() const { return *mr; }
};

inline constexpr std::size_t default_stack_buffer_size = 1024;

template <std::size_t StackBufferSize = default_stack_buffer_size>
class default_cache_memory_resource {
  std::array<std::byte, StackBufferSize> stack_buffer{};
  std::pmr::monotonic_buffer_resource mr;

public:
  // Allocations beyond StackBufferSize fall back to std::pmr::get_default_resource().
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-member-init,hicpp-member-init)
  default_cache_memory_resource() : mr(stack_buffer.data(), stack_buffer.size(), std::pmr::get_default_resource()) {}
  ~default_cache_memory_resource() = default;
  default_cache_memory_resource(const default_cache_memory_resource &) = delete;
  default_cache_memory_resource(default_cache_memory_resource &&) = delete;
  default_cache_memory_resource &operator=(const default_cache_memory_resource &) = delete;
  default_cache_memory_resource &operator=(default_cache_memory_resource &&) = delete;
  [[nodiscard]] std::pmr::memory_resource &memory_resource() { return mr; }
};

template <typename... T>
struct pb_context : T::option_type... { // NOLINT(misc-multiple-inheritance)
  using is_pb_context = void;
  template <typename... U>
  constexpr explicit pb_context(U &&...ctx) : T::option_type(std::forward<U>(ctx))... {}

  template <concepts::is_option_type U>
  [[nodiscard]] constexpr auto &get() const {
    using option_type = std::remove_cvref_t<U>;
    static_assert(std::derived_from<pb_context, option_type> ||
                      std::derived_from<pb_context, std::reference_wrapper<option_type>>,
                  "Requested option type is not stored in pb_context");
    if constexpr (std::derived_from<pb_context, option_type>) {
      return static_cast<const option_type &>(*this);
    } else {
      return static_cast<const std::reference_wrapper<option_type> &>(*this).get();
    }
  }

  uint32_t recursion_depth = 0;
  [[nodiscard]] constexpr uint32_t get_max_recursion_depth() const {
    if constexpr (requires { this->max_recursion_depth; }) {
      return this->max_recursion_depth;
    } else {
      return default_max_recursion_depth;
    }
  }
};

template <typename... U>
pb_context(U &&...u) -> pb_context<std::remove_cvref_t<U>...>;

template <concepts::memory_resource T>
T &get_memory_resource(T &v) {
  return v;
}

template <concepts::has_memory_resource T>
auto &get_memory_resource(T &v) {
  return v.memory_resource();
}

template <typename Context>
concept has_cache_memory_resource = requires(Context &ctx) {
  requires std::derived_from<std::remove_reference_t<decltype(ctx.cache_memory_resource())>, std::pmr::memory_resource>;
};

namespace detail {
template <concepts::byte_serializable T, std::ranges::contiguous_range Range>
class bit_cast_view_t : public std::ranges::view_interface<bit_cast_view_t<T, Range>> {
  using base_value_type = std::ranges::range_value_t<Range>;
  using base_type = std::span<const base_value_type>;
  static constexpr auto chunk_size = sizeof(T);
  base_type base;

public:
  class iterator {
    const base_value_type *current;

  public:
    using iterator_category = std::input_iterator_tag;
    using difference_type = std::ptrdiff_t;
    using value_type = T;
    using reference = value_type &;
    using pointer = value_type *;

    constexpr explicit iterator(const base_value_type *cur = nullptr) : current(cur) {}
    constexpr ~iterator() = default;
    constexpr iterator(const iterator &) = default;
    constexpr iterator(iterator &&) = default;
    constexpr iterator &operator=(const iterator &) = default;
    constexpr iterator &operator=(iterator &&) = default;
    constexpr bool operator==(const iterator &) const = default;

    constexpr iterator &operator++() {
      current += chunk_size; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
      return *this;
    }
    constexpr void operator++(int) const { ++*this; }

    constexpr value_type operator*() const {
      std::array<base_value_type, chunk_size> v; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init)
      auto source = std::span{current, chunk_size};
      if (std::endian::little == std::endian::native) {
        std::ranges::copy(source, v.data());
      } else {
        std::ranges::reverse_copy(source, v.data());
      }
      return std::bit_cast<T>(v);
    }
  };
  constexpr explicit bit_cast_view_t(const Range &input_range) : base(input_range.data(), input_range.size()) {
    assert((input_range.size() % chunk_size) == 0);
  }

  [[nodiscard]] constexpr iterator begin() const { return iterator{base.data()}; }
  [[nodiscard]] constexpr iterator end() const {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    return iterator{base.data() + base.size()};
  }
};

template <typename T, concepts::contiguous_byte_range Bytes>
auto bit_cast_view(const Bytes &input_range) {
  return bit_cast_view_t<T, Bytes>{input_range};
}

struct arena_vector_storage {
  void *data = nullptr;
  std::size_t capacity = 0;
};

/// The `arena_vector` class adapts an existing hpp_proto::equality_comparable_span or std::string_view, allowing the
/// underlying memory to be allocated from a designated memory resource. This memory resource releases the allocated
/// memory only upon its destruction, similar to std::pmr::monotonic_buffer_resource.
///
/// `arena_vector` reuses available capacity and never deallocates earlier blocks. The memory resource owns them.
///
/// WARNING:
/// `arena_vector` is a specialized adapter for hpp_proto internals and is not a general-purpose vector replacement.
/// Unless constructed with a saved nonzero capacity from the same decode, internal storage pointer `data_` is null
/// until an operation such as `resize`, `reserve` or `push_back` materializes storage. Calling read/access APIs that
/// use `data_` directly (`data`, `begin/end`, `operator[]`, `front/back`) before storage materialization is undefined
/// behavior, even if the referenced input view was initially non-empty.
///
/// @tparam View
/// @tparam MemoryResource
// NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
template <concepts::dynamic_sized_view View, concepts::memory_resource MemoryResource>
class arena_vector {
public:
  using value_type = View::value_type;
  using reference = value_type &;
  using const_reference = const value_type &;
  using pointer = value_type *;
  using const_pointer = const value_type *;
  using difference_type = std::size_t;
  using iterator = pointer;
  using const_iterator = const_pointer;

  static_assert(std::is_trivially_destructible_v<value_type>);

  constexpr MemoryResource &memory_resource() { return mr; }

  constexpr arena_vector(View &view, MemoryResource &mr) : mr(mr), view_(view) {}
  constexpr arena_vector(View &view, concepts::has_memory_resource auto &ctx)
      : mr(ctx.memory_resource()), view_(view) {}
  // A field address may be reused (e.g. a replaced oneof or a temporary
  // map entry). Only reuse the actual block allocated by this decode.
  constexpr arena_vector(View &view, concepts::has_memory_resource auto &ctx, arena_vector_storage &storage)
      : mr(ctx.memory_resource()), view_(view), saved_storage_(&storage) {
    if (storage.data == view.data()) {
      data_ = static_cast<value_type *>(storage.data);
      capacity_ = storage.capacity;
    }
  }
  constexpr ~arena_vector() = default;
  arena_vector(const arena_vector &) = delete;
  arena_vector(arena_vector &&) = delete;
  arena_vector &operator=(const arena_vector &) = delete;
  arena_vector &operator=(arena_vector &&) = delete;

  constexpr void resize(std::size_t n) {
    if (capacity_ < n) [[likely]] {
      const auto new_capacity = capacity_for(n);
      auto new_data = static_cast<value_type *>(mr.allocate(new_capacity * sizeof(value_type), alignof(value_type)));
      const auto copied = std::min(size(), n);
      std::uninitialized_copy_n(view_.begin(), copied, new_data);
      std::uninitialized_default_construct(new_data + copied, new_data + n);
      set_storage(new_data, new_capacity);
    } else if (n > view_.size()) {
      std::uninitialized_default_construct(data_ + view_.size(), data_ + n);
    }
    view_ = View(data_, n);
  }

  constexpr arena_vector &operator=(const std::ranges::sized_range auto &r) {
    assign_range(std::forward<decltype(r)>(r));
    return *this;
  }

  [[nodiscard]] constexpr value_type *data() const {
    assert(empty() || data_ != nullptr);
    return data_;
  }
  constexpr reference operator[](std::size_t n) { return data()[n]; }
  [[nodiscard]] constexpr std::size_t size() const { return view_.size(); }
  [[nodiscard]] constexpr bool empty() const { return view_.empty(); }
  [[nodiscard]] constexpr value_type *begin() const { return data(); }
  [[nodiscard]] constexpr value_type *end() const { return data() + size(); }

  constexpr reference front() { return data()[0]; }
  constexpr reference back() { return data()[size() - 1]; }

  constexpr void push_back(const value_type &v) { emplace_back(v); }

  template <class... Args>
  constexpr reference emplace_back(Args &&...args) {
    const std::size_t n = size();
    assign_range_with_size(view_, n + 1);
    std::construct_at(data_ + n, std::forward<Args>(args)...);
    return data_[size() - 1];
  }

  constexpr void clear() {
    view_ = View{};
    set_storage(nullptr, 0);
  }

  template <std::ranges::sized_range R>
    requires std::same_as<value_type, std::ranges::range_value_t<R>>
  constexpr void assign_range(const R &r) {
    assign_range_with_size(r, std::ranges::size(r));
  }

  template <typename It>
  constexpr void assign(It first, It last) {
    assign_range(std::span{first, last});
  }

  constexpr void assign(pointer data, std::size_t size) { assign_range(std::span{data, size}); }

  template <std::ranges::sized_range R>
  constexpr void append_range(const R &r) {
    auto old_size = view_.size();
    auto n = std::ranges::size(r);
    assign_range_with_size(view_, old_size + n);
    std::uninitialized_copy(std::ranges::begin(r), std::ranges::end(r), data_ + old_size);
  }

  template <typename Iterator>
  constexpr void append_range(Iterator first, Iterator last) {
    auto old_size = view_.size();
    auto n = static_cast<std::size_t>(std::distance(first, last));
    assign_range_with_size(view_, old_size + n);
    std::uninitialized_copy(first, last, data_ + old_size);
  }

  constexpr void reserve(std::size_t n) {
    if (capacity_ < n) {
      const auto new_capacity = capacity_for(n);
      auto new_data = static_cast<value_type *>(mr.allocate(new_capacity * sizeof(value_type), alignof(value_type)));
      std::ranges::uninitialized_copy(view_, std::span{new_data, n});
      set_storage(new_data, new_capacity);
      view_ = View{data_, view_.size()};
    }
  }

  constexpr void append_raw_data(concepts::contiguous_byte_range auto const &data) {
    assert((data.size() % sizeof(value_type)) == 0);
    auto old_size = view_.size();
    auto num_elements = data.size() / sizeof(value_type);
    assign_range_with_size(view_, old_size + num_elements);
    auto destination = std::span{data_ + old_size, num_elements};
    if (std::is_constant_evaluated() || (sizeof(value_type) > 1 && std::endian::little != std::endian::native)) {
      auto source_view = bit_cast_view<value_type>(data);
      std::uninitialized_copy(source_view.begin(), source_view.end(), destination.begin());
    } else {
      std::memcpy(destination.data(), data.data(), data.size());
    }
  }

private:
  MemoryResource &mr;
  View &view_;
  value_type *data_ = nullptr;
  std::size_t capacity_ = 0;
  arena_vector_storage *saved_storage_ = nullptr;

  // Publish only changes to the backing block. Keeping the adapter trivially
  // destructible avoids cleanup on the common path through an empty view.
  constexpr void set_storage(value_type *ptr, std::size_t capacity) noexcept {
    data_ = ptr;
    capacity_ = capacity;
    if (saved_storage_ != nullptr) {
      *saved_storage_ = {data_, capacity_};
    }
  }

  [[nodiscard]] constexpr std::size_t capacity_for(std::size_t n) const {
    if (saved_storage_ == nullptr) {
      return n;
    }
    constexpr auto max_capacity = std::numeric_limits<std::size_t>::max() / sizeof(value_type);
    return std::max(n, capacity_ > max_capacity / 2 ? max_capacity : capacity_ * 2);
  }

  constexpr void assign_range_with_size(std::ranges::sized_range auto const &r, std::size_t n) {
    if (capacity_ < n) {
      const auto new_capacity = capacity_for(n);
      auto new_data = static_cast<value_type *>(mr.allocate(new_capacity * sizeof(value_type), alignof(value_type)));
      std::ranges::uninitialized_copy(r, std::span{new_data, n});
      set_storage(new_data, new_capacity);
    } else if (view_.data() != r.data()) {
      std::ranges::copy(r, data_);
    }

    view_ = View{data_, n};
  }
};
// NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)

template <concepts::dynamic_sized_view View, concepts::has_memory_resource Context>
arena_vector(View &view, Context &ctx)
    -> arena_vector<View, std::remove_reference_t<decltype(std::declval<Context>().memory_resource())>>;

template <concepts::dynamic_sized_view View, concepts::has_memory_resource Context>
arena_vector(View &view, Context &ctx, arena_vector_storage &)
    -> arena_vector<View, std::remove_reference_t<decltype(std::declval<Context>().memory_resource())>>;

constexpr auto as_modifiable(concepts::is_pb_context auto &context, concepts::dynamic_sized_view auto &view) {
  static_assert(requires { context.memory_resource(); }, "requires hpp_proto::alloc_from{memory_resource}");
  return detail::arena_vector{view, context};
}

template <typename T>
  requires(!concepts::dynamic_sized_view<T>)
constexpr auto as_modifiable([[maybe_unused]] const auto &ctx, T &obj) -> T & {
  return obj;
}

} // namespace detail
} // namespace hpp_proto
