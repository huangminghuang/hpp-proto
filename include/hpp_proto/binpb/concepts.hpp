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

#include <concepts>
#include <cstddef>
#include <ranges>
#include <span>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>

#include <hpp_proto/binpb/varint.hpp>
#include <hpp_proto/memory_resource_utils.hpp>
namespace hpp_proto {
template <typename TargetTraits = default_traits, template <typename Traits> class Message, typename Traits>
auto rebind_traits(Message<Traits>) -> Message<TargetTraits>;
namespace concepts {

template <typename T>
concept is_enum = std::is_enum_v<T> && !std::same_as<std::byte, T>;

template <typename T>
concept is_boolean = std::same_as<hpp_proto::boolean, T>;

template <typename T>
concept associative_container =
    std::ranges::range<T> && requires(T container) { typename std::remove_cvref_t<T>::key_type; };

template <typename T>
concept tuple = !std::ranges::range<T> && requires(T tuple) { sizeof(std::tuple_size<std::remove_cvref_t<T>>); };

// A derived std::variant supports get_if without specializing variant_size.
template <typename T>
concept variant = requires(T variant) {
  variant.index();
  std::get_if<0>(&variant);
};

template <typename T>
concept string_value_type = std::same_as<T, char> || std::same_as<T, char8_t>;

template <typename T>
concept char_or_byte = std::same_as<T, char> || std::same_as<T, char8_t> || std::same_as<T, std::byte>;

template <typename T>
concept repeated = std::ranges::contiguous_range<T> && !byte_type<typename T::value_type>;

template <typename T>
concept basic_string_view = requires {
  typename T::value_type;
  requires string_value_type<typename T::value_type>;
  requires std::same_as<T, std::basic_string_view<typename T::value_type, std::char_traits<typename T::value_type>>>;
};

template <typename T>
concept string_like_interface = requires(const std::remove_cvref_t<T> &value) {
  typename std::remove_cv_t<typename std::remove_cvref_t<T>::value_type>;
  requires string_value_type<std::remove_cv_t<typename std::remove_cvref_t<T>::value_type>>;
  requires std::constructible_from<
      std::basic_string_view<std::remove_cv_t<typename std::remove_cvref_t<T>::value_type>>,
      const std::remove_cvref_t<T> &>;
};

template <typename T>
concept string_like = basic_string_view<std::remove_cvref_t<T>> || string_like_interface<T>;

template <typename T>
concept has_local_meta = concepts::tuple<typename std::decay_t<T>::pb_meta>;

template <typename T>
concept has_explicit_meta = concepts::tuple<decltype(pb_meta(std::declval<T>()))>;

template <typename T>
concept has_meta = has_local_meta<T> || has_explicit_meta<T>;

template <typename T>
concept is_empty = std::is_empty_v<T> && !has_meta<T>;

template <typename T>
concept dereferenceable = requires(T item) { *item; };

template <typename T>
concept optional_indirect_view = std::same_as<T, ::hpp_proto::optional_indirect_view<typename T::value_type>>;

template <typename T>
concept indirect_view = std::same_as<T, ::hpp_proto::indirect_view<typename T::value_type>>;

template <typename T>
concept indirect =
    requires {
      typename std::remove_cvref_t<T>::value_type;
      typename std::remove_cvref_t<T>::allocator_type;
    } && std::same_as<std::remove_cvref_t<T>, ::hpp_proto::indirect<typename std::remove_cvref_t<T>::value_type,
                                                                    typename std::remove_cvref_t<T>::allocator_type>>;

template <typename T>
concept oneof_type = concepts::variant<T>;

template <typename T>
concept arithmetic = std::is_arithmetic_v<T> || concepts::varint<T>;

template <typename T>
concept singular = arithmetic<T> || is_enum<T> || std::same_as<T, boolean> || contiguous_byte_range<T>;

template <typename T>
concept maybe_packed_value_type = arithmetic<T> || is_enum<T> || char_or_byte<T> || std::same_as<T, boolean>;

template <typename T>
concept maybe_packed_type = std::ranges::range<T> && maybe_packed_value_type<std::ranges::range_value_t<T>>;

template <typename T>
concept is_map_entry = requires {
  typename T::key_type;
  typename T::mapped_type;
};

template <typename T>
concept is_pair = std::same_as<T, std::pair<typename T::first_type, typename T::second_type>>;

template <typename T>
concept string_or_bytes_view = concepts::basic_string_view<T> || std::same_as<T, hpp_proto::bytes_view>;

template <typename T>
concept is_oneof_field_meta = requires { typename T::alternatives_meta; };

template <typename T>
concept byte_deserializable = (std::is_arithmetic_v<T> && !std::same_as<T, bool>) || std::same_as<std::byte, T>;

template <typename T>
concept is_size_cache_iterator = requires(T v) {
  { v++ } -> std::same_as<T>;
  *v;
};

template <typename T>
concept non_owning_bytes =
    basic_string_view<std::remove_cvref_t<T>> ||
    (concepts::dynamic_sized_view<std::remove_cvref_t<T>> && concepts::byte_type<typename T::value_type>);

template <typename T>
concept has_extension = has_meta<T> && requires(T value) { value.extensions; };

template <typename T>
concept pb_extensions = requires {
  typename T::unknown_fields_range_t::value_type;
  requires is_pair<typename T::unknown_fields_range_t::value_type>;
} && (!std::is_empty_v<std::remove_cvref_t<T>>);

template <typename T>
concept pb_unknown_fields =
    requires { typename T::unknown_fields_range_t; } && (!std::is_empty_v<std::remove_cvref_t<T>>) && !pb_extensions<T>;

template <typename T>
concept has_unknown_fields_or_extensions = has_meta<T> && requires(T value) {
  value.pb_unknown_fields_;
  requires pb_unknown_fields<decltype(value.pb_unknown_fields_)> || pb_extensions<decltype(value.pb_unknown_fields_)>;
};

template <typename T>
concept no_cached_size = is_enum<T> || byte_serializable<T> || concepts::varint<T> || pb_unknown_fields<T> ||
                         pb_extensions<T> || is_empty<T>;

template <typename T>
concept is_basic_in = requires { typename T::is_basic_in; };

template <typename T>
concept out_sink = requires(T sink, std::span<std::byte> data, std::size_t n) {
  typename T::slice_type;
  { sink.set_message_size(n) } -> std::same_as<void>;
  { sink.next_chunk() } -> std::same_as<std::span<std::byte>>;
  { sink.chunk_size() } -> std::same_as<std::size_t>;
};

template <typename Range>
concept chunked_byte_range =
    std::ranges::random_access_range<Range> && contiguous_byte_range<std::ranges::range_value_t<Range>>;

template <typename Range>
concept input_byte_range = chunked_byte_range<Range> || contiguous_byte_range<Range>;

template <typename R>
concept uint32_pair_contiguous_range = std::ranges::contiguous_range<R> && is_pair<std::ranges::range_value_t<R>> &&
                                       std::same_as<typename std::ranges::range_value_t<R>::first_type, std::uint32_t>;

template <typename T, typename U>
concept isomorphic_message =
    requires(T t, U u) { requires std::same_as<decltype(rebind_traits(t)), decltype(rebind_traits(u))>; };

template <typename T>
concept is_any = requires(T &obj) {
  { obj.type_url };
  requires concepts::string_like<std::remove_reference_t<decltype(obj.type_url)>>;
  { obj.value } -> concepts::contiguous_byte_range;
};

} // namespace concepts
} // namespace hpp_proto
