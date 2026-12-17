#include "test_util.hpp"
#include <boost/ut.hpp>
#include <hpp_proto/binpb.hpp>
#include <iterator>
#include <map>
#include <numeric>
#include <ostream>
#include <unordered_map>

namespace ut = boost::ut;
using hpp_proto::field_option;
using namespace boost::ut::literals;
using namespace std::string_view_literals;

// Serializer tests encode protobuf field numbers, wire payloads, and chunk sizes directly.
// Keeping those literals inline makes the expected wire format readable.
// NOLINTBEGIN(misc-const-correctness, cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers,
// bugprone-exception-escape)

const ut::suite bit_cast_view_test = [] {
  "bit_cast_view"_test = [] {
    constexpr auto data_size = 10;
    std::vector<int> data(data_size);
    constexpr auto chunk_size = sizeof(int);
    // NOLINTNEXTLINE(modernize-use-ranges)
    std::iota(data.begin(), data.end(), 0);

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::span<const char> input_range{reinterpret_cast<const char *>(data.data()), data.size() * chunk_size};
    int i = 0;
    for (auto v : hpp_proto::detail::bit_cast_view<int>(input_range)) {
      ut::expect(v == i);
      ++i;
    }
  };
};

const ut::suite varint_decode_tests = [] {
  using namespace boost::ut::operators;
  "unchecked_parse_bool"_test = [] {
    bool value = true;
    std::string_view data = "\x00"sv;
    ut::expect(hpp_proto::unchecked_parse_bool(data, value) ==
               std::next(std::ranges::cdata(data), static_cast<std::ptrdiff_t>(data.size())));
    ut::expect(!value);

    data = "\x01"sv;
    ut::expect(hpp_proto::unchecked_parse_bool(data, value) ==
               std::next(std::ranges::cdata(data), static_cast<std::ptrdiff_t>(data.size())));
    ut::expect(value);

    // oversized bool
    data = "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x01"sv;
    ut::expect(hpp_proto::unchecked_parse_bool(data, value) ==
               std::next(std::ranges::cdata(data), static_cast<std::ptrdiff_t>(data.size())));
    ut::expect(value);

    // unterminated bool
    data = "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xF1"sv;
    ut::expect(hpp_proto::unchecked_parse_bool(data, value) >
               std::next(std::ranges::cdata(data), static_cast<std::ptrdiff_t>(data.size())));
  };

  using vint64_t = hpp_proto::vint64_t;

  "unchecked_parse_varint"_test =
      [](int64_t arg) {
        std::array<std::byte, 16> data = {};
        const auto *end = hpp_proto::unchecked_pack_varint(hpp_proto::varint{arg}, data.data());

        int64_t parsed_value = 0;
        const auto *r = hpp_proto::shift_mix_parse_varint<int64_t>(data, parsed_value);
        ut::expect(r == end);
      } |
      std::vector<int64_t>{
          127LL,           16383LL,           2097151LL,           268435455LL,           34359738367LL,
          4398046511103LL, 562949953421311LL, 72057594037927935LL, 9223372036854775807LL, -1LL};

  "unterminated_varint"_test = [] {
    auto data = "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xF1"sv;
    int64_t parsed_value; // NOLINT(cppcoreguidelines-init-variables)
    const auto *result = hpp_proto::shift_mix_parse_varint<int64_t>(data, parsed_value);
    ut::expect(std::distance(std::ranges::cdata(data), result) > static_cast<std::ptrdiff_t>(data.size()));
  };
};

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define carg(...) ([]() constexpr -> decltype(auto) { return __VA_ARGS__; })

constexpr void constexpr_verify(auto buffer, auto object_fun) {
  static_assert(std::ranges::equal(buffer(), hpp_proto::write_binpb(object_fun)));
  static_assert(object_fun() == hpp_proto::read_binpb<decltype(object_fun())>(buffer()).value());
}

template <typename T>
void expect_roundtrip_ok(auto encoded_data, const T &expected_value) {
  std::remove_cvref_t<T> value;

  std::pmr::monotonic_buffer_resource mr;
  ut::expect(hpp_proto::read_binpb(value, encoded_data, hpp_proto::alloc_from{mr}).ok());
  ut::expect(ut::fatal(value == expected_value));

  std::vector<char> new_data;
  ut::expect(hpp_proto::write_binpb(value, new_data).ok());
  ut::expect(std::ranges::equal(encoded_data, new_data));
}

template <typename T>
void expect_read_ok(const auto &encoded_data, const T &expected_value) {
  std::remove_cvref_t<T> value;
  std::pmr::monotonic_buffer_resource mr;
  ut::expect(hpp_proto::read_binpb(value, encoded_data, hpp_proto::alloc_from{mr}).ok());
  ut::expect(ut::fatal(value == expected_value));
}

template <typename T>
void expect_read_fail(const auto &encoded_data, const T &) {
  std::remove_cvref_t<T> value;
  std::pmr::monotonic_buffer_resource mr;
  ut::expect(!hpp_proto::read_binpb(value, encoded_data, hpp_proto::alloc_from{mr}).ok());
}

struct empty {
  bool operator==(const empty &) const = default;
};

auto pb_meta(const empty &) -> std::tuple<>;

struct example {
  int32_t i = 0; // field number == 1
  int32_t j = 0;

  constexpr bool operator==(const example &) const = default;
};
auto pb_meta(const example &)
    -> std::tuple<hpp_proto::field_meta<1, &example::i, field_option::none, hpp_proto::vint64_t>,
                  hpp_proto::field_meta<2, &example::j, field_option::none, hpp_proto::vint64_t>>;

struct nested_example {
  std::optional<example> nested; // field number == 1
  constexpr bool operator==(const nested_example &) const = default;
};

auto pb_meta(const nested_example &) -> std::tuple<hpp_proto::field_meta<1, &nested_example::nested>>;

const ut::suite test_nested_example = [] {
  expect_roundtrip_ok("\x0a\x02\x08\x01"sv, nested_example{.nested = example{.i = 1}});
  expect_roundtrip_ok("\x0a\x02\x10\x02"sv, nested_example{.nested = example{.j = 2}});
  expect_read_ok("\x0a\x02\x08\x01\x0a\x02\x10\x02"sv, nested_example{.nested = example{.i = 1, .j = 2}});
};

struct example_explicit_presence {
  int32_t i; // field number == 1

  constexpr bool operator==(const example_explicit_presence &) const = default;
};

auto pb_meta(const example_explicit_presence &) -> std::tuple<
    hpp_proto::field_meta<1, &example_explicit_presence::i, field_option::explicit_presence, hpp_proto::vint64_t>>;

struct example_default_type {
  int32_t i = 1; // field number == 1

  constexpr bool operator==(const example_default_type &) const = default;
};

auto pb_meta(const example_default_type &)
    -> std::tuple<hpp_proto::field_meta<1, &example_default_type::i, field_option::none, hpp_proto::vint64_t, 1>>;

const ut::suite test_example_default_type = [] {
  example_default_type const v;
  std::vector<char> data;
  ut::expect(hpp_proto::write_binpb(v, data).ok());
  ut::expect(data.empty());
};

struct non_owing_nested_example {
  hpp_proto::optional_indirect_view<example> nested; // field number == 1

  constexpr bool operator==(const non_owing_nested_example &) const = default;
};

auto pb_meta(const non_owing_nested_example &)
    -> std::tuple<hpp_proto::field_meta<1, &non_owing_nested_example::nested, field_option::none>>;

const ut::suite test_non_owning_nested_example = [] {
  example const ex1{.i = 150};
  expect_roundtrip_ok("\x0a\x03\x08\x96\x01"sv, non_owing_nested_example{.nested = &ex1});

  example const ex2{.i = 1, .j = 2};
  expect_read_ok("\x0a\x02\x08\x01\x0a\x02\x10\x02"sv, non_owing_nested_example{.nested = &ex2});

  non_owing_nested_example value;
  // invalid tag type
  expect_read_fail("\x08\x03\x08\x96\x01"sv, value);
};
struct bool_example {
  bool b = false; // field number == 1
  constexpr bool operator==(const bool_example &) const = default;
};

auto pb_meta(const bool_example &) -> std::tuple<hpp_proto::field_meta<1, &bool_example::b, field_option::none>>;

struct varint_example {
  int32_t i = 0; // field number == 1
  constexpr bool operator==(const varint_example &) const = default;
};

auto pb_meta(const varint_example &)
    -> std::tuple<hpp_proto::field_meta<1, &varint_example::i, field_option::none, hpp_proto::vint64_t>>;

struct fixed_example {
  uint32_t a = 0; // field number == 1
  uint64_t b = 0; // field number == 2
  constexpr bool operator==(const fixed_example &) const = default;
};

auto pb_meta(const fixed_example &)
    -> std::tuple<hpp_proto::field_meta<1, &fixed_example::a>, hpp_proto::field_meta<2, &fixed_example::b>>;

const ut::suite test_bool = [] {
  "bool"_test = [] { expect_roundtrip_ok("\x08\x01"sv, bool_example{.b = true}); };

  "invalid_bool"_test = [] {
    bool_example value;
    expect_read_fail("\x08\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80"sv, value);
    expect_read_fail("\x09\x01"sv, value);
  };
};

const ut::suite test_truncated_inputs = [] {
  "truncated_varint"_test = [] {
    varint_example value;
    expect_read_fail("\x08"sv, value);
  };

  "truncated_fixed32"_test = [] {
    fixed_example value;
    expect_read_fail("\x0d\x01\x02\x03"sv, value);
  };

  "truncated_fixed64"_test = [] {
    fixed_example value;
    expect_read_fail("\x11\x01\x02\x03\x04\x05\x06\x07"sv, value);
  };
};

template <typename Traits = hpp_proto::default_traits>
struct repeated_sint32 {
  Traits::template repeated_t<int32_t> integers;
  bool operator==(const repeated_sint32 &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_sint32<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_sint32<Traits>::integers, field_option::is_packed, hpp_proto::vsint32_t>>;

template <typename Traits = hpp_proto::default_traits>

struct repeated_sint32_unpacked {
  Traits::template repeated_t<hpp_proto::vsint32_t> integers;
  bool operator==(const repeated_sint32_unpacked &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_sint32_unpacked<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_sint32_unpacked<Traits>::integers, field_option::none>>;

template <typename Traits = hpp_proto::default_traits>

struct repeated_sint32_unpacked_explicit_type {
  Traits::template repeated_t<int32_t> integers;
  bool operator==(const repeated_sint32_unpacked_explicit_type &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_sint32_unpacked_explicit_type<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_sint32_unpacked_explicit_type<Traits>::integers,
                                        field_option::none, hpp_proto::vsint32_t>>;

template <typename Traits = hpp_proto::default_traits>
struct repeated_uint64 {
  Traits::template repeated_t<uint64_t> integers;
  bool operator==(const repeated_uint64 &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_uint64<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_uint64<Traits>::integers, field_option::is_packed, hpp_proto::vuint64_t>>;

const ut::suite test_repeated_vint = [] {
  using namespace boost::ut::operators;
  "invalid_repeated_sint32"_test = [] {
    repeated_sint32<> value;
    // last element unterminated
    expect_read_fail("\x0a\x03\xa8\x96\xb1"sv, value);
    expect_read_fail("\x0a\x10\x08\x16\x21\x30\x40\x50\x60\x70\x80\x90\xa1\xb2\xc3\xd4\xe5\xf6"sv, value);

    // overlong element in the middle
    expect_read_fail("\x0a\x10\x08\xF6\xF1\xF0\xF0\xF0\xF0\xF0\x80\x90\xa1\xb2\xc3\xd4\xe5\x06"sv, value);
    // overlong element in the middle
    expect_read_fail("\x0a\x11\x08\x16\x21\x30\x40\x50\x80\xF0\x80\x90\xa1\xb2\xc3\xd4\xe5\x85\x06"sv, value);
    // zero length
    ut::expect(hpp_proto::read_binpb(value, "\x0a\x00"sv).ok());
    // invalid length
    expect_read_fail("\x0a\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"sv, value);
    // skip invalid length
    expect_read_fail("\x1a\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"sv, value);

    expect_read_fail("\x0a\x00\xa8\x96\x01"sv, value);
    // encoded size longer than available data
    expect_read_fail("\x0a\x04\xa8\x96\x01"sv, value);
    // invalid tag
    expect_read_fail("\x8a\x84\xa8\x96\x81\x0a\x84\xa8\x96\x01"sv, value);
  };

  "invalid_repeated_sint32_unpacked"_test = [] {
    repeated_sint32_unpacked<> value;
    // invalid element
    expect_read_fail("\x08\x02\x08\x94\x88\xa6\xb8\xc8\xd8\xe0"sv, value);
    // wrong tag type
    expect_read_fail("\x0a\x02"sv, value);
  };

  "overlong integer"_test = [] {
    repeated_uint64<> value;
    expect_read_fail("\x0a\x0d\x01\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02"sv, value);
    expect_read_fail("\x0a\x0d\x01\x02\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x10"sv, value);
  };

  "normal_cases"_test = []<class Traits> {
    auto make_repeated = []<typename Elem, std::size_t N>(const std::array<Elem, N> &values) {
      using repeated_t = Traits::template repeated_t<Elem>;
      if constexpr (std::same_as<Traits, hpp_proto::non_owning_traits>) {
        return repeated_t{values};
      } else {
        return repeated_t{values.begin(), values.end()};
      }
    };

    constexpr std::array<int32_t, 9> kPackedSint32 = {0, 1, 2, 3, 4, -1, -2, -3, -4};
    constexpr std::array<int32_t, 9> kUnpackedSint32 = {1, 2, 3, 4, 0, -1, -2, -3, -4};
    constexpr std::array<hpp_proto::vsint32_t, 9> kUnpackedVsint32 = {
        hpp_proto::vsint32_t{1},  hpp_proto::vsint32_t{2},  hpp_proto::vsint32_t{3},
        hpp_proto::vsint32_t{4},  hpp_proto::vsint32_t{0},  hpp_proto::vsint32_t{-1},
        hpp_proto::vsint32_t{-2}, hpp_proto::vsint32_t{-3}, hpp_proto::vsint32_t{-4},
    };

    "repeated_sint32_case"_test = [=] {
      repeated_sint32<Traits> value{.integers = make_repeated(kPackedSint32)};
      expect_roundtrip_ok("\x0a\x09\x00\x02\x04\x06\x08\x01\x03\x05\x07"sv, value);
    };

    "repeated_sint32_unpacked_case"_test = [=] {
      repeated_sint32_unpacked<Traits> value{.integers = make_repeated(kUnpackedVsint32)};
      expect_roundtrip_ok("\x08\x02\x08\x04\x08\x06\x08\x08\x08\x00\x08\x01\x08\x03\x08\x05\x08\x07"sv, value);
    };

    "repeated_sint32_unpacked_decode"_test = [=] {
      repeated_sint32<Traits> value{.integers = make_repeated(kUnpackedSint32)};
      expect_read_ok("\x08\x02\x08\x04\x08\x06\x08\x08\x08\x00\x08\x01\x08\x03\x08\x05\x08\x07"sv, value);
    };

    "repeated_sint32_unpacked_explicit_type_case"_test = [=] {
      repeated_sint32_unpacked_explicit_type<Traits> value{.integers = make_repeated(kUnpackedSint32)};
      expect_roundtrip_ok("\x08\x02\x08\x04\x08\x06\x08\x08\x08\x00\x08\x01\x08\x03\x08\x05\x08\x07"sv, value);

      "repeated_sint32_append"_test = [=] {
        repeated_sint32<Traits> value{.integers = make_repeated(kPackedSint32)};
        expect_read_ok("\x0a\x05\x00\x02\x04\x06\x08\x0a\x04\x01\x03\x05\x07"sv, value);
      };
    };
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};
};

template <typename Traits = hpp_proto::default_traits>
struct repeated_fixed {
  std::vector<uint64_t> integers;
  bool operator==(const repeated_fixed &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_fixed<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_fixed<Traits>::integers, field_option::is_packed>>;

template <typename Traits = hpp_proto::default_traits>

struct repeated_fixed_explicit_type {
  std::vector<uint64_t> integers;
  bool operator==(const repeated_fixed_explicit_type &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_fixed_explicit_type<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_fixed_explicit_type<Traits>::integers, field_option::is_packed, uint64_t>>;

template <typename Traits = hpp_proto::default_traits>
struct repeated_fixed_unpacked {
  std::vector<uint64_t> integers;
  bool operator==(const repeated_fixed_unpacked &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_fixed_unpacked<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_fixed_unpacked<Traits>::integers, field_option::none>>;

template <typename Traits = hpp_proto::default_traits>
struct repeated_fixed_unpacked_explicit_type {
  std::vector<uint64_t> integers;
  bool operator==(const repeated_fixed_unpacked_explicit_type &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_fixed_unpacked_explicit_type<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_fixed_unpacked_explicit_type<Traits>::integers, field_option::none, uint64_t>>;

const ut::suite test_repeated_fixed = [] {
  using namespace boost::ut::operators;
  "invalid_repeated_fixed"_test = [] {
    repeated_fixed<> value;
    expect_read_fail("\x0a\x08\x08\x96\x01"sv, value);
    expect_read_fail("\x0a\x03\x08\x96\x01"sv, value);
  };

  "zero_length_repeated_fixed"_test = [] {
    repeated_fixed<> value;
    ut::expect(hpp_proto::read_binpb(value, "\x0a\x00"sv).ok());
  };

  "normal_cases"_test = []<class Traits> {
    "repeated_fixed_case"_test = [] {
      expect_roundtrip_ok(
          "\x0a\x18\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00"sv,
          repeated_fixed<Traits>{{1, 2, 3}});
    };

    "repeated_fixed_explicit_type_case"_test = [] {
      expect_roundtrip_ok(
          "\x0a\x18\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00"sv,
          repeated_fixed_explicit_type<Traits>{{1, 2, 3}});
    };

    "repeated_fixed_unpacked_case"_test = [] {
      expect_roundtrip_ok(
          "\x09\x01\x00\x00\x00\x00\x00\x00\x00\x09\x02\x00\x00\x00\x00\x00\x00\x00\x09\x03\x00\x00\x00\x00\x00\x00\x00"sv,
          repeated_fixed_unpacked<Traits>{{1, 2, 3}});
    };

    "repeated_fixed_unpacked_decode"_test = [] {
      expect_read_ok(
          "\x09\x01\x00\x00\x00\x00\x00\x00\x00\x09\x02\x00\x00\x00\x00\x00\x00\x00\x09\x03\x00\x00\x00\x00\x00\x00\x00"sv,
          repeated_fixed<Traits>{{1, 2, 3}});
    };

    "repeated_fixed_unpacked_explicit_type_decode"_test = [] {
      expect_read_ok(
          "\x09\x01\x00\x00\x00\x00\x00\x00\x00\x09\x02\x00\x00\x00\x00\x00\x00\x00\x09\x03\x00\x00\x00\x00\x00\x00\x00"sv,
          repeated_fixed_explicit_type<Traits>{{1, 2, 3}});
    };

    "repeated_fixed_unpacked_explicit_type_case"_test = [] {
      expect_roundtrip_ok(
          "\x09\x01\x00\x00\x00\x00\x00\x00\x00\x09\x02\x00\x00\x00\x00\x00\x00\x00\x09\x03\x00\x00\x00\x00\x00\x00\x00"sv,
          repeated_fixed_unpacked_explicit_type<Traits>{{1, 2, 3}});
    };
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};
};

template <typename Traits = hpp_proto::default_traits>
struct repeated_bool {
  std::vector<hpp_proto::boolean> booleans;
  bool operator==(const repeated_bool &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_bool<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_bool<Traits>::booleans, field_option::is_packed, hpp_proto::boolean>>;

template <typename Traits = hpp_proto::default_traits>
struct repeated_bool_unpacked {
  std::vector<hpp_proto::boolean> booleans;
  bool operator==(const repeated_bool_unpacked &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_bool_unpacked<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_bool_unpacked<Traits>::booleans, field_option::none, hpp_proto::boolean>>;

const ut::suite test_repeated_bool = [] {
  using namespace boost::ut::operators;

  "normal_cases"_test = []<class Traits>() {
    "repeated_bool_case"_test = [] {
      expect_roundtrip_ok("\x0a\x03\x01\x00\x01"sv, repeated_bool<Traits>{{true, false, true}});
    };

    "repeated packed overlong bool"_test = [] {
      expect_read_ok("\x0a\x0d\x81\x00\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"sv,
                     repeated_bool<Traits>{{true, true, true, true, true, true, true, true, true, true, true, true}});
    };

    "repeated_bool_unpacked_case"_test = [] {
      expect_roundtrip_ok("\x08\x01\x08\x00\x08\x01"sv, repeated_bool_unpacked<Traits>{{true, false, true}});
    };

    "repeated_overlong_bool_unpacked"_test = [] {
      expect_read_ok("\x08\x01\x08\x00\x08\x01\x08\x81\x00"sv,
                     repeated_bool_unpacked<Traits>{{true, false, true, true}});
    };

    "repeated packed duplicated"_test = [] {
      expect_read_ok("\x0a\x02\x01\x00\x0a\x02\x01\x00"sv, repeated_bool<Traits>{{true, false, true, false}});
    };

    "repeated packed + repeated unpacked"_test = [] {
      expect_read_ok("\x0a\x02\x01\x00\x08\x01\x08\x00"sv, repeated_bool<Traits>{{true, false, true, false}});
    };

    "invalid_repeated_bool"_test = [] {
      repeated_bool<Traits> value;
      expect_read_fail("\x0a\x03\x01\x00\x81"sv, value);
      expect_read_fail("\x0a\x0e\x01\x80\x81\x80\x81\x80\x81\x80\x81\x80\x81\x80\x81\x00"sv, value);
    };
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};
};

enum class ForeignEnum : int8_t { ZERO = 0, FOO = 1, BAR = 2, BAZ = 3, NEG = -1 };
bool is_valid(ForeignEnum v) { return v >= ForeignEnum::NEG && v <= ForeignEnum::BAZ; }

enum class ForeignEnumEx : int8_t { ZERO = 0, FOO = 1, BAR = 2, BAZ = 3, EXTRA = 4, NEG = -1 };

template <typename Traits = hpp_proto::default_traits>
struct open_enum_message {
  Traits::template repeated_t<ForeignEnumEx> expanded_repeated_field;
  ForeignEnumEx foreign_enum_field = ForeignEnumEx::ZERO;
  Traits::template repeated_t<ForeignEnumEx> packed_repeated_field;
  std::optional<example> optional_indirect_field;
  [[no_unique_address]] hpp_proto::pb_unknown_fields<Traits> unknown_fields_;
  bool operator==(const open_enum_message &) const = default;
};

template <typename Traits>
auto pb_meta(const open_enum_message<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &open_enum_message<Traits>::expanded_repeated_field, field_option::none>,
                  hpp_proto::field_meta<2, &open_enum_message<Traits>::foreign_enum_field, field_option::none>,
                  hpp_proto::field_meta<3, &open_enum_message<Traits>::packed_repeated_field, field_option::is_packed>,
                  hpp_proto::field_meta<4, &open_enum_message<Traits>::optional_indirect_field, field_option::none>,
                  hpp_proto::field_meta<UINT32_MAX, &open_enum_message<Traits>::unknown_fields_>>;

template <typename Traits = hpp_proto::default_traits>
struct closed_enum_message {
  Traits::template repeated_t<ForeignEnum> expanded_repeated_field;
  std::optional<ForeignEnum> foreign_enum_field;
  Traits::template repeated_t<ForeignEnum> packed_repeated_field;
  [[no_unique_address]] hpp_proto::pb_unknown_fields<Traits> unknown_fields_;
  bool operator==(const closed_enum_message &) const = default;
};

template <typename Traits>
auto pb_meta(const closed_enum_message<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &closed_enum_message<Traits>::expanded_repeated_field, field_option::closed_enum>,
    hpp_proto::field_meta<2, &closed_enum_message<Traits>::foreign_enum_field,
                          field_option::explicit_presence | field_option::closed_enum>,
    hpp_proto::field_meta<3, &closed_enum_message<Traits>::packed_repeated_field,
                          field_option::is_packed | field_option::closed_enum>,
    hpp_proto::field_meta<UINT32_MAX, &closed_enum_message<Traits>::unknown_fields_>>;

const ut::suite test_enums = [] {
  using namespace boost::ut::operators;
  using enum ForeignEnumEx;
  "enum_message"_test = [] {
    expect_roundtrip_ok("\x10\x01"sv, open_enum_message<hpp_proto::default_traits>{.foreign_enum_field = FOO});
  };

  "invalid_enum_message"_test = [] {
    open_enum_message<hpp_proto::default_traits> value = {};
    expect_read_fail("\x10\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80"sv, value);
    // invalid tag type
    expect_read_fail("\x11\x01"sv, value);
  };

  "repeated_open_enum"_test = []<class Traits> {
    auto make_repeated = []<typename Elem, std::size_t N>(const std::array<Elem, N> &values) {
      using repeated_t = Traits::template repeated_t<Elem>;
      if constexpr (std::same_as<Traits, hpp_proto::non_owning_traits>) {
        return repeated_t{values};
      } else {
        return repeated_t{values.begin(), values.end()};
      }
    };

    constexpr std::array<ForeignEnumEx, 4> kEnumsWithNeg = {FOO, BAR, BAZ, NEG};
    constexpr std::array<ForeignEnumEx, 3> kEnums = {FOO, BAR, BAZ};

    "repeated_enum_packed"_test = [=] {
      open_enum_message<Traits> value{.packed_repeated_field = make_repeated(kEnumsWithNeg)};
      expect_roundtrip_ok("\x1a\x0d\x01\x02\x03\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"sv, value);
    };

    "repeated_enum_unpacked"_test = [=] {
      open_enum_message<Traits> value{.expanded_repeated_field = make_repeated(kEnumsWithNeg)};
      expect_roundtrip_ok("\x08\x01\x08\x02\x08\x03\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"sv, value);
    };

    "repeated_enum packed + repeated_enum unpacked"_test = [=] {
      open_enum_message<Traits> value{.packed_repeated_field = make_repeated(kEnums)};
      expect_read_ok("\x1a\x02\x01\x02\x18\x03"sv, value);
    };

    "repeated_enum unpacked + repeated_enum packed"_test = [=] {
      open_enum_message<Traits> value{.expanded_repeated_field = make_repeated(kEnums)};
      expect_read_ok("\x08\x01\x08\x02\x0a\x01\x03"sv, value);
    };
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};

  "repeated_closed_enum"_test =
      []<class Traits> {
        open_enum_message<Traits> msg;
        msg.foreign_enum_field = EXTRA;
        auto repeated_fields = std::initializer_list<ForeignEnumEx>{FOO, BAR, EXTRA, BAZ};
        msg.expanded_repeated_field = repeated_fields;
        msg.packed_repeated_field = repeated_fields;
        msg.optional_indirect_field.emplace().i = 1;
        std::vector<std::byte> buffer;
        ut::expect(hpp_proto::write_binpb(msg, buffer).ok());

        using ClosedMessage = closed_enum_message<Traits>;

        std::pmr::monotonic_buffer_resource mr;

        ClosedMessage closed_msg;
        ut::expect(hpp_proto::read_binpb(closed_msg, buffer, hpp_proto::alloc_from{mr}).ok());
        ut::expect(!closed_msg.foreign_enum_field.has_value());
        auto expected_repeated =
            std::initializer_list<ForeignEnum>{ForeignEnum::FOO, ForeignEnum::BAR, ForeignEnum::BAZ};
        ut::expect(std::ranges::equal(closed_msg.expanded_repeated_field, expected_repeated));
        ut::expect(std::ranges::equal(closed_msg.packed_repeated_field, expected_repeated));

        if constexpr (!std::is_empty_v<typename Traits::unknown_fields_range_t>) {
          ut::expect(ut::eq(closed_msg.unknown_fields_.fields, "\x08\x04\x10\x04\x18\04\x22\x02\x08\x01"_bytes));
          ut::expect(hpp_proto::write_binpb(closed_msg, buffer).ok());

          open_enum_message<hpp_proto::default_traits> restored_msg;
          ut::expect(hpp_proto::read_binpb(restored_msg, buffer).ok());

          ut::expect(restored_msg.foreign_enum_field == EXTRA);
          ut::expect(std::ranges::equal(restored_msg.expanded_repeated_field,
                                        std::initializer_list<ForeignEnumEx>{FOO, BAR, BAZ, EXTRA}));
          ut::expect(std::ranges::equal(restored_msg.packed_repeated_field,
                                        std::initializer_list<ForeignEnumEx>{FOO, BAR, BAZ, EXTRA}));
          ut::expect(restored_msg.optional_indirect_field.has_value() && restored_msg.optional_indirect_field->i == 1);
        }
      } |
      std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits,
                 hpp_proto::keep_unknown_fields<hpp_proto::default_traits>,
                 hpp_proto::keep_unknown_fields<hpp_proto::non_owning_traits>>{};
};

template <typename Traits = hpp_proto::default_traits>
struct repeated_message_examples {
  std::vector<example> examples;
  bool operator==(const repeated_message_examples &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_message_examples<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_message_examples<Traits>::examples, field_option::none>>;

const ut::suite test_repeated_example = [] {
  using namespace boost::ut::operators;
  auto encoded = "\x0a\x02\x08\x01\x0a\x02\x08\x02\x0a\x02\x08\x03\x0a\x02\x08\x04\x0a\x0b\x08\xff\xff\xff\xff\xff\xff"
                 "\xff\xff\xff\x01\x0a\x0b\x08\xfe\xff\xff\xff\xff\xff\xff\xff\xff\x01\x0a\x0b\x08\xfd\xff\xff\xff\xff"
                 "\xff\xff\xff\xff\x01\x0a\x0b\x08\xfc\xff\xff\xff\xff\xff\xff\xff\xff\x01"sv;

  "repeated_message_examples_case"_test = [&]<class Traits> {
    repeated_message_examples<Traits> const expected{.examples = {{1}, {2}, {3}, {4}, {-1}, {-2}, {-3}, {-4}}};
    expect_roundtrip_ok(encoded, expected);
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};

  "invalid_repeated_example"_test = [] {
    repeated_message_examples<hpp_proto::default_traits> value;
    expect_read_fail("\x0a\x02\x08\x01\x0a\x02\x08\xa2"sv, value);
    // invalid message tag type
    expect_read_fail("\x0a\x02\x09\x01"sv, value);
    // invalid length delimited tag type
    expect_read_fail("\x0b\x02\x08\x01"sv, value);
  };
};

struct nested_group {
  example nested;
  bool operator==(const nested_group &) const = default;
};

auto pb_meta(const nested_group &) -> std::tuple<hpp_proto::field_meta<1, &nested_group::nested, field_option::group>>;

struct doubly_nested_group {
  nested_group nested;
  bool operator==(const doubly_nested_group &) const = default;
};

auto pb_meta(const doubly_nested_group &)
    -> std::tuple<hpp_proto::field_meta<1, &doubly_nested_group::nested, field_option::group>>;

const ut::suite test_nested_group = [] {
  "nested_group_case"_test = [] { expect_roundtrip_ok("\x0b\x08\x01\x0c"sv, nested_group{.nested = {.i = 1}}); };
  nested_group value;
  // invalid group start tag type
  expect_read_fail("\x0a\x08\x01\x0c"sv, value);
  // invalid group end tag type
  expect_read_fail("\x0b\x08\x01\x0a"sv, value);
};

struct repeated_group {
  std::vector<example> repeatedgroup;
  bool operator==(const repeated_group &) const = default;
};

auto pb_meta(const repeated_group &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_group::repeatedgroup, field_option::group>>;

struct group_range_without_value_type {
  std::vector<example> elements;
  auto begin() { return elements.begin(); }
  auto end() { return elements.end(); }
  auto size() const { return elements.size(); }
  void resize(std::size_t n) { elements.resize(n); }
  example &operator[](std::size_t i) { return elements[i]; }
};

struct repeated_group_range {
  group_range_without_value_type groups;
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &repeated_group_range::groups, field_option::group>>;
};

const ut::suite test_repeated_group = [] {
  auto encoded = "\x0b\x08\x01\x0c\x0b\x08\x02\x0c"sv;

  "repeated_group_case"_test = [&] {
    const repeated_group expected{.repeatedgroup = {{1}, {2}}};
    expect_roundtrip_ok(encoded, expected);
  };

  "repeated_group_range_without_value_type"_test = [&] {
    repeated_group_range value;
    std::pmr::monotonic_buffer_resource arena;
    ut::expect(ut::fatal(hpp_proto::read_binpb(value, encoded, hpp_proto::alloc_from(arena)).ok()));
    ut::expect(std::ranges::equal(value.groups, std::array{example{.i = 1}, example{.i = 2}}));
  };

  "invalid_repeated_group"_test = [] {
    repeated_group value;
    expect_read_fail("\x0b\x08\x01\x0c\x0b"sv, value);
    // invalid tag
    expect_read_fail("\x1f\x08\x01\x0c\x0b"sv, value);
    // group with zero tag field
    expect_read_fail("\x0b\x00\x01\x1c"sv, value);
    // group with incomplete field
    expect_read_fail("\x0b\x08"sv, value);
    // skip group with zero tag field
    expect_read_fail("\x1b\x00\x01\x1c"sv, value);
    // skip group with incomplete field
    expect_read_fail("\x1b\x08"sv, value);
    // skip group with invalid field
    expect_read_fail("\x1b\x08\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80"sv, value);
  };
};

enum class color_t : uint8_t { red, blue, green };

struct map_example {
  std::map<int32_t, color_t> dict;
  bool operator==(const map_example &) const = default;
};

auto pb_meta(const map_example &)
    -> std::tuple<hpp_proto::field_meta<1, &map_example::dict, field_option::none,
                                        hpp_proto::map_entry<hpp_proto::vint64_t, color_t>>>;

struct flat_map_example {
  hpp_proto::flat_map<int32_t, color_t> dict;
  bool operator==(const flat_map_example &) const = default;
};

auto pb_meta(const flat_map_example &)
    -> std::tuple<hpp_proto::field_meta<1, &flat_map_example::dict, field_option::none,
                                        hpp_proto::map_entry<hpp_proto::vint64_t, color_t>>>;

struct sequential_map_example {
  std::vector<std::pair<int32_t, color_t>> dict;
  bool operator==(const sequential_map_example &) const = default;
};

auto pb_meta(const sequential_map_example &)
    -> std::tuple<hpp_proto::field_meta<1, &sequential_map_example::dict, field_option::none,
                                        hpp_proto::map_entry<hpp_proto::vint64_t, color_t>>>;

struct non_owning_map_example {
  hpp_proto::equality_comparable_span<const std::pair<int32_t, color_t>> dict;
  bool operator==(const non_owning_map_example &) const = default;
};

auto pb_meta(const non_owning_map_example &)
    -> std::tuple<hpp_proto::field_meta<1, &non_owning_map_example::dict, field_option::none,
                                        hpp_proto::map_entry<hpp_proto::vint64_t, color_t>>>;

struct string_key_map_example {
  hpp_proto::flat_map<std::string, color_t> dict;
  bool operator==(const string_key_map_example &) const = default;
};

auto pb_meta(const string_key_map_example &) -> std::tuple<
    hpp_proto::field_meta<1, &string_key_map_example::dict, field_option::none,
                          hpp_proto::map_entry<std::string, color_t, hpp_proto::field_option::utf8_validation,
                                               hpp_proto::field_option::none>>>;

struct unordered_map_example {
  std::unordered_map<std::string, color_t> dict;
  bool operator==(const unordered_map_example &) const = default;
};

auto pb_meta(const unordered_map_example &) -> std::tuple<
    hpp_proto::field_meta<1, &unordered_map_example::dict, field_option::none,
                          hpp_proto::map_entry<std::string, color_t, hpp_proto::field_option::utf8_validation,
                                               hpp_proto::field_option::none>>>;

struct indirect_map_example {
  hpp_proto::flat_map<std::string, hpp_proto::indirect<example>> fields;
  bool operator==(const indirect_map_example &) const = default;
};

auto pb_meta(const indirect_map_example &) -> std::tuple<hpp_proto::field_meta<
    1, &indirect_map_example::fields, field_option::none,
    hpp_proto::map_entry<std::string, hpp_proto::indirect<example>, hpp_proto::field_option::utf8_validation,
                         hpp_proto::field_option::none>>>;

const ut::suite test_map_example = [] {
  auto encoded = "\x0a\x04\x08\x01\x10\x00\x0a\x04\x08\x02\x10\x01\x0a\x04\x08\x03\x10\x02"sv;

  "map_example"_test = [&] {
    expect_roundtrip_ok(encoded, map_example{{{1, color_t::red}, {2, color_t::blue}, {3, color_t::green}}});
  };

  "flat_map_example"_test = [&] {
    expect_roundtrip_ok(encoded, flat_map_example{{{1, color_t::red}, {2, color_t::blue}, {3, color_t::green}}});
  };

  "sequential_map_example"_test = [&] {
    expect_roundtrip_ok(encoded, sequential_map_example{{{1, color_t::red}, {2, color_t::blue}, {3, color_t::green}}});
  };

  "non_owning_map_example"_test = [&] {
    using value_type = std::pair<int32_t, color_t>;
    std::array<value_type, 3> x = {value_type{1, color_t::red}, value_type{2, color_t::blue},
                                   value_type{3, color_t::green}};
    expect_roundtrip_ok(encoded, non_owning_map_example{x});
  };

  "string_key_map_example"_test = [&] {
    string_key_map_example const expected{
        .dict = {{"red", color_t::red}, {"blue", color_t::blue}, {"green", color_t::green}}};
    expect_roundtrip_ok(
        "\x0a\x08\x0a\x04\x62\x6c\x75\x65\x10\x01\x0a\x09\x0a\x05\x67\x72\x65\x65\x6e\x10\x02\x0a\x07\x0a\x03\x72\x65\x64\x10\x00"sv,
        expected);
    string_key_map_example value{.dict = {{"\xc0\xdf", color_t::red}}};
    ut::expect(!hpp_proto::write_binpb(value).has_value());
  };

  "unordered_key_map_example"_test = [&] {
    unordered_map_example const msg{
        .dict = {{"red", color_t::red}, {"blue", color_t::blue}, {"green", color_t::green}}};
    std::vector<std::byte> buffer;
    ut::expect(hpp_proto::write_binpb(msg, buffer).ok());

    unordered_map_example value;
    ut::expect(hpp_proto::read_binpb(value, buffer).ok());
    ut::expect(value == msg);

    // double check if the encoded value is correct
    string_key_map_example another;
    ut::expect(hpp_proto::read_binpb(another, buffer).ok());
    value = unordered_map_example{.dict{another.dict.begin(), another.dict.end()}};
    ut::expect(value == msg);
  };

  "indirect_map_example"_test = [&] {
    indirect_map_example const expected{.fields = {{"one", example{.i = 1}}, {"two", example{.i = 2}}}};
    expect_roundtrip_ok("\x0a\x09\x0a\x03one\x12\x02\x08\x01\x0a\x09\x0a\x03two\x12\x02\x08\x02"sv, expected);
  };

  "invalid_map_entry"_test = [] {
    map_example value;
    expect_read_fail("\x0a\x04\x08\x01\x10\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80"sv, value);

    // no key and mapped
    expect_read_fail("\x0a\x00"sv, value);
    // no key only
    expect_read_fail("\x0a\x02\x10\x01"sv, value);

    // has key only
    value.dict[1] = color_t::red;
    expect_read_ok("\x0a\x02\x08\x01"sv, value);
  };

  "invalid_non_owning_map_entry"_test = [] {
    non_owning_map_example value;
    expect_read_fail("\x0a\x04\x08\x01\x10\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80"sv, value);

    // no key and mapped
    expect_read_fail("\x0a\x00"sv, value);
    // no key only
    expect_read_fail("\x0a\x02\x10\x01"sv, value);
    // has key only
    std::array<std::pair<int32_t, color_t>, 1> dict = {std::pair{1, color_t::red}};
    value.dict = dict;
    expect_read_ok("\x0a\x02\x08\x01"sv, value);
  };
};

template <typename Traits = hpp_proto::default_traits>
struct string_example {
  Traits::string_t field;
  hpp_proto::optional<typename Traits::string_t, hpp_proto::string_literal<"test">{}> optional_field;
  bool operator==(const string_example &) const = default;
};

template <typename Traits>
auto pb_meta(const string_example<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &string_example<Traits>::field, field_option::utf8_validation>,
                  hpp_proto::field_meta<2, &string_example<Traits>::optional_field,
                                        field_option::explicit_presence | field_option::utf8_validation>>;

struct string_required {
  std::string value;
  bool operator==(const string_required &) const = default;
};

auto pb_meta(const string_required &)
    -> std::tuple<hpp_proto::field_meta<1, &string_required::value, field_option::explicit_presence>>;

const ut::suite test_string_example = [] {
  using namespace boost::ut::operators;
  "string_required"_test = [] { expect_roundtrip_ok("\x0a\x00"sv, string_required{}); };
  "string"_test = []<class Traits> {
    "empty_string_feild"_test = [] { expect_roundtrip_ok(""sv, string_example<Traits>{}); };
    "string_field"_test = [] {
      expect_roundtrip_ok("\x0a\x04\x74\x65\x73\x74"sv, string_example<Traits>{.field = "test"});
    };

    "optional_string_field"_test = [] {
      string_example<Traits> const v;
      ut::expect(v.optional_field.value() == "test");
      expect_roundtrip_ok("\x12\x04\x74\x65\x73\x74"sv, string_example<Traits>{.optional_field = "test"});
    };

    "string_field_override"_test = [] {
      expect_read_ok("\x0a\x04\x74\x65\x73\x74\x0a\x01\x61"sv, string_example<Traits>{.field = "a"});
    };

    "padded_input"_test = [] {
      constexpr std::array<char, 6 + 16> input = {'\x0a', '\x04', '\x74', '\x65', '\x73', '\x74', '\0', 'p',
                                                  'a',    'd',    'd',    'e',    'd',    '_',    'd',  'a',
                                                  't',    'a',    '_',    '1',    '6',    '!'};
      std::string_view payload{input.data(), 6};
      string_example<hpp_proto::non_owning_traits> msg;
      ut::expect(read_binpb(msg, payload, hpp_proto::padded_input).ok());
      ut::expect(msg.field.data() == std::next(input.data(), 2));
      ut::expect(msg.field.size() == 4);
    };

    "invalid_utf8"_test = [] {
      string_example<Traits> v{.field = "\xc0\xdf"};
      ut::expect(!hpp_proto::write_binpb(v).has_value());
    };

    "padded_input_invalid_utf8"_test = [] {
      constexpr std::array<char, 4 + 16> input = {'\x0a', '\x02', '\xc0', '\xdf', '\0', 'p', 'a', 'd', 'd', 'e',
                                                  'd',    '_',    'd',    'a',    't',  'a', '_', '1', '6', '!'};
      std::string_view payload{input.data(), 4};
      string_example<hpp_proto::non_owning_traits> msg;
      ut::expect(!read_binpb(msg, payload, hpp_proto::padded_input).ok());
    };

    "invalid_string"_test = [] {
      string_example<Traits> v;
      // invalid_string_length
      expect_read_fail("\x0a\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x10\x74\x65"sv, v);
      // invalid tag type
      expect_read_fail("\x11\x04\x74\x65\x73\x74"sv, v);
    };
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};
};

template <typename Traits = hpp_proto::default_traits>
struct bytes_example {
  Traits::bytes_t field;
  hpp_proto::optional<typename Traits::bytes_t, hpp_proto::bytes_literal<"test">{}> optional_field;
  bool operator==(const bytes_example &) const = default;
};

template <typename Traits>
auto pb_meta(const bytes_example<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &bytes_example<Traits>::field, field_option::none>,
                  hpp_proto::field_meta<2, &bytes_example<Traits>::optional_field, field_option::explicit_presence>>;

struct bytes_explicit_presence {
  std::vector<std::byte> value;
  bool operator==(const bytes_explicit_presence &) const = default;
};

auto pb_meta(const bytes_explicit_presence &)
    -> std::tuple<hpp_proto::field_meta<1, &bytes_explicit_presence::value, field_option::explicit_presence>>;

const ut::suite test_bytes = [] {
  using namespace boost::ut::operators;
  const auto verified_value = "test"_bytes;

  "bytes_explicit_presence"_test = [&] {
    expect_roundtrip_ok("\x0a\x04\x74\x65\x73\x74"sv, bytes_explicit_presence{.value = verified_value});
  };

  "bytes_example_case"_test = [&]<class Traits>() {
    "field"_test = [&] {
      expect_roundtrip_ok("\x0a\x04\x74\x65\x73\x74"sv, bytes_example<Traits>{.field = verified_value});
    };

    "optional_field"_test = [&] {
      expect_roundtrip_ok("\x12\x04\x74\x65\x73\x74"sv, bytes_example<Traits>{.optional_field = verified_value});
    };

    bytes_example<Traits> const v;
    ut::expect(std::ranges::equal(v.optional_field.value(), verified_value));
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};

  "padded_input"_test = [] {
    auto input = "\x0a\x04\x74\x65\x73\x74"_bytes;
    bytes_example<hpp_proto::non_owning_traits> msg;
    ut::expect(read_binpb(msg, input, hpp_proto::padded_input).ok());
    ut::expect(msg.field.data() == std::next(input.data(), 2));
    ut::expect(msg.field.size() == 4);
  };
};

struct repeated_int32 {
  std::vector<int32_t> integers;
  bool operator==(const repeated_int32 &) const = default;
};

auto pb_meta(const repeated_int32 &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_int32::integers, field_option::is_packed, hpp_proto::vint32_t>>;

template <typename T>
void verify_chunked_input(auto &encoded, const T &value, const std::vector<int> &sizes) {
  std::vector<std::vector<char>> segments;
  segments.resize(sizes.size());
  std::size_t len = 0;
  for (unsigned i = 0; i < sizes.size(); ++i) {
    auto begin = std::next(encoded.begin(), static_cast<std::ptrdiff_t>(len));
    auto end = std::next(begin, static_cast<std::ptrdiff_t>(sizes[i]));
    segments[i] = std::vector<char>{begin, end};
    len += sizes[i];
  }
  T decoded;
  ut::expect(hpp_proto::read_binpb(decoded, segments).ok());
  ut::expect(value == decoded);
};

template <typename T, typename... Options>
void verify_chunked_input(auto &encoded, const T &value, const std::vector<int> &sizes, Options &&...options) {
  std::vector<std::vector<char>> segments;
  segments.resize(sizes.size());
  std::size_t len = 0;
  for (unsigned i = 0; i < sizes.size(); ++i) {
    auto begin = std::next(encoded.begin(), static_cast<std::ptrdiff_t>(len));
    auto end = std::next(begin, static_cast<std::ptrdiff_t>(sizes[i]));
    segments[i] = std::vector<char>{begin, end};
    len += sizes[i];
  }
  T decoded;
  ut::expect(hpp_proto::read_binpb(decoded, segments, std::forward<Options>(options)...).ok());
  ut::expect(value == decoded);
};

auto split(auto data, int pos) {
  auto midpoint = std::next(data.begin(), pos);
  return std::array<std::vector<char>, 2>{std::vector<char>{data.begin(), midpoint},
                                          std::vector<char>{midpoint, data.end()}};
};

struct counting_memory_resource : std::pmr::memory_resource {
  std::size_t alloc_calls = 0;
  std::size_t allocated_bytes = 0;
  std::size_t dealloc_calls = 0;
  std::pmr::memory_resource *upstream = std::pmr::get_default_resource();
  counting_memory_resource() = default;
  counting_memory_resource(const counting_memory_resource &) = delete;
  counting_memory_resource &operator=(const counting_memory_resource &) = delete;
  counting_memory_resource(counting_memory_resource &&) = delete;
  counting_memory_resource &operator=(counting_memory_resource &&) = delete;
  ~counting_memory_resource() override = default;

private:
  void *do_allocate(std::size_t bytes, std::size_t alignment) override {
    ++alloc_calls;
    allocated_bytes += bytes;
    return upstream->allocate(bytes, alignment);
  }

  void do_deallocate(void *p, std::size_t bytes, std::size_t alignment) override {
    ++dealloc_calls;
    upstream->deallocate(p, bytes, alignment);
  }

  [[nodiscard]] bool do_is_equal(const std::pmr::memory_resource &other) const noexcept override {
    return this == &other;
  }
};

struct interleaved_repeated_views {
  hpp_proto::equality_comparable_span<const example> children;
  hpp_proto::equality_comparable_span<const int32_t> numbers;
  int32_t separator = 0;
  std::string_view label;
};

auto pb_meta(const interleaved_repeated_views &) -> std::tuple<
    hpp_proto::field_meta<3, &interleaved_repeated_views::separator, field_option::none, hpp_proto::vint32_t>,
    hpp_proto::field_meta<1, &interleaved_repeated_views::children>,
    hpp_proto::field_meta<4, &interleaved_repeated_views::label>,
    hpp_proto::field_meta<2, &interleaved_repeated_views::numbers, field_option::none, hpp_proto::vint64_t>>;

struct interleaved_repeated_group_views {
  hpp_proto::equality_comparable_span<const example> children;
  int32_t separator = 0;
};

auto pb_meta(const interleaved_repeated_group_views &) -> std::tuple<
    hpp_proto::field_meta<1, &interleaved_repeated_group_views::children, field_option::group>,
    hpp_proto::field_meta<2, &interleaved_repeated_group_views::separator, field_option::none, hpp_proto::vint64_t>>;

struct repeated_views_group_envelope {
  interleaved_repeated_group_views nested;
};

auto pb_meta(const repeated_views_group_envelope &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_views_group_envelope::nested, field_option::group>>;

struct merged_view_envelope {
  std::optional<interleaved_repeated_views> nested;
  interleaved_repeated_group_views group;
};

auto pb_meta(const merged_view_envelope &)
    -> std::tuple<hpp_proto::field_meta<1, &merged_view_envelope::nested>,
                  hpp_proto::field_meta<2, &merged_view_envelope::group, field_option::group>>;

struct packed_enum_view {
  using range = std::span<const ForeignEnum>;
  range values;
};

auto pb_meta(const packed_enum_view &) -> std::tuple<
    hpp_proto::field_meta<1, &packed_enum_view::values, field_option::is_packed, packed_enum_view::range>>;

struct borrowed_numbers {
  static constexpr std::array<int32_t, 1> initial{7};
  std::span<const int32_t> numbers{initial};
};

auto pb_meta(const borrowed_numbers &)
    -> std::tuple<hpp_proto::field_meta<1, &borrowed_numbers::numbers, field_option::none, hpp_proto::vint32_t>>;

struct replaced_view {
  std::variant<std::monostate, borrowed_numbers, int32_t> value;
};

auto pb_meta(const replaced_view &) -> std::tuple<
    hpp_proto::oneof_field_meta<&replaced_view::value, hpp_proto::field_meta<1, 1, field_option::explicit_presence>,
                                hpp_proto::field_meta<2, 2, field_option::explicit_presence, hpp_proto::vint32_t>>>;

template <typename Payload>
struct recursive_choice {
  // Derived variants support std::get but need not specialize std::variant_alternative.
  struct alternatives : std::variant<std::monostate, hpp_proto::indirect_view<recursive_choice>, Payload> {};
  alternatives value;
  using pb_meta = std::tuple<hpp_proto::oneof_field_meta<&recursive_choice::value,
                                                         hpp_proto::field_meta<1, 1, field_option::explicit_presence>,
                                                         hpp_proto::field_meta<2, 2, field_option::explicit_presence>>>;
};

struct repeated_view_batch {
  std::span<const interleaved_repeated_views> messages;
  std::span<const interleaved_repeated_views> groups;
  std::span<const merged_view_envelope> envelopes;
};

auto pb_meta(const repeated_view_batch &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_view_batch::messages>,
                  hpp_proto::field_meta<2, &repeated_view_batch::groups, field_option::group>,
                  hpp_proto::field_meta<3, &repeated_view_batch::envelopes>>;

struct repeated_view_maps {
  using entry = hpp_proto::map_entry<hpp_proto::vint64_t, interleaved_repeated_views>;
  using map_span = std::span<const std::pair<int32_t, interleaved_repeated_views>>;
  struct map_view : map_span {
    using map_span::map_span;
    using key_type = int32_t;
    using mapped_type = interleaved_repeated_views;
  };
  std::map<int32_t, interleaved_repeated_views> owning;
  map_span view;
  map_view keyed_view;
};

auto pb_meta(const repeated_view_maps &) -> std::tuple<
    hpp_proto::field_meta<1, &repeated_view_maps::owning, field_option::none, repeated_view_maps::entry>,
    hpp_proto::field_meta<2, &repeated_view_maps::view, field_option::none, repeated_view_maps::entry>,
    hpp_proto::field_meta<3, &repeated_view_maps::keyed_view, field_option::none, repeated_view_maps::entry>>;

struct recursive_choice_batch {
  std::span<const recursive_choice<interleaved_repeated_views>> choices;
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &recursive_choice_batch::choices>>;
};

struct repeated_view_batch_map {
  std::map<int32_t, repeated_view_batch> entries;
  using entry = hpp_proto::map_entry<hpp_proto::vint64_t, repeated_view_batch>;
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &repeated_view_batch_map::entries, field_option::none, entry>>;
};

struct shared_scalar_children {
  example first;
  std::optional<example> second;
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &shared_scalar_children::first>,
                             hpp_proto::field_meta<2, &shared_scalar_children::second>>;
};

const ut::suite test_repeated_element_capacity = [] {
  using namespace boost::ut::operators;
  using hpp_proto::pb_serializer::can_skip_element_slots;
  static_assert(can_skip_element_slots<int32_t>());
  static_assert(can_skip_element_slots<empty>());
  static_assert(can_skip_element_slots<example>());
  static_assert(can_skip_element_slots<shared_scalar_children>());
  static_assert(can_skip_element_slots<string_example<hpp_proto::non_owning_traits>>());
  static_assert(can_skip_element_slots<bytes_example<hpp_proto::non_owning_traits>>());
  static_assert(can_skip_element_slots<hpp_proto::map_entry<hpp_proto::vint64_t, std::string_view>::mutable_type>());
  static_assert(can_skip_element_slots<hpp_proto::map_entry<hpp_proto::vint64_t, nested_example>::mutable_type>());
  static_assert(can_skip_element_slots<non_owing_nested_example>());
  static_assert(can_skip_element_slots<doubly_nested_group>());
  static_assert(!can_skip_element_slots<borrowed_numbers>());
  static_assert(!can_skip_element_slots<merged_view_envelope>());
  static_assert(!can_skip_element_slots<replaced_view>());
  static_assert(!can_skip_element_slots<repeated_view_maps::entry::mutable_type>());
  static_assert(hpp_proto::concepts::variant<recursive_choice<int32_t>::alternatives>);
  // A cycle in the first alternative must not hide a repeated field in the second.
  static_assert(can_skip_element_slots<recursive_choice<nested_example>>());
  static_assert(!can_skip_element_slots<recursive_choice<interleaved_repeated_views>>());

  "reused_inline_slots_clear_both_capacity_records"_test = [] {
    using hpp_proto::pb_serializer::repeated_view_cache;
    static_assert(std::is_constructible_v<repeated_view_cache::element_slots::value_type>);
    repeated_view_cache cache;
    repeated_view_cache::element_scope scope{&cache};
    std::array<int, 2> fields{};
    for (auto &field : fields) {
      auto &record = cache.get(&field);
      record.data = &field;
      record.capacity = 8;
    }
    scope.reset();
    ut::expect(!scope.slots.has_value());
    std::array<int, 2> siblings{};
    for (auto &field : siblings) {
      const auto &record = cache.get(&field);
      ut::expect(record.data == nullptr);
      ut::expect(record.capacity == 0U);
    }
    ut::expect(!cache.fields.has_value());
  };

  "siblings_share_a_scope_but_only_revisited_fields_initialize_slots"_test = [] {
    using namespace hpp_proto::pb_serializer;
    // The caller has consumed the first tag. Only the second child has two packed runs.
    constexpr auto wire = "\x04\x12\x02\x01\x02"
                          "\x0a\x06\x12\x01\x03\x12\x01\x04"
                          "\x0a\x03\x12\x01\x05"
                          "\x0a\x00"sv;
    std::pmr::monotonic_buffer_resource arena;
    hpp_proto::pb_context context{hpp_proto::alloc_from(arena)};
    using input_archive = contiguous_input_archive<decltype(context), char>;
    struct observed_archive : input_archive {
      using input_archive::input_archive;
      std::size_t transitions = 0;
      void maybe_advance_region() {
        // Check the scope between siblings, before the next tag resets the slots.
        ut::expect(ut::fatal(view_cache->current != nullptr));
        ut::expect(view_cache->current->has_value() == (transitions == 1));
        ++transitions;
        input_archive::maybe_advance_region();
      }
    };
    observed_archive archive{wire, context};
    repeated_view_cache cache;
    archive.view_cache = &cache;
    std::vector<interleaved_repeated_views> children(4);
    std::monostate unknown;
    using meta = hpp_proto::field_meta<1, &repeated_view_batch::messages>;
    const auto result = deserialize_unpacked_repeated_elements<interleaved_repeated_views>(
        meta{}, 0x0a, children, 0, children.size(), unknown, archive);
    ut::expect(ut::fatal(result.ok()));
    ut::expect(archive.transitions == 3U);
    ut::expect(cache.current == nullptr);
    ut::expect(std::ranges::equal(children[0].numbers, std::array{1, 2}));
    ut::expect(std::ranges::equal(children[1].numbers, std::array{3, 4}));
    ut::expect(std::ranges::equal(children[2].numbers, std::array{5}));
    ut::expect(children[3].numbers.empty());
  };

  "leaf_runs_and_nested_errors_preserve_the_parent_slots"_test = []<typename T> {
    using namespace hpp_proto::pb_serializer;
    std::pmr::monotonic_buffer_resource arena;
    hpp_proto::pb_context context{hpp_proto::alloc_from(arena)};
    // The first child revisits a packed field. The second child is truncated.
    contiguous_input_archive archive{"\x06\x12\x01\x03\x12\x01\x04\x0a\x03\x10"sv, context};
    repeated_view_cache cache;
    archive.view_cache = &cache;
    {
      auto parent = make_element_scope<merged_view_envelope>(archive);
      int field = 0;
      cache.get(&field).capacity = 8;
      auto leaf = make_element_scope<T>(archive);
      leaf.reset();
      ut::expect(cache.current == &parent.slots);
      ut::expect(cache.get(&field).capacity == 8U);

      std::vector<interleaved_repeated_views> children(2);
      std::monostate unknown;
      using meta = hpp_proto::field_meta<1, &repeated_view_batch::messages>;
      const auto result = deserialize_unpacked_repeated_elements<interleaved_repeated_views>(
          meta{}, 0x0a, children, 0, children.size(), unknown, archive);
      ut::expect(result == std::errc::bad_message);
      ut::expect(std::ranges::equal(children.front().numbers, std::array{3, 4}));
      ut::expect(cache.current == &parent.slots);
      ut::expect(cache.get(&field).capacity == 8U);
      parent.reset();
      ut::expect(!parent.slots.has_value());
    }
    ut::expect(cache.current == nullptr);
  } | std::tuple<int32_t, example, recursive_choice<nested_example>>{};

  "oneof_after_recursive_alternative_merges_repeated_views_inline"_test = [] {
    // Follow the recursive alternative, then merge two occurrences of the payload.
    constexpr auto wire = "\x0a\x0a\x0a\x08\x12\x02\x10\x02\x12\x02\x10\x03"sv;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource cache;
    recursive_choice_batch result;
    ut::expect(ut::fatal(
        hpp_proto::read_binpb(result, wire, hpp_proto::alloc_from(arena), hpp_proto::cache_alloc_from(cache)).ok()));
    ut::expect(ut::fatal(result.choices.size() == 1U));
    const auto &nested = std::get<1>(result.choices.front().value);
    ut::expect(std::ranges::equal(std::get<2>(nested->value).numbers, std::array{2, 3}));
    ut::expect(cache.alloc_calls == 0U);
  };

  "independent_messages_and_groups_use_inline_capacity"_test = [](bool group) {
    constexpr std::size_t count = 256;
    std::string wire;
    for (std::size_t i = 0; i < count; ++i) {
      wire += group ? "\x13"sv : "\x0a\x0e"sv;
      // Both fields are revisited in every child.
      wire += "\x0a\x02\x08\x01\x12\x01\x02\x0a\x02\x08\x03\x12\x01\x04"sv;
      if (group) {
        wire += "\x14"sv;
      }
    }
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource cache;
    repeated_view_batch batch;
    ut::expect(ut::fatal(
        hpp_proto::read_binpb(batch, wire, hpp_proto::alloc_from(arena), hpp_proto::cache_alloc_from(cache)).ok()));
    const auto elements = group ? batch.groups : batch.messages;
    ut::expect(elements.size() == count);
    ut::expect(std::ranges::all_of(elements, [](const auto &element) {
      return std::ranges::equal(element.children, std::array{example{.i = 1}, example{.i = 3}}) &&
             std::ranges::equal(element.numbers, std::array{2, 4});
    }));
    ut::expect(cache.alloc_calls == 0U);
  } | std::array{false, true};

  "map_entries_use_inline_capacity"_test = [] {
    // Each entry merges two occurrences of its message value.
    constexpr auto wire = "\x0a\x0a\x08\x01\x12\x02\x10\x02\x12\x02\x10\x03"
                          "\x12\x0a\x08\x04\x12\x02\x10\x05\x12\x02\x10\x06"
                          "\x1a\x0a\x08\x07\x12\x02\x10\x08\x12\x02\x10\x09"sv;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource cache;
    repeated_view_maps maps;
    ut::expect(ut::fatal(
        hpp_proto::read_binpb(maps, wire, hpp_proto::alloc_from(arena), hpp_proto::cache_alloc_from(cache)).ok()));
    ut::expect(ut::fatal(maps.owning.contains(1)));
    ut::expect(std::ranges::equal(maps.owning.at(1).numbers, std::array{2, 3}));
    ut::expect(ut::fatal(maps.view.size() == 1U));
    ut::expect(maps.view.front().first == 4);
    ut::expect(std::ranges::equal(maps.view.front().second.numbers, std::array{5, 6}));
    ut::expect(ut::fatal(maps.keyed_view.size() == 1U));
    ut::expect(maps.keyed_view.front().first == 7);
    ut::expect(std::ranges::equal(maps.keyed_view.front().second.numbers, std::array{8, 9}));
    ut::expect(cache.alloc_calls == 0U);
  };

  "consecutive_map_entries_start_with_fresh_slots"_test = [] {
    // The first entry fills both slots. The next entry revisits a third field
    // in the same temporary map entry and must not spill to the fallback cache.
    constexpr auto wire = "\x0a\x0e\x08\x01\x12\x04\x0a\x00\x13\x14\x12\x04\x0a\x00\x13\x14"
                          "\x0a\x0a\x08\x02\x12\x02\x1a\x00\x12\x02\x1a\x00"sv;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource cache;
    repeated_view_batch_map batch;
    ut::expect(ut::fatal(
        hpp_proto::read_binpb(batch, wire, hpp_proto::alloc_from(arena), hpp_proto::cache_alloc_from(cache)).ok()));
    ut::expect(batch.entries.at(1).messages.size() == 2U);
    ut::expect(batch.entries.at(1).groups.size() == 2U);
    ut::expect(batch.entries.at(2).envelopes.size() == 2U);
    ut::expect(cache.alloc_calls == 0U);
  };

  "singular_merges_keep_inline_and_overflow_capacity_across_grandchildren"_test = [](bool overflow) {
    constexpr std::size_t count = 8;
    std::string element;
    for (std::size_t i = 0; i < count; ++i) {
      element += "\x0a\x06\x0a\x02\x08\x01\x10\x02"sv; // nested { children { i: 1 } numbers: 2 }
      if (overflow) {
        element += "\x13\x0b\x08\x03\x0c\x14"sv; // group { children { i: 3 } }
      }
    }
    const std::string wire = std::string{'\x1a', static_cast<char>(element.size())} + element;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource objects;
    objects.upstream = &arena;
    counting_memory_resource cache;
    repeated_view_batch batch;
    ut::expect(ut::fatal(
        hpp_proto::read_binpb(batch, wire, hpp_proto::alloc_from(objects), hpp_proto::cache_alloc_from(cache)).ok()));
    ut::expect(ut::fatal(batch.envelopes.size() == 1U));
    const auto &value = batch.envelopes.front();
    ut::expect(ut::fatal(value.nested.has_value()));
    ut::expect(value.nested->children.size() == count);
    ut::expect(value.nested->numbers.size() == count);
    ut::expect(value.group.children.size() == (overflow ? count : 0U));
    ut::expect((cache.alloc_calls > 0U) == overflow);
    ut::expect(cache.alloc_calls == cache.dealloc_calls);
    // Geometric growth takes 1 + 2 + 4 + 8 elements per field, including retired blocks.
    const auto bytes_per_run = sizeof(example) + sizeof(int32_t) + (overflow ? sizeof(example) : 0U);
    ut::expect(objects.allocated_bytes < sizeof(merged_view_envelope) + 2 * count * bytes_per_run);
  } | std::array{false, true};
};

struct repeated_word_views {
  std::span<const std::string_view> words;
  std::int32_t suffix = 0;
  using pb_meta =
      std::tuple<hpp_proto::field_meta<1, &repeated_word_views::words>,
                 hpp_proto::field_meta<2, &repeated_word_views::suffix, field_option::none, hpp_proto::vint64_t>>;
};

struct repeated_byte_views {
  std::span<const hpp_proto::bytes_view> parts;
  int32_t suffix = 0;
  using pb_meta =
      std::tuple<hpp_proto::field_meta<1, &repeated_byte_views::parts>,
                 hpp_proto::field_meta<2, &repeated_byte_views::suffix, field_option::none, hpp_proto::vint64_t>>;
};

struct word_list {
  std::span<const std::string_view> words;
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &word_list::words>>;
};

struct word_list_envelope {
  word_list nested;
  std::string_view suffix;
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &word_list_envelope::nested>,
                             hpp_proto::field_meta<2, &word_list_envelope::suffix>>;
};

struct high_numbered_word_views {
  std::span<const std::string_view> words;
  std::string_view suffix;
  using pb_meta = std::tuple<hpp_proto::field_meta<16, &high_numbered_word_views::words>,
                             hpp_proto::field_meta<32, &high_numbered_word_views::suffix>>;
};

struct append_only_unknown_traits : hpp_proto::default_traits {
  struct unknown_fields_range_t : std::vector<std::byte> {
    void resize(std::size_t) = delete;
    void append_raw_data(std::span<const std::byte> bytes) { insert(end(), bytes.begin(), bytes.end()); }
  };
};

struct append_only_unknown_message {
  hpp_proto::pb_unknown_fields<append_only_unknown_traits> unknown_fields_;
  using pb_meta = std::tuple<hpp_proto::field_meta<UINT32_MAX, &append_only_unknown_message::unknown_fields_>>;
};

struct mixed_repeated_views {
  std::span<const int32_t> numbers;
  std::span<const uint32_t> fixed;
  std::span<const int32_t> high;
  using pb_meta =
      std::tuple<hpp_proto::field_meta<1, &mixed_repeated_views::numbers, field_option::none, hpp_proto::vint64_t>,
                 hpp_proto::field_meta<2, &mixed_repeated_views::fixed, field_option::is_packed>,
                 hpp_proto::field_meta<17, &mixed_repeated_views::high, field_option::none, hpp_proto::vint64_t>>;
};

const ut::suite test_repeated_view_allocation_growth = [] {
  using namespace boost::ut::operators;
  "lazy_tracking_table_is_only_allocated_on_revisit"_test = [] {
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource resource;
    resource.upstream = &arena;
    counting_memory_resource cache;
    interleaved_repeated_views value;
    hpp_proto::pb_context context{hpp_proto::alloc_from(resource), hpp_proto::cache_alloc_from(cache)};
    ut::expect(ut::fatal(hpp_proto::read_binpb(value, "\x0a\x02\x08\x01"sv, context).ok()));
    ut::expect(resource.alloc_calls == 1U);
    ut::expect(resource.allocated_bytes == sizeof(example));
    ut::expect(cache.alloc_calls == 0U);
    resource.alloc_calls = 0;
    resource.allocated_bytes = 0;
    ut::expect(ut::fatal(hpp_proto::read_binpb(value, "\x0a\x02\x08\x01\x18\x01\x0a\x02\x08\x02"sv, context).ok()));
    ut::expect(value.children.size() == 2U);
    ut::expect(resource.alloc_calls == 2U);
    ut::expect(resource.allocated_bytes == 3 * sizeof(example));
    ut::expect(cache.alloc_calls > 0U);
    ut::expect(cache.alloc_calls == cache.dealloc_calls);
  };

  "capacity_tracking_fits_exact_object_arena"_test = [](bool explicit_cache) {
    alignas(int32_t) std::array<std::byte, 3 * sizeof(int32_t)> storage{};
    std::pmr::monotonic_buffer_resource arena(storage.data(), storage.size(), std::pmr::null_memory_resource());
    counting_memory_resource cache;
    interleaved_repeated_views value;
    constexpr auto wire = "\x10\x01\x18\x01\x10\x02"sv;
    if (explicit_cache) {
      ut::expect(ut::fatal(
          hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(arena), hpp_proto::cache_alloc_from(cache)).ok()));
      ut::expect(cache.alloc_calls > 0U);
      ut::expect(cache.alloc_calls == cache.dealloc_calls);
    } else {
      ut::expect(ut::fatal(hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(arena)).ok()));
    }
    ut::expect(std::ranges::equal(value.numbers, std::array{1, 2}));
  } | std::array{false, true};

  "duplicate_singular_messages_and_groups_share_capacity_across_merges"_test = [](bool chunked) {
    constexpr std::size_t count = 1024;
    std::string wire;
    for (std::size_t i = 0; i < count; ++i) {
      wire += "\x0a\x04\x0a\x02\x08\x01"sv; // nested { children { i: 1 } }
      wire += "\x13\x0b\x08\x02\x0c\x14"sv; // group { children { i: 2 } }
    }
    merged_view_envelope value;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource resource;
    resource.upstream = &arena;
    if (chunked) {
      const std::string_view bytes{wire};
      const std::array chunks{bytes.substr(0, 101), bytes.substr(101)};
      ut::expect(ut::fatal(hpp_proto::read_binpb(value, chunks, hpp_proto::alloc_from(resource)).ok()));
    } else {
      ut::expect(ut::fatal(hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(resource)).ok()));
    }
    ut::expect(ut::fatal(value.nested.has_value()));
    ut::expect(value.nested->children.size() == count);
    ut::expect(value.group.children.size() == count);
    ut::expect(std::ranges::all_of(value.nested->children, [](auto child) { return child == example{.i = 1}; }));
    ut::expect(std::ranges::all_of(value.group.children, [](auto child) { return child == example{.i = 2}; }));
    ut::expect(resource.allocated_bytes < 8 * count * sizeof(example)) << resource.allocated_bytes;
  } | std::array{false, true};

  "replacing_a_oneof_invalidates_its_previous_storage"_test = [] {
    replaced_view value;
    std::pmr::monotonic_buffer_resource arena;
    // Recreate the child at the same address with its original borrowed default.
    constexpr auto wire = "\x0a\x02\x08\x01\x10\x00\x0a\x02\x08\x02"sv;
    ut::expect(ut::fatal(hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(arena)).ok()));
    ut::expect(ut::fatal(std::holds_alternative<borrowed_numbers>(value.value)));
    const auto numbers = std::get<borrowed_numbers>(value.value).numbers;
    ut::expect(std::ranges::equal(numbers, std::array{7, 2}));
    ut::expect(numbers.data() != borrowed_numbers::initial.data());
  };

  "packed_enum_metadata_can_name_the_view_type"_test = [] {
    packed_enum_view value;
    std::pmr::monotonic_buffer_resource arena;
    ut::expect(
        ut::fatal(hpp_proto::read_binpb(value, "\x0a\x01\x01\x0a\x01\x02"sv, hpp_proto::alloc_from(arena)).ok()));
    ut::expect(std::ranges::equal(value.values, std::array{ForeignEnum::FOO, ForeignEnum::BAR}));
  };

  "lazy_tracking_closed_enums_empty_runs_and_packed_segments"_test = [](bool chunked) {
    std::string wire;
    for (int i = 0; i < 512; ++i) {
      // Invalid-only runs initially leave the destination empty. Mix packed,
      // unpacked, empty packed blocks, and an intervening singular field.
      const char value = static_cast<char>(i < 3 ? 4 : 1 + (i % 4));
      wire += "\x1a\x00\x1a\x01"sv;
      wire += value;
      wire += "\x10\x01\x08"sv;
      wire += value;
      wire += "\x18"sv;
      wire += value;
    }
    closed_enum_message<> owning;
    ut::expect(ut::fatal(hpp_proto::read_binpb(owning, wire).ok()));
    closed_enum_message<hpp_proto::non_owning_traits> view;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource resource;
    resource.upstream = &arena;
    if (chunked) {
      std::vector<std::span<const char>> chunks;
      for (const auto &byte : wire)
        chunks.emplace_back(&byte, 1);
      ut::expect(ut::fatal(hpp_proto::read_binpb(view, chunks, hpp_proto::alloc_from(resource)).ok()));
    } else {
      ut::expect(ut::fatal(hpp_proto::read_binpb(view, wire, hpp_proto::alloc_from(resource)).ok()));
    }
    ut::expect(std::ranges::equal(view.expanded_repeated_field, owning.expanded_repeated_field));
    ut::expect(std::ranges::equal(view.packed_repeated_field, owning.packed_repeated_field));
    ut::expect(view.foreign_enum_field == owning.foreign_enum_field);
    ut::expect(resource.allocated_bytes < 8 * 1536 * sizeof(ForeignEnum));
  } | std::array{false, true};

  "short_repeated_fields_fall_back_at_the_first_unconfirmed_value"_test = [](bool chunked) {
    std::string prefix;
    for (int i = 0; i < 12; ++i) {
      prefix += "\x0a\x01x"sv;
    }
    for (const auto tail : {"\x0a\x00"sv, "\x0a\x81\x00y"sv, "\x8a\x00\x01y"sv, "\x0a\x01y\x10\x07"sv, "\x0a"sv,
                            "\x0a\x80"sv, "\x0a\x02y"sv}) {
      const auto wire = prefix + std::string{tail};
      std::pmr::monotonic_buffer_resource arena;
      repeated_word_views value;
      auto decode = [&](const auto &input) {
        return hpp_proto::read_binpb(value, input, hpp_proto::alloc_from(arena));
      };
      std::vector<std::span<const char>> chunks;
      for (const char &byte : wire) {
        chunks.emplace_back(&byte, 1);
      }
      const auto result = chunked ? decode(chunks) : decode(wire);
      if (tail == "\x0a"sv || tail == "\x0a\x80"sv || tail == "\x0a\x02y"sv) {
        ut::expect(!result.ok());
        continue;
      }
      ut::expect(ut::fatal(result.ok()));
      ut::expect(ut::fatal(value.words.size() == 13U));
      ut::expect(std::ranges::all_of(value.words.first(12), [](std::string_view s) { return s == "x"sv; }));
      ut::expect(value.words.back() == (tail == "\x0a\x00"sv ? ""sv : "y"sv));
      ut::expect(value.suffix == (tail.ends_with("\x10\x07"sv) ? 7 : 0));
    }
  } | std::array{false, true};

  "repeated_bytes_cross_the_single_byte_length_boundary"_test = [](bool padded) {
    // Fill payloads with tag and continuation bytes so a wrong skip is visible.
    const std::string short_part(127, '\x0a');
    const std::string long_part(128, '\x80');
    std::string wire{"\x0a\x01x\x0a\x7f"sv};
    wire += short_part;
    wire += "\x0a\x80\x01"sv;
    wire += long_part;
    wire += "\x0a\x01y\x10\x07"sv;
    const auto size = wire.size();
    if (padded) {
      wire.append(16, '\0');
    }
    const std::string_view input{wire.data(), size};
    std::pmr::monotonic_buffer_resource arena;
    repeated_byte_views value;
    const auto alloc = hpp_proto::alloc_from(arena);
    const auto result = padded ? hpp_proto::read_binpb(value, input, alloc, hpp_proto::padded_input)
                               : hpp_proto::read_binpb(value, input, alloc);
    ut::expect(ut::fatal(result.ok()));
    ut::expect(ut::fatal(value.parts.size() == 4U));
    ut::expect(std::ranges::equal(value.parts[0], "x"_bytes));
    ut::expect(std::ranges::equal(value.parts[1], std::as_bytes(std::span{short_part})));
    ut::expect(std::ranges::equal(value.parts[2], std::as_bytes(std::span{long_part})));
    ut::expect(std::ranges::equal(value.parts[3], "y"_bytes));
    ut::expect(value.suffix == 7);
  } | std::array{false, true};

  "single_run_of_scalar_children_uses_one_allocation"_test = [] {
    std::string wire;
    constexpr int32_t count = 16;
    for (int32_t i = 1; i <= count; ++i) {
      wire += "\x0a\x02\x08"sv;
      wire.push_back(static_cast<char>(i));
    }
    wire += "\x18\x07"sv;

    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource objects;
    objects.upstream = &arena;
    counting_memory_resource cache;
    interleaved_repeated_views value;
    ut::expect(ut::fatal(
        hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(objects), hpp_proto::cache_alloc_from(cache)).ok()));
    ut::expect(std::ranges::equal(value.children, std::views::iota(1, count + 1), {}, &example::i));
    ut::expect(value.separator == 7);
    ut::expect(objects.alloc_calls == 1U);
    ut::expect(objects.allocated_bytes == count * sizeof(example));
    ut::expect(cache.alloc_calls == 0U);
  };

  "short_repeated_fields_stop_at_nested_message_boundary"_test = [](bool truncated) {
    std::string wire{truncated ? "\x0a\x25"sv : "\x0a\x24"sv};
    for (int i = 0; i < 12; ++i) {
      wire += "\x0a\x01x"sv;
    }
    if (truncated) {
      wire += "\x0a"sv;
    }
    // The parent's tag would be a valid 18-byte length if the child read past its end.
    wire += "\x12\x11"
            "abcdefghijklmnopq"sv;
    std::pmr::monotonic_buffer_resource arena;
    word_list_envelope value;
    const auto result = hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(arena));
    if (truncated) {
      ut::expect(!result.ok());
    } else {
      ut::expect(ut::fatal(result.ok()));
      ut::expect(value.nested.words.size() == 12U);
      ut::expect(value.suffix == "abcdefghijklmnopq"sv);
    }
  } | std::array{false, true};

  "short_repeated_fields_with_two_byte_tags"_test = [] {
    std::string prefix;
    for (int i = 0; i < 12; ++i) {
      prefix += "\x82\x01\x01x"sv;
    }
    // Field 32 shares the first tag byte with field 16.
    for (const auto tail : {"\x82\x01\x01y"sv, "\x82\x81\x00\x01y"sv, "\x82\x01\x81\x00y"sv,
                            "\x82\x01\x01y\x82\x02\x01z"sv, "\x82"sv, "\x82\x01"sv, "\x82\x01\x02y"sv}) {
      const auto wire = prefix + std::string{tail};
      std::pmr::monotonic_buffer_resource arena;
      high_numbered_word_views value;
      const auto result = hpp_proto::read_binpb(value, wire, hpp_proto::alloc_from(arena));
      if (tail.size() < 4 || tail == "\x82\x01\x02y"sv) {
        ut::expect(!result.ok());
        continue;
      }
      ut::expect(ut::fatal(result.ok()));
      ut::expect(ut::fatal(value.words.size() == 13U));
      ut::expect(value.words.back() == "y"sv);
      ut::expect(value.suffix == (tail.ends_with('z') ? "z"sv : ""sv));
    }
  };

  "append_only_unknown_fields_preserve_wire_bytes"_test = [] {
    constexpr auto wire = "\x08\x07\x12\x01x"_bytes;
    append_only_unknown_message value;
    ut::expect(ut::fatal(hpp_proto::read_binpb(value, std::span<const std::byte>{wire}).ok()));
    ut::expect(std::ranges::equal(value.unknown_fields_.fields, std::span<const std::byte>{wire}));
  };

  "arena_vector_publishes_capacity_on_storage_changes"_test = [] {
    const std::array<int32_t, 3> borrowed = {1, 2, 3};
    // A span-derived view can use a narrower size type than the adapter.
    struct narrow_view : std::span<const int32_t> {
      using span::span;
      [[nodiscard]] constexpr std::uint32_t size() const noexcept { return static_cast<std::uint32_t>(span::size()); }
    };
    narrow_view view{borrowed};
    std::pmr::monotonic_buffer_resource arena;
    hpp_proto::pb_context context{hpp_proto::alloc_from(arena)};
    hpp_proto::detail::arena_vector_storage storage;
    auto adapter = hpp_proto::detail::arena_vector{view, context, storage};
    static_assert(std::is_trivially_destructible_v<decltype(adapter)>);
    adapter.resize(2);
    ut::expect(std::ranges::equal(view, std::array{1, 2}));
    ut::expect(view.data() != borrowed.data());
    ut::expect(storage.data == view.data() && storage.capacity == 2U);
    adapter.reserve(4);
    ut::expect(storage.data == view.data() && storage.capacity == 4U);
    const auto *reserved = view.data();
    adapter.resize(3);
    adapter[2] = 7;
    ut::expect(view.data() == reserved && storage.capacity == 4U);
    ut::expect(std::ranges::equal(view, std::array{1, 2, 7}));
    const std::array replacement = {7, 8, 9, 10, 11};
    adapter.assign_range(replacement);
    ut::expect(std::ranges::equal(view, replacement));
    ut::expect(storage.data == view.data() && storage.capacity >= replacement.size());
    adapter.clear();
    ut::expect(view.empty() && storage.data == nullptr && storage.capacity == 0U);
    ut::expect(std::ranges::equal(borrowed, std::array{1, 2, 3}));
  };

  "repeated_views_accept_mixed_tag_lengths_and_fixed_runs"_test = [](bool chunked) {
    // The second occurrence of field 1 has an overlong tag. Field 17 needs two bytes.
    constexpr auto wire = "\x08\x01\x88\x00\x02\x08\x03"
                          "\x12\x08\x01\x00\x00\x00\x02\x00\x00\x00"
                          "\x88\x01\x04\x88\x01\x05"
                          "\x12\x04\x03\x00\x00\x00"sv;
    std::pmr::monotonic_buffer_resource arena;
    mixed_repeated_views value;
    auto decode = [&](const auto &data) { return hpp_proto::read_binpb(value, data, hpp_proto::alloc_from(arena)); };
    if (chunked) {
      std::vector<std::span<const char>> chunks;
      for (const char &byte : wire) {
        chunks.emplace_back(&byte, 1);
      }
      ut::expect(ut::fatal(decode(chunks).ok()));
    } else {
      ut::expect(ut::fatal(decode(wire).ok()));
    }
    ut::expect(std::ranges::equal(value.numbers, std::array{1, 2, 3}));
    ut::expect(std::ranges::equal(value.fixed, std::array{1U, 2U, 3U}));
    ut::expect(std::ranges::equal(value.high, std::array{4, 5}));
  } | std::array{false, true};

  "arena_vector_untracked_growth_remains_exact"_test = [] {
    const std::array<int32_t, 1> borrowed = {7};
    std::span<const int32_t> view{borrowed};
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource resource;
    resource.upstream = &arena;
    hpp_proto::pb_context context{hpp_proto::alloc_from(resource)};
    auto adapter = hpp_proto::detail::arena_vector{view, context};
    adapter.resize(2);
    adapter[1] = 9;
    adapter.resize(3);
    ut::expect(resource.alloc_calls == 2U);
    ut::expect(resource.allocated_bytes == 5 * sizeof(int32_t));
    ut::expect(view[0] == 7 && view[1] == 9);
    ut::expect(view.data() != borrowed.data());
    ut::expect(borrowed[0] == 7);
  };

  "interleaved_repeated_views_use_linear_memory"_test = [](bool chunked) {
    constexpr std::size_t count = 512;
    std::string encoded = "\x18\x07\x22\x02ok";
    for (std::size_t i = 0; i < count; ++i) {
      encoded += "\x0a\x02\x08\x01"sv; // child { i: 1 }
      // Both packed and unpacked occurrences append to the same scalar field.
      encoded += i % 2 == 0 ? "\x10\x02"sv : "\x12\x01\x02"sv;
    }

    interleaved_repeated_views value;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource resource;
    resource.upstream = &arena;
    if (chunked) {
      std::vector<std::span<const char>> chunks;
      for (const auto &byte : encoded) {
        chunks.emplace_back(&byte, 1);
      }
      ut::expect(ut::fatal(hpp_proto::read_binpb(value, chunks, hpp_proto::alloc_from(resource)).ok()));
    } else {
      ut::expect(ut::fatal(hpp_proto::read_binpb(value, encoded, hpp_proto::alloc_from(resource)).ok()));
    }
    ut::expect(value.children.size() == count);
    ut::expect(value.numbers.size() == count);
    ut::expect(value.separator == 7);
    ut::expect(value.label == "ok");
    ut::expect(std::ranges::all_of(value.children, [](auto child) { return child == example{.i = 1}; }));
    ut::expect(std::ranges::all_of(value.numbers, [](auto number) { return number == 2; }));
    // Includes spare capacity and retired arena blocks, but must stay linear in the result size.
    ut::expect(resource.allocated_bytes < 8 * count * (sizeof(example) + sizeof(int32_t))) << resource.allocated_bytes;
  } | std::array{false, true};

  "interleaved_repeated_groups_use_linear_memory"_test = [] {
    constexpr std::size_t count = 512;
    std::string encoded = "\x0b"; // enclosing group
    for (std::size_t i = 0; i < count; ++i) {
      encoded += "\x0b\x08\x01\x0c\x10\x02"sv; // child group, then separator
    }
    encoded += "\x0c";
    repeated_views_group_envelope value;
    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource resource;
    resource.upstream = &arena;
    ut::expect(ut::fatal(hpp_proto::read_binpb(value, encoded, hpp_proto::alloc_from(resource)).ok()));
    ut::expect(value.nested.children.size() == count);
    ut::expect(value.nested.separator == 2);
    ut::expect(std::ranges::all_of(value.nested.children, [](auto child) { return child == example{.i = 1}; }));
    ut::expect(resource.allocated_bytes < 8 * count * sizeof(example)) << resource.allocated_bytes;
  };

  "repeated_view_capacity_does_not_escape_a_decode"_test = [] {
    const std::array<example, 1> initial_children = {example{.i = 7}};
    const std::array<int32_t, 1> initial_numbers = {9};
    interleaved_repeated_views value{initial_children, initial_numbers};
    std::pmr::monotonic_buffer_resource arena;
    hpp_proto::pb_context context{hpp_proto::alloc_from(arena)};
    constexpr auto encoded = "\x0a\x02\x08\x01\x10\x02\x0a\x02\x08\x01\x12\x01\x02"sv;
    // The internal decoder merges into existing fields (as it does for duplicate
    // singular submessages). Its first allocation must copy borrowed storage.
    ut::expect(ut::fatal(hpp_proto::pb_serializer::deserialize(value, encoded, context).ok()));
    const auto snapshot = value;
    ut::expect(ut::fatal(hpp_proto::pb_serializer::deserialize(value, encoded, context).ok()));
    ut::expect(snapshot.children.size() == 3U);
    ut::expect(snapshot.numbers.size() == 3U);
    ut::expect(value.children.size() == 5U);
    ut::expect(value.numbers.size() == 5U);
    ut::expect(value.children.data() != snapshot.children.data());
    ut::expect(value.numbers.data() != snapshot.numbers.data());
    ut::expect(value.children.front() == initial_children.front());
    ut::expect(value.numbers.front() == initial_numbers.front());
    ut::expect(
        std::ranges::all_of(value.children | std::views::drop(1), [](auto child) { return child == example{.i = 1}; }));
    ut::expect(std::ranges::all_of(value.numbers | std::views::drop(1), [](auto number) { return number == 2; }));
    ut::expect(initial_children.front() == example{.i = 7});
    ut::expect(initial_numbers.front() == 9);
  };
};

const ut::suite test_chunked_byte_range = [] {
  "empty_with_chunked_input"_test = [] {
    empty value;
    std::vector<std::span<char>> segments;
    ut::expect(hpp_proto::read_binpb(value, segments).ok());
  };

  "bytes_with_chunked_input"_test = [] {
    bytes_example<hpp_proto::default_traits> value;
    value.field.resize(128);
    for (int i = 0; i < 128; ++i) {
      value.field[i] = std::byte(i);
    }

    std::vector<char> encoded;
    ut::expect(hpp_proto::write_binpb(value, encoded).ok());
    ut::expect(encoded.size() == 131);

    verify_chunked_input(encoded, value, {48, 48, 25, 10});
    verify_chunked_input(encoded, value, {48, 0, 48, 25, 10});
    verify_chunked_input(encoded, value, {10, 48, 25, 48});
    verify_chunked_input(encoded, value, {25, 48, 10, 48});
    verify_chunked_input(encoded, value, {48, 25, 10, 48});
    verify_chunked_input(encoded, value, {10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 31});
  };

  "packed_int32_with_chunked_input"_test = [] {
    repeated_int32 value;
    value.integers.resize(32);
    // NOLINTNEXTLINE(modernize-use-ranges)
    std::iota(value.integers.begin(), value.integers.end(), -15);
    std::vector<char> encoded;
    ut::expect(hpp_proto::write_binpb(value, encoded).ok());

    expect_roundtrip_ok(encoded, value);
    verify_chunked_input(encoded, value, {90, 10, 70});
  };

  "chunked_input_uses_cache_alloc_from_for_temp_buffers"_test = [] {
    bytes_example<hpp_proto::default_traits> value;
    value.field.resize(128);
    for (int i = 0; i < 128; ++i) {
      value.field[i] = std::byte(i);
    }
    std::vector<char> encoded;
    ut::expect(hpp_proto::write_binpb(value, encoded).ok());

    counting_memory_resource cache_resource;
    verify_chunked_input(encoded, value, std::vector<int>(encoded.size(), 1),
                         hpp_proto::cache_alloc_from(cache_resource));
    ut::expect(cache_resource.alloc_calls > 0U);
  };

  "chunked_input_cache_alloc_from_takes_precedence_over_alloc_from"_test = [] {
    bytes_example<hpp_proto::default_traits> value;
    value.field.resize(128);
    for (int i = 0; i < 128; ++i) {
      value.field[i] = std::byte(i);
    }
    std::vector<char> encoded;
    ut::expect(hpp_proto::write_binpb(value, encoded).ok());

    counting_memory_resource cache_resource;
    counting_memory_resource object_resource;
    verify_chunked_input(encoded, value, std::vector<int>(encoded.size(), 1),
                         hpp_proto::cache_alloc_from(cache_resource), hpp_proto::alloc_from(object_resource));
    ut::expect(cache_resource.alloc_calls > 0U);
    ut::expect(object_resource.alloc_calls == 0U);
  };

  "invalid_packed_int32_with_chunked_input"_test = [] {
    repeated_int32 value;

    using namespace std::string_literals;
    // invalid int32 in the middle
    expect_read_fail(split("\x0a\x13\x01\x82\x80\x80\x80\x81\x80\x81\x81\x81\x81\x81\x01\x01\x01\x81\x81\x81\x00"s, 18),
                     value);

    // no valid int32 in slope area
    expect_read_fail(split("\x0a\x13\x81\x82\x80\x80\x80\x81\x80\x81\x81\x81\x81\x81\x81\x81\x81\x81\x81\x81\x00"s, 18),
                     value);
  };

  "packed_sint32_with_chunked_input"_test = [] {
    repeated_sint32<> value;
    value.integers.resize(32);
    std::iota(value.integers.begin(), value.integers.begin() + 16, INT32_MAX - 16);
    std::iota(value.integers.begin() + 16, value.integers.end(), INT32_MIN);
    std::vector<char> encoded;
    ut::expect(hpp_proto::write_binpb(value, encoded).ok());

    expect_roundtrip_ok(encoded, value);
    const int len = static_cast<int>(encoded.size());
    const int s = (len - 10) / 2;
    verify_chunked_input(encoded, value, {s, 10, len - 10 - s});
  };

  "packed_overlong_bool_with_chunked_input"_test = [] {
    auto encoded = "\x0a\x12\x01\x02\x00\x80\x10\x81\x00\x01\x01\x01\x01\x01\x01\x01\x01\x81\x81\x01"sv;
    expect_read_ok(split(encoded, 18), repeated_bool{{true, true, false, true, true, true, true, true, true, true, true,
                                                      true, true, true}});
  };

  "invalid_packed_bool_with_chunked_input"_test = [] {
    repeated_bool<> value;
    using namespace std::string_literals;
    // non-terminated packed bool
    expect_read_fail(split("\x0a\x12\x01\x02\x00\x80\x10\x81\x00\x01\x01\x01\x01\x01\x01\x01\x01\x81\x81\x81"s, 18),
                     value);

    // invalid bool in the middle
    expect_read_fail(split("\x0a\x13\x01\x82\x80\x80\x80\x81\x80\x81\x81\x81\x81\x81\x01\x01\x01\x81\x81\x81\x00"s, 18),
                     value);
    // no valid bool in slope area
    expect_read_fail(split("\x0a\x13\x81\x82\x80\x80\x80\x81\x80\x81\x81\x81\x81\x81\x81\x81\x81\x81\x81\x81\x00"s, 18),
                     value);
  };

  "unterminated_varint_with_chunked_input"_test = [] {
    varint_example value;
    std::array<std::vector<char>, 2> segments{std::vector<char>{'\x08', '\x80'}, std::vector<char>{}};
    expect_read_fail(segments, value);
  };

  "skip_group"_test = [] {
    repeated_bool<> value;
    using namespace std::string_literals;
    ut::expect(
        hpp_proto::read_binpb(
            value,
            split(
                "\x1b\x0a\x08\x0a\x04\x62\x6c\x75\x65\x10\x01\x0a\x09\x0a\x05\x67\x72\x65\x65\x6e\x10\x02\x0a\x07\x0a\x03\x72\x65\x64\x10\x00\x1c"s,
                18))
            .ok());
    expect_read_fail(
        split(
            "\x1b\x0a\x08\x0a\x04\x62\x6c\x75\x65\x10\x01\x0a\x09\x0a\x05\x67\x72\x65\x65\x6e\x10\x02\x0a\x07\x0a\x03\x72\x65\x64\x10\x00"s,
            18),
        value);
  };
};

template <typename Traits = hpp_proto::default_traits>
struct repeated_strings {
  Traits::template repeated_t<typename Traits::string_t> values;
  bool operator==(const repeated_strings &) const = default;
};

template <typename Traits>
auto pb_meta(const repeated_strings<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &repeated_strings<Traits>::values, field_option::utf8_validation>>;

using namespace std::literals;

const ut::suite test_repeated_strings = [] {
  using namespace boost::ut::operators;
  "invalid_repeated_strings"_test = [] {
    repeated_strings<hpp_proto::default_traits> value;
    expect_read_fail("\x0a\x03\x61\x62"sv, value);
    expect_read_fail("\x0a\x02\xc0\xdf"sv, value);

    value.values.emplace_back("\xc0\xdf");
    ut::expect(!hpp_proto::write_binpb(value).has_value());
  };

  "repeated_strings_case"_test = []<class Traits> {
    using element_type = Traits::string_t;
    auto make_repeated = []<typename Elem, std::size_t N>(const std::array<Elem, N> &values) {
      using repeated_t = Traits::template repeated_t<Elem>;
      if constexpr (std::same_as<Traits, hpp_proto::non_owning_traits>) {
        return repeated_t{values};
      } else {
        return repeated_t{values.begin(), values.end()};
      }
    };

    std::array<element_type, 2> values = {"abc", "def"};
    repeated_strings<Traits> msg{.values = make_repeated(values)};
    expect_roundtrip_ok("\x0a\x03\x61\x62\x63\x0a\x03\x64\x65\x66"sv, msg);
  } | std::tuple<hpp_proto::default_traits, hpp_proto::non_owning_traits>{};
};

struct optional_bools {
  hpp_proto::optional<bool> false_defaulted;
  hpp_proto::optional<bool, true> true_defaulted;
  bool operator==(const optional_bools &) const = default;
};

auto pb_meta(const optional_bools &) -> std::tuple<
    hpp_proto::field_meta<1, &optional_bools::false_defaulted, field_option::explicit_presence>,
    hpp_proto::field_meta<2, &optional_bools::true_defaulted, field_option::explicit_presence, bool, true>>;

const ut::suite test_optional_bools = [] {
  "empty_optional_bools"_test = [] {
    std::vector<char> const data;
    expect_roundtrip_ok(data, optional_bools{});
  };

  "optional_bools_all_true"_test = [] {
    expect_roundtrip_ok("\x08\x01\x10\x01"sv, optional_bools{.false_defaulted = true, .true_defaulted = true});
  };

  "optional_bools_all_false"_test = [] {
    expect_roundtrip_ok("\x08\x00\x10\x00"sv, optional_bools{.false_defaulted = false, .true_defaulted = false});
  };
};

struct oneof_example {
  std::variant<std::monostate, std::string, int32_t, color_t, example> value;
  bool operator==(const oneof_example &) const = default;
};

auto pb_meta(const oneof_example &) -> std::tuple<
    hpp_proto::oneof_field_meta<&oneof_example::value, hpp_proto::field_meta<1, 1, field_option::explicit_presence>,
                                hpp_proto::field_meta<2, 2, field_option::explicit_presence, hpp_proto::vint64_t>,
                                hpp_proto::field_meta<3, 3, field_option::explicit_presence>,
                                hpp_proto::field_meta<4, 4, field_option::explicit_presence>>>;

static_assert(hpp_proto::pb_serializer::can_skip_element_slots<oneof_example>());

const ut::suite test_oneof = [] {
  "empty_oneof_example"_test = [] { expect_roundtrip_ok(""sv, oneof_example{}); };

  "string_oneof_example"_test = [] {
    expect_roundtrip_ok("\x0a\x04\x74\x65\x73\x74"sv, oneof_example{.value = "test"});
  };

  "integer_oneof_example_5"_test = [] { expect_roundtrip_ok("\x10\x05"sv, oneof_example{.value = 5}); };
  "integer_oneof_example_0"_test = [] { expect_roundtrip_ok("\x10\x00"sv, oneof_example{.value = 0}); };

  "enum_oneof_example"_test = [] { expect_roundtrip_ok("\x18\x02"sv, oneof_example{.value = color_t::green}); };
  "oneof_message_example"_test = [] {
    expect_roundtrip_ok("\x22\x02\x08\x01"s, oneof_example{.value = example{.i = 1}});
    expect_read_ok("\x22\x02\x08\x01\x22\x02\x10\x02"s, oneof_example{.value = example{.i = 1, .j = 2}});
  };
};

const boost::ut::suite overflow_tests = [] {
  using namespace boost::ut;
  "serialize_huge_message_fails_safely"_test = [] {
    bytes_example<hpp_proto::non_owning_traits> msg;
    const auto max_size = static_cast<std::size_t>(std::numeric_limits<int32_t>::max());
    // Use a non-null pointer to avoid UBSan error "applying non-zero offset to null pointer"
    // The pointer is invalid but shouldn't be dereferenced if the size check fails early.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
    const auto *fake_ptr = reinterpret_cast<const std::byte *>(static_cast<uintptr_t>(16));
    msg.field = hpp_proto::bytes_view{fake_ptr, max_size};

    std::vector<std::byte> buffer;

    // Attempt serialization
    auto result = write_binpb(msg, buffer);

    // Expect failure due to value_too_large (message > 2GB)
    expect(!result.ok());
    expect(result == std::errc::value_too_large);

    // Ensure buffer was not resized/touched
    expect(buffer.empty());
  };
};

template <typename Traits = hpp_proto::default_traits>
struct extension_example {
  using hpp_proto_traits_type = Traits;
  int32_t int_value = {};
  hpp_proto::pb_extensions<Traits> unknown_fields_;

  [[nodiscard]] hpp_proto::status get_extension(auto &ext, hpp_proto::concepts::is_option_type auto &&...option) const {
    return ext.get_from(*this, option...);
  }

  [[nodiscard]] hpp_proto::status set_extension(auto &&ext, hpp_proto::concepts::is_option_type auto &&...option) {
    return ext.set_to(*this, option...);
  }

  [[nodiscard]] bool has_extension(auto &&ext) const { return ext.in(*this); }

  bool operator==(const extension_example &) const = default;
};

template <typename Traits>
auto pb_meta(const extension_example<Traits> &) -> std::tuple<
    hpp_proto::field_meta<1, &extension_example<Traits>::int_value, field_option::none, hpp_proto::vint64_t>,
    hpp_proto::field_meta<UINT32_MAX, &extension_example<Traits>::unknown_fields_>>;

template <typename Traits = hpp_proto::default_traits>
struct closed_enum_extension_child {
  std::optional<ForeignEnum> foreign_enum_field;
  hpp_proto::pb_extensions<Traits> unknown_fields_;
  bool operator==(const closed_enum_extension_child &) const = default;
};

template <typename Traits>
auto pb_meta(const closed_enum_extension_child<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &closed_enum_extension_child<Traits>::foreign_enum_field,
                                        field_option::explicit_presence | field_option::closed_enum>,
                  hpp_proto::field_meta<UINT32_MAX, &closed_enum_extension_child<Traits>::unknown_fields_>>;

static_assert(
    hpp_proto::pb_serializer::can_skip_element_slots<closed_enum_extension_child<hpp_proto::non_owning_traits>>());

template <typename Child>
struct optional_extension_child {
  std::optional<Child> child;
  bool operator==(const optional_extension_child &) const = default;
};

template <typename Child>
auto pb_meta(const optional_extension_child<Child> &)
    -> std::tuple<hpp_proto::field_meta<1, &optional_extension_child<Child>::child, field_option::explicit_presence>>;

template <typename Traits = ::hpp_proto::default_traits>
struct i32_ext : hpp_proto::extension_base<i32_ext<Traits>, extension_example> {
  using value_type = std::int32_t;
  value_type value = {};
  using pb_meta = std::tuple<
      ::hpp_proto::field_meta<10, &i32_ext<Traits>::value, field_option::explicit_presence, hpp_proto::vint64_t>>;
};

template <typename Traits = ::hpp_proto::default_traits>
struct string_ext : ::hpp_proto::extension_base<string_ext<Traits>, extension_example> {
  using value_type = Traits::string_t;
  value_type value = {};
  using pb_meta =
      std::tuple<::hpp_proto::field_meta<11, &string_ext<Traits>::value,
                                         field_option::explicit_presence | ::hpp_proto::field_option::utf8_validation>>;
};

template <typename Traits = ::hpp_proto::default_traits>
struct i32_defaulted_ext : ::hpp_proto::extension_base<i32_defaulted_ext<Traits>, extension_example> {
  using value_type = std::int32_t;
  value_type value = 10;
  using pb_meta = std::tuple<::hpp_proto::field_meta<13, &i32_defaulted_ext<Traits>::value,
                                                     field_option::explicit_presence, hpp_proto::vint64_t, 10>>;
};

template <typename Traits = ::hpp_proto::default_traits>
struct i32unset_ext : ::hpp_proto::extension_base<i32unset_ext<Traits>, extension_example> {
  using value_type = std::int32_t;
  value_type value = {};
  using pb_meta = std::tuple<
      ::hpp_proto::field_meta<14, &i32unset_ext<Traits>::value, field_option::explicit_presence, hpp_proto::vint64_t>>;
};

template <typename Traits = ::hpp_proto::default_traits>
struct example_ext : ::hpp_proto::extension_base<example_ext<Traits>, extension_example> {
  using value_type = example;
  value_type value = {};
  using pb_meta = std::tuple<::hpp_proto::field_meta<15, &example_ext<Traits>::value, field_option::explicit_presence>>;
  ;
};

template <typename Traits = ::hpp_proto::default_traits>
struct repeated_i32_ext : ::hpp_proto::extension_base<repeated_i32_ext<Traits>, extension_example> {
  using value_type = Traits::template repeated_t<std::int32_t>;
  value_type value;
  using pb_meta = std::tuple<
      ::hpp_proto::field_meta<20, &repeated_i32_ext<Traits>::value, field_option::none, hpp_proto::vint64_t>>;
};

template <typename Traits = ::hpp_proto::default_traits>
struct repeated_string_ext : ::hpp_proto::extension_base<repeated_string_ext<Traits>, extension_example> {
  using value_type = Traits::template repeated_t<typename Traits::string_t>;
  value_type value;
  using pb_meta = std::tuple<::hpp_proto::field_meta<21, &repeated_string_ext<Traits>::value, field_option::none>>;
};

template <typename Traits = ::hpp_proto::default_traits>
struct repeated_packed_i32_ext : ::hpp_proto::extension_base<repeated_packed_i32_ext<Traits>, extension_example> {
  using value_type = Traits::template repeated_t<std::int32_t>;
  value_type value;
  using pb_meta = std::tuple<::hpp_proto::field_meta<22, &repeated_packed_i32_ext<Traits>::value,
                                                     field_option::is_packed, hpp_proto::vint64_t>>;
};

const ut::suite test_extensions = [] {
  "get_extension"_test = [] {
    auto encoded_data =
        "\x08\x96\x01\x50\x01\x5a\x04\x74\x65\x73\x74\x7a\x03\x08\x96\x01\xa0\x01\x01\xa0\x01\x02\xaa\x01\x03\x61\x62\x63\xaa\x01\x03\x64\x65\x66\xb2\x01\x03\01\02\03"sv;
    const extension_example<hpp_proto::stable_traits> expected_value{
        .int_value = 150,
        .unknown_fields_ = {.fields = {{10U, "\x50\x01"_bytes},
                                       {11U, "\x5a\x04\x74\x65\x73\x74"_bytes},
                                       {15U, "\x7a\x03\x08\x96\x01"_bytes},
                                       {20U, "\xa0\x01\x01\xa0\x01\x02"_bytes},
                                       {21U, "\xaa\x01\x03\x61\x62\x63\xaa\x01\x03\x64\x65\x66"_bytes},
                                       {22U, "\xb2\x01\x03\01\02\03"_bytes}}}};
    extension_example<hpp_proto::stable_traits> value;
    ut::expect(hpp_proto::read_binpb(value, encoded_data).ok());
    ut::expect(value == expected_value);

    {
      i32_ext<hpp_proto::stable_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext).ok());
      ut::expect(ext.value == 1);
    }

    {
      string_ext<hpp_proto::stable_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext).ok());
      ut::expect(ext.value == "test");
    }
    {
      example_ext<hpp_proto::stable_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext).ok());
      ut::expect(ext.value == example{.i = 150});
    }
    {
      repeated_i32_ext<hpp_proto::stable_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext).ok());
      ut::expect(ext.value == std::vector<int32_t>{1, 2});
    }
    {
      repeated_string_ext<hpp_proto::stable_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext).ok());
      ut::expect(ext.value == std::vector<std::string>{"abc", "def"});
    }
    {
      repeated_packed_i32_ext<hpp_proto::stable_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext).ok());
      ut::expect(ext.value == std::vector<int32_t>{1, 2, 3});
    }

    std::vector<char> new_data{};
    ut::expect(hpp_proto::write_binpb(value, new_data).ok());
    ut::expect(std::ranges::equal(encoded_data, new_data));
  };
  "set_extension"_test = [] {
    extension_example<hpp_proto::default_traits> value;

    ut::expect(value.set_extension(i32_ext<hpp_proto::default_traits>{.value = 1}).ok());
    ut::expect(value.unknown_fields_.fields[10] == "\x50\x01"_bytes);

    ut::expect(value.set_extension(string_ext<hpp_proto::default_traits>{.value = "test"}).ok());
    ut::expect(value.unknown_fields_.fields[11] == "\x5a\x04\x74\x65\x73\x74"_bytes);

    ut::expect(value.set_extension(i32_defaulted_ext{}).ok());
    ut::expect(value.unknown_fields_.fields.contains(13));

    ut::expect(value.set_extension(example_ext<hpp_proto::default_traits>{.value = example{.i = 150}}).ok());
    ut::expect(value.unknown_fields_.fields[15] == "\x7a\x03\x08\x96\x01"_bytes);

    ut::expect(value.set_extension(repeated_i32_ext<hpp_proto::default_traits>{.value = {1, 2}}).ok());
    ut::expect(value.unknown_fields_.fields[20] == "\xa0\x01\x01\xa0\x01\x02"_bytes);

    ut::expect(value.set_extension(repeated_string_ext<hpp_proto::default_traits>{.value = {"abc", "def"}}).ok());
    ut::expect(value.unknown_fields_.fields[21] == "\xaa\x01\x03\x61\x62\x63\xaa\x01\x03\x64\x65\x66"_bytes);

    ut::expect(value.set_extension(repeated_packed_i32_ext<hpp_proto::default_traits>{.value = {1, 2, 3}}).ok());
    ut::expect(value.unknown_fields_.fields[22] == "\xb2\x01\x03\01\02\03"_bytes);
  };

  "invalid_extension"_test = [] {
    extension_example<hpp_proto::default_traits> value;
    expect_read_fail("\x08\x96\x01\x50\x81\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"sv, value);
  };

  "read_invalid_extension"_test = [] {
    extension_example<hpp_proto::default_traits> value{
        .int_value = 150, .unknown_fields_ = {.fields = {{15U, "\x7a\x03\x08\x96\x81"_bytes}}}};
    example_ext<hpp_proto::default_traits> ext;
    ut::expect(ext.in(value));
    ut::expect(!ext.get_from(value).ok());
  };

  "write_invalid_extension"_test = [] {
    extension_example<hpp_proto::default_traits> value;
    ut::expect(!string_ext<hpp_proto::default_traits>{.value = "\xc0\xcd"}.set_to(value).ok());
  };
};

const ut::suite test_non_owning_extensions = [] {
  using non_owning_extension_example = extension_example<hpp_proto::non_owning_traits>;
  "repeated_singular_message_materializes_non_owning_extensions_before_search"_test = [] {
    optional_extension_child<non_owning_extension_example> value;
    std::pmr::monotonic_buffer_resource mr;

    ut::expect(hpp_proto::read_binpb(value, "\x0a\x02\x50\x01\x0a\x02\x50\x02"sv, hpp_proto::alloc_from{mr}).ok());
    ut::expect(value.child.has_value());
    const auto &fields = value.child->unknown_fields_.fields;
    ut::expect(fields.size() == 1U);
    ut::expect(fields.front().first == 10U);
    ut::expect(std::ranges::equal(fields.front().second, "\x50\x01\x50\x02"_bytes));
  };

  "repeated_singular_message_materializes_closed_enum_extensions_before_search"_test = [] {
    optional_extension_child<closed_enum_extension_child<hpp_proto::non_owning_traits>> value;
    std::pmr::monotonic_buffer_resource mr;

    ut::expect(hpp_proto::read_binpb(value, "\x0a\x02\x08\x04\x0a\x02\x08\x05"sv, hpp_proto::alloc_from{mr}).ok());
    ut::expect(value.child.has_value());
    ut::expect(!value.child->foreign_enum_field.has_value());
    const auto &fields = value.child->unknown_fields_.fields;
    ut::expect(fields.size() == 1U);
    ut::expect(fields.front().first == 1U);
    ut::expect(std::ranges::equal(fields.front().second, "\x08\x04\x08\x05"_bytes));
  };

  "get_chunked_non_owning_extension"_test = [] {
    using namespace std::literals;
    const auto encoded_data = "\x5a\x14"
                              "abcdefghijklmnopqrst"s;
    // The first chunk exceeds the slope window while the raw extension crosses the chunk boundary.
    const auto input = split(encoded_data, 18);

    std::pmr::monotonic_buffer_resource arena;
    counting_memory_resource mr;
    mr.upstream = &arena;
    non_owning_extension_example value;
    ut::expect(hpp_proto::read_binpb(value, input, hpp_proto::alloc_from{mr}).ok());
    ut::expect(mr.alloc_calls >= 2U);
    ut::expect(value.unknown_fields_.fields.size() == 1U);
    ut::expect(value.unknown_fields_.fields.front().first == 11U);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.front().second, std::as_bytes(std::span{encoded_data})));

    string_ext<hpp_proto::non_owning_traits> ext;
    ut::expect(value.get_extension(ext, hpp_proto::alloc_from{mr}).ok());
    ut::expect(ext.value == "abcdefghijklmnopqrst"sv);
  };

  "get_non_owning_extension"_test = [] {
    auto encoded_data =
        "\x08\x96\x01\x50\x01\x5a\x04\x74\x65\x73\x74\x7a\x03\x08\x96\x01\xa0\x01\x01\xa0\x01\x02\xaa\x01\x03\x61\x62\x63\xaa\x01\x03\x64\x65\x66\xb2\x01\x03\01\02\03"sv;

    std::array<std::pair<uint32_t, hpp_proto::equality_comparable_span<const std::byte>>, 6> fields_storage = {
        {{10U, "\x50\x01"_bytes},
         {11U, "\x5a\x04\x74\x65\x73\x74"_bytes},
         {15U, "\x7a\x03\x08\x96\x01"_bytes},
         {20U, "\xa0\x01\x01\xa0\x01\x02"_bytes},
         {21U, "\xaa\x01\x03\x61\x62\x63\xaa\x01\x03\x64\x65\x66"_bytes},
         {22U, "\xb2\x01\x03\01\02\03"_bytes}}};

    non_owning_extension_example const expected_value{.int_value = 150, .unknown_fields_ = {.fields = fields_storage}};
    non_owning_extension_example value;

    std::pmr::monotonic_buffer_resource mr;
    ut::expect(hpp_proto::read_binpb(value, encoded_data, hpp_proto::alloc_from{mr}).ok());
    ut::expect(value == expected_value);

    ut::expect(value.has_extension(string_ext<hpp_proto::default_traits>{}));
    ut::expect(!value.has_extension(i32_defaulted_ext{}));
    ut::expect(!value.has_extension(i32unset_ext{}));
    ut::expect(value.has_extension(example_ext<hpp_proto::default_traits>{}));

    {
      string_ext<hpp_proto::non_owning_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext, hpp_proto::alloc_from{mr}).ok());
      ut::expect(ext.value == "test"sv);
    }
    {
      example_ext<hpp_proto::non_owning_traits> ext;
      ut::expect(value.has_extension(ext));
      ut::expect(value.get_extension(ext, hpp_proto::alloc_from{mr}).ok());
      ut::expect(ext.value == example{.i = 150});
    }
    {
      repeated_i32_ext<hpp_proto::non_owning_traits> ext;
      ut::expect(value.get_extension(ext, hpp_proto::alloc_from{mr}).ok());
      ut::expect(std::ranges::equal(ext.value, std::initializer_list<uint32_t>{1, 2}));
    }
    {
      repeated_string_ext<hpp_proto::non_owning_traits> ext;
      ut::expect(value.get_extension(ext, hpp_proto::alloc_from{mr}).ok());
      using namespace std::literals;
      ut::expect(std::ranges::equal(ext.value, std::initializer_list<std::string_view>{"abc"sv, "def"sv}));
    }
    {
      repeated_packed_i32_ext<hpp_proto::non_owning_traits> ext;
      ut::expect(value.get_extension(ext, hpp_proto::alloc_from{mr}).ok());
      ut::expect(std::ranges::equal(ext.value, std::initializer_list<uint32_t>{1, 2, 3}));
    }

    std::vector<char> new_data{};
    ut::expect(hpp_proto::write_binpb(value, new_data).ok());

    ut::expect(std::ranges::equal(encoded_data, new_data));
  };
  "set_non_owning_extension"_test = [] {
    std::pmr::monotonic_buffer_resource mr;
    non_owning_extension_example value;
    constexpr std::array<std::string_view, 2> kExtStrings = {"abc"sv, "def"sv};
    constexpr std::array<int32_t, 3> kPackedExtInts = {1, 2, 3};
    ut::expect(value.set_extension(i32_ext<hpp_proto::default_traits>{.value = 1}, hpp_proto::alloc_from{mr}).ok());
    ut::expect(value.unknown_fields_.fields.back().first == 10);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.back().second, "\x50\x01"_bytes));

    ut::expect(
        value.set_extension(string_ext<hpp_proto::default_traits>{.value = "test"}, hpp_proto::alloc_from{mr}).ok());
    ut::expect(value.unknown_fields_.fields.back().first == 11);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.back().second, "\x5a\x04\x74\x65\x73\x74"_bytes));

    ut::expect(value.set_extension(i32_defaulted_ext{}, hpp_proto::alloc_from{mr}).ok());
    ut::expect(value.unknown_fields_.fields.back().first == 13);

    ut::expect(value
                   .set_extension(example_ext<hpp_proto::default_traits>{.value = example{.i = 150}},
                                  hpp_proto::alloc_from{mr})
                   .ok());
    ut::expect(value.unknown_fields_.fields.back().first == 15);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.back().second, "\x7a\x03\x08\x96\x01"_bytes));

    ut::expect(
        value.set_extension(repeated_i32_ext<hpp_proto::default_traits>{.value = {1, 2}}, hpp_proto::alloc_from{mr})
            .ok());
    ut::expect(value.unknown_fields_.fields.back().first == 20);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.back().second, "\xa0\x01\x01\xa0\x01\x02"_bytes));

    using namespace std::literals;
    ut::expect(value
                   .set_extension(repeated_string_ext<hpp_proto::non_owning_traits>{.value = kExtStrings},
                                  hpp_proto::alloc_from{mr})
                   .ok());
    ut::expect(value.unknown_fields_.fields.back().first == 21);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.back().second,
                                  "\xaa\x01\x03\x61\x62\x63\xaa\x01\x03\x64\x65\x66"_bytes));

    ut::expect(value
                   .set_extension(repeated_packed_i32_ext<hpp_proto::non_owning_traits>{.value = kPackedExtInts},
                                  hpp_proto::alloc_from{mr})
                   .ok());
    ut::expect(value.unknown_fields_.fields.back().first == 22);
    ut::expect(std::ranges::equal(value.unknown_fields_.fields.back().second, "\xb2\x01\x03\01\02\03"_bytes));
  };
};

// NOLINTBEGIN(misc-no-recursion)
template <typename Traits>
struct recursive_type1 {
  Traits::template optional_indirect_t<recursive_type1<Traits>> child;
  uint32_t payload = {};

  bool operator==(const recursive_type1 &) const = default;
};

template <typename Traits>
auto pb_meta(const recursive_type1<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &recursive_type1<Traits>::child>,
                  hpp_proto::field_meta<2, &recursive_type1<Traits>::payload, field_option::none, hpp_proto::vint64_t>>;

static_assert(hpp_proto::pb_serializer::can_skip_element_slots<recursive_type1<hpp_proto::non_owning_traits>>());

#if !defined(_MSC_VER) || defined(__clang__)
// Native MSVC 19.51 ICEs in its constexpr evaluator when this recursive serializer path is instantiated.
inline constexpr recursive_type1<hpp_proto::non_owning_traits> constexpr_recursive_child{nullptr, 2};
inline constexpr recursive_type1<hpp_proto::non_owning_traits> constexpr_recursive_root{&constexpr_recursive_child, 1};
static_assert([] {
  hpp_proto::pb_context context{hpp_proto::recursion_limit<0>};
  bool recursion_limit_exceeded = false;
  (void)hpp_proto::pb_serializer::size_cache_counter<decltype(constexpr_recursive_root)>::count(
      constexpr_recursive_root, context, recursion_limit_exceeded);
  return recursion_limit_exceeded;
}());
#endif

template <typename Traits>
struct recursive_type2 {
  Traits::template repeated_t<recursive_type2<Traits>> children;
  int32_t payload = {};

  bool operator==(const recursive_type2 &) const = default;
};

template <typename Traits>
auto pb_meta(const recursive_type2<Traits> &)
    -> std::tuple<hpp_proto::field_meta<1, &recursive_type2<Traits>::children, field_option::none>,
                  hpp_proto::field_meta<2, &recursive_type2<Traits>::payload, field_option::none, hpp_proto::vint64_t>>;

static_assert(!hpp_proto::pb_serializer::can_skip_element_slots<recursive_type2<hpp_proto::non_owning_traits>>());

const ut::suite recursive_types = [] {
  using namespace boost::ut;
  "recursive"_test = []<class Traits>() {
    "recursive_type1"_test = [] {
      recursive_type1<Traits> child;
      child.payload = 2;
      recursive_type1<Traits> value;
      value.child = child;
      value.payload = 1;
      expect_roundtrip_ok("\x0a\x02\x10\x02\x10\x01"sv, value);
    };
    "recursive_type2"_test = [] {
      recursive_type2<Traits> child;
      child.payload = 2;
      recursive_type2<Traits> value;
      value.children.push_back(child);
      value.payload = 1;

      expect_roundtrip_ok("\x0a\x02\x10\x02\x10\x01"sv, value);
    };

    "invalid_recursive_type1"_test = [] {
      recursive_type1<Traits> value;
      expect_read_fail("\x0a\x0c\x10\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x10\x10\x01"sv, value);
    };
  } | std::tuple<hpp_proto::default_traits, hpp_proto::pmr_traits>{};

  "non_owning_recursive_type1"_test = [] {
    recursive_type1<hpp_proto::non_owning_traits> child{nullptr, 2};
    recursive_type1<hpp_proto::non_owning_traits> const value{&child, 1};

    expect_roundtrip_ok("\x0a\x02\x10\x02\x10\x01"sv, value);
  };

  "non_owning_recursive_type2"_test = [] {
    std::array<recursive_type2<hpp_proto::non_owning_traits>, 1> child{};
    child[0].payload = 2;
    recursive_type2<hpp_proto::non_owning_traits> value;
    value.children = child;
    value.payload = 1;

    expect_roundtrip_ok("\x0a\x02\x10\x02\x10\x01"sv, value);
  };
};
// NOLINTEND(misc-no-recursion)

// NOLINTNEXTLINE(misc-no-recursion)
template <typename Traits>
recursive_type1<Traits> make_recursive_chain(uint32_t depth) {
  recursive_type1<Traits> node{};
  node.payload = depth;
  if (depth > 1) {
    node.child = make_recursive_chain<Traits>(depth - 1);
  }
  return node;
}

const ut::suite recursion_limit_tests = [] {
  using namespace boost::ut;

  "shared_recursion_counter_owns_root_and_nested_depth"_test = [] {
    std::uint32_t active_depth = 0;
    ut::expect(active_depth == 0U);

    {
      const hpp_proto::detail::recursion_scope root{active_depth, 1};
      ut::expect(root.ok());
      ut::expect(active_depth == 1U);

      const hpp_proto::detail::recursion_scope nested{active_depth, 1};
      ut::expect(nested.ok());
      ut::expect(active_depth == 2U);

      const hpp_proto::detail::recursion_scope rejected{active_depth, 1};
      ut::expect(!rejected.ok());
      ut::expect(active_depth == 2U);
    }

    ut::expect(active_depth == 0U);
    const hpp_proto::detail::recursion_scope recovered_root{active_depth, 0};
    ut::expect(recovered_root.ok());
  };

  "custom_pb_context_keeps_recursion_depth_adapter_contract"_test = [] {
    struct custom_context {
      using is_pb_context = void;
      std::uint32_t recursion_depth = 0;
      [[nodiscard]] constexpr std::uint32_t get_max_recursion_depth() const { return 0; }
    } context;

    std::vector<std::byte> buffer;
    ut::expect(hpp_proto::write_binpb(empty{}, buffer, context).ok());

    empty value;
    ut::expect(hpp_proto::read_binpb(value, buffer, context).ok());
  };

  "binary_root_is_free_and_empty_nested_messages_consume_depth"_test = [] {
    std::vector<std::byte> buffer;
    ut::expect(hpp_proto::write_binpb(empty{}, buffer, hpp_proto::recursion_limit<0>).ok());

    empty flat;
    ut::expect(hpp_proto::read_binpb(flat, buffer, hpp_proto::recursion_limit<0>).ok());

    nested_example nested{.nested = example{}};
    auto write_status = hpp_proto::write_binpb(nested, buffer, hpp_proto::recursion_limit<0>);
    ut::expect(!write_status.ok());
    ut::expect(write_status.ec == std::errc::bad_message);

    constexpr auto empty_nested = "\x0a\x00"sv;
    auto read_status = hpp_proto::read_binpb(nested, empty_nested, hpp_proto::recursion_limit<0>);
    ut::expect(!read_status.ok());
    ut::expect(read_status.ec == std::errc::value_too_large);
  };

  "serialize_respects_recursion_limit"_test = [] {
    std::array<recursive_type1<hpp_proto::non_owning_traits>, 3> nodes{};
    nodes[0].payload = 3;
    nodes[1].payload = 2;
    nodes[2].payload = 1;
    nodes[0].child = &nodes[1];
    nodes[1].child = &nodes[2];
    nodes[2].child = nullptr;
    std::vector<std::byte> buffer;

    auto status = hpp_proto::write_binpb(nodes[0], buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::bad_message);
  };

  "serialize_rejects_cycles_before_sizing_or_allocation"_test = [] {
    recursive_type1<hpp_proto::non_owning_traits> value;
    value.child = &value;
    value.payload = 1;
    std::vector<std::byte> buffer(3);

    auto status = hpp_proto::write_binpb(value, buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::bad_message);
    ut::expect(buffer.size() == 3U);
  };

  "serialize_repeated_messages_respects_recursion_limit"_test = [] {
    using message_type = recursive_type2<hpp_proto::non_owning_traits>;
    std::array<message_type, 1> grandchildren{};
    std::array<message_type, 1> children{};
    children[0].children = grandchildren;
    message_type root{.children = children};
    std::vector<std::byte> buffer;

    auto status = hpp_proto::write_binpb(root, buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::bad_message);
    ut::expect(hpp_proto::write_binpb(root, buffer, hpp_proto::recursion_limit<2>).ok());
  };

  "deserialize_respects_recursion_limit"_test = [] {
    auto value = make_recursive_chain<hpp_proto::default_traits>(3);
    std::vector<std::byte> buffer;
    ut::expect(hpp_proto::write_binpb(value, buffer).ok());

    recursive_type1<hpp_proto::default_traits> out;
    auto status = hpp_proto::read_binpb(out, buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::value_too_large);
  };

  "known_groups_respect_recursion_limit"_test = [] {
    constexpr auto buffer = "\x0b\x0b\x0c\x0c"sv;
    doubly_nested_group out;

    auto status = hpp_proto::read_binpb(out, buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::value_too_large);
    ut::expect(hpp_proto::read_binpb(out, buffer, hpp_proto::recursion_limit<2>).ok());
  };

  "serialize_groups_respects_recursion_limit"_test = [] {
    doubly_nested_group value;
    std::vector<std::byte> buffer;

    auto status = hpp_proto::write_binpb(value, buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::bad_message);
    ut::expect(hpp_proto::write_binpb(value, buffer, hpp_proto::recursion_limit<2>).ok());
  };

  "skipped_groups_respect_recursion_limit"_test = [] {
    constexpr auto buffer = "\x0b\x0b\x0c\x0c"sv;
    empty out;

    auto status = hpp_proto::read_binpb(out, buffer, hpp_proto::recursion_limit<1>);
    ut::expect(!status.ok());
    ut::expect(status.ec == std::errc::value_too_large);
    ut::expect(hpp_proto::read_binpb(out, buffer, hpp_proto::recursion_limit<2>).ok());
  };
};

struct monster {
  using enum color_t;
  struct vec3 {
    float x;
    float y;
    float z;

    bool operator==(const vec3 &) const = default;
    using pb_meta = std::tuple<hpp_proto::field_meta<1, &vec3::x>, hpp_proto::field_meta<2, &vec3::y>,
                               hpp_proto::field_meta<3, &vec3::z>>;
  };

  struct weapon {
    std::string name;
    int damage = {};

    bool operator==(const weapon &) const = default;
    using pb_meta = std::tuple<hpp_proto::field_meta<1, &weapon::name>, hpp_proto::field_meta<2, &weapon::damage>>;
  };

  vec3 pos = {};
  int32_t mana = {};
  int hp = {};
  std::string name;
  std::vector<std::uint32_t> inventory;
  color_t color = {};
  std::vector<weapon> weapons;
  weapon equipped = {};
  std::vector<vec3> path;
  bool boss = {};
  hpp_proto::pb_unknown_fields<hpp_proto::default_traits> unknown_fields_;

  bool operator==(const monster &) const = default;
  using pb_meta = std::tuple<
      hpp_proto::field_meta<1, &monster::pos>,
      hpp_proto::field_meta<2, &monster::mana, field_option::none, hpp_proto::vint64_t>,
      hpp_proto::field_meta<3, &monster::hp>, hpp_proto::field_meta<4, &monster::name>,
      hpp_proto::field_meta<5, &monster::inventory, field_option::is_packed>, hpp_proto::field_meta<6, &monster::color>,
      hpp_proto::field_meta<7, &monster::weapons, field_option::none>, hpp_proto::field_meta<8, &monster::equipped>,
      hpp_proto::field_meta<9, &monster::path, field_option::none>, hpp_proto::field_meta<10, &monster::boss>,
      hpp_proto::field_meta<UINT32_MAX, &monster::unknown_fields_>>;
};

monster make_test_monster() {
  return {.pos = {1.0, 2.0, 3.0},
          .mana = 200,
          .hp = 1000,
          .name = "mushroom",
          .inventory = {1, 2, 3},
          .color = monster::blue,
          .weapons =
              {
                  monster::weapon{.name = "sword", .damage = 55},
                  monster::weapon{.name = "spear", .damage = 150},
              },
          .equipped =
              {
                  monster::weapon{.name = "none", .damage = 15},
              },
          .path = {monster::vec3{2.0, 3.0, 4.0}, monster::vec3{5.0, 6.0, 7.0}},
          .boss = true};
}

struct monster_with_optional {
  using enum color_t;
  using vec3 = monster::vec3;
  using weapon = monster::weapon;

  vec3 pos = {};
  int32_t mana = {};
  int hp = {};
  std::string name;
  std::vector<std::uint32_t> inventory;
  color_t color = {};
  std::vector<weapon> weapons;
  std::optional<weapon> equipped;
  std::vector<vec3> path;
  bool boss = {};

  bool operator==(const monster_with_optional &) const = default;
  using pb_meta =
      std::tuple<hpp_proto::field_meta<1, &monster_with_optional::pos>,
                 hpp_proto::field_meta<2, &monster_with_optional::mana, field_option::none, hpp_proto::vint64_t>,
                 hpp_proto::field_meta<3, &monster_with_optional::hp>,
                 hpp_proto::field_meta<4, &monster_with_optional::name>,
                 hpp_proto::field_meta<5, &monster_with_optional::inventory, field_option::is_packed>,
                 hpp_proto::field_meta<6, &monster_with_optional::color>,
                 hpp_proto::field_meta<7, &monster_with_optional::weapons, field_option::none>,
                 hpp_proto::field_meta<8, &monster_with_optional::equipped>,
                 hpp_proto::field_meta<9, &monster_with_optional::path, field_option::none>,
                 hpp_proto::field_meta<10, &monster_with_optional::boss>>;
};

struct person {
  std::string name;  // = 1
  int32_t id = {};   // = 2
  std::string email; // = 3

  enum class phone_type : uint8_t {
    mobile = 0,
    home = 1,
    work = 2,
  };

  struct phone_number {
    std::string number;                   // = 1
    phone_type type = phone_type::mobile; // = 2
    using pb_meta =
        std::tuple<hpp_proto::field_meta<1, &phone_number::number>, hpp_proto::field_meta<2, &phone_number::type>>;
  };

  std::vector<phone_number> phones; // = 4

  using pb_meta = std::tuple<hpp_proto::field_meta<1, &person::name>,
                             hpp_proto::field_meta<2, &person::id, field_option::none, hpp_proto::vint64_t>,
                             hpp_proto::field_meta<3, &person::email>,
                             hpp_proto::field_meta<4, &person::phones, field_option::none>>;
};

struct address_book {
  std::vector<person> people; // = 1
  using pb_meta = std::tuple<hpp_proto::field_meta<1, &address_book::people, field_option::none>>;
};

std::ostream &operator<<(std::ostream &os, person::phone_type type) {
  switch (type) {
  case person::phone_type::mobile:
    return os << "mobile";
  case person::phone_type::home:
    return os << "home";
  case person::phone_type::work:
    return os << "work";
  }
  return os << static_cast<int>(type);
}

struct person_map {
  std::string name;  // = 1
  int32_t id = {};   // = 2
  std::string email; // = 3

  enum class phone_type : uint8_t {
    mobile = 0,
    home = 1,
    work = 2,
  };

  hpp_proto::flat_map<std::string, phone_type> phones; // = 4

  using pb_meta = std::tuple<
      hpp_proto::field_meta<1, &person_map::name>,
      hpp_proto::field_meta<2, &person_map::id, field_option::none, hpp_proto::vint64_t>,
      hpp_proto::field_meta<3, &person_map::email>,
      hpp_proto::field_meta<4, &person_map::phones, field_option::none, hpp_proto::map_entry<std::string, phone_type>>>;
};

std::ostream &operator<<(std::ostream &os, person_map::phone_type type) {
  switch (type) {
  case person_map::phone_type::mobile:
    return os << "mobile";
  case person_map::phone_type::home:
    return os << "home";
  case person_map::phone_type::work:
    return os << "work";
  }
  return os << static_cast<int>(type);
}

struct test_out_sink {
  using slice_type = std::byte;
  std::vector<std::byte> storage_;
  std::size_t offset_ = 0;
  std::size_t remaining_total_ = 0;
  std::size_t set_message_size_calls_ = 0;
  std::size_t next_chunk_calls_ = 0;
  std::size_t max_grant_ = 0;
  std::size_t message_size_ = 0;
  std::size_t chunk_limit_ = 0;

  explicit test_out_sink(std::size_t max_chunk) : chunk_limit_(max_chunk) {}

  void set_message_size(std::size_t size) {
    ++set_message_size_calls_;
    message_size_ = size;
    remaining_total_ = size;
    offset_ = 0;
    next_chunk_calls_ = 0;
    max_grant_ = 0;
    storage_.assign(size, std::byte{});
  }

  std::span<std::byte> next_chunk() {
    ++next_chunk_calls_;
    if (remaining_total_ == 0) {
      return {};
    }
    const auto remaining_storage = storage_.size() - offset_;
    const auto granted = std::min({remaining_storage, chunk_limit_, remaining_total_});
    max_grant_ = std::max(max_grant_, granted);
    offset_ += granted;
    remaining_total_ -= granted;
    auto view = std::span<std::byte>(storage_);
    return view.subspan(offset_ - granted, granted);
  }

  [[nodiscard]] std::size_t chunk_size() const { return chunk_limit_; }

  [[nodiscard]] std::span<const std::byte> written() const {
    auto view = std::span<const std::byte>(storage_);
    return view.subspan(0, message_size_);
  }
};

const ut::suite out_sink_serialization_modes = [] {
  "write_binpb_out_sink_adaptive_mode"_test = [] {
    monster m = make_test_monster();
    test_out_sink sink(std::numeric_limits<std::size_t>::max());
    ut::expect(hpp_proto::write_binpb(m, sink).ok());
    ut::expect(sink.set_message_size_calls_ == 1);
    ut::expect(sink.next_chunk_calls_ >= 1);
    monster decoded{};
    ut::expect(hpp_proto::read_binpb(decoded, sink.written()).ok());
    ut::expect(decoded == m);
  };

  "write_binpb_out_sink_contiguous_mode"_test = [] {
    monster m = make_test_monster();
    test_out_sink sink(std::numeric_limits<std::size_t>::max());
    ut::expect(hpp_proto::write_binpb(m, sink, hpp_proto::contiguous_mode).ok());
    ut::expect(sink.set_message_size_calls_ == 1);
    ut::expect(sink.next_chunk_calls_ == 1);
    ut::expect(sink.max_grant_ >= sink.message_size_);
    monster decoded{};
    ut::expect(hpp_proto::read_binpb(decoded, sink.written()).ok());
    ut::expect(decoded == m);
  };

  "write_binpb_out_sink_chunked_mode"_test = [] {
    monster m = make_test_monster();
    test_out_sink sink(7);
    ut::expect(hpp_proto::write_binpb(m, sink, hpp_proto::chunked_mode).ok());
    ut::expect(sink.set_message_size_calls_ == 1);
    ut::expect(sink.next_chunk_calls_ > 1);
    ut::expect(sink.max_grant_ <= sink.chunk_limit_);
    monster decoded{};
    ut::expect(hpp_proto::read_binpb(decoded, sink.written()).ok());
    ut::expect(decoded == m);
  };

  "write_binpb_out_sink_uses_cache_alloc_from_for_cache"_test = [] {
    monster m = make_test_monster();
    test_out_sink sink(7);
    counting_memory_resource cache_resource;
    auto status = hpp_proto::write_binpb(m, sink, hpp_proto::chunked_mode, hpp_proto::cache_alloc_from(cache_resource));
    ut::expect(status.ok());
    ut::expect(cache_resource.alloc_calls > 0U);
  };

  "write_binpb_out_sink_cache_alloc_from_takes_precedence_over_alloc_from"_test = [] {
    monster m = make_test_monster();
    test_out_sink sink(7);
    counting_memory_resource cache_resource;
    counting_memory_resource object_resource;
    auto status = hpp_proto::write_binpb(m, sink, hpp_proto::chunked_mode, hpp_proto::cache_alloc_from(cache_resource),
                                         hpp_proto::alloc_from(object_resource));
    ut::expect(status.ok());
    ut::expect(cache_resource.alloc_calls > 0U);
    ut::expect(object_resource.alloc_calls == 0U);
  };
};

const ut::suite composite_type = [] {
  "monster"_test = [] {
    monster const m = make_test_monster();

    std::vector<char> data;
    ut::expect(hpp_proto::write_binpb(m, data).ok());
    monster m2;
    ut::expect(ut::fatal(hpp_proto::read_binpb(m2, data).ok()));

    ut::expect(m.pos == m2.pos);
    ut::expect(m.mana == m2.mana);
    ut::expect(m.hp == m2.hp);
    ut::expect(m.name == m2.name);
    ut::expect(m.inventory == m2.inventory);
    ut::expect(m.color == m2.color);
    ut::expect(m.weapons == m2.weapons);
    ut::expect(m.equipped == m2.equipped);
    ut::expect(m.path == m2.path);
    ut::expect(m.boss == m2.boss);
    ut::expect(m == m2);
  };

  "monster_with_optional"_test = [] {
    monster_with_optional m = {.pos = {1.0, 2.0, 3.0},
                               .mana = 200,
                               .hp = 1000,
                               .name = "mushroom",
                               .inventory = {1, 2, 3},
                               .color = monster::blue,
                               .weapons =
                                   {
                                       monster::weapon{.name = "sword", .damage = 55},
                                       monster::weapon{.name = "spear", .damage = 150},
                                   },
                               .equipped =
                                   {
                                       monster::weapon{.name = "none", .damage = 15},
                                   },
                               .path = {monster::vec3{2.0, 3.0, 4.0}, monster::vec3{5.0, 6.0, 7.0}},
                               .boss = true};

    {
      std::vector<char> data;
      ut::expect(hpp_proto::write_binpb(m, data).ok());

      monster_with_optional m2;
      ut::expect(hpp_proto::read_binpb(m2, data).ok());

      ut::expect(m.pos == m2.pos);
      ut::expect(m.mana == m2.mana);
      ut::expect(m.hp == m2.hp);
      ut::expect(m.name == m2.name);
      ut::expect(m.inventory == m2.inventory);
      ut::expect(m.color == m2.color);
      ut::expect(m.weapons == m2.weapons);
      ut::expect(m.equipped == m2.equipped);
      ut::expect(m.path == m2.path);
      ut::expect(ut::eq(m.boss, m2.boss));
      ut::expect(m == m2);
    }

    m.equipped.reset();
    {
      std::vector<char> data;
      ut::expect(hpp_proto::write_binpb(m, data).ok());
      monster_with_optional m2;
      ut::expect(hpp_proto::read_binpb(m2, data).ok());
      ut::expect(m == m2);
    }
  };

  "invalid_nested_message"_test = [] {
    ut::expect(!hpp_proto::read_binpb<monster_with_optional>("\x42\x07\x0a\x04\x73\x65\x73\x74"sv).has_value());
  };

  "person"_test = [] {
    constexpr auto data = "\n\x08John Doe\x10\xd2\t\x1a\x10jdoe@example.com\"\x0c\n\x08"
                          "555-4321\x10\x01"sv;
    static_assert(data.size() == 45);

    person p;
    ut::expect(hpp_proto::read_binpb(p, data).ok());

    using namespace std::literals::string_view_literals;

    ut::expect(p.name == "John Doe"sv);
    ut::expect(ut::that % p.id == 1234);
    ut::expect(p.email == "jdoe@example.com"sv);
    ut::expect(ut::fatal((p.phones.size() == 1U)));
    ut::expect(p.phones[0].number == "555-4321"sv);
    ut::expect(ut::that % p.phones[0].type == person::phone_type::home);

    std::array<char, data.size()> new_data{};
    ut::expect(hpp_proto::write_binpb(p, new_data).ok());

    ut::expect(std::ranges::equal(data, new_data));
  };

  "address_book"_test = [] {
    constexpr auto data = "\n-\n\x08John Doe\x10\xd2\t\x1a\x10jdoe@example.com\"\x0c\n\x08"
                          "555-4321\x10\x01\n>\n\nJohn Doe "
                          "2\x10\xd3\t\x1a\x11jdoe2@example.com\"\x0c\n\x08"
                          "555-4322\x10\x01\"\x0c\n\x08"
                          "555-4323\x10\x02"sv;

    static_assert(data.size() == 111);

    using namespace std::literals::string_view_literals;

    address_book b;
    ut::expect(hpp_proto::read_binpb(b, data).ok());

    ut::expect(b.people.size() == 2U);
    ut::expect(b.people[0].name == "John Doe"sv);
    ut::expect(ut::that % b.people[0].id == 1234);
    ut::expect(b.people[0].email == "jdoe@example.com"sv);
    ut::expect(ut::fatal((b.people[0].phones.size() == 1U)));
    ut::expect(b.people[0].phones[0].number == "555-4321"sv);
    ut::expect(b.people[0].phones[0].type == person::phone_type::home);
    ut::expect(b.people[1].name == "John Doe 2"sv);
    ut::expect(ut::that % b.people[1].id == 1235);
    ut::expect(b.people[1].email == "jdoe2@example.com"sv);
    ut::expect(ut::fatal((b.people[1].phones.size() == 2U)));
    ut::expect(b.people[1].phones[0].number == "555-4322"sv);
    ut::expect(b.people[1].phones[0].type == person::phone_type::home);
    ut::expect(b.people[1].phones[1].number == "555-4323"sv);
    ut::expect(b.people[1].phones[1].type == person::phone_type::work);

    std::array<char, data.size()> new_data{};
    ut::expect(hpp_proto::write_binpb(b, new_data).ok());
    ut::expect(std::ranges::equal(data, new_data));
  };

  "person_map"_test = [] {
    constexpr auto data = "\n\x08John Doe\x10\xd2\t\x1a\x10jdoe@example.com\"\x0c\n\x08"
                          "555-4321\x10\x01"sv;
    static_assert(data.size() == 45);

    using namespace std::literals::string_view_literals;

    person_map p;
    ut::expect(hpp_proto::read_binpb(p, data).ok());

    ut::expect(p.name == "John Doe"sv);
    ut::expect(ut::that % p.id == 1234);
    ut::expect(p.email == "jdoe@example.com"sv);
    ut::expect(ut::fatal((p.phones.size() == 1U)));
    ut::expect(ut::fatal((p.phones.contains("555-4321"))));
    ut::expect(ut::that % p.phones["555-4321"] == person_map::phone_type::home);

    std::array<char, data.size()> new_data{};
    ut::expect(hpp_proto::write_binpb(p, new_data).ok());

    ut::expect(std::ranges::equal(data, new_data));
  };

  "default_person_in_address_book"_test = [] {
    constexpr auto data = "\n\x00"sv;

    using namespace std::literals::string_view_literals;

    address_book b;
    ut::expect(hpp_proto::read_binpb(b, data).ok());

    ut::expect(b.people.size() == 1U);
    ut::expect(b.people[0].name.empty());
    ut::expect(ut::that % b.people[0].id == 0);
    ut::expect(b.people[0].email.empty());
    ut::expect(b.people[0].phones.empty());

    std::array<char, "\x0a\x00"sv.size()> new_data{};
    ut::expect(hpp_proto::write_binpb(b, new_data).ok());

    ut::expect(std::ranges::equal(new_data, "\x0a\x00"sv));
  };

  "test_empty_address_book"_test = [] {
    constexpr auto data = ""sv;

    address_book b;
    ut::expect(hpp_proto::read_binpb(b, data).ok());

    ut::expect(b.people.empty());

    std::vector<char> new_data{};
    ut::expect(hpp_proto::write_binpb(b, new_data).ok());
    ut::expect(new_data.empty());
  };

  "empty_person"_test = [] {
    constexpr auto data = ""sv;
    using namespace std::literals::string_view_literals;

    person p;
    ut::expect(hpp_proto::read_binpb(p, data).ok());

    ut::expect(p.name.empty());
    ut::expect(ut::that % p.id == 0);
    ut::expect(p.email.empty());
    ut::expect(p.phones.empty());

    std::vector<char> new_data{};
    ut::expect(hpp_proto::write_binpb(p, new_data).ok());
    ut::expect(new_data.empty());
  };
};

// NOLINTEND(misc-const-correctness, cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers,
// bugprone-exception-escape)

// boost-ext/ut may allocate while parsing the test command line.
// NOLINTNEXTLINE(bugprone-exception-escape)
int main() {
#if !defined(_MSC_VER) || (defined(__clang_major__) && (__clang_major__ > 14))
  constexpr_verify(carg(""_bytes), carg(empty{}));
  constexpr_verify(carg("\x08\x96\x01"_bytes), carg(example{150}));
  constexpr_verify(carg("\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"_bytes), carg(example{-1}));
  constexpr_verify(carg(""_bytes), carg(example{}));
  constexpr_verify(carg("\x0a\x03\x08\x96\x01"_bytes), carg(nested_example{.nested = example{150}}));
  constexpr_verify(carg("\x08\x00"_bytes), carg(example_explicit_presence{.i = 0}));
  constexpr_verify(carg(""_bytes), carg(example_default_type{}));
  // constexpr_verify(carg("\x0a\x09\x00\x02\x04\x06\x08\x01\x03\x05\x07"_bytes), carg(repeated_sint32{{0, 1, 2, 3,
  //  4, -1, -2, -3, -4}}));
#endif
  const auto result = ut::cfg<>.run({.report_errors = true}); // explicitly run registered test suites and report errors
  return static_cast<int>(result);
}
