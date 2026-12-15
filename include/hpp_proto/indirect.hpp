#pragma once

#include <compare>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace hpp_proto {

template <typename T, typename Allocator = std::allocator<T>>
class indirect {
public:
  using value_type = T;
  using allocator_type = std::allocator_traits<Allocator>::template rebind_alloc<T>;
  using allocator_arg_t = std::allocator_arg_t;

private:
  using allocator_traits = std::allocator_traits<allocator_type>;
  using pointer = allocator_traits::pointer;

  // Aggregate allocators need value initialization even when PMR does not.
  [[no_unique_address]] allocator_type alloc_{}; // NOLINT(readability-redundant-member-init)
  pointer obj_;

public:
  constexpr indirect() : obj_(allocate_default()) {}
  constexpr explicit indirect(allocator_type alloc) : alloc_(std::move(alloc)), obj_(allocate_default()) {}
  constexpr indirect(allocator_arg_t /*allocator_arg*/, allocator_type alloc)
      : alloc_(std::move(alloc)), obj_(allocate_default()) {}
  constexpr ~indirect() { destroy(); }

  template <class... Args>
  constexpr explicit indirect(std::in_place_t /*allocator_arg*/, Args &&...args)
      : obj_(allocate_construct(std::forward<Args>(args)...)) {}
  template <class... Args>
  constexpr explicit indirect(allocator_arg_t /*allocator_arg*/, allocator_type alloc, std::in_place_t /*in_place*/,
                              Args &&...args)
      : alloc_(std::move(alloc)), obj_(allocate_construct(std::forward<Args>(args)...)) {}

  // NOLINTNEXTLINE(hicpp-explicit-conversions)
  constexpr indirect(T &&object) : obj_(allocate_construct(std::move(object))) {}

  // NOLINTNEXTLINE(hicpp-explicit-conversions)
  constexpr indirect(const T &object) : obj_(allocate_construct(object)) {}

  constexpr indirect(allocator_arg_t /*allocator_arg*/, allocator_type alloc, T &&object)
      : alloc_(std::move(alloc)), obj_(allocate_construct(std::move(object))) {}

  constexpr indirect(const indirect &other)
      : alloc_(allocator_traits::select_on_container_copy_construction(other.alloc_)),
        obj_(allocate_construct(*other.raw_ptr())) {}
  constexpr indirect(indirect &&other) noexcept(std::is_nothrow_move_constructible_v<allocator_type>)
      : alloc_(std::move(other.alloc_)), obj_(std::exchange(other.obj_, nullptr)) {}

  constexpr indirect(allocator_arg_t /*allocator_arg*/, allocator_type alloc, const indirect &other)
      : alloc_(std::move(alloc)), obj_(allocate_construct(*other.raw_ptr())) {}

  // NOLINTNEXTLINE(cppcoreguidelines-rvalue-reference-param-not-moved)
  constexpr indirect(allocator_arg_t /*allocator_arg*/, allocator_type alloc, indirect &&other)
      : alloc_(std::move(alloc)) {
    if constexpr (allocator_traits::is_always_equal::value) {
      obj_ = std::exchange(other.obj_, nullptr);
    } else {
      if (alloc_ == other.alloc_) {
        obj_ = std::exchange(other.obj_, nullptr);
      } else if (other.obj_) {
        obj_ = allocate_construct(std::move(*other.raw_ptr()));
      } else {
        obj_ = allocate_default();
      }
    }
  }

  constexpr indirect &operator=(const indirect &other) {
    if (this != &other) {
      if constexpr (allocator_traits::propagate_on_container_copy_assignment::value) {
        if (alloc_ != other.alloc_) {
          destroy();
          alloc_ = other.alloc_;
          obj_ = allocate_construct(*other.raw_ptr());
          return *this;
        }
        alloc_ = other.alloc_;
      }
      if (obj_) {
        *raw_ptr() = *other.raw_ptr();
      } else {
        obj_ = allocate_construct(*other.raw_ptr());
      }
    }
    return *this;
  }

  constexpr indirect &operator=(T &&other) {
    if (obj_) {
      *raw_ptr() = std::move(other);
    } else {
      obj_ = allocate_construct(std::move(other));
    }
    return *this;
  }

  constexpr indirect &operator=(const T &other) {
    if (obj_) {
      *raw_ptr() = other;
    } else {
      obj_ = allocate_construct(other);
    }
    return *this;
  }

  constexpr indirect &operator=(indirect &&other) noexcept(std::is_nothrow_move_assignable_v<allocator_type>)
    requires(allocator_traits::propagate_on_container_move_assignment::value)
  {
    if (this != &other) {
      destroy();
      alloc_ = std::move(other.alloc_);
      obj_ = std::exchange(other.obj_, nullptr);
    }
    return *this;
  }

  constexpr indirect &operator=(indirect &&other) noexcept
    requires(!allocator_traits::propagate_on_container_move_assignment::value &&
             allocator_traits::is_always_equal::value)
  {
    if (this != &other) {
      destroy();
      obj_ = std::exchange(other.obj_, nullptr);
    }
    return *this;
  }

  // Unequal non-propagating allocators require value move/allocate fallback, so this overload cannot be noexcept.
  // NOLINTNEXTLINE(bugprone-exception-escape,cppcoreguidelines-noexcept-move-operations,hicpp-noexcept-move,performance-noexcept-move-constructor)
  constexpr indirect &operator=(indirect &&other)
    requires(!allocator_traits::propagate_on_container_move_assignment::value &&
             !allocator_traits::is_always_equal::value)
  {
    // Unequal allocators imply distinct objects. Only the pointer transfer needs a self-move check.
    if (alloc_ != other.alloc_ && other.obj_) {
      if (obj_) {
        *raw_ptr() = std::move(*other.raw_ptr());
      } else {
        obj_ = allocate_construct(std::move(*other.raw_ptr()));
      }
    } else if (this != &other) {
      destroy();
      obj_ = std::exchange(other.obj_, nullptr);
    }
    return *this;
  }

  [[nodiscard]] constexpr T &value() & noexcept { return *raw_ptr(); }
  [[nodiscard]] constexpr const T &value() const & noexcept { return *raw_ptr(); }
  [[nodiscard]] constexpr T &&value() && noexcept { return std::move(*raw_ptr()); }
  [[nodiscard]] constexpr const T &&value() const && noexcept { return std::move(*raw_ptr()); }

  constexpr T &operator*() & noexcept { return *raw_ptr(); }
  constexpr const T &operator*() const & noexcept { return *raw_ptr(); }
  constexpr T &&operator*() && noexcept { return std::move(*raw_ptr()); }
  constexpr const T &&operator*() const && noexcept { return std::move(*raw_ptr()); }

  constexpr T *operator->() noexcept { return raw_ptr(); }
  constexpr const T *operator->() const noexcept { return raw_ptr(); }

  constexpr bool operator==(const T &rhs) const
      noexcept(noexcept(std::declval<const T &>() == std::declval<const T &>()))
    requires requires { *obj_ == rhs; }
  {
    return *raw_ptr() == rhs;
  }
  constexpr bool operator==(const indirect &rhs) const
      noexcept(noexcept(std::declval<const T &>() == std::declval<const T &>()))
    requires requires { *obj_ == *rhs.obj_; }
  {
    return *raw_ptr() == *rhs.raw_ptr();
  }

  constexpr auto operator<=>(const T &rhs) const
      noexcept(noexcept(std::declval<const T &>() <=> std::declval<const T &>()))
    requires requires { *obj_ <=> rhs; }
  {
    return *raw_ptr() <=> rhs;
  }
  constexpr auto operator<=>(const indirect &rhs) const
      noexcept(noexcept(std::declval<const T &>() <=> std::declval<const T &>()))
    requires requires { *obj_ <=> *rhs.obj_; }
  {
    return *raw_ptr() <=> *rhs.raw_ptr();
  }

  // Swapping with a moved-from indirect across unequal non-propagating allocators
  // throws std::logic_error if the destination cannot construct a replacement.
  // NOLINTNEXTLINE(bugprone-exception-escape)
  constexpr void swap(indirect &other) noexcept(noexcept(swap_impl(other, always_swap_storage{}))) {
    if (this != &other) {
      swap_impl(other, always_swap_storage{});
    }
  }

  [[nodiscard]] constexpr allocator_type get_allocator() const noexcept { return alloc_; }

private:
  [[nodiscard]] constexpr T *raw_ptr() noexcept { return std::to_address(obj_); }
  [[nodiscard]] constexpr const T *raw_ptr() const noexcept { return std::to_address(obj_); }

  using always_swap_storage = std::bool_constant<allocator_traits::propagate_on_container_swap::value ||
                                                 allocator_traits::is_always_equal::value>;

  constexpr void swap_impl(indirect &other, std::true_type /*always_swap_storage*/) noexcept(
      !allocator_traits::propagate_on_container_swap::value || std::is_nothrow_swappable_v<allocator_type>) {
    using std::swap;
    if constexpr (allocator_traits::propagate_on_container_swap::value) {
      swap(alloc_, other.alloc_);
    }
    swap(obj_, other.obj_);
  }

  constexpr void swap_impl(indirect &other, std::false_type /*always_swap_storage*/)
    requires(!always_swap_storage::value)
  {
    using std::swap;
    if (alloc_ == other.alloc_) {
      swap(obj_, other.obj_);
    } else if (obj_ && other.obj_) {
      swap(*raw_ptr(), *other.raw_ptr());
    } else if (obj_) {
      move_value_to_empty(other);
    } else if (other.obj_) {
      other.move_value_to_empty(*this);
    }
  }

  constexpr void move_value_to_empty(indirect &empty) {
    if constexpr (std::is_move_constructible_v<T> ||
                  (std::uses_allocator_v<T, allocator_type> &&
                   (std::is_constructible_v<T, allocator_arg_t, const allocator_type &, T &&> ||
                    std::is_constructible_v<T, T &&, const allocator_type &>))) {
      empty.obj_ = empty.allocate_construct(std::move(*raw_ptr()));
    } else if constexpr (std::is_default_constructible_v<T>) {
      // Keep the new allocation owned by a temporary until the value swap succeeds.
      indirect replacement(std::allocator_arg, empty.alloc_);
      using std::swap;
      swap(*replacement, *raw_ptr());
      empty.obj_ = std::exchange(replacement.obj_, nullptr);
    } else {
      throw std::logic_error("Cannot transfer an immovable value into an empty indirect with a different allocator");
    }
    destroy();
  }

  constexpr pointer allocate_default() {
    pointer p = allocator_traits::allocate(alloc_, 1);
    try {
      allocator_traits::construct(alloc_, std::to_address(p));
    } catch (...) {
      allocator_traits::deallocate(alloc_, p, 1);
      throw;
    }
    return p;
  }

  template <class... Args>
  constexpr pointer allocate_construct(Args &&...args) {
    pointer p = allocator_traits::allocate(alloc_, 1);
    try {
      allocator_traits::construct(alloc_, std::to_address(p), std::forward<Args>(args)...);
    } catch (...) {
      allocator_traits::deallocate(alloc_, p, 1);
      throw;
    }
    return p;
  }

  constexpr void destroy() noexcept {
    if (obj_) {
      allocator_traits::destroy(alloc_, std::to_address(obj_));
      allocator_traits::deallocate(alloc_, obj_, 1);
      obj_ = nullptr;
    }
  }
};

} // namespace hpp_proto
