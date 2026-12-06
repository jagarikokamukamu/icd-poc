#pragma once

#include <cassert>
#include <utility>
#include <variant>

#include "icd_poc/core/error.hpp"

namespace icd_poc {

template <typename T, typename E = ErrorCode>
class [[nodiscard]] Result {
public:
    static constexpr Result ok(T value) noexcept(std::is_nothrow_move_constructible_v<T>) {
        return Result(std::in_place_index<0>, std::move(value));
    }

    static constexpr Result err(E error) noexcept(std::is_nothrow_move_constructible_v<E>) {
        return Result(std::in_place_index<1>, std::move(error));
    }

    [[nodiscard]] constexpr bool is_ok() const noexcept { return storage_.index() == 0; }
    [[nodiscard]] constexpr bool is_err() const noexcept { return storage_.index() == 1; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_ok(); }

    [[nodiscard]] constexpr T& value() & noexcept {
        auto* ptr = std::get_if<0>(&storage_);
        assert(ptr != nullptr);
        return *ptr;
    }

    [[nodiscard]] constexpr const T& value() const& noexcept {
        const auto* ptr = std::get_if<0>(&storage_);
        assert(ptr != nullptr);
        return *ptr;
    }

    [[nodiscard]] constexpr T&& value() && noexcept {
        auto* ptr = std::get_if<0>(&storage_);
        assert(ptr != nullptr);
        return std::move(*ptr);
    }

    [[nodiscard]] constexpr E error() const noexcept {
        const auto* ptr = std::get_if<1>(&storage_);
        assert(ptr != nullptr);
        return *ptr;
    }

private:
    template <std::size_t I, typename Arg>
    constexpr explicit Result(std::in_place_index_t<I> tag, Arg&& arg) noexcept(
        std::is_nothrow_constructible_v<std::variant<T, E>, std::in_place_index_t<I>, Arg&&>)
        : storage_(tag, std::forward<Arg>(arg)) {}

    std::variant<T, E> storage_;
};

template <typename E>
class [[nodiscard]] Result<void, E> {
public:
    static constexpr Result ok() noexcept { return Result(true, E{}); }

    static constexpr Result err(E error) noexcept { return Result(false, error); }

    [[nodiscard]] constexpr bool is_ok() const noexcept { return ok_; }
    [[nodiscard]] constexpr bool is_err() const noexcept { return !ok_; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return ok_; }

    [[nodiscard]] constexpr E error() const noexcept {
        assert(!ok_);
        return error_;
    }

private:
    constexpr Result(bool ok, E error) noexcept : ok_(ok), error_(error) {}

    bool ok_;
    E error_;
};

}  // namespace icd_poc
