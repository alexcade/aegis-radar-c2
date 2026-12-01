#pragma once

#include "common/crypto/sha256.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string_view>

namespace aegis::common {

class HmacSha256 {
public:
    static constexpr std::size_t kTagSize = Sha256::kDigestSize;
    using Tag = std::array<std::uint8_t, kTagSize>;

    [[nodiscard]] static Tag compute(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> message) noexcept;

    [[nodiscard]] static Tag compute(
        std::string_view key,
        std::span<const std::uint8_t> message) noexcept;

    // Constant-time comparison to prevent timing side-channel attacks
    [[nodiscard]] static bool verify(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> message,
        const Tag& expectedTag) noexcept;

    [[nodiscard]] static bool verify(
        std::string_view key,
        std::span<const std::uint8_t> message,
        const Tag& expectedTag) noexcept;
};

} // namespace aegis::common
