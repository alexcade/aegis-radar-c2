#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::common {

class Sha256 {
public:
    static constexpr std::size_t kDigestSize = 32;
    static constexpr std::size_t kBlockSize = 64;

    using Digest = std::array<std::uint8_t, kDigestSize>;

    Sha256();

    void update(std::span<const std::uint8_t> data) noexcept;
    [[nodiscard]] Digest finalize() noexcept;

    [[nodiscard]] static Digest hash(std::span<const std::uint8_t> data) noexcept;

private:
    void transformBlock(const std::uint8_t block[kBlockSize]) noexcept;

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, kBlockSize> buffer_{};
    std::size_t bufferLength_{0};
    std::uint64_t totalBitLength_{0};
};

} // namespace aegis::common
