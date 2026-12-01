#include "common/crypto/hmac_sha256.hpp"

#include <algorithm>

namespace aegis::common {

namespace {

std::span<const std::uint8_t> asBytes(std::string_view text) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

} // namespace

HmacSha256::Tag HmacSha256::compute(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message) noexcept {

    std::array<std::uint8_t, Sha256::kBlockSize> keyBlock{};

    if (key.size() > Sha256::kBlockSize) {
        const auto hashedKey = Sha256::hash(key);
        std::copy(hashedKey.begin(), hashedKey.end(), keyBlock.begin());
    } else {
        std::copy(key.begin(), key.end(), keyBlock.begin());
    }

    std::array<std::uint8_t, Sha256::kBlockSize> innerPad{};
    std::array<std::uint8_t, Sha256::kBlockSize> outerPad{};

    for (std::size_t i = 0; i < Sha256::kBlockSize; ++i) {
        innerPad[i] = static_cast<std::uint8_t>(keyBlock[i] ^ 0x36U);
        outerPad[i] = static_cast<std::uint8_t>(keyBlock[i] ^ 0x5cU);
    }

    // Inner hash: SHA256(innerPad || message)
    Sha256 innerHasher;
    innerHasher.update(innerPad);
    innerHasher.update(message);
    const auto innerDigest = innerHasher.finalize();

    // Outer hash: SHA256(outerPad || innerDigest)
    Sha256 outerHasher;
    outerHasher.update(outerPad);
    outerHasher.update(innerDigest);
    return outerHasher.finalize();
}

HmacSha256::Tag HmacSha256::compute(
    std::string_view key,
    std::span<const std::uint8_t> message) noexcept {
    return compute(asBytes(key), message);
}

bool HmacSha256::verify(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message,
    const Tag& expectedTag) noexcept {

    const Tag computedTag = compute(key, message);

    // Constant-time comparison: always inspect every byte
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < kTagSize; ++i) {
        diff |= static_cast<std::uint8_t>(computedTag[i] ^ expectedTag[i]);
    }
    return diff == 0;
}

bool HmacSha256::verify(
    std::string_view key,
    std::span<const std::uint8_t> message,
    const Tag& expectedTag) noexcept {
    return verify(asBytes(key), message, expectedTag);
}

} // namespace aegis::common
