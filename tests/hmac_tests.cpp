#include "common/crypto/hmac_sha256.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace aegis::common {
namespace {

std::string toHex(std::span<const std::uint8_t> bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (const std::uint8_t b : bytes) {
        oss << std::setw(2) << static_cast<unsigned int>(b);
    }
    return oss.str();
}

std::span<const std::uint8_t> asBytes(const std::string& text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

TEST(HmacSha256Test, Rfc4231TestCase1) {
    const std::vector<std::uint8_t> key(20, 0x0bU);
    const std::string data = "Hi There";

    const auto tag = HmacSha256::compute(key, asBytes(data));
    EXPECT_EQ(
        toHex(tag),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    EXPECT_TRUE(HmacSha256::verify(key, asBytes(data), tag));
}

TEST(HmacSha256Test, Rfc4231TestCase2) {
    const std::string key = "Jefe";
    const std::string data = "what do ya want for nothing?";

    const auto tag = HmacSha256::compute(key, asBytes(data));
    EXPECT_EQ(
        toHex(tag),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    EXPECT_TRUE(HmacSha256::verify(key, asBytes(data), tag));
}

TEST(HmacSha256Test, Rfc4231TestCase6LongKey) {
    const std::vector<std::uint8_t> key(131, 0xaaU);
    const std::string data = "Test Using Larger Than Block-Size Key - Hash Key First";

    const auto tag = HmacSha256::compute(key, asBytes(data));
    EXPECT_EQ(
        toHex(tag),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    EXPECT_TRUE(HmacSha256::verify(key, asBytes(data), tag));
}

TEST(HmacSha256Test, RejectsTamperedMessageOrWrongKey) {
    const std::string key = "aegis-shared-secret";
    std::string message = "Radar plot payload";

    const auto validTag = HmacSha256::compute(key, asBytes(message));
    EXPECT_TRUE(HmacSha256::verify(key, asBytes(message), validTag));

    // Flip a single bit in the message
    message[0] ^= 0x01;
    EXPECT_FALSE(HmacSha256::verify(key, asBytes(message), validTag));

    // Restore message, try wrong key
    message[0] ^= 0x01;
    EXPECT_FALSE(HmacSha256::verify("wrong-secret-key", asBytes(message), validTag));
}

} // namespace
} // namespace aegis::common
