#include "common/crypto/hmac_sha256.hpp"

#include <gtest/gtest.h>

#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

using namespace std;
using namespace aegis::common;

namespace {

string toHex(const HmacSha256::Tag& bytes) {
    ostringstream oss;
    oss << hex << setfill('0');
    for (uint8_t b : bytes) {
        oss << setw(2) << static_cast<unsigned int>(b);
    }
    return oss.str();
}

vector<uint8_t> toBytes(const string& text) {
    return vector<uint8_t>(text.begin(), text.end());
}

TEST(HmacSha256Test, Rfc4231TestCase1) {
    vector<uint8_t> key(20, 0x0bU);
    vector<uint8_t> data = toBytes("Hi There");

    auto tag = HmacSha256::compute(key, data);
    EXPECT_EQ(
        toHex(tag),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    EXPECT_TRUE(HmacSha256::verify(key, data, tag));
}

TEST(HmacSha256Test, Rfc4231TestCase2) {
    string key = "Jefe";
    vector<uint8_t> data = toBytes("what do ya want for nothing?");

    auto tag = HmacSha256::compute(key, data);
    EXPECT_EQ(
        toHex(tag),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    EXPECT_TRUE(HmacSha256::verify(key, data, tag));
}

TEST(HmacSha256Test, Rfc4231TestCase6LongKey) {
    vector<uint8_t> key(131, 0xaaU);
    vector<uint8_t> data = toBytes("Test Using Larger Than Block-Size Key - Hash Key First");

    auto tag = HmacSha256::compute(key, data);
    EXPECT_EQ(
        toHex(tag),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    EXPECT_TRUE(HmacSha256::verify(key, data, tag));
}

TEST(HmacSha256Test, RejectsTamperedMessageOrWrongKey) {
    string key = "aegis-shared-secret";
    vector<uint8_t> message = toBytes("Radar plot payload");

    auto validTag = HmacSha256::compute(key, message);
    EXPECT_TRUE(HmacSha256::verify(key, message, validTag));

    // Flip a single bit in the message
    message[0] ^= 0x01;
    EXPECT_FALSE(HmacSha256::verify(key, message, validTag));

    // Restore message, try wrong key
    message[0] ^= 0x01;
    EXPECT_FALSE(HmacSha256::verify("wrong-secret-key", message, validTag));
}

} // namespace
