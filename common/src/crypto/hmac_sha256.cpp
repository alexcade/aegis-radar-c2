#include "common/crypto/hmac_sha256.hpp"

#include <algorithm>

using namespace std;

namespace aegis::common {

namespace {

vector<uint8_t> stringToBytes(const string& text) {
    return vector<uint8_t>(text.begin(), text.end());
}

} // namespace

HmacSha256::Tag HmacSha256::compute(const vector<uint8_t>& key, const vector<uint8_t>& message) {
    array<uint8_t, Sha256::kBlockSize> keyBlock{};

    if (key.size() > Sha256::kBlockSize) {
        auto hashedKey = Sha256::hash(key);
        copy(hashedKey.begin(), hashedKey.end(), keyBlock.begin());
    } else {
        copy(key.begin(), key.end(), keyBlock.begin());
    }

    array<uint8_t, Sha256::kBlockSize> innerPad{};
    array<uint8_t, Sha256::kBlockSize> outerPad{};

    for (size_t i = 0; i < Sha256::kBlockSize; ++i) {
        innerPad[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x36U);
        outerPad[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x5cU);
    }

    // Inner hash: SHA256(innerPad || message)
    Sha256 innerHasher;
    innerHasher.update(innerPad.data(), innerPad.size());
    innerHasher.update(message);
    auto innerDigest = innerHasher.finalize();

    // Outer hash: SHA256(outerPad || innerDigest)
    Sha256 outerHasher;
    outerHasher.update(outerPad.data(), outerPad.size());
    outerHasher.update(innerDigest.data(), innerDigest.size());
    return outerHasher.finalize();
}

HmacSha256::Tag HmacSha256::compute(const string& key, const vector<uint8_t>& message) {
    return compute(stringToBytes(key), message);
}

bool HmacSha256::verify(const vector<uint8_t>& key, const vector<uint8_t>& message, const Tag& expectedTag) {
    Tag computedTag = compute(key, message);

    // Compare all 32 bytes in constant time (prevents timing attacks)
    uint8_t diff = 0;
    for (size_t i = 0; i < kTagSize; ++i) {
        diff |= static_cast<uint8_t>(computedTag[i] ^ expectedTag[i]);
    }
    return diff == 0;
}

bool HmacSha256::verify(const string& key, const vector<uint8_t>& message, const Tag& expectedTag) {
    return verify(stringToBytes(key), message, expectedTag);
}

} // namespace aegis::common
