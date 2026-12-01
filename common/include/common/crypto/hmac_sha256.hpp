#pragma once

#include "common/crypto/sha256.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace aegis::common {

// HMAC-SHA256 message authentication (prevents packet spoofing/tampering)
class HmacSha256 {
public:
    static const size_t kTagSize = Sha256::kDigestSize;
    using Tag = std::array<uint8_t, kTagSize>;

    static Tag compute(const std::vector<uint8_t>& key, const std::vector<uint8_t>& message);
    static Tag compute(const std::string& key, const std::vector<uint8_t>& message);

    static bool verify(const std::vector<uint8_t>& key, const std::vector<uint8_t>& message, const Tag& expectedTag);
    static bool verify(const std::string& key, const std::vector<uint8_t>& message, const Tag& expectedTag);
};

} // namespace aegis::common
