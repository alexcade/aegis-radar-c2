#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace aegis::common {

// Standard SHA-256 hash generator (produces a 32-byte fingerprint)
class Sha256 {
public:
    static const size_t kDigestSize = 32;
    static const size_t kBlockSize = 64;

    using Digest = std::array<uint8_t, kDigestSize>;

    Sha256();

    void update(const uint8_t* data, size_t length);
    void update(const std::vector<uint8_t>& data);
    Digest finalize();

    static Digest hash(const std::vector<uint8_t>& data);

private:
    void transformBlock(const uint8_t block[kBlockSize]);

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, kBlockSize> buffer_{};
    size_t bufferLength_ = 0;
    uint64_t totalBitLength_ = 0;
};

} // namespace aegis::common
