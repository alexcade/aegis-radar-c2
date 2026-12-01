#pragma once

#include "common/crypto/hmac_sha256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace aegis::common {

enum class IffCode : std::uint8_t {
    Unknown = 0,
    Friend = 1,
    Foe = 2
};

// Host-friendly domain struct used inside application logic
struct RadarPlot {
    std::uint32_t trackId{0};
    std::uint64_t timestampMs{0};
    float rangeMeters{0.0F};
    float azimuthDeg{0.0F};
    float speedMps{0.0F};
    IffCode iff{IffCode::Unknown};
};

// Packed binary layout transmitted over UDP (all multi-byte fields in Big-Endian)
#pragma pack(push, 1)
struct RadarPlotWirePacket {
    std::uint32_t trackId;
    std::uint64_t timestampMs;
    std::uint32_t rangeBits;
    std::uint32_t azimuthBits;
    std::uint32_t speedBits;
    std::uint8_t iff;
    HmacSha256::Tag hmac;
};
#pragma pack(pop)

inline constexpr std::size_t kRadarPlotPayloadSize = offsetof(RadarPlotWirePacket, hmac);
inline constexpr std::size_t kRadarPlotWireSize = sizeof(RadarPlotWirePacket);

static_assert(kRadarPlotPayloadSize == 25, "RadarPlotWirePacket payload must be 25 bytes without padding");
static_assert(kRadarPlotWireSize == 57, "RadarPlotWirePacket total size must be 57 bytes without padding");

} // namespace aegis::common
