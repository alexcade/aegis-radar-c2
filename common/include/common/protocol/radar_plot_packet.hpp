#pragma once

#include "common/crypto/hmac_sha256.hpp"

#include <cstddef>
#include <cstdint>

namespace aegis::common {

// Identification Friend or Foe
enum class IffCode : uint8_t {
    Unknown = 0,
    Friend = 1,
    Foe = 2
};

// Clean radar detection struct used in application code
struct RadarPlot {
    uint32_t trackId = 0;
    uint64_t timestampMs = 0;
    float rangeMeters = 0.0f;
    float azimuthDeg = 0.0f;
    float speedMps = 0.0f;
    IffCode iff = IffCode::Unknown;
};

// Packed binary packet sent over UDP (no compiler padding, Big-Endian fields)
#pragma pack(push, 1)
struct RadarPlotWirePacket {
    uint32_t trackId;
    uint64_t timestampMs;
    uint32_t rangeBits;
    uint32_t azimuthBits;
    uint32_t speedBits;
    uint8_t iff;
    HmacSha256::Tag hmac;
};
#pragma pack(pop)

const size_t kRadarPlotPayloadSize = offsetof(RadarPlotWirePacket, hmac);
const size_t kRadarPlotWireSize = sizeof(RadarPlotWirePacket);

static_assert(kRadarPlotPayloadSize == 25, "Payload must be 25 bytes without padding");
static_assert(kRadarPlotWireSize == 57, "Total wire packet must be 57 bytes without padding");

} // namespace aegis::common
