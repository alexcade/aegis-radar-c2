#pragma once

#include "common/protocol/radar_plot_packet.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aegis::common {

// Converts RadarPlot structs to signed network bytes and back
class PacketCodec {
public:
    // Serialize plot to network byte order and attach HMAC-SHA256 signature
    static std::vector<uint8_t> encode(const RadarPlot& plot, const std::string& secretKey);

    // Verify signature and deserialize; returns std::nullopt if invalid or tampered
    static std::optional<RadarPlot> decode(const std::vector<uint8_t>& rawBytes, const std::string& secretKey);
};

} // namespace aegis::common
