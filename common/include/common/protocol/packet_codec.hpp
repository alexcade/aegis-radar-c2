#pragma once

#include "common/protocol/radar_plot_packet.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace aegis::common {

class PacketCodec {
public:
    using WireBuffer = std::array<std::uint8_t, kRadarPlotWireSize>;

    // Serialize RadarPlot to Big-Endian bytes and append HMAC-SHA256 tag
    [[nodiscard]] static WireBuffer encode(
        const RadarPlot& plot,
        std::string_view secretKey) noexcept;

    // Validate packet length and HMAC-SHA256; returns std::nullopt if invalid or tampered
    [[nodiscard]] static std::optional<RadarPlot> decode(
        std::span<const std::uint8_t> rawBytes,
        std::string_view secretKey) noexcept;
};

} // namespace aegis::common
