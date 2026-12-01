#include "common/protocol/packet_codec.hpp"

#include <bit>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

namespace aegis::common {

namespace {

std::uint64_t hostToNetwork64(std::uint64_t value) noexcept {
    if (htonl(1U) == 1U) {
        return value;
    }
    const auto high = static_cast<std::uint64_t>(htonl(static_cast<std::uint32_t>(value & 0xFFFFFFFFULL))) << 32;
    const auto low = static_cast<std::uint64_t>(htonl(static_cast<std::uint32_t>(value >> 32)));
    return high | low;
}

std::uint64_t networkToHost64(std::uint64_t value) noexcept {
    return hostToNetwork64(value); // Byte-swap is symmetric
}

bool isValidIffCode(std::uint8_t rawIff) noexcept {
    return rawIff <= static_cast<std::uint8_t>(IffCode::Foe);
}

} // namespace

PacketCodec::WireBuffer PacketCodec::encode(
    const RadarPlot& plot,
    std::string_view secretKey) noexcept {

    RadarPlotWirePacket wire{};
    wire.trackId = htonl(plot.trackId);
    wire.timestampMs = hostToNetwork64(plot.timestampMs);
    wire.rangeBits = htonl(std::bit_cast<std::uint32_t>(plot.rangeMeters));
    wire.azimuthBits = htonl(std::bit_cast<std::uint32_t>(plot.azimuthDeg));
    wire.speedBits = htonl(std::bit_cast<std::uint32_t>(plot.speedMps));
    wire.iff = static_cast<std::uint8_t>(plot.iff);

    WireBuffer buffer{};
    std::memcpy(buffer.data(), &wire, kRadarPlotPayloadSize);

    // Compute HMAC-SHA256 over the serialized payload bytes
    const auto payloadSpan = std::span<const std::uint8_t>(buffer.data(), kRadarPlotPayloadSize);
    const auto tag = HmacSha256::compute(secretKey, payloadSpan);
    std::memcpy(buffer.data() + kRadarPlotPayloadSize, tag.data(), tag.size());

    return buffer;
}

std::optional<RadarPlot> PacketCodec::decode(
    std::span<const std::uint8_t> rawBytes,
    std::string_view secretKey) noexcept {

    if (rawBytes.size() != kRadarPlotWireSize) {
        return std::nullopt;
    }

    RadarPlotWirePacket wire{};
    std::memcpy(&wire, rawBytes.data(), kRadarPlotWireSize);

    // Authenticate payload before trusting any field
    const auto payloadSpan = rawBytes.subspan(0, kRadarPlotPayloadSize);
    if (!HmacSha256::verify(secretKey, payloadSpan, wire.hmac)) {
        return std::nullopt;
    }

    if (!isValidIffCode(wire.iff)) {
        return std::nullopt;
    }

    RadarPlot plot{};
    plot.trackId = ntohl(wire.trackId);
    plot.timestampMs = networkToHost64(wire.timestampMs);
    plot.rangeMeters = std::bit_cast<float>(ntohl(wire.rangeBits));
    plot.azimuthDeg = std::bit_cast<float>(ntohl(wire.azimuthBits));
    plot.speedMps = std::bit_cast<float>(ntohl(wire.speedBits));
    plot.iff = static_cast<IffCode>(wire.iff);

    return plot;
}

} // namespace aegis::common
