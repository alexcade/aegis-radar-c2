#include "common/protocol/packet_codec.hpp"

#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

using namespace std;

namespace aegis::common {

namespace {

// Convert 64-bit integer between Host byte order and Network byte order (Big-Endian)
uint64_t hostToNetwork64(uint64_t value) {
    if (htonl(1U) == 1U) {
        return value;
    }
    uint64_t high = static_cast<uint64_t>(htonl(static_cast<uint32_t>(value & 0xFFFFFFFFULL))) << 32;
    uint64_t low = static_cast<uint64_t>(htonl(static_cast<uint32_t>(value >> 32)));
    return high | low;
}

uint64_t networkToHost64(uint64_t value) {
    return hostToNetwork64(value);
}

// Reinterpret a float's 32 raw bits as uint32_t so we can apply htonl/ntohl
uint32_t floatToBits(float value) {
    uint32_t bits = 0;
    memcpy(&bits, &value, sizeof(bits));
    return bits;
}

float bitsToFloat(uint32_t bits) {
    float value = 0.0f;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

bool isValidIffCode(uint8_t rawIff) {
    return rawIff <= static_cast<uint8_t>(IffCode::Foe);
}

} // namespace

vector<uint8_t> PacketCodec::encode(const RadarPlot& plot, const string& secretKey) {
    RadarPlotWirePacket wire{};
    wire.trackId = htonl(plot.trackId);
    wire.timestampMs = hostToNetwork64(plot.timestampMs);
    wire.rangeBits = htonl(floatToBits(plot.rangeMeters));
    wire.azimuthBits = htonl(floatToBits(plot.azimuthDeg));
    wire.speedBits = htonl(floatToBits(plot.speedMps));
    wire.iff = static_cast<uint8_t>(plot.iff);

    // Copy the 25 payload bytes
    vector<uint8_t> payload(kRadarPlotPayloadSize);
    memcpy(payload.data(), &wire, kRadarPlotPayloadSize);

    // Sign the payload with HMAC-SHA256 and append the 32-byte tag
    auto tag = HmacSha256::compute(secretKey, payload);

    vector<uint8_t> packet = payload;
    packet.insert(packet.end(), tag.begin(), tag.end());
    return packet;
}

optional<RadarPlot> PacketCodec::decode(const vector<uint8_t>& rawBytes, const string& secretKey) {
    if (rawBytes.size() != kRadarPlotWireSize) {
        return nullopt;
    }

    RadarPlotWirePacket wire{};
    memcpy(&wire, rawBytes.data(), kRadarPlotWireSize);

    // Verify HMAC signature before trusting any field
    vector<uint8_t> payload(rawBytes.begin(), rawBytes.begin() + static_cast<ptrdiff_t>(kRadarPlotPayloadSize));
    if (!HmacSha256::verify(secretKey, payload, wire.hmac)) {
        return nullopt;
    }

    if (!isValidIffCode(wire.iff)) {
        return nullopt;
    }

    RadarPlot plot{};
    plot.trackId = ntohl(wire.trackId);
    plot.timestampMs = networkToHost64(wire.timestampMs);
    plot.rangeMeters = bitsToFloat(ntohl(wire.rangeBits));
    plot.azimuthDeg = bitsToFloat(ntohl(wire.azimuthBits));
    plot.speedMps = bitsToFloat(ntohl(wire.speedBits));
    plot.iff = static_cast<IffCode>(wire.iff);

    return plot;
}

} // namespace aegis::common
