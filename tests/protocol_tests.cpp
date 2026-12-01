#include "common/protocol/packet_codec.hpp"
#include "common/types/geometry.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>

namespace aegis::common {
namespace {

constexpr std::string_view kTestSecretKey = "AEGIS-SECRET-KEY-2026";

TEST(ProtocolTest, WirePacketHasExactPackedSize) {
    EXPECT_EQ(sizeof(RadarPlotWirePacket), 57U);
    EXPECT_EQ(kRadarPlotPayloadSize, 25U);
}

TEST(ProtocolTest, EncodeDecodeRoundtripPreservesAllFields) {
    const RadarPlot original{
        .trackId = 1042U,
        .timestampMs = 1735689600123ULL,
        .rangeMeters = 45230.75F,
        .azimuthDeg = 217.5F,
        .speedMps = 310.25F,
        .iff = IffCode::Foe
    };

    const auto wireBytes = PacketCodec::encode(original, kTestSecretKey);
    const auto decoded = PacketCodec::decode(wireBytes, kTestSecretKey);

    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->trackId, original.trackId);
    EXPECT_EQ(decoded->timestampMs, original.timestampMs);
    EXPECT_FLOAT_EQ(decoded->rangeMeters, original.rangeMeters);
    EXPECT_FLOAT_EQ(decoded->azimuthDeg, original.azimuthDeg);
    EXPECT_FLOAT_EQ(decoded->speedMps, original.speedMps);
    EXPECT_EQ(decoded->iff, original.iff);
}

TEST(ProtocolTest, DecodeRejectsTamperedPacket) {
    const RadarPlot original{
        .trackId = 7U,
        .timestampMs = 999999ULL,
        .rangeMeters = 12000.0F,
        .azimuthDeg = 45.0F,
        .speedMps = 200.0F,
        .iff = IffCode::Friend
    };

    auto wireBytes = PacketCodec::encode(original, kTestSecretKey);

    // Simulate attacker changing the IFF byte in transit (packet spoofing)
    wireBytes[24] = static_cast<std::uint8_t>(IffCode::Foe);

    const auto decoded = PacketCodec::decode(wireBytes, kTestSecretKey);
    EXPECT_FALSE(decoded.has_value());
}

TEST(ProtocolTest, DecodeRejectsWrongKeyOrTruncatedBuffer) {
    const RadarPlot original{
        .trackId = 99U,
        .timestampMs = 123456789ULL,
        .rangeMeters = 5000.0F,
        .azimuthDeg = 180.0F,
        .speedMps = 150.0F,
        .iff = IffCode::Unknown
    };

    const auto wireBytes = PacketCodec::encode(original, kTestSecretKey);

    EXPECT_FALSE(PacketCodec::decode(wireBytes, "WRONG-KEY").has_value());
    EXPECT_FALSE(PacketCodec::decode(std::span<const std::uint8_t>(wireBytes.data(), 20), kTestSecretKey).has_value());
}

TEST(GeometryTest, RadarPolarCartesianConversionsFollowNorthClockwiseConvention) {
    // 0 deg = North (+Y)
    const Vec2 north = polarToCartesian({1000.0, 0.0});
    EXPECT_NEAR(north.x, 0.0, 1e-6);
    EXPECT_NEAR(north.y, 1000.0, 1e-6);

    // 90 deg = East (+X)
    const Vec2 east = polarToCartesian({1000.0, 90.0});
    EXPECT_NEAR(east.x, 1000.0, 1e-6);
    EXPECT_NEAR(east.y, 0.0, 1e-6);

    // Roundtrip
    const PolarCoord polar = cartesianToPolar({-500.0, -500.0});
    EXPECT_NEAR(polar.azimuthDeg, 225.0, 1e-6);
    const Vec2 back = polarToCartesian(polar);
    EXPECT_NEAR(back.x, -500.0, 1e-6);
    EXPECT_NEAR(back.y, -500.0, 1e-6);
}

} // namespace
} // namespace aegis::common
