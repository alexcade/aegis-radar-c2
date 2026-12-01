#include "common/protocol/packet_codec.hpp"
#include "common/types/geometry.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

using namespace std;
using namespace aegis::common;

namespace {

const string kTestSecretKey = "AEGIS-SECRET-KEY-2026";

TEST(ProtocolTest, WirePacketHasExactPackedSize) {
    EXPECT_EQ(sizeof(RadarPlotWirePacket), 57U);
    EXPECT_EQ(kRadarPlotPayloadSize, 25U);
}

TEST(ProtocolTest, EncodeDecodeRoundtripPreservesAllFields) {
    RadarPlot original{};
    original.trackId = 1042U;
    original.timestampMs = 1735689600123ULL;
    original.rangeMeters = 45230.75f;
    original.azimuthDeg = 217.5f;
    original.speedMps = 310.25f;
    original.iff = IffCode::Foe;

    vector<uint8_t> wireBytes = PacketCodec::encode(original, kTestSecretKey);
    optional<RadarPlot> decoded = PacketCodec::decode(wireBytes, kTestSecretKey);

    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->trackId, original.trackId);
    EXPECT_EQ(decoded->timestampMs, original.timestampMs);
    EXPECT_FLOAT_EQ(decoded->rangeMeters, original.rangeMeters);
    EXPECT_FLOAT_EQ(decoded->azimuthDeg, original.azimuthDeg);
    EXPECT_FLOAT_EQ(decoded->speedMps, original.speedMps);
    EXPECT_EQ(decoded->iff, original.iff);
}

TEST(ProtocolTest, DecodeRejectsTamperedPacket) {
    RadarPlot original{};
    original.trackId = 7U;
    original.timestampMs = 999999ULL;
    original.rangeMeters = 12000.0f;
    original.azimuthDeg = 45.0f;
    original.speedMps = 200.0f;
    original.iff = IffCode::Friend;

    vector<uint8_t> wireBytes = PacketCodec::encode(original, kTestSecretKey);

    // Simulate attacker modifying the IFF byte in transit
    wireBytes[24] = static_cast<uint8_t>(IffCode::Foe);

    optional<RadarPlot> decoded = PacketCodec::decode(wireBytes, kTestSecretKey);
    EXPECT_FALSE(decoded.has_value());
}

TEST(ProtocolTest, DecodeRejectsWrongKeyOrTruncatedBuffer) {
    RadarPlot original{};
    original.trackId = 99U;
    original.timestampMs = 123456789ULL;
    original.rangeMeters = 5000.0f;
    original.azimuthDeg = 180.0f;
    original.speedMps = 150.0f;
    original.iff = IffCode::Unknown;

    vector<uint8_t> wireBytes = PacketCodec::encode(original, kTestSecretKey);

    EXPECT_FALSE(PacketCodec::decode(wireBytes, "WRONG-KEY").has_value());

    vector<uint8_t> truncated(wireBytes.begin(), wireBytes.begin() + 20);
    EXPECT_FALSE(PacketCodec::decode(truncated, kTestSecretKey).has_value());
}

TEST(GeometryTest, RadarPolarCartesianConversionsFollowNorthClockwiseConvention) {
    // 0 deg = North (+Y)
    Vec2 north = polarToCartesian({1000.0, 0.0});
    EXPECT_NEAR(north.x, 0.0, 1e-6);
    EXPECT_NEAR(north.y, 1000.0, 1e-6);

    // 90 deg = East (+X)
    Vec2 east = polarToCartesian({1000.0, 90.0});
    EXPECT_NEAR(east.x, 1000.0, 1e-6);
    EXPECT_NEAR(east.y, 0.0, 1e-6);

    // Roundtrip
    PolarCoord polar = cartesianToPolar({-500.0, -500.0});
    EXPECT_NEAR(polar.azimuthDeg, 225.0, 1e-6);
    Vec2 back = polarToCartesian(polar);
    EXPECT_NEAR(back.x, -500.0, 1e-6);
    EXPECT_NEAR(back.y, -500.0, 1e-6);
}

} // namespace
