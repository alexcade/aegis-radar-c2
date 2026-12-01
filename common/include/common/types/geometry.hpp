#pragma once

namespace aegis::common {

// 2D point or velocity vector in meters (x = East, y = North)
struct Vec2 {
    double x = 0.0;
    double y = 0.0;

    Vec2 operator+(const Vec2& other) const;
    Vec2 operator-(const Vec2& other) const;
    Vec2 operator*(double scalar) const;
    double length() const;
};

// Radar polar coordinates: 0 deg = North (+Y), clockwise [0, 360)
struct PolarCoord {
    double rangeMeters = 0.0;
    double azimuthDeg = 0.0;
};

double normalizeAngleDeg(double deg);
double degToRad(double deg);
double radToDeg(double rad);

PolarCoord cartesianToPolar(const Vec2& pos);
Vec2 polarToCartesian(const PolarCoord& polar);

} // namespace aegis::common
