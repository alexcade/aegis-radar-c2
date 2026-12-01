#include "common/types/geometry.hpp"

#include <cmath>
#include <numbers>

using namespace std;

namespace aegis::common {

Vec2 Vec2::operator+(const Vec2& other) const {
    return {x + other.x, y + other.y};
}

Vec2 Vec2::operator-(const Vec2& other) const {
    return {x - other.x, y - other.y};
}

Vec2 Vec2::operator*(double scalar) const {
    return {x * scalar, y * scalar};
}

double Vec2::length() const {
    return hypot(x, y);
}

double normalizeAngleDeg(double deg) {
    double result = fmod(deg, 360.0);
    if (result < 0.0) {
        result += 360.0;
    }
    return result;
}

double degToRad(double deg) {
    return deg * (numbers::pi / 180.0);
}

double radToDeg(double rad) {
    return rad * (180.0 / numbers::pi);
}

PolarCoord cartesianToPolar(const Vec2& pos) {
    double range = pos.length();
    double azRad = atan2(pos.x, pos.y); // 0 deg = North (+Y), clockwise
    return {range, normalizeAngleDeg(radToDeg(azRad))};
}

Vec2 polarToCartesian(const PolarCoord& polar) {
    double azRad = degToRad(polar.azimuthDeg);
    return {
        polar.rangeMeters * sin(azRad),
        polar.rangeMeters * cos(azRad)
    };
}

} // namespace aegis::common
