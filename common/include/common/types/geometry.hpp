#pragma once

#include <cmath>
#include <numbers>

namespace aegis::common {

struct Vec2 {
    double x{0.0};
    double y{0.0};

    [[nodiscard]] constexpr Vec2 operator+(const Vec2& other) const noexcept {
        return {x + other.x, y + other.y};
    }

    [[nodiscard]] constexpr Vec2 operator-(const Vec2& other) const noexcept {
        return {x - other.x, y - other.y};
    }

    [[nodiscard]] constexpr Vec2 operator*(double scalar) const noexcept {
        return {x * scalar, y * scalar};
    }

    [[nodiscard]] double length() const noexcept {
        return std::hypot(x, y);
    }
};

struct PolarCoord {
    double rangeMeters{0.0};
    double azimuthDeg{0.0}; // Radar convention: 0 deg = North (+Y), clockwise [0, 360)
};

[[nodiscard]] inline double normalizeAngleDeg(double deg) noexcept {
    double result = std::fmod(deg, 360.0);
    if (result < 0.0) {
        result += 360.0;
    }
    return result;
}

[[nodiscard]] inline double degToRad(double deg) noexcept {
    return deg * (std::numbers::pi / 180.0);
}

[[nodiscard]] inline double radToDeg(double rad) noexcept {
    return rad * (180.0 / std::numbers::pi);
}

// Convert Cartesian (x = East, y = North) to Radar Polar (0 deg = North, clockwise)
[[nodiscard]] inline PolarCoord cartesianToPolar(const Vec2& pos) noexcept {
    const double range = pos.length();
    const double azRad = std::atan2(pos.x, pos.y); // swapped args for North-clockwise
    return {range, normalizeAngleDeg(radToDeg(azRad))};
}

// Convert Radar Polar (0 deg = North, clockwise) to Cartesian (x = East, y = North)
[[nodiscard]] inline Vec2 polarToCartesian(const PolarCoord& polar) noexcept {
    const double azRad = degToRad(polar.azimuthDeg);
    return {
        polar.rangeMeters * std::sin(azRad),
        polar.rangeMeters * std::cos(azRad)
    };
}

} // namespace aegis::common
