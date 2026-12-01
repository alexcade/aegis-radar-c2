#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace aegis::common {

struct UdpReceiveResult {
    std::size_t bytesReceived{0};
    std::string senderIp;
    std::uint16_t senderPort{0};
};

// Cross-platform RAII wrapper over Winsock2 (Windows) and POSIX (Linux) UDP sockets
class UdpSocket {
public:
    UdpSocket();
    ~UdpSocket();

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;

    [[nodiscard]] bool bind(std::uint16_t port) noexcept;

    [[nodiscard]] bool sendTo(
        std::span<const std::uint8_t> data,
        std::string_view ipAddress,
        std::uint16_t port) const noexcept;

    // Waits up to timeoutMs for a datagram; returns std::nullopt on timeout or error
    [[nodiscard]] std::optional<UdpReceiveResult> receiveFrom(
        std::span<std::uint8_t> buffer,
        int timeoutMs = 100) const noexcept;

    void close() noexcept;
    [[nodiscard]] bool isOpen() const noexcept;

private:
#ifdef _WIN32
    std::uintptr_t handle_{~std::uintptr_t{0}};
#else
    int handle_{-1};
#endif
};

} // namespace aegis::common
