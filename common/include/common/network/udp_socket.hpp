#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aegis::common {

struct UdpReceiveResult {
    std::vector<uint8_t> data;
    std::string senderIp;
    uint16_t senderPort = 0;
};

// Cross-platform UDP socket (Winsock2 on Windows, POSIX on Linux)
class UdpSocket {
public:
    UdpSocket();
    ~UdpSocket();

    // Prevent copying the same open socket twice
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    // Allow moving ownership of the socket
    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;

    bool bind(uint16_t port);
    bool sendTo(const std::vector<uint8_t>& data, const std::string& ipAddress, uint16_t port) const;

    // Wait up to timeoutMs for a UDP packet; returns std::nullopt on timeout
    std::optional<UdpReceiveResult> receiveFrom(size_t maxBytes = 1024, int timeoutMs = 100) const;

    void close();
    bool isOpen() const;

private:
#ifdef _WIN32
    uintptr_t handle_ = ~uintptr_t{0};
#else
    int handle_ = -1;
#endif
};

} // namespace aegis::common
