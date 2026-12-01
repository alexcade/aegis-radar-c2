#include "common/network/udp_socket.hpp"

#include <cstring>
#include <stdexcept>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace std;

namespace aegis::common {

namespace {

#ifdef _WIN32
const uintptr_t kInvalidHandle = static_cast<uintptr_t>(INVALID_SOCKET);

// Initializes Winsock2 once on Windows and cleans it up automatically on exit
class WinsockRuntime {
public:
    static void ensureInitialized() {
        static WinsockRuntime instance;
        (void)instance;
    }

private:
    WinsockRuntime() {
        WSADATA wsaData{};
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
            throw runtime_error("Failed to initialize Winsock2");
        }
    }

    ~WinsockRuntime() {
        WSACleanup();
    }
};
#else
const int kInvalidHandle = -1;
#endif

} // namespace

UdpSocket::UdpSocket() {
#ifdef _WIN32
    WinsockRuntime::ensureInitialized();
    SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    handle_ = static_cast<uintptr_t>(sock);
#else
    handle_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
#endif
}

UdpSocket::~UdpSocket() {
    close();
}

UdpSocket::UdpSocket(UdpSocket&& other) noexcept
    : handle_(other.handle_) {
    other.handle_ = kInvalidHandle;
}

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        other.handle_ = kInvalidHandle;
    }
    return *this;
}

bool UdpSocket::bind(uint16_t port) {
    if (!isOpen()) {
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

#ifdef _WIN32
    SOCKET sock = static_cast<SOCKET>(handle_);
#else
    int sock = handle_;
#endif

    return ::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0;
}

bool UdpSocket::sendTo(const vector<uint8_t>& data, const string& ipAddress, uint16_t port) const {
    if (!isOpen()) {
        return false;
    }

    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(port);

    if (::inet_pton(AF_INET, ipAddress.c_str(), &dest.sin_addr) != 1) {
        return false;
    }

#ifdef _WIN32
    SOCKET sock = static_cast<SOCKET>(handle_);
    int sent = ::sendto(
        sock,
        reinterpret_cast<const char*>(data.data()),
        static_cast<int>(data.size()),
        0,
        reinterpret_cast<const sockaddr*>(&dest),
        sizeof(dest));
    return sent == static_cast<int>(data.size());
#else
    ssize_t sent = ::sendto(
        handle_,
        data.data(),
        data.size(),
        0,
        reinterpret_cast<const sockaddr*>(&dest),
        sizeof(dest));
    return sent == static_cast<ssize_t>(data.size());
#endif
}

optional<UdpReceiveResult> UdpSocket::receiveFrom(size_t maxBytes, int timeoutMs) const {
    if (!isOpen() || maxBytes == 0) {
        return nullopt;
    }

#ifdef _WIN32
    SOCKET sock = static_cast<SOCKET>(handle_);
#else
    int sock = handle_;
#endif

    fd_set readSet;
    FD_ZERO(&readSet);
    FD_SET(sock, &readSet);

    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

#ifdef _WIN32
    int ready = ::select(0, &readSet, nullptr, nullptr, &tv);
#else
    int ready = ::select(sock + 1, &readSet, nullptr, nullptr, &tv);
#endif

    if (ready <= 0) {
        return nullopt;
    }

    vector<uint8_t> buffer(maxBytes);
    sockaddr_in sender{};

#ifdef _WIN32
    int senderLen = sizeof(sender);
    int received = ::recvfrom(
        sock,
        reinterpret_cast<char*>(buffer.data()),
        static_cast<int>(buffer.size()),
        0,
        reinterpret_cast<sockaddr*>(&sender),
        &senderLen);
#else
    socklen_t senderLen = sizeof(sender);
    ssize_t received = ::recvfrom(
        handle_,
        buffer.data(),
        buffer.size(),
        0,
        reinterpret_cast<sockaddr*>(&sender),
        &senderLen);
#endif

    if (received < 0) {
        return nullopt;
    }

    buffer.resize(static_cast<size_t>(received));

    char ipBuffer[INET_ADDRSTRLEN]{};
    ::inet_ntop(AF_INET, &sender.sin_addr, ipBuffer, sizeof(ipBuffer));

    UdpReceiveResult result{};
    result.data = move(buffer);
    result.senderIp = ipBuffer;
    result.senderPort = ntohs(sender.sin_port);
    return result;
}

void UdpSocket::close() {
    if (!isOpen()) {
        return;
    }
#ifdef _WIN32
    ::closesocket(static_cast<SOCKET>(handle_));
#else
    ::close(handle_);
#endif
    handle_ = kInvalidHandle;
}

bool UdpSocket::isOpen() const {
    return handle_ != kInvalidHandle;
}

} // namespace aegis::common
