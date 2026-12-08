#include "connection.hpp"
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <chrono>
#include <thread>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

std::filesystem::path Connection::bridge_directory() {
#ifdef _WIN32
    const auto *home = _wgetenv(L"USERPROFILE");
#else
    const auto *home = std::getenv("HOME");
#endif
    if (!home) throw std::runtime_error("Cannot locate the user profile for the Mesen bridge.");
    return std::filesystem::path(home) / ".mesen-ida";
}

Connection::~Connection() { close(); }

void Connection::close() {
    if (socket_ == -1) return;
#ifdef _WIN32
    closesocket(socket_);
    WSACleanup();
#else
    ::close(socket_);
#endif
    socket_ = -1;
}

namespace {
bool connect_loopback(std::intptr_t socket, sockaddr_in &address) {
#ifdef _WIN32
    u_long mode = 1;
    if (ioctlsocket(socket, FIONBIO, &mode)) throw std::runtime_error("Cannot configure debugger socket.");
#else
    if (fcntl(socket, F_SETFL, O_NONBLOCK) < 0) throw std::runtime_error("Cannot configure debugger socket.");
#endif
    if (::connect(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address))) {
#ifdef _WIN32
        if (WSAGetLastError() != WSAEWOULDBLOCK) return false;
        int length = sizeof(int);
#else
        if (errno != EINPROGRESS) return false;
        socklen_t length = sizeof(int);
#endif
        fd_set writable, failed;
        FD_ZERO(&writable);
        FD_SET(socket, &writable);
        failed = writable;
        timeval timeout{0, 100000};
        int error = 0;
        if (select(int(socket + 1), nullptr, &writable, &failed, &timeout) <= 0 ||
            getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) || error)
            return false;
    }
#ifdef _WIN32
    mode = 0;
    if (ioctlsocket(socket, FIONBIO, &mode)) throw std::runtime_error("Cannot configure debugger socket.");
#else
    if (fcntl(socket, F_SETFL, 0) < 0) throw std::runtime_error("Cannot configure debugger socket.");
#endif
    return true;
}
}

void Connection::open(int port) {
    if (!try_open(port)) throw std::runtime_error("Cannot reach the local Mesen bridge. Check the port and running build.");
}

bool Connection::try_open(int port) {
    close();
    const char *setting = std::getenv("MESEN_IDA_PORT");
    if (port == 0) port = setting ? std::stoi(setting) : 6581;
    if (port < 1 || port > 65535) throw std::runtime_error("Invalid MESEN_IDA_PORT.");
    if (connect_once(port)) return true;
    // Wake the most recently detached Mesen instance for this port, if any.
    const auto prefix = "idle-" + std::to_string(port) + "-";
    std::error_code ec;
    std::filesystem::path idle;
    auto latest = (std::filesystem::file_time_type::min)();
    for (const auto &entry : std::filesystem::directory_iterator(bridge_directory(), ec)) {
        auto name = entry.path().filename().string();
        if (name.rfind(prefix, 0) != 0 || name.size() == prefix.size()
            || name.find_first_not_of("0123456789", prefix.size()) != std::string::npos
            || !entry.is_regular_file(ec)) continue;
        auto stamp = entry.last_write_time(ec);
        if (!ec && stamp > latest) { latest = stamp; idle = entry.path(); }
    }
    if (idle.empty() || !std::filesystem::remove(idle, ec)) return false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        if (connect_once(port)) return true;
    }
    return false;
}

bool Connection::connect_once(int port) {
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) throw std::runtime_error("Winsock initialization failed.");
#endif
    socket_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (socket_ == -1) {
#ifdef _WIN32
        WSACleanup();
#endif
        throw std::runtime_error("Cannot open debugger socket.");
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef _WIN32
    DWORD timeout = 5000;
#else
    timeval timeout{5, 0};
#endif
    for (auto option : {SO_RCVTIMEO, SO_SNDTIMEO})
        setsockopt(socket_, SOL_SOCKET, option, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    try {
        if (!connect_loopback(socket_, address)) { close(); return false; }
        const char *explicit_token = std::getenv("MESEN_IDA_TOKEN");
        std::string token = explicit_token ? explicit_token : "";
        std::filesystem::path token_path;
        if (token.empty()) {
            token_path = bridge_directory() / ("token-" + std::to_string(port));
            std::ifstream file(token_path);
            if (!file && !std::filesystem::exists(token_path)) { close(); return false; }
            if (!std::getline(file, token) || token.size() != 64)
                throw std::runtime_error("Cannot read the Mesen bridge token.");
        }
        int no_delay = 1;
        setsockopt(socket_, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&no_delay), sizeof(no_delay));
        try {
            request(std::string("MESEN-IDA/1 ") + token);
        } catch (const std::runtime_error &) {
            // The listener can rotate a previous launch's token between connect and authentication.
            std::string current;
            if (!token_path.empty() && std::getline(std::ifstream(token_path), current) && current != token) {
                close();
                return false;
            }
            throw;
        }
        return true;
    } catch (...) { close(); throw; }
}

bool Connection::transfer(void *data, size_t size, bool sending) {
    auto *cursor = static_cast<char*>(data);
    while (size) {
#ifdef _WIN32
        constexpr int flags = 0;
#else
        constexpr int flags = MSG_NOSIGNAL;
#endif
        int count = sending ? ::send(socket_, cursor, int(size), flags) : ::recv(socket_, cursor, int(size), 0);
        if (count <= 0) return false;
        cursor += count;
        size -= count;
    }
    return true;
}

std::string Connection::request(const std::string &command) {
    // Both supported host architectures are little-endian x86-64.
    uint32_t size = static_cast<uint32_t>(command.size());
    std::string packet(reinterpret_cast<const char*>(&size), sizeof(size));
    packet += command;
    if (!transfer(packet.data(), packet.size(), true) || !transfer(&size, sizeof(size), false)
        || !size || size > 65536) {
        close();
        throw std::runtime_error("Lost connection to the Mesen debugger.");
    }
    std::string reply(size, '\0');
    if (!transfer(reply.data(), size, false)) {
        close();
        throw std::runtime_error("Incomplete Mesen debugger reply.");
    }
    if (reply == "OK") return {};
    if (reply.rfind("OK ", 0) == 0) return reply.substr(3);
    throw std::runtime_error(reply);
}
