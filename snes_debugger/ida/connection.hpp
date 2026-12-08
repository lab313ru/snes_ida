#pragma once
#include <cstdint>
#include <string>
#include <filesystem>

class Connection {
    std::intptr_t socket_ = -1;
    bool transfer(void *data, size_t size, bool sending);
    bool connect_once(int port);
public:
    static std::filesystem::path bridge_directory();
    Connection() = default;
    Connection(const Connection &) = delete;
    ~Connection();
    bool is_open() const { return socket_ != -1; }
    bool try_open(int port);
    void open(int port);
    void close();
    std::string request(const std::string &command);
};
