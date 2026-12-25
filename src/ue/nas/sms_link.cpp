//
// This file is a part of UERANSIM project.
// Copyright (c) 2027 ALİ GÜNGÖR.
//
// https://github.com/aligungr/UERANSIM/
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#include "sms_link.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nr::ue
{

static sockaddr_un Address(const std::string &path)
{
    sockaddr_un out{};
    out.sun_family = AF_UNIX;
    if (path.size() >= sizeof(out.sun_path))
        throw std::runtime_error("smsSocket is too long");
    std::memcpy(out.sun_path, path.c_str(), path.size() + 1);
    return out;
}

SmsLink::SmsLink(const std::string &path, std::function<void(OctetString &&)> uplink)
    : m_fd{socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)}, m_peer{Address(path + ".sms")}
{
    auto own = Address(path);
    unlink(path.c_str());
    if (m_fd < 0 || bind(m_fd, reinterpret_cast<sockaddr *>(&own), sizeof(own)) != 0 || pipe(m_stop) != 0)
        throw std::runtime_error("smsSocket " + path + ": " + std::strerror(errno));

    m_thread = std::thread([this, uplink = std::move(uplink)] {
        while (true)
        {
            std::array<pollfd, 2> fds{{{m_fd, POLLIN, 0}, {m_stop[0], POLLIN, 0}}};
            poll(fds.data(), fds.size(), -1);
            if (fds[1].revents != 0)
                return;
            std::vector<uint8_t> buffer(512);
            auto size = recv(m_fd, buffer.data(), buffer.size(), 0);
            if (size <= 0)
                continue;
            buffer.resize(static_cast<size_t>(size));
            uplink(OctetString{std::move(buffer)});
        }
    });
}

SmsLink::~SmsLink()
{
    close(m_stop[1]); // the thread's poll ends
    m_thread.join();
    close(m_stop[0]);
    close(m_fd);
}

void SmsLink::deliver(const OctetString &cpMessage)
{
    // Without a program there is nobody to answer; the network repeats, and gives up.
    sendto(m_fd, cpMessage.data(), static_cast<size_t>(cpMessage.length()), MSG_DONTWAIT,
           reinterpret_cast<const sockaddr *>(&m_peer), sizeof(m_peer));
}

} // namespace nr::ue
