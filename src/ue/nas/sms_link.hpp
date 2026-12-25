//
// This file is a part of UERANSIM project.
// Copyright (c) 2027 ALİ GÜNGÖR.
//
// https://github.com/aligungr/UERANSIM/
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#pragma once

#include <functional>
#include <string>
#include <thread>

#include <sys/un.h>

#include <utils/octet_string.hpp>

namespace nr::ue
{

// SMS over NAS (TS 24.501 5.4.5) for a program outside: the UE carries the CP messages of TS 24.011 and does not look into
// them. A datagram socket at `path`; the program's own is at `path` + ".sms".
class SmsLink
{
    int m_fd;
    int m_stop[2];
    sockaddr_un m_peer{};
    std::thread m_thread;

  public:
    SmsLink(const std::string &path, std::function<void(OctetString &&)> uplink);
    ~SmsLink();
    SmsLink(const SmsLink &) = delete;
    SmsLink &operator=(const SmsLink &) = delete;

    void deliver(const OctetString &cpMessage);
};

} // namespace nr::ue
