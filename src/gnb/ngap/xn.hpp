//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#pragma once

#include <map>
#include <optional>

#include <gnb/types.hpp>
#include <utils/octet_string.hpp>
#include <utils/octet_view.hpp>

// What two simulated gNBs say to each other for a handover without the AMF (TS 38.300 9.2.3.2.1). This is
// NOT XnAP (TS 38.423): it is a format of this simulator, over UDP, that carries what the core sees the
// result of -- the path switch and the forwarded packets.
namespace nr::gnb::xn
{

enum class EMessage
{
    HANDOVER_REQUEST = 1,
    HANDOVER_REQUEST_ACKNOWLEDGE,
    HANDOVER_PREPARATION_FAILURE,
    HANDOVER_CANCEL,
    UE_CONTEXT_RELEASE,
};

struct Message
{
    EMessage type{};
    int sourceUeId{};
    int targetUeId{};

    // HANDOVER_REQUEST
    uint64_t sti{};
    int64_t amfUeNgapId{};
    AggregateMaximumBitRate ueAmbr{};
    OctetString securityCapabilities{};
    bool forwarding{};
    std::map<int, NgapSession> sessions{};

    // HANDOVER_REQUEST_ACKNOWLEDGE
    OctetString container{};
    std::map<int, GtpTunnel> tunnels{};
};

OctetString Encode(const Message &msg);
std::optional<Message> Decode(const OctetString &packet);

} // namespace nr::gnb::xn
