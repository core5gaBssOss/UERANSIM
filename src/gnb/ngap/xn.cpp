//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#include "xn.hpp"

namespace nr::gnb::xn
{

static void Put(OctetString &out, const OctetString &value)
{
    out.appendOctet2(static_cast<int>(value.length()));
    out.append(value);
}

static OctetString Get(const OctetView &in)
{
    const int length = in.read2I();
    return in.readOctetString(length);
}

static void Put(OctetString &out, const GtpTunnel &tunnel)
{
    out.appendOctet4(tunnel.teid);
    Put(out, tunnel.address);
}

static GtpTunnel GetTunnel(const OctetView &in)
{
    GtpTunnel tunnel{};
    tunnel.teid = in.read4UI();
    tunnel.address = Get(in);
    return tunnel;
}

static void Put(OctetString &out, const AggregateMaximumBitRate &ambr)
{
    out.appendOctet8(ambr.dlAmbr);
    out.appendOctet8(ambr.ulAmbr);
}

static AggregateMaximumBitRate GetAmbr(const OctetView &in)
{
    AggregateMaximumBitRate ambr{};
    ambr.dlAmbr = in.read8UL();
    ambr.ulAmbr = in.read8UL();
    return ambr;
}

OctetString Encode(const Message &msg)
{
    OctetString out{};
    out.appendOctet(static_cast<int>(msg.type));
    out.appendOctet4(msg.sourceUeId);
    out.appendOctet4(msg.targetUeId);
    if (msg.type == EMessage::HANDOVER_REQUEST)
    {
        out.appendOctet8(msg.sti);
        out.appendOctet8(msg.amfUeNgapId);
        Put(out, msg.ueAmbr);
        Put(out, msg.securityCapabilities);
        out.appendOctet(msg.forwarding ? 1 : 0);
        out.appendOctet(static_cast<int>(msg.sessions.size()));
        for (auto &item : msg.sessions)
        {
            out.appendOctet(item.first);
            out.appendOctet(static_cast<int>(item.second.type));
            Put(out, item.second.ambr);
            Put(out, item.second.upTunnel);
            Put(out, item.second.qosFlows);
        }
    }
    else if (msg.type == EMessage::HANDOVER_REQUEST_ACKNOWLEDGE)
    {
        Put(out, msg.container);
        out.appendOctet(static_cast<int>(msg.tunnels.size()));
        for (auto &item : msg.tunnels)
        {
            out.appendOctet(item.first);
            Put(out, item.second);
        }
    }
    return out;
}

std::optional<Message> Decode(const OctetString &packet)
{
    try
    {
        const OctetView in{packet};
        Message msg{};
        msg.type = static_cast<EMessage>(in.readI());
        msg.sourceUeId = in.read4I();
        msg.targetUeId = in.read4I();
        switch (msg.type)
        {
        case EMessage::HANDOVER_REQUEST: {
            msg.sti = in.read8UL();
            msg.amfUeNgapId = in.read8L();
            msg.ueAmbr = GetAmbr(in);
            msg.securityCapabilities = Get(in);
            msg.forwarding = in.readI() == 1;
            const int count = in.readI();
            for (int i = 0; i < count; i++)
            {
                const int psi = in.readI();
                auto &session = msg.sessions[psi];
                session.type = static_cast<PduSessionType>(in.readI());
                session.ambr = GetAmbr(in);
                session.upTunnel = GetTunnel(in);
                session.qosFlows = Get(in);
            }
            break;
        }
        case EMessage::HANDOVER_REQUEST_ACKNOWLEDGE: {
            msg.container = Get(in);
            const int count = in.readI();
            for (int i = 0; i < count; i++)
            {
                const int psi = in.readI();
                msg.tunnels[psi] = GetTunnel(in);
            }
            break;
        }
        case EMessage::HANDOVER_PREPARATION_FAILURE:
        case EMessage::HANDOVER_CANCEL:
        case EMessage::UE_CONTEXT_RELEASE:
            break;
        default:
            return std::nullopt;
        }
        return msg;
    }
    catch (const std::exception &)
    {
        return std::nullopt;
    }
}

} // namespace nr::gnb::xn
