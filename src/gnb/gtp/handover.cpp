//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

// The user plane of a handover, TS 38.300 9.2.3.2.3 and 9.2.3.4: the source sends on what it still gets
// for the UE, the target keeps packets until the UE is there and in the order they were sent.

#include "proto.hpp"
#include "task.hpp"

#include <gnb/rrc/task.hpp>
#include <gnb/rls/task.hpp>
#include <utils/common.hpp>
#include <utils/constants.hpp>

static constexpr const int TIMER_ID_HANDOVERS = 1;
static constexpr const int TIMER_PERIOD_HANDOVERS = 200;

static constexpr const int64_t FORWARDING_LIFETIME = 10'000;
static constexpr const int64_t END_MARKER_WAIT = 1'000;
static constexpr const size_t MAX_HELD_PACKETS = 20'000;

namespace nr::gnb
{

void GtpTask::handleUeLeaves(int ueId, std::map<int, GtpTunnel> &&tunnels, OctetString &&container)
{
    std::vector<uint64_t> sessions{};
    m_sessionTree.enumerateByUe(ueId, sessions);

    for (auto session : sessions)
    {
        auto &resource = m_pduSessions[session];
        auto tunnel = tunnels.find(resource->psi);
        auto &left = m_left[resource->downTunnel.teid];
        left = Left{std::nullopt, utils::CurrentTimeMillis() + FORWARDING_LIFETIME, 0};
        if (tunnel != tunnels.end())
            left.target = std::move(tunnel->second);
        m_forwardingTeids.erase(resource->forwardingTeid);
    }
    if (!sessions.empty())
        setTimer(TIMER_ID_HANDOVERS, TIMER_PERIOD_HANDOVERS);

    // Only now to the UE: what this task gave to the radio link before is ahead of the command.
    auto w = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::HANDOVER_COMMAND);
    w->ueId = ueId;
    w->pdu = std::move(container);
    m_base->rrcTask->push(std::move(w));
}

void GtpTask::handleUeArrived(int ueId)
{
    std::vector<uint64_t> sessions{};
    m_sessionTree.enumerateByUe(ueId, sessions);
    for (auto session : sessions)
    {
        auto it = m_arriving.find(session);
        if (it == m_arriving.end())
            continue;
        it->second.ueIsHere = true;
        it->second.arrivedAt = utils::CurrentTimeMillis();
        releaseHeld(session);
        setTimer(TIMER_ID_HANDOVERS, TIMER_PERIOD_HANDOVERS);
    }
}

// True if the packet belongs to a handover and has been dealt with.
bool GtpTask::handleHandoverPacket(uint32_t teid, uint8_t msgType, const udp::NwUdpServerReceive &msg,
                                   OctetString &payload)
{
    const bool isEnd = msgType == gtp::GtpMessage::MT_END_MARKER;
    if (!isEnd && msgType != gtp::GtpMessage::MT_G_PDU)
        return false;

    if (auto left = m_left.find(teid); left != m_left.end())
    {
        if (left->second.target)
        {
            // Unchanged but for the TEID (octets 5 to 8, TS 29.281 5.1): the QFI stays with the packet.
            auto packet = msg.packet.copy();
            for (int i = 0; i < 4; i++)
                packet.data()[4 + i] = static_cast<uint8_t>(left->second.target->teid >> (24 - 8 * i));
            m_udpServer->send(InetAddress(left->second.target->address, cons::GtpPort), packet);
            left->second.forwarded += isEnd ? 0 : 1;
        }
        if (isEnd)
        {
            m_logger->info("End Marker for TEID %u, packets forwarded[%d]", teid, left->second.forwarded);
            m_left.erase(left);
        }
        return true;
    }

    if (auto forwarding = m_forwardingTeids.find(teid); forwarding != m_forwardingTeids.end())
    {
        const auto session = forwarding->second;
        auto it = m_arriving.find(session);
        if (it == m_arriving.end())
        {
            if (!isEnd)
                deliverDownlink(session, std::move(payload));
            return true;
        }
        if (isEnd)
        {
            it->second.forwardingEnded = true;
            releaseHeld(session);
        }
        else if (it->second.ueIsHere)
            deliverDownlink(session, std::move(payload));
        else if (it->second.forwarded.size() < MAX_HELD_PACKETS)
            it->second.forwarded.push_back(std::move(payload));
        return true;
    }

    if (auto it = m_arriving.find(m_sessionTree.findByDownTeid(teid)); it != m_arriving.end())
    {
        if (!isEnd && it->second.direct.size() < MAX_HELD_PACKETS)
            it->second.direct.push_back(std::move(payload));
        return true;
    }
    return false;
}

void GtpTask::releaseHeld(uint64_t sessionInd)
{
    auto it = m_arriving.find(sessionInd);
    if (it == m_arriving.end() || !it->second.ueIsHere)
        return;
    const auto forwarded = it->second.forwarded.size();
    for (auto &pdu : it->second.forwarded)
        deliverDownlink(sessionInd, std::move(pdu));
    it->second.forwarded.clear();
    if (forwarded > 0)
        m_logger->debug("Packets held for the UE, forwarded[%d]", static_cast<int>(forwarded));
    if (!it->second.forwardingEnded)
        return;
    m_logger->debug("Packets held for the UE, new path[%d]", static_cast<int>(it->second.direct.size()));
    auto direct = std::move(it->second.direct);
    m_arriving.erase(it);
    for (auto &pdu : direct)
        deliverDownlink(sessionInd, std::move(pdu));
}

void GtpTask::deliverDownlink(uint64_t sessionInd, OctetString &&pdu)
{
    if (!m_rateLimiter->allowDownlinkPacket(sessionInd, pdu.length()))
        return;
    auto w = std::make_unique<NmGnbGtpToRls>(NmGnbGtpToRls::DATA_PDU_DELIVERY);
    w->ueId = GetUeId(sessionInd);
    w->psi = GetPsi(sessionInd);
    w->pdu = std::move(pdu);
    m_base->rlsTask->push(std::move(w));
}

void GtpTask::removeSession(uint64_t sessionInd)
{
    auto it = m_pduSessions.find(sessionInd);
    if (it == m_pduSessions.end())
        return;
    m_arriving.erase(sessionInd);
    m_forwardingTeids.erase(it->second->forwardingTeid);
    m_sessionTree.remove(sessionInd, it->second->downTunnel.teid);
    m_pduSessions.erase(it);
}

void GtpTask::sweepHandovers()
{
    const auto now = utils::CurrentTimeMillis();
    for (auto it = m_left.begin(); it != m_left.end();)
    {
        if (now > it->second.until)
        {
            m_logger->warn("No End Marker for TEID %u, packets forwarded[%d]", it->first, it->second.forwarded);
            it = m_left.erase(it);
        }
        else
            ++it;
    }

    std::vector<uint64_t> overdue{};
    for (auto &item : m_arriving)
        if (item.second.ueIsHere && now - item.second.arrivedAt > END_MARKER_WAIT)
            overdue.push_back(item.first);
    for (auto session : overdue)
    {
        m_logger->warn("No End Marker from the source of the handover");
        m_arriving[session].forwardingEnded = true;
        releaseHeld(session);
    }

    if (!m_left.empty() || !m_arriving.empty())
        setTimer(TIMER_ID_HANDOVERS, TIMER_PERIOD_HANDOVERS);
}

} // namespace nr::gnb
