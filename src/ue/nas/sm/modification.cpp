//
// This file is a part of UERANSIM project.
// Copyright (c) 2023 ALİ GÜNGÖR.
//
// https://github.com/aligungr/UERANSIM/
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//
// Patch (core5gaBssOss/UERANSIM, voice phase 2): network-requested PDU session modification,
// TS 24.501 6.3.2.3 (accepted by the UE) and 6.3.2.4 (not accepted by the UE).
//

#include "sm.hpp"

#include <algorithm>
#include <optional>
#include <vector>

#include <lib/nas/utils.hpp>
#include <ue/nas/mm/mm.hpp>

namespace nr::ue
{

namespace
{

// TS 24.501 9.11.4.13, Figure 9.11.4.13.2 / Table 9.11.4.13.1: rule operation codes.
constexpr int kRuleOpCreate = 0b001;
constexpr int kRuleOpDelete = 0b010;
constexpr int kRuleOpAddFilters = 0b011;
constexpr int kRuleOpReplaceFilters = 0b100;
constexpr int kRuleOpDeleteFilters = 0b101;
constexpr int kRuleOpModifyNoFilters = 0b110;

struct PacketFilter
{
    uint8_t directionAndId{}; // bits 6-5 direction, bits 4-1 packet filter identifier
    std::vector<uint8_t> contents{};

    [[nodiscard]] int id() const
    {
        return directionAndId & 0x0F;
    }
};

struct QosRule
{
    int id{};
    bool dqr{};
    std::vector<PacketFilter> filters{};
    std::optional<uint8_t> precedence{};
    std::optional<uint8_t> qfiOctet{}; // spare, segregation bit (7), QFI (bits 6-1)
};

struct RuleOperation
{
    int op{};
    QosRule rule{};
    std::vector<int> filterIdsToDelete{}; // "modify existing QoS rule and delete packet filters"
};

enum class ParseResult
{
    OK,
    SYNTAX_ERROR,
};

// Parses a QoS rules IE value (a list of QoS rules, Figure 9.11.4.13.1).
ParseResult ParseRules(const OctetString &data, std::vector<RuleOperation> &out)
{
    const int n = data.length();
    int i = 0;
    while (i < n)
    {
        if (i + 3 > n)
            return ParseResult::SYNTAX_ERROR;
        RuleOperation r{};
        r.rule.id = data.getI(i);
        const int len = data.get2I(i + 1);
        const int start = i + 3;
        const int end = start + len;
        if (len < 1 || end > n)
            return ParseResult::SYNTAX_ERROR;

        const int octet7 = data.getI(start);
        r.op = (octet7 >> 5) & 0b111;
        r.rule.dqr = ((octet7 >> 4) & 1) != 0;
        const int numFilters = octet7 & 0x0F;
        int j = start + 1;

        if (r.op == kRuleOpDeleteFilters)
        {
            for (int k = 0; k < numFilters; k++)
            {
                if (j >= end)
                    return ParseResult::SYNTAX_ERROR;
                r.filterIdsToDelete.push_back(data.getI(j++) & 0x0F);
            }
        }
        else if (r.op == kRuleOpCreate || r.op == kRuleOpAddFilters || r.op == kRuleOpReplaceFilters)
        {
            for (int k = 0; k < numFilters; k++)
            {
                if (j + 2 > end)
                    return ParseResult::SYNTAX_ERROR;
                PacketFilter f{};
                f.directionAndId = static_cast<uint8_t>(data.getI(j));
                const int contentLen = data.getI(j + 1);
                j += 2;
                if (j + contentLen > end)
                    return ParseResult::SYNTAX_ERROR;
                f.contents.assign(data.data() + j, data.data() + j + contentLen);
                j += contentLen;
                r.rule.filters.push_back(std::move(f));
            }
        }
        else if (r.op == kRuleOpDelete || r.op == kRuleOpModifyNoFilters)
        {
            if (numFilters != 0)
                return ParseResult::SYNTAX_ERROR;
        }
        else
        {
            return ParseResult::SYNTAX_ERROR; // reserved operation code
        }

        if (j < end)
            r.rule.precedence = static_cast<uint8_t>(data.getI(j++));
        if (j < end)
            r.rule.qfiOctet = static_cast<uint8_t>(data.getI(j++));
        if (j != end)
            return ParseResult::SYNTAX_ERROR;

        out.push_back(std::move(r));
        i = end;
    }
    return ParseResult::OK;
}

// The stored authorized rules are kept in the same IE coding, each as a "create new QoS rule".
OctetString EncodeRules(const std::vector<QosRule> &rules)
{
    std::vector<uint8_t> out;
    for (const auto &rule : rules)
    {
        std::vector<uint8_t> body;
        body.push_back(static_cast<uint8_t>((kRuleOpCreate << 5) | (rule.dqr ? 0x10 : 0) |
                                            (static_cast<int>(rule.filters.size()) & 0x0F)));
        for (const auto &f : rule.filters)
        {
            body.push_back(f.directionAndId);
            body.push_back(static_cast<uint8_t>(f.contents.size()));
            body.insert(body.end(), f.contents.begin(), f.contents.end());
        }
        if (rule.precedence.has_value())
            body.push_back(*rule.precedence);
        if (rule.qfiOctet.has_value())
            body.push_back(*rule.qfiOctet);

        out.push_back(static_cast<uint8_t>(rule.id));
        out.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(body.size() & 0xFF));
        out.insert(out.end(), body.begin(), body.end());
    }
    return OctetString{std::move(out)};
}

std::vector<QosRule> StoredRules(const std::optional<nas::IEQoSRules> &ie)
{
    std::vector<QosRule> rules;
    if (!ie.has_value())
        return rules;
    std::vector<RuleOperation> ops;
    if (ParseRules(ie->data, ops) != ParseResult::OK)
        return rules;
    for (auto &op : ops)
        rules.push_back(std::move(op.rule));
    return rules;
}

std::vector<QosRule>::iterator FindRule(std::vector<QosRule> &rules, int id)
{
    return std::find_if(rules.begin(), rules.end(), [id](const QosRule &r) { return r.id == id; });
}

std::vector<nas::VQoSFlowDescription>::iterator FindFlow(std::vector<nas::VQoSFlowDescription> &flows, int qfi)
{
    return std::find_if(flows.begin(), flows.end(), [qfi](const nas::VQoSFlowDescription &d) { return d.qfi == qfi; });
}

} // namespace

void NasSm::receiveModificationCommand(const nas::PduSessionModificationCommand &msg)
{
    m_logger->debug("PDU Session Modification Command received");

    const int psi = msg.pduSessionId;
    const int pti = msg.pti;

    auto sendReject = [this, psi, pti](nas::ESmCause cause) {
        m_logger->err("Rejecting PDU Session Modification Command for PSI[%d]: %s", psi,
                      nas::utils::EnumToString(cause));
        nas::PduSessionModificationCommandReject reject;
        reject.pduSessionId = psi;
        reject.pti = pti;
        reject.smCause.value = cause;
        sendSmMessage(psi, reject);
    };

    /* TS 24.501 7.3.2 (abnormal cases): a PSI in PDU SESSION INACTIVE is answered with 5GSM STATUS #43 */
    if (psi < PduSession::MIN_ID || psi > PduSession::MAX_ID || m_pduSessions[psi] == nullptr ||
        m_pduSessions[psi]->psState != EPsState::ACTIVE)
    {
        m_logger->err("PDU Session Modification Command for PSI[%d], which is not active", psi);
        sendSmCause(nas::ESmCause::INVALID_PDU_SESSION_IDENTITY, pti, psi);
        return;
    }

    /* PTI: 0 for a network-requested modification; otherwise it must answer this UE's own request */
    if (pti != 0)
    {
        auto &pt = m_procedureTransactions[pti];
        if (pt.message == nullptr || pt.message->messageType != nas::EMessageType::PDU_SESSION_MODIFICATION_REQUEST)
        {
            m_logger->err("PTI mismatch, PTI[%d] has no PDU session modification request", pti);
            sendSmCause(nas::ESmCause::PTI_MISMATCH, pti, psi);
            return;
        }
        freeProcedureTransactionId(pti);
    }

    auto &session = m_pduSessions[psi];

    /* Work on copies; TS 24.501 6.3.2.4 NOTE 4: on a reject, every IE of the command is discarded */
    std::vector<QosRule> rules = StoredRules(session->authorizedQoSRules);
    std::vector<nas::VQoSFlowDescription> flows;
    if (session->authorizedQoSFlowDescriptions.has_value())
        flows = std::move(nas::utils::DeepCopyIe(*session->authorizedQoSFlowDescriptions).list);

    if (msg.authorizedQoSRules.has_value())
    {
        std::vector<RuleOperation> ops;
        if (ParseRules(msg.authorizedQoSRules->data, ops) != ParseResult::OK)
        {
            sendReject(nas::ESmCause::SYNTACTICAL_ERROR_IN_THE_QOS_OPERATION);
            return;
        }

        for (auto &op : ops)
        {
            auto existing = FindRule(rules, op.rule.id);
            switch (op.op)
            {
            case kRuleOpCreate:
                // 6.3.2.4 case 7: an existing rule with the same identifier is replaced.
                if (existing != rules.end())
                {
                    m_logger->warn("QoS rule [%d] already exists, replacing it", op.rule.id);
                    rules.erase(existing);
                }
                rules.push_back(std::move(op.rule));
                break;
            case kRuleOpDelete:
                if (existing == rules.end())
                    m_logger->warn("QoS rule [%d] to delete does not exist, ignored", op.rule.id);
                else
                    rules.erase(existing);
                break;
            default: {
                // 6.3.2.4 case 8: a modify operation on a rule that does not exist.
                if (existing == rules.end())
                {
                    sendReject(nas::ESmCause::SEMANTIC_ERROR_IN_THE_QOS_OPERATION);
                    return;
                }
                auto &rule = *existing;
                if (op.op == kRuleOpAddFilters)
                {
                    for (auto &f : op.rule.filters)
                    {
                        const int fid = f.id();
                        auto same = std::find_if(rule.filters.begin(), rule.filters.end(),
                                                 [fid](const PacketFilter &x) { return x.id() == fid; });
                        if (same != rule.filters.end())
                            *same = std::move(f);
                        else
                            rule.filters.push_back(std::move(f));
                    }
                }
                else if (op.op == kRuleOpReplaceFilters)
                {
                    rule.filters = std::move(op.rule.filters);
                }
                else if (op.op == kRuleOpDeleteFilters)
                {
                    for (int fid : op.filterIdsToDelete)
                    {
                        rule.filters.erase(std::remove_if(rule.filters.begin(), rule.filters.end(),
                                                          [fid](const PacketFilter &x) { return x.id() == fid; }),
                                           rule.filters.end());
                    }
                }
                rule.dqr = op.rule.dqr;
                if (op.rule.precedence.has_value())
                    rule.precedence = op.rule.precedence;
                if (op.rule.qfiOctet.has_value())
                    rule.qfiOctet = op.rule.qfiOctet;
                break;
            }
            }
        }
    }

    if (msg.authorizedQoSFlowDescriptions.has_value())
    {
        auto incoming = nas::utils::DeepCopyIe(*msg.authorizedQoSFlowDescriptions);
        for (auto &d : incoming.list)
        {
            auto existing = FindFlow(flows, d.qfi);
            switch (d.opCode)
            {
            case nas::EQoSOperationCode::CREATE_NEW:
                if (existing != flows.end())
                    flows.erase(existing);
                flows.push_back(std::move(d));
                break;
            case nas::EQoSOperationCode::DELETE_EXISTING:
                if (existing == flows.end())
                    m_logger->warn("QoS flow description QFI[%d] to delete does not exist, ignored", d.qfi);
                else
                    flows.erase(existing);
                break;
            case nas::EQoSOperationCode::MODIFY_EXISTING: {
                // 6.3.2.4 case 13: modifying a QoS flow description that does not exist.
                if (existing == flows.end())
                {
                    sendReject(nas::ESmCause::SEMANTIC_ERROR_IN_THE_QOS_OPERATION);
                    return;
                }
                auto &flow = *existing;
                if (d.eBit) // replacement of all previously provided parameters
                {
                    flow.parameterList = std::move(d.parameterList);
                }
                else // extension of previously provided parameters
                {
                    for (auto &p : d.parameterList)
                    {
                        auto same = std::find_if(flow.parameterList.begin(), flow.parameterList.end(),
                                                 [&p](const auto &x) { return x->identifier == p->identifier; });
                        if (same != flow.parameterList.end())
                            *same = std::move(p);
                        else
                            flow.parameterList.push_back(std::move(p));
                    }
                }
                flow.numOfParameters = static_cast<int>(flow.parameterList.size());
                break;
            }
            default:
                sendReject(nas::ESmCause::SYNTACTICAL_ERROR_IN_THE_QOS_OPERATION);
                return;
            }
        }
        // Stored descriptions are kept as "create new" with a parameters list, as received at establishment.
        for (auto &f : flows)
        {
            f.opCode = nas::EQoSOperationCode::CREATE_NEW;
            f.eBit = true;
        }
    }

    /* Accepted: commit the new authorized QoS rules, QoS flow descriptions and session-AMBR (6.3.2.3) */
    if (msg.authorizedQoSRules.has_value())
        session->authorizedQoSRules = nas::IEQoSRules{EncodeRules(rules)};
    if (msg.authorizedQoSFlowDescriptions.has_value())
        session->authorizedQoSFlowDescriptions = nas::IEQoSFlowDescriptions{std::move(flows)};
    if (msg.sessionAmbr.has_value())
        session->sessionAmbr = nas::utils::DeepCopyIe(*msg.sessionAmbr);

    nas::PduSessionModificationComplete complete;
    complete.pduSessionId = psi;
    complete.pti = pti;
    sendSmMessage(psi, complete);

    m_logger->info("PDU Session modification is successful PSI[%d], QoS rules[%d]", psi,
                   static_cast<int>(rules.size()));
}

} // namespace nr::ue
