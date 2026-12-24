//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#include "task.hpp"

#include <lib/asn/utils.hpp>
#include <lib/rrc/encode.hpp>
#include <lib/rrc/handover.hpp>
#include <ue/nts.hpp>
#include <ue/rls/task.hpp>

#include <asn/rrc/ASN_RRC_CellGroupConfig.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-v1530-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration.h>
#include <asn/rrc/ASN_RRC_RRCReconfigurationComplete-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfigurationComplete.h>
#include <asn/rrc/ASN_RRC_ReconfigurationWithSync.h>
#include <asn/rrc/ASN_RRC_ServingCellConfigCommon.h>
#include <asn/rrc/ASN_RRC_SpCellConfig.h>

namespace nr::ue
{

static std::optional<long> TargetCellOf(const ASN_RRC_RRCReconfiguration &msg)
{
    if (msg.criticalExtensions.present != ASN_RRC_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration)
        return std::nullopt;
    auto *extension = msg.criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension;
    if (extension == nullptr || extension->masterCellGroup == nullptr)
        return std::nullopt;
    auto *cellGroup =
        rrc::encode::Decode<ASN_RRC_CellGroupConfig>(asn_DEF_ASN_RRC_CellGroupConfig, *extension->masterCellGroup);
    std::optional<long> result{};
    if (cellGroup != nullptr && cellGroup->spCellConfig != nullptr &&
        cellGroup->spCellConfig->reconfigurationWithSync != nullptr &&
        cellGroup->spCellConfig->reconfigurationWithSync->spCellConfigCommon != nullptr &&
        cellGroup->spCellConfig->reconfigurationWithSync->spCellConfigCommon->physCellId != nullptr)
        result = *cellGroup->spCellConfig->reconfigurationWithSync->spCellConfigCommon->physCellId;
    asn::Free(asn_DEF_ASN_RRC_CellGroupConfig, cellGroup);
    return result;
}

// Reconfiguration with sync, TS 38.331 5.3.5.5.2. Without a radio there is no random access: the UE is in
// the target cell as soon as it listens to it. A UE that does not hear the target stays where it is; the
// re-establishment of 5.3.7 is not simulated.
void UeRrcTask::receiveRrcReconfiguration(const ASN_RRC_RRCReconfiguration &msg)
{
    const auto target = TargetCellOf(msg);
    if (!target)
    {
        m_logger->warn("RRC Reconfiguration without a target cell ignored");
        return;
    }

    int cellId = 0;
    for (auto &item : m_cellDesc)
        if (item.second.sib1.hasSib1 && rrc::PhysicalCellIdOf(item.second.sib1.nci) == *target)
            cellId = item.first;
    if (cellId == 0)
    {
        m_logger->err("Handover failed, no signal from the target cell[%ld]", *target);
        return;
    }

    auto &cell = m_cellDesc[cellId];
    m_base->shCtx.currentCell.mutate([cellId, &cell](auto &value) {
        value.cellId = cellId;
        value.plmn = cell.sib1.plmn;
        value.tac = cell.sib1.tac;
    });
    auto w = std::make_unique<NmUeRrcToRls>(NmUeRrcToRls::ASSIGN_CURRENT_CELL);
    w->cellId = cellId;
    m_base->rlsTask->push(std::move(w));

    auto *pdu = asn::New<ASN_RRC_UL_DCCH_Message>();
    pdu->message.present = ASN_RRC_UL_DCCH_MessageType_PR_c1;
    asn::MakeNew(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_UL_DCCH_MessageType__c1_PR_rrcReconfigurationComplete;
    auto &complete = pdu->message.choice.c1->choice.rrcReconfigurationComplete =
        asn::New<ASN_RRC_RRCReconfigurationComplete>();
    complete->rrc_TransactionIdentifier = msg.rrc_TransactionIdentifier;
    complete->criticalExtensions.present =
        ASN_RRC_RRCReconfigurationComplete__criticalExtensions_PR_rrcReconfigurationComplete;
    complete->criticalExtensions.choice.rrcReconfigurationComplete =
        asn::New<ASN_RRC_RRCReconfigurationComplete_IEs>();
    sendRrcMessage(pdu);
    asn::Free(asn_DEF_ASN_RRC_UL_DCCH_Message, pdu);

    m_logger->info("Handover to cell[%d] complete", cellId);
}

} // namespace nr::ue
