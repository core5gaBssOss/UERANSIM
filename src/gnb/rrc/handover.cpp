//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#include "task.hpp"

#include <gnb/ngap/task.hpp>
#include <gnb/rls/task.hpp>
#include <lib/rrc/encode.hpp>
#include <lib/rrc/handover.hpp>

#include <asn/rrc/ASN_RRC_CellGroupConfig.h>
#include <asn/rrc/ASN_RRC_HandoverCommand-IEs.h>
#include <asn/rrc/ASN_RRC_HandoverCommand.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-v1530-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration.h>
#include <asn/rrc/ASN_RRC_ReconfigurationWithSync.h>
#include <asn/rrc/ASN_RRC_ServingCellConfigCommon.h>
#include <asn/rrc/ASN_RRC_SpCellConfig.h>

namespace nr::gnb
{

OctetString EncodeHandoverCommand(int64_t nci, int ueId)
{
    auto *cellGroup = asn::New<ASN_RRC_CellGroupConfig>();
    asn::MakeNew(cellGroup->spCellConfig);
    asn::MakeNew(cellGroup->spCellConfig->reconfigurationWithSync);
    auto &sync = *cellGroup->spCellConfig->reconfigurationWithSync;
    asn::MakeNew(sync.spCellConfigCommon);
    asn::MakeNew(sync.spCellConfigCommon->physCellId);
    *sync.spCellConfigCommon->physCellId = rrc::PhysicalCellIdOf(nci);
    sync.newUE_Identity = ueId & 0xFFFF;
    sync.t304 = ASN_RRC_ReconfigurationWithSync__t304_ms1000;
    const auto cellGroupBytes = rrc::encode::EncodeS(asn_DEF_ASN_RRC_CellGroupConfig, cellGroup);
    asn::Free(asn_DEF_ASN_RRC_CellGroupConfig, cellGroup);

    auto *pdu = asn::New<ASN_RRC_DL_DCCH_Message>();
    pdu->message.present = ASN_RRC_DL_DCCH_MessageType_PR_c1;
    asn::MakeNew(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_DL_DCCH_MessageType__c1_PR_rrcReconfiguration;
    auto &reconfiguration = pdu->message.choice.c1->choice.rrcReconfiguration =
        asn::New<ASN_RRC_RRCReconfiguration>();
    reconfiguration->criticalExtensions.present = ASN_RRC_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto &ies = reconfiguration->criticalExtensions.choice.rrcReconfiguration =
        asn::New<ASN_RRC_RRCReconfiguration_IEs>();
    asn::MakeNew(ies->nonCriticalExtension);
    asn::MakeNew(ies->nonCriticalExtension->masterCellGroup);
    asn::SetOctetString(*ies->nonCriticalExtension->masterCellGroup, cellGroupBytes);
    const auto message = rrc::encode::EncodeS(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu);
    asn::Free(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu);

    auto *command = asn::New<ASN_RRC_HandoverCommand>();
    command->criticalExtensions.present = ASN_RRC_HandoverCommand__criticalExtensions_PR_c1;
    asn::MakeNew(command->criticalExtensions.choice.c1);
    command->criticalExtensions.choice.c1->present = ASN_RRC_HandoverCommand__criticalExtensions__c1_PR_handoverCommand;
    asn::MakeNew(command->criticalExtensions.choice.c1->choice.handoverCommand);
    asn::SetOctetString(command->criticalExtensions.choice.c1->choice.handoverCommand->handoverCommandMessage, message);
    auto container = rrc::encode::EncodeS(asn_DEF_ASN_RRC_HandoverCommand, command);
    asn::Free(asn_DEF_ASN_RRC_HandoverCommand, command);
    return container;
}

void GnbRrcTask::handleHandoverExpect(int ueId)
{
    if (!tryFindUe(ueId))
        createUe(ueId);
}

void GnbRrcTask::handleHandoverCommand(int ueId, const OctetString &container)
{
    auto *command = rrc::encode::Decode<ASN_RRC_HandoverCommand>(asn_DEF_ASN_RRC_HandoverCommand, container);
    if (command == nullptr ||
        command->criticalExtensions.present != ASN_RRC_HandoverCommand__criticalExtensions_PR_c1 ||
        command->criticalExtensions.choice.c1->present !=
            ASN_RRC_HandoverCommand__criticalExtensions__c1_PR_handoverCommand)
        m_logger->err("The target's HandoverCommand could not be read");
    else
    {
        // The target's message goes to the UE as it is.
        auto w = std::make_unique<NmGnbRrcToRls>(NmGnbRrcToRls::RRC_PDU_DELIVERY);
        w->ueId = ueId;
        w->channel = rrc::RrcChannel::DL_DCCH;
        w->pdu = asn::GetOctetString(command->criticalExtensions.choice.c1->choice.handoverCommand->handoverCommandMessage);
        m_base->rlsTask->push(std::move(w));
        m_logger->info("UE[%d] sent to the target cell", ueId);
    }
    asn::Free(asn_DEF_ASN_RRC_HandoverCommand, command);
}

void GnbRrcTask::receiveReconfigurationComplete(int ueId)
{
    auto w = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::HANDOVER_COMPLETE);
    w->ueId = ueId;
    m_base->ngapTask->push(std::move(w));
}

} // namespace nr::gnb
