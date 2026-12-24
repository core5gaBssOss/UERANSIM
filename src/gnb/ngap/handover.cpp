//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

// Handover through the AMF (TS 38.413 8.4.1 to 8.4.3, 8.4.5) and the path switch after one without it
// (8.4.4). What a radio would add is left out: there are no measurements, the command line decides, and the
// source names the UE to the target by the identity of its simulated radio link, not by a
// HandoverPreparationInformation.

#include "encode.hpp"
#include "task.hpp"
#include "utils.hpp"

#include <gnb/gtp/task.hpp>
#include <gnb/rrc/task.hpp>
#include <utils/constants.hpp>

#include <asn/ngap/ASN_NGAP_PDUSessionResourceHandoverItem.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemHOReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSwitchedItem.h>
#include <asn/ngap/ASN_NGAP_GTPTunnel.h>
#include <asn/ngap/ASN_NGAP_GlobalGNB-ID.h>
#include <asn/ngap/ASN_NGAP_GlobalRANNodeID.h>
#include <asn/ngap/ASN_NGAP_HandoverCancel.h>
#include <asn/ngap/ASN_NGAP_HandoverCancelAcknowledge.h>
#include <asn/ngap/ASN_NGAP_HandoverCommand.h>
#include <asn/ngap/ASN_NGAP_HandoverCommandTransfer.h>
#include <asn/ngap/ASN_NGAP_HandoverFailure.h>
#include <asn/ngap/ASN_NGAP_HandoverNotify.h>
#include <asn/ngap/ASN_NGAP_HandoverPreparationFailure.h>
#include <asn/ngap/ASN_NGAP_HandoverRequest.h>
#include <asn/ngap/ASN_NGAP_HandoverRequestAcknowledge.h>
#include <asn/ngap/ASN_NGAP_HandoverRequestAcknowledgeTransfer.h>
#include <asn/ngap/ASN_NGAP_HandoverRequired.h>
#include <asn/ngap/ASN_NGAP_HandoverRequiredTransfer.h>
#include <asn/ngap/ASN_NGAP_HandoverResourceAllocationUnsuccessfulTransfer.h>
#include <asn/ngap/ASN_NGAP_LastVisitedCellItem.h>
#include <asn/ngap/ASN_NGAP_LastVisitedNGRANCellInformation.h>
#include <asn/ngap/ASN_NGAP_NGRAN-CGI.h>
#include <asn/ngap/ASN_NGAP_NR-CGI.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceAdmittedItem.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToSetupItemHOAck.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceInformationItem.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceInformationList.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceItemHORqd.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceToBeSwitchedDLItem.h>
#include <asn/ngap/ASN_NGAP_PathSwitchRequest.h>
#include <asn/ngap/ASN_NGAP_PathSwitchRequestAcknowledge.h>
#include <asn/ngap/ASN_NGAP_PathSwitchRequestAcknowledgeTransfer.h>
#include <asn/ngap/ASN_NGAP_PathSwitchRequestFailure.h>
#include <asn/ngap/ASN_NGAP_PathSwitchRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_QosFlowAcceptedItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowInformationItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowItemWithDataForwarding.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestList.h>
#include <asn/ngap/ASN_NGAP_SourceNGRANNode-ToTargetNGRANNode-TransparentContainer.h>
#include <asn/ngap/ASN_NGAP_TargetNGRANNode-ToSourceNGRANNode-TransparentContainer.h>
#include <asn/ngap/ASN_NGAP_TargetRANNodeID.h>
#include <asn/ngap/ASN_NGAP_UESecurityCapabilities.h>
#include <asn/ngap/ASN_NGAP_UPTransportLayerInformation.h>

namespace nr::gnb
{

template <typename T>
static OctetString EncodeAndFree(asn_TYPE_descriptor_t &desc, T *value)
{
    auto encoded = ngap_encode::EncodeS(desc, value);
    asn::Free(desc, value);
    if (encoded.length() == 0)
        throw std::runtime_error(std::string{desc.name} + " encoding failed");
    return encoded;
}

template <typename TIe>
static TIe *NewIe(long id, long criticality, int present)
{
    auto *ie = asn::New<TIe>();
    ie->id = id;
    ie->criticality = criticality;
    ie->value.present = static_cast<decltype(ie->value.present)>(present);
    return ie;
}

static void SetTunnel(ASN_NGAP_UPTransportLayerInformation &target, const GtpTunnel &tunnel)
{
    target.present = ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel;
    asn::MakeNew(target.choice.gTPTunnel);
    asn::SetBitString(target.choice.gTPTunnel->transportLayerAddress, tunnel.address);
    asn::SetOctetString4(target.choice.gTPTunnel->gTP_TEID, static_cast<octet4>(tunnel.teid));
}

static std::optional<GtpTunnel> GetTunnel(const ASN_NGAP_UPTransportLayerInformation *source)
{
    if (source == nullptr || source->present != ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel)
        return std::nullopt;
    return GtpTunnel{static_cast<uint32_t>(asn::GetOctet4(source->choice.gTPTunnel->gTP_TEID)),
                     asn::GetOctetString(source->choice.gTPTunnel->transportLayerAddress)};
}

static void SetGlobalGnbId(const GnbConfig &config, int64_t nci, ASN_NGAP_GlobalRANNodeID &target)
{
    target.present = ASN_NGAP_GlobalRANNodeID_PR_globalGNB_ID;
    asn::MakeNew(target.choice.globalGNB_ID);
    ngap_utils::ToPlmnAsn_Ref(config.plmn, target.choice.globalGNB_ID->pLMNIdentity);
    target.choice.globalGNB_ID->gNB_ID.present = ASN_NGAP_GNB_ID_PR_gNB_ID;
    asn::SetBitString(target.choice.globalGNB_ID->gNB_ID.choice.gNB_ID,
                      octet4{static_cast<uint32_t>(nci >> (36 - config.gnbIdLength)) << (32 - config.gnbIdLength)},
                      static_cast<size_t>(config.gnbIdLength));
}

static void SetCell(const GnbConfig &config, int64_t nci, ASN_NGAP_NGRAN_CGI &target)
{
    target.present = ASN_NGAP_NGRAN_CGI_PR_nR_CGI;
    asn::MakeNew(target.choice.nR_CGI);
    ngap_utils::ToPlmnAsn_Ref(config.plmn, target.choice.nR_CGI->pLMNIdentity);
    asn::SetBitStringLong<36>(nci, target.choice.nR_CGI->nRCellIdentity);
}

/* ---------------------------------------------- the source ---------------------------------------------- */

std::string NgapTask::startHandover(const app::GnbCliCommand &command)
{
    if (!m_ueCtx.count(command.ueId))
        return "UE not found with given ID";
    auto &ue = *m_ueCtx[command.ueId];
    if (ue.handover.state != EHandoverState::NONE)
        return "The UE has a handover already";
    if (ue.sessions.empty())
        return "The UE has no PDU session to hand over";
    if (command.targetNci == m_base->config->nci)
        return "The UE is in that cell";
    const auto sti = m_base->ueIdentities.stiOf(ue.ctxId);
    if (!sti)
        return "The UE is not heard";
    if (command.xnAddress && m_xnServer == nullptr)
        return "This gNB has no link to other gNBs";

    ue.handover = {};
    ue.handover.state = EHandoverState::PREPARING;
    ue.handover.prepareOnly = command.prepareOnly;
    ue.handover.forwarding = !command.noForwarding;

    if (!command.xnAddress)
    {
        sendHandoverRequired(ue, command.targetNci, command.directPath);
        return "";
    }

    xn::Message msg{};
    msg.type = xn::EMessage::HANDOVER_REQUEST;
    msg.sourceUeId = ue.ctxId;
    msg.sti = *sti;
    msg.amfUeNgapId = ue.amfUeNgapId;
    msg.ueAmbr = ue.ueAmbr;
    msg.securityCapabilities = ue.securityCapabilities.copy();
    msg.forwarding = ue.handover.forwarding;
    for (auto &item : ue.sessions)
    {
        auto &session = msg.sessions[item.first];
        session.type = item.second.type;
        session.ambr = item.second.ambr;
        session.upTunnel = GtpTunnel{item.second.upTunnel.teid, item.second.upTunnel.address.copy()};
        session.qosFlows = item.second.qosFlows.copy();
    }
    ue.handover.xnPeer = InetAddress(*command.xnAddress, cons::XnPort);
    m_xnServer->send(*ue.handover.xnPeer, xn::Encode(msg));
    m_logger->info("Handover of UE[%d] asked from the gNB at %s", ue.ctxId, command.xnAddress->c_str());
    return "";
}

void NgapTask::sendHandoverRequired(NgapUeContext &ue, int64_t targetNci, bool directPath)
{
    using Ie = ASN_NGAP_HandoverRequiredIEs;
    std::vector<Ie *> ies;

    auto *type = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_HandoverType, ASN_NGAP_Criticality_reject,
                           ASN_NGAP_HandoverRequiredIEs__value_PR_HandoverType);
    type->value.choice.HandoverType = ASN_NGAP_HandoverType_intra5gs;
    ies.push_back(type);

    auto *cause = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_Cause, ASN_NGAP_Criticality_ignore,
                            ASN_NGAP_HandoverRequiredIEs__value_PR_Cause);
    ngap_utils::ToCauseAsn_Ref(NgapCause::RadioNetwork_handover_desirable_for_radio_reason, cause->value.choice.Cause);
    ies.push_back(cause);

    auto *target = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_TargetID, ASN_NGAP_Criticality_reject,
                             ASN_NGAP_HandoverRequiredIEs__value_PR_TargetID);
    target->value.choice.TargetID.present = ASN_NGAP_TargetID_PR_targetRANNodeID;
    auto *node = asn::New<ASN_NGAP_TargetRANNodeID>();
    SetGlobalGnbId(*m_base->config, targetNci, node->globalRANNodeID);
    ngap_utils::ToPlmnAsn_Ref(m_base->config->plmn, node->selectedTAI.pLMNIdentity);
    asn::SetOctetString3(node->selectedTAI.tAC, octet3{m_base->config->tac});
    target->value.choice.TargetID.choice.targetRANNodeID = node;
    ies.push_back(target);

    if (directPath)
    {
        auto *direct = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_DirectForwardingPathAvailability,
                                 ASN_NGAP_Criticality_ignore,
                                 ASN_NGAP_HandoverRequiredIEs__value_PR_DirectForwardingPathAvailability);
        direct->value.choice.DirectForwardingPathAvailability =
            ASN_NGAP_DirectForwardingPathAvailability_direct_path_available;
        ies.push_back(direct);
    }

    auto *container = asn::New<ASN_NGAP_SourceNGRANNode_ToTargetNGRANNode_TransparentContainer>();
    asn::SetOctetString(container->rRCContainer, OctetString::FromOctet8(*m_base->ueIdentities.stiOf(ue.ctxId)));
    SetCell(*m_base->config, targetNci, container->targetCell_ID);
    auto *visited = asn::New<ASN_NGAP_LastVisitedCellItem>();
    visited->lastVisitedCellInformation.present = ASN_NGAP_LastVisitedCellInformation_PR_nGRANCell;
    asn::MakeNew(visited->lastVisitedCellInformation.choice.nGRANCell);
    SetCell(*m_base->config, m_base->config->nci, visited->lastVisitedCellInformation.choice.nGRANCell->globalCellID);
    visited->lastVisitedCellInformation.choice.nGRANCell->cellType.cellSize = ASN_NGAP_CellSize_small;
    asn::SequenceAdd(container->uEHistoryInformation, visited);
    asn::MakeNew(container->pDUSessionResourceInformationList);

    auto *sessions = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceListHORqd, ASN_NGAP_Criticality_reject,
                               ASN_NGAP_HandoverRequiredIEs__value_PR_PDUSessionResourceListHORqd);
    for (auto &item : ue.sessions)
    {
        auto *transfer = asn::New<ASN_NGAP_HandoverRequiredTransfer>();
        if (directPath)
        {
            asn::MakeNew(transfer->directForwardingPathAvailability);
            *transfer->directForwardingPathAvailability =
                ASN_NGAP_DirectForwardingPathAvailability_direct_path_available;
        }
        auto *required = asn::New<ASN_NGAP_PDUSessionResourceItemHORqd>();
        required->pDUSessionID = item.first;
        asn::SetOctetString(required->handoverRequiredTransfer,
                            EncodeAndFree(asn_DEF_ASN_NGAP_HandoverRequiredTransfer, transfer));
        asn::SequenceAdd(sessions->value.choice.PDUSessionResourceListHORqd, required);

        auto *information = asn::New<ASN_NGAP_PDUSessionResourceInformationItem>();
        information->pDUSessionID = item.first;
        for (int qfi : item.second.qfis)
        {
            auto *flow = asn::New<ASN_NGAP_QosFlowInformationItem>();
            flow->qosFlowIdentifier = qfi;
            if (ue.handover.forwarding)
            {
                asn::MakeNew(flow->dLForwarding);
                *flow->dLForwarding = ASN_NGAP_DLForwarding_dl_forwarding_proposed;
            }
            asn::SequenceAdd(information->qosFlowInformationList, flow);
        }
        asn::SequenceAdd(*container->pDUSessionResourceInformationList, information);
    }
    ies.push_back(sessions);

    auto *containerIe = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_SourceToTarget_TransparentContainer,
                                  ASN_NGAP_Criticality_reject,
                                  ASN_NGAP_HandoverRequiredIEs__value_PR_SourceToTarget_TransparentContainer);
    asn::SetOctetString(
        containerIe->value.choice.SourceToTarget_TransparentContainer,
        EncodeAndFree(asn_DEF_ASN_NGAP_SourceNGRANNode_ToTargetNGRANNode_TransparentContainer, container));
    ies.push_back(containerIe);

    m_logger->info("Handover of UE[%d] required, target cell[%ld]", ue.ctxId, targetNci);
    sendNgapUeAssociated(ue.ctxId, asn::ngap::NewMessagePdu<ASN_NGAP_HandoverRequired>(ies));
}

void NgapTask::receiveHandoverCommand(int amfId, ASN_NGAP_HandoverCommand *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;
    if (ue->handover.state != EHandoverState::PREPARING)
    {
        m_logger->warn("Handover Command for UE[%d] without a handover", ue->ctxId);
        return;
    }

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer);
    auto *container = ie == nullptr
                          ? nullptr
                          : ngap_encode::Decode<ASN_NGAP_TargetNGRANNode_ToSourceNGRANNode_TransparentContainer>(
                                asn_DEF_ASN_NGAP_TargetNGRANNode_ToSourceNGRANNode_TransparentContainer,
                                ie->TargetToSource_TransparentContainer);
    if (container == nullptr)
    {
        m_logger->err("Handover Command without a readable container");
        ue->handover = {};
        return;
    }
    ue->handover.container = asn::GetOctetString(container->rRCContainer);
    asn::Free(asn_DEF_ASN_NGAP_TargetNGRANNode_ToSourceNGRANNode_TransparentContainer, container);

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceHandoverList);
    for (int i = 0; ie != nullptr && i < ie->PDUSessionResourceHandoverList.list.count; i++)
    {
        auto *item = ie->PDUSessionResourceHandoverList.list.array[i];
        auto *transfer = ngap_encode::Decode<ASN_NGAP_HandoverCommandTransfer>(
            asn_DEF_ASN_NGAP_HandoverCommandTransfer, item->handoverCommandTransfer);
        if (transfer == nullptr)
            continue;
        if (auto tunnel = GetTunnel(transfer->dLForwardingUP_TNLInformation); tunnel && ue->handover.forwarding)
            ue->handover.tunnels[static_cast<int>(item->pDUSessionID)] = std::move(*tunnel);
        asn::Free(asn_DEF_ASN_NGAP_HandoverCommandTransfer, transfer);
    }

    ue->handover.state = EHandoverState::PREPARED;
    m_logger->info("Handover of UE[%d] prepared, forwarding tunnels[%d]", ue->ctxId,
                   static_cast<int>(ue->handover.tunnels.size()));
    if (!ue->handover.prepareOnly)
        sendUeAway(*ue);
}

void NgapTask::sendUeAway(NgapUeContext &ue)
{
    ue.handover.state = EHandoverState::LEFT;
    auto w = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_LEAVES);
    w->ueId = ue.ctxId;
    w->tunnels = std::move(ue.handover.tunnels);
    w->container = std::move(ue.handover.container);
    m_base->gtpTask->push(std::move(w));
}

void NgapTask::receiveHandoverPreparationFailure(int amfId, ASN_NGAP_HandoverPreparationFailure *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;
    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_Cause);
    m_logger->err("Handover preparation of UE[%d] failed. Cause: %s", ue->ctxId,
                  ie ? ngap_utils::CauseToString(ie->Cause).c_str() : "?");
    if (ue->handover.state == EHandoverState::PREPARING)
        ue->handover = {};
}

std::string NgapTask::cancelHandover(int ueId)
{
    if (!m_ueCtx.count(ueId))
        return "UE not found with given ID";
    auto &ue = *m_ueCtx[ueId];
    if (ue.handover.state != EHandoverState::PREPARING && ue.handover.state != EHandoverState::PREPARED)
        return "The UE has no handover that could be cancelled";

    if (ue.handover.xnPeer)
    {
        xn::Message msg{};
        msg.type = xn::EMessage::HANDOVER_CANCEL;
        msg.sourceUeId = ue.ctxId;
        msg.targetUeId = ue.handover.peerUeId;
        m_xnServer->send(*ue.handover.xnPeer, xn::Encode(msg));
        ue.handover = {};
        return "";
    }

    auto *cause = NewIe<ASN_NGAP_HandoverCancelIEs>(ASN_NGAP_ProtocolIE_ID_id_Cause, ASN_NGAP_Criticality_ignore,
                                                    ASN_NGAP_HandoverCancelIEs__value_PR_Cause);
    ngap_utils::ToCauseAsn_Ref(NgapCause::RadioNetwork_handover_cancelled, cause->value.choice.Cause);
    sendNgapUeAssociated(ueId, asn::ngap::NewMessagePdu<ASN_NGAP_HandoverCancel>({cause}));
    return "";
}

void NgapTask::receiveHandoverCancelAcknowledge(int amfId, ASN_NGAP_HandoverCancelAcknowledge *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;
    ue->handover = {};
    m_logger->info("Handover of UE[%d] cancelled", ue->ctxId);
}

/* ---------------------------------------------- the target ---------------------------------------------- */

NgapUeContext *NgapTask::expectUe(int amfId, uint64_t sti, int64_t amfUeNgapId, const AggregateMaximumBitRate &ambr)
{
    const auto ueId = m_base->ueIdentities.find(sti);
    if (!ueId)
    {
        m_logger->err("Handover refused, the UE is not heard here");
        return nullptr;
    }
    if (m_ueCtx.count(*ueId))
    {
        m_logger->err("Handover refused, UE[%d] still has a context here", *ueId);
        return nullptr;
    }
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return nullptr;

    auto *ue = new NgapUeContext(*ueId);
    ue->amfUeNgapId = amfUeNgapId;
    ue->ranUeNgapId = ++m_ueNgapIdCounter;
    ue->associatedAmfId = amfId;
    ue->ueAmbr = ambr;
    amf->nextStream = (amf->nextStream + 1) % amf->association.outStreams;
    if (amf->nextStream == 0 && amf->association.outStreams > 1)
        amf->nextStream += 1;
    ue->uplinkStream = amf->nextStream;
    ue->handover.state = EHandoverState::ARRIVING;
    m_ueCtx[ue->ctxId] = ue;

    auto toGtp = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_UPDATE);
    toGtp->update = std::make_unique<GtpUeContextUpdate>(true, ue->ctxId, ue->ueAmbr);
    m_base->gtpTask->push(std::move(toGtp));
    auto toRrc = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::HANDOVER_EXPECT);
    toRrc->ueId = ue->ctxId;
    m_base->rrcTask->push(std::move(toRrc));
    return ue;
}

void NgapTask::forgetUe(int ueId)
{
    auto toRrc = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
    toRrc->ueId = ueId;
    toRrc->ueIsAway = true;
    m_base->rrcTask->push(std::move(toRrc));
    auto toGtp = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
    toGtp->ueId = ueId;
    m_base->gtpTask->push(std::move(toGtp));
    deleteUeContext(ueId);
}

void NgapTask::sendHandoverFailure(int amfId, int64_t amfUeNgapId, NgapCause cause)
{
    using Ie = ASN_NGAP_HandoverFailureIEs;
    auto *id = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID, ASN_NGAP_Criticality_ignore,
                         ASN_NGAP_HandoverFailureIEs__value_PR_AMF_UE_NGAP_ID);
    asn::SetSigned64(amfUeNgapId, id->value.choice.AMF_UE_NGAP_ID);
    auto *causeIe = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_Cause, ASN_NGAP_Criticality_ignore,
                              ASN_NGAP_HandoverFailureIEs__value_PR_Cause);
    ngap_utils::ToCauseAsn_Ref(cause, causeIe->value.choice.Cause);
    sendNgapNonUe(amfId, asn::ngap::NewMessagePdu<ASN_NGAP_HandoverFailure>({id, causeIe}));
}

void NgapTask::receiveHandoverRequest(int amfId, ASN_NGAP_HandoverRequest *msg)
{
    m_logger->debug("Handover Request received");

    auto *idIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID);
    if (idIe == nullptr)
        return;
    const auto amfUeNgapId = asn::GetSigned64(idIe->AMF_UE_NGAP_ID);

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_SourceToTarget_TransparentContainer);
    auto *container = ie == nullptr
                          ? nullptr
                          : ngap_encode::Decode<ASN_NGAP_SourceNGRANNode_ToTargetNGRANNode_TransparentContainer>(
                                asn_DEF_ASN_NGAP_SourceNGRANNode_ToTargetNGRANNode_TransparentContainer,
                                ie->SourceToTarget_TransparentContainer);
    if (container == nullptr || container->rRCContainer.size != 8)
    {
        m_logger->err("Handover Request without a container of this simulator");
        asn::Free(asn_DEF_ASN_NGAP_SourceNGRANNode_ToTargetNGRANNode_TransparentContainer, container);
        sendHandoverFailure(amfId, amfUeNgapId, NgapCause::Protocol_transfer_syntax_error);
        return;
    }
    const auto identity = asn::GetOctetString(container->rRCContainer);
    const auto sti = OctetView{identity}.read8UL();
    std::set<int> forwarded{};
    for (int i = 0;
         container->pDUSessionResourceInformationList && i < container->pDUSessionResourceInformationList->list.count;
         i++)
    {
        auto *item = container->pDUSessionResourceInformationList->list.array[i];
        for (int j = 0; j < item->qosFlowInformationList.list.count; j++)
            if (item->qosFlowInformationList.list.array[j]->dLForwarding)
                forwarded.insert(static_cast<int>(item->pDUSessionID));
    }
    asn::Free(asn_DEF_ASN_NGAP_SourceNGRANNode_ToTargetNGRANNode_TransparentContainer, container);

    AggregateMaximumBitRate ambr{};
    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate);
    if (ie)
    {
        ambr.dlAmbr = asn::GetUnsigned64(ie->UEAggregateMaximumBitRate.uEAggregateMaximumBitRateDL) / 8ull;
        ambr.ulAmbr = asn::GetUnsigned64(ie->UEAggregateMaximumBitRate.uEAggregateMaximumBitRateUL) / 8ull;
    }

    auto *ue = expectUe(amfId, sti, amfUeNgapId, ambr);
    if (ue == nullptr)
    {
        sendHandoverFailure(amfId, amfUeNgapId,
                            NgapCause::RadioNetwork_ho_failure_in_target_5GC_ngran_node_or_target_system);
        return;
    }
    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UESecurityCapabilities);
    if (ie)
        ue->securityCapabilities =
            ngap_encode::EncodeS(asn_DEF_ASN_NGAP_UESecurityCapabilities, &ie->UESecurityCapabilities);

    using Ie = ASN_NGAP_HandoverRequestAcknowledgeIEs;
    auto *admitted = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceAdmittedList, ASN_NGAP_Criticality_ignore,
                               ASN_NGAP_HandoverRequestAcknowledgeIEs__value_PR_PDUSessionResourceAdmittedList);
    auto *failed =
        NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListHOAck, ASN_NGAP_Criticality_ignore,
                  ASN_NGAP_HandoverRequestAcknowledgeIEs__value_PR_PDUSessionResourceFailedToSetupListHOAck);

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListHOReq);
    for (int i = 0; ie != nullptr && i < ie->PDUSessionResourceSetupListHOReq.list.count; i++)
    {
        auto *item = ie->PDUSessionResourceSetupListHOReq.list.array[i];
        const int psi = static_cast<int>(item->pDUSessionID);
        auto *request = ngap_encode::Decode<ASN_NGAP_PDUSessionResourceSetupRequestTransfer>(
            asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, item->handoverRequestTransfer);

        std::optional<NgapCause> error = NgapCause::Protocol_transfer_syntax_error;
        std::unique_ptr<PduSessionResource> resource = std::make_unique<PduSessionResource>(ue->ctxId, psi);
        if (request != nullptr)
        {
            auto *field =
                asn::ngap::GetProtocolIe(request, ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate);
            if (field)
            {
                auto &rates = field->PDUSessionAggregateMaximumBitRate;
                resource->sessionAmbr.dlAmbr =
                    asn::GetUnsigned64(rates.pDUSessionAggregateMaximumBitRateDL) / 8ull;
                resource->sessionAmbr.ulAmbr =
                    asn::GetUnsigned64(rates.pDUSessionAggregateMaximumBitRateUL) / 8ull;
            }
            field = asn::ngap::GetProtocolIe(request, ASN_NGAP_ProtocolIE_ID_id_DataForwardingNotPossible);
            resource->dataForwardingNotPossible = field != nullptr;
            field = asn::ngap::GetProtocolIe(request, ASN_NGAP_ProtocolIE_ID_id_PDUSessionType);
            if (field)
                resource->sessionType = ngap_utils::PduSessionTypeFromAsn(field->PDUSessionType);
            field = asn::ngap::GetProtocolIe(request, ASN_NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation);
            if (field)
                if (auto tunnel = GetTunnel(&field->UPTransportLayerInformation))
                    resource->upTunnel = std::move(*tunnel);
            field = asn::ngap::GetProtocolIe(request, ASN_NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList);
            if (field)
                resource->qosFlows =
                    asn::UniqueCopy(field->QosFlowSetupRequestList, asn_DEF_ASN_NGAP_QosFlowSetupRequestList);
            asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, request);

            resource->awaitsUe = true;
            if (forwarded.count(psi) && !resource->dataForwardingNotPossible)
                resource->forwardingTeid = ++m_downlinkTeidCounter;
            error = setupPduSessionResource(ue, resource.get());
        }

        if (error)
        {
            auto *transfer = asn::New<ASN_NGAP_HandoverResourceAllocationUnsuccessfulTransfer>();
            ngap_utils::ToCauseAsn_Ref(*error, transfer->cause);
            auto *res = asn::New<ASN_NGAP_PDUSessionResourceFailedToSetupItemHOAck>();
            res->pDUSessionID = psi;
            asn::SetOctetString(
                res->handoverResourceAllocationUnsuccessfulTransfer,
                EncodeAndFree(asn_DEF_ASN_NGAP_HandoverResourceAllocationUnsuccessfulTransfer, transfer));
            asn::SequenceAdd(failed->value.choice.PDUSessionResourceFailedToSetupListHOAck, res);
            continue;
        }

        const auto forwardingTeid = resource->forwardingTeid;
        resource.release(); // the GTP task's

        auto &session = ue->sessions[psi];
        auto *transfer = asn::New<ASN_NGAP_HandoverRequestAcknowledgeTransfer>();
        SetTunnel(transfer->dL_NGU_UP_TNLInformation, session.downTunnel);
        if (forwardingTeid != 0)
        {
            asn::MakeNew(transfer->dLForwardingUP_TNLInformation);
            SetTunnel(*transfer->dLForwardingUP_TNLInformation,
                      GtpTunnel{forwardingTeid, session.downTunnel.address.copy()});
        }
        for (int qfi : session.qfis)
        {
            auto *flow = asn::New<ASN_NGAP_QosFlowItemWithDataForwarding>();
            flow->qosFlowIdentifier = qfi;
            if (forwardingTeid != 0)
            {
                asn::MakeNew(flow->dataForwardingAccepted);
                *flow->dataForwardingAccepted = ASN_NGAP_DataForwardingAccepted_data_forwarding_accepted;
            }
            asn::SequenceAdd(transfer->qosFlowSetupResponseList, flow);
        }
        auto *res = asn::New<ASN_NGAP_PDUSessionResourceAdmittedItem>();
        res->pDUSessionID = psi;
        asn::SetOctetString(res->handoverRequestAcknowledgeTransfer,
                            EncodeAndFree(asn_DEF_ASN_NGAP_HandoverRequestAcknowledgeTransfer, transfer));
        asn::SequenceAdd(admitted->value.choice.PDUSessionResourceAdmittedList, res);
    }

    if (ue->sessions.empty())
    {
        asn::Free(asn_DEF_ASN_NGAP_HandoverRequestAcknowledgeIEs, admitted);
        asn::Free(asn_DEF_ASN_NGAP_HandoverRequestAcknowledgeIEs, failed);
        forgetUe(ue->ctxId);
        sendHandoverFailure(amfId, amfUeNgapId, NgapCause::RadioNetwork_unspecified);
        return;
    }

    std::vector<Ie *> ies{admitted};
    if (failed->value.choice.PDUSessionResourceFailedToSetupListHOAck.list.count > 0)
        ies.push_back(failed);
    else
        asn::Free(asn_DEF_ASN_NGAP_HandoverRequestAcknowledgeIEs, failed);

    auto *answer = asn::New<ASN_NGAP_TargetNGRANNode_ToSourceNGRANNode_TransparentContainer>();
    asn::SetOctetString(answer->rRCContainer, EncodeHandoverCommand(m_base->config->nci, ue->ctxId));
    auto *answerIe =
        NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer, ASN_NGAP_Criticality_reject,
                  ASN_NGAP_HandoverRequestAcknowledgeIEs__value_PR_TargetToSource_TransparentContainer);
    asn::SetOctetString(
        answerIe->value.choice.TargetToSource_TransparentContainer,
        EncodeAndFree(asn_DEF_ASN_NGAP_TargetNGRANNode_ToSourceNGRANNode_TransparentContainer, answer));
    ies.push_back(answerIe);

    m_logger->info("Handover of UE[%d] accepted, PDU sessions[%d]", ue->ctxId, static_cast<int>(ue->sessions.size()));
    sendNgapUeAssociated(ue->ctxId, asn::ngap::NewMessagePdu<ASN_NGAP_HandoverRequestAcknowledge>(ies));
}

void NgapTask::handleHandoverComplete(int ueId)
{
    if (!m_ueCtx.count(ueId) || m_ueCtx[ueId]->handover.state != EHandoverState::ARRIVING)
    {
        m_logger->warn("UE[%d] arrived without a handover", ueId);
        return;
    }
    auto &ue = *m_ueCtx[ueId];
    m_logger->info("UE[%d] arrived from another cell", ueId);

    auto w = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_ARRIVED);
    w->ueId = ueId;
    m_base->gtpTask->push(std::move(w));

    if (ue.handover.xnPeer)
    {
        sendPathSwitchRequest(ue);
        return;
    }
    ue.handover = {};
    sendNgapUeAssociated(ueId, asn::ngap::NewMessagePdu<ASN_NGAP_HandoverNotify>({}));
}

/* ------------------------------------ without the AMF, and the path switch ------------------------------------ */

void NgapTask::handleXnMessage(const udp::NwUdpServerReceive &packet)
{
    auto msg = xn::Decode(packet.packet);
    if (!msg)
    {
        m_logger->warn("Unreadable message on the link between gNBs");
        return;
    }
    if (msg->type == xn::EMessage::HANDOVER_REQUEST)
    {
        handleXnRequest(*msg, packet.fromAddress);
        return;
    }
    if (msg->type == xn::EMessage::HANDOVER_CANCEL)
    {
        if (m_ueCtx.count(msg->targetUeId) && m_ueCtx[msg->targetUeId]->handover.state == EHandoverState::ARRIVING)
            forgetUe(msg->targetUeId);
        return;
    }

    // The others are for the source.
    if (!m_ueCtx.count(msg->sourceUeId) || !m_ueCtx[msg->sourceUeId]->handover.xnPeer)
        return;
    auto &ue = *m_ueCtx[msg->sourceUeId];
    if (msg->type == xn::EMessage::UE_CONTEXT_RELEASE)
    {
        if (ue.handover.state == EHandoverState::LEFT)
            forgetUe(ue.ctxId);
    }
    else if (ue.handover.state != EHandoverState::PREPARING)
        m_logger->warn("Answer to a handover of UE[%d] that is not being prepared", ue.ctxId);
    else if (msg->type == xn::EMessage::HANDOVER_PREPARATION_FAILURE)
    {
        m_logger->err("Handover preparation of UE[%d] failed at the other gNB", ue.ctxId);
        ue.handover = {};
    }
    else
    {
        ue.handover.peerUeId = msg->targetUeId;
        ue.handover.container = std::move(msg->container);
        ue.handover.tunnels = std::move(msg->tunnels);
        ue.handover.state = EHandoverState::PREPARED;
        m_logger->info("Handover of UE[%d] prepared, forwarding tunnels[%d]", ue.ctxId,
                       static_cast<int>(ue.handover.tunnels.size()));
        if (!ue.handover.prepareOnly)
            sendUeAway(ue);
    }
}

void NgapTask::handleXnRequest(const xn::Message &msg, const InetAddress &source)
{
    xn::Message answer{};
    answer.type = xn::EMessage::HANDOVER_PREPARATION_FAILURE;
    answer.sourceUeId = msg.sourceUeId;

    // Simplification: the first AMF of this gNB is taken for the UE's.
    NgapAmfContext *amf = nullptr;
    for (auto &item : m_amfCtx)
        if (amf == nullptr && item.second->state == EAmfState::CONNECTED)
            amf = item.second;
    auto *ue = amf == nullptr ? nullptr : expectUe(amf->ctxId, msg.sti, msg.amfUeNgapId, msg.ueAmbr);
    if (ue == nullptr)
    {
        m_xnServer->send(source, xn::Encode(answer));
        return;
    }
    ue->securityCapabilities = msg.securityCapabilities.copy();

    for (auto &item : msg.sessions)
    {
        auto resource = std::make_unique<PduSessionResource>(ue->ctxId, item.first);
        resource->sessionType = item.second.type;
        resource->sessionAmbr = item.second.ambr;
        resource->upTunnel = GtpTunnel{item.second.upTunnel.teid, item.second.upTunnel.address.copy()};
        auto *flows = ngap_encode::Decode<ASN_NGAP_QosFlowSetupRequestList>(
            asn_DEF_ASN_NGAP_QosFlowSetupRequestList, item.second.qosFlows.data(), item.second.qosFlows.length());
        if (flows == nullptr)
            continue;
        resource->qosFlows = asn::WrapUnique(flows, asn_DEF_ASN_NGAP_QosFlowSetupRequestList);
        resource->awaitsUe = true;
        if (msg.forwarding)
            resource->forwardingTeid = ++m_downlinkTeidCounter;
        if (setupPduSessionResource(ue, resource.get()))
            continue;
        if (resource->forwardingTeid != 0)
            answer.tunnels[item.first] =
                GtpTunnel{resource->forwardingTeid, ue->sessions[item.first].downTunnel.address.copy()};
        resource.release(); // the GTP task's
    }
    if (ue->sessions.empty())
    {
        forgetUe(ue->ctxId);
        m_xnServer->send(source, xn::Encode(answer));
        return;
    }

    ue->handover.xnPeer = source;
    ue->handover.peerUeId = msg.sourceUeId;
    answer.type = xn::EMessage::HANDOVER_REQUEST_ACKNOWLEDGE;
    answer.targetUeId = ue->ctxId;
    answer.container = EncodeHandoverCommand(m_base->config->nci, ue->ctxId);
    m_logger->info("Handover of UE[%d] accepted, PDU sessions[%d]", ue->ctxId, static_cast<int>(ue->sessions.size()));
    m_xnServer->send(source, xn::Encode(answer));
}

void NgapTask::sendPathSwitchRequest(NgapUeContext &ue)
{
    using Ie = ASN_NGAP_PathSwitchRequestIEs;
    std::vector<Ie *> ies;

    auto *capabilities = ngap_encode::Decode<ASN_NGAP_UESecurityCapabilities>(
        asn_DEF_ASN_NGAP_UESecurityCapabilities, ue.securityCapabilities.data(), ue.securityCapabilities.length());
    if (capabilities != nullptr)
    {
        auto *ie = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_UESecurityCapabilities, ASN_NGAP_Criticality_ignore,
                             ASN_NGAP_PathSwitchRequestIEs__value_PR_UESecurityCapabilities);
        asn::DeepCopy(asn_DEF_ASN_NGAP_UESecurityCapabilities, *capabilities,
                      &ie->value.choice.UESecurityCapabilities);
        asn::Free(asn_DEF_ASN_NGAP_UESecurityCapabilities, capabilities);
        ies.push_back(ie);
    }

    auto *list = NewIe<Ie>(ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceToBeSwitchedDLList, ASN_NGAP_Criticality_reject,
                           ASN_NGAP_PathSwitchRequestIEs__value_PR_PDUSessionResourceToBeSwitchedDLList);
    for (auto &item : ue.sessions)
    {
        auto *transfer = asn::New<ASN_NGAP_PathSwitchRequestTransfer>();
        SetTunnel(transfer->dL_NGU_UP_TNLInformation, item.second.downTunnel);
        for (int qfi : item.second.qfis)
        {
            auto *flow = asn::New<ASN_NGAP_QosFlowAcceptedItem>();
            flow->qosFlowIdentifier = qfi;
            asn::SequenceAdd(transfer->qosFlowAcceptedList, flow);
        }
        auto *session = asn::New<ASN_NGAP_PDUSessionResourceToBeSwitchedDLItem>();
        session->pDUSessionID = item.first;
        asn::SetOctetString(session->pathSwitchRequestTransfer,
                            EncodeAndFree(asn_DEF_ASN_NGAP_PathSwitchRequestTransfer, transfer));
        asn::SequenceAdd(list->value.choice.PDUSessionResourceToBeSwitchedDLList, session);
    }
    ies.push_back(list);
    sendNgapUeAssociated(ue.ctxId, asn::ngap::NewMessagePdu<ASN_NGAP_PathSwitchRequest>(ies));
}

void NgapTask::receivePathSwitchRequestAcknowledge(int amfId, ASN_NGAP_PathSwitchRequestAcknowledge *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr || !ue->handover.xnPeer)
        return;

    int switched = 0;
    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSwitchedList);
    for (int i = 0; ie != nullptr && i < ie->PDUSessionResourceSwitchedList.list.count; i++)
    {
        auto *item = ie->PDUSessionResourceSwitchedList.list.array[i];
        const int psi = static_cast<int>(item->pDUSessionID);
        switched++;
        auto *transfer = ngap_encode::Decode<ASN_NGAP_PathSwitchRequestAcknowledgeTransfer>(
            asn_DEF_ASN_NGAP_PathSwitchRequestAcknowledgeTransfer, item->pathSwitchRequestAcknowledgeTransfer);
        if (transfer == nullptr)
            continue;
        if (auto tunnel = GetTunnel(transfer->uL_NGU_UP_TNLInformation); tunnel && ue->sessions.count(psi))
        {
            ue->sessions[psi].upTunnel = GtpTunnel{tunnel->teid, tunnel->address.copy()};
            auto w = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UPLINK_TUNNEL);
            w->ueId = ue->ctxId;
            w->psi = psi;
            w->tunnel = std::move(*tunnel);
            m_base->gtpTask->push(std::move(w));
        }
        asn::Free(asn_DEF_ASN_NGAP_PathSwitchRequestAcknowledgeTransfer, transfer);
    }
    m_logger->info("Path of UE[%d] switched, PDU sessions[%d]", ue->ctxId, switched);

    xn::Message release{};
    release.type = xn::EMessage::UE_CONTEXT_RELEASE;
    release.sourceUeId = ue->handover.peerUeId;
    release.targetUeId = ue->ctxId;
    m_xnServer->send(*ue->handover.xnPeer, xn::Encode(release));
    ue->handover = {};
}

void NgapTask::receivePathSwitchRequestFailure(int amfId, ASN_NGAP_PathSwitchRequestFailure *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;
    m_logger->err("Path switch of UE[%d] failed", ue->ctxId);
    ue->handover = {};
    sendContextRelease(ue->ctxId, NgapCause::RadioNetwork_unspecified);
}

} // namespace nr::gnb
