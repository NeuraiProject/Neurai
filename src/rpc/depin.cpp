// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.
#if defined(HAVE_CONFIG_H)
#include "depinaddress.h"
#include "config/neurai-config.h"
#endif
#include "depinrpc.h"
#include "base58.h"
#include "depinchallenge.h"
#include "depinecies.h"
#include "depinmsgpool.h"
#include "depinpoolkey.h"
#include "depinkemindex.h"
#include "depinpq.h"
#include "rpc/server.h"
#include "rpc/protocol.h"
#include "streams.h"
#include "util.h"
#include "utilstrencodings.h"
#include "utiltime.h"
#include "validation.h"
#include "version.h"
#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#include "wallet/rpcwallet.h"
#endif
#include <limits>
#include <algorithm>
#include <map>

// Public, non-authenticating business queries. Only the protocol dispatcher below is
// registered: their old positional forms are not reachable through the table.
UniValue DepinMsgInfo(const CDepinServiceStatus& status);
UniValue depinpoolstats(const JSONRPCRequest&);
UniValue depinmcpstatus(const JSONRPCRequest&);
UniValue depingetancestorrecipients(const JSONRPCRequest&);

namespace {
/** How long one request holds cs_main: the time the node cannot validate
 *  because of it. Logged under -debug=bench when the request ends. Declared
 *  before the lock is taken, so that the line is written after it is released;
 *  `Holding` marks the time the lock is held. */
struct MainLockTime {
    const std::string& method;
    int64_t since=0,held=0;
    explicit MainLockTime(const std::string& m):method(m) {}
    ~MainLockTime() { LogPrint(BCLog::BENCH,"DePIN %s: node lock held %.3fms\n",method,held*0.001); }
    void Pause() { held+=GetTimeMicros()-since; }
    void Resume() { since=GetTimeMicros(); }
    struct Holding {
        MainLockTime& time;
        explicit Holding(MainLockTime& t):time(t) { time.Resume(); }
        ~Holding() { time.Pause(); }
    };
};
/** Leaves cs_main for the life of the object, for work that needs no chain
 *  state: whatever touches the pool, which has a lock of its own, and
 *  cryptography. What the request may do was decided before, with cs_main
 *  held. Nothing in this file waits for the pool lock with cs_main held: the
 *  pool lock is held for as long as it takes to go through the pool. */
struct WithoutMainLock {
    MainLockTime& time;
    explicit WithoutMainLock(MainLockTime& t):time(t) { time.Pause();LEAVE_CRITICAL_SECTION(cs_main); }
    ~WithoutMainLock() { ENTER_CRITICAL_SECTION(cs_main);time.Resume(); }
};
void Ready()
{
    std::string error;
    if (!CheckDepinServiceReady(error)) throw DepinRpcError(RPC_CLIENT_IN_INITIAL_DOWNLOAD,"service_not_ready",error);
}
void Enabled()
{
    if (!pDepinMsgPool || !pDepinMsgPool->IsEnabled()) throw DepinRpcError(RPC_MISC_ERROR,"service_disabled",DepinServiceDisabledMessage());
}
void Remember(const DepinRpcRequest& r)
{
    std::string error;if (!RememberDepinRpcRequest(r,error)) throw JSONRPCError(RPC_INVALID_REQUEST,error);
}
void Consume(const DepinRpcRequest& r)
{
    std::string error;
    if (!g_depinChallenges.Consume(r.nonce,r.token,r.address,r.kind==3?DepinChallengeType::ADMIN:DepinChallengeType::RECEIVE,error))
        throw JSONRPCError(RPC_INVALID_REQUEST,error);
}
CPubKey Access(const DepinRpcRequest& r)
{
    CPubKey key;std::string error;
    if (!IsDepinPQMode() && !CheckAddressHasPublicKey(r.address,key,error)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,error);
    if (!CheckDepinChallengeAuth(r.kind==3?DepinChallengeType::ADMIN:DepinChallengeType::RECEIVE,
                                 r.token,r.address,r.nonce,r.signature,r.target.root,error,r.Preimage(),false))
        throw JSONRPCError(RPC_INVALID_REQUEST,error);
    return key;
}
void Chain(UniValue& result, const DepinRpcRequest& r)
{
    std::string error;
    const auto nonce=g_depinChallenges.Issue(r.token,r.address,DepinChallengeType::RECEIVE,error,DEPIN_CHAINED_CHALLENGE_TIMEOUT);
    if (!nonce.empty()) { result.pushKV("next_challenge",nonce);result.pushKV("next_expires_in",DEPIN_CHAINED_CHALLENGE_TIMEOUT); }
}
UniValue Message(const CDepinMessage& m)
{
    UniValue item(UniValue::VOBJ);item.pushKV("hash",m.GetHash().ToString());item.pushKV("token",m.token);
    item.pushKV("sender",m.senderAddress);item.pushKV("timestamp",m.timestamp);
    item.pushKV("message_type",m.messageType==1?"private":"group");
    item.pushKV("encrypted_payload_hex",HexStr(m.encryptedPayload));item.pushKV("signature_hex",HexStr(m.signature));
    // The key the pool verified the signature with. The reader checks that it
    // belongs to the sender and verifies the signature itself. Format 4 has
    // none: its signature carries or recovers the key of the address.
    if (!m.IsKemFormat()) item.pushKV("sender_pubkey_hex",HexStr(m.verifiedSenderKey.begin(),m.verifiedSenderKey.end()));
    return item;
}
UniValue Run(const DepinRpcRequest& r, const JSONRPCRequest& original, MainLockTime& lockTime)
{
    if (r.method=="depingetkemkeys") {
        // The registrations of the active chain, read here, in the lock hold the answer is signed under
        UniValue keys(UniValue::VARR);
        for (const auto& address:r.args["addresses"].getValues()) {
            UniValue entry(UniValue::VOBJ);entry.pushKV("address",address.get_str());
            depinkem::Registration registration;
            if (depinkem::IsReady() && depinkem::GetRegistration(address.get_str(),registration))
                entry.pushKV("kem_key",depinkem::RegistrationToJSON(registration));
            else entry.pushKV("kem_key",NullUniValue);
            keys.push_back(entry);
        }
        UniValue result(UniValue::VOBJ);result.pushKV("keys",keys);return result;
    }
    if (r.method=="depingetmsginfo" || r.method=="depinpoolstats" || r.method=="depinmcpstatus" || r.method=="depingetancestorrecipients") {
        JSONRPCRequest q=original;q.params=UniValue(UniValue::VARR);
        if (r.method=="depingetancestorrecipients") {
            q.params.push_back(r.token);q.params.push_back(r.args["max_results"]);q.params.push_back(r.args["stop_at"]);
            return depingetancestorrecipients(q);
        }
        if (r.method=="depingetmsginfo") {
            // What the answer says of the chain is read here, in the lock
            // hold it is signed under. The figures of the pool need no cs_main.
            const auto id=GetDepinRpcIdentity();const auto status=GetDepinServiceStatus();
            UniValue info;{ WithoutMainLock unlocked(lockTime);info=DepinMsgInfo(status); }
            info.pushKV("network",id.network);info.pushKV("instance_id",id.instance);info.pushKV("server_time_ms",DepinRequestClockMillis());
            UniValue versions(UniValue::VARR);versions.push_back(DepinActiveProtocol());
            info.pushKV("accepted_protocols",versions);
            info.pushKV("membership_revision",id.membership.revision);
            info.pushKV("membership_height",id.membership.height);
            info.pushKV("membership_blockhash",id.membership.block);
            info.pushKV("membership_policy","pool_challenges_and_signed_requests");
            UniValue families(UniValue::VARR);families.push_back("legacy");families.push_back("ecdsa");
            if (IsDepinPQMode()) {
                // The pool address signs; requests travel sealed to its ML-KEM-768 key
                families.push_back("pq");
                std::vector<unsigned char> ek;uint256 keyId;GetDepinPoolTransportKey(ek,keyId);
                info.pushKV("pool_root",id.root);info.pushKV("pool_address",id.poolAddress);
                info.pushKV("transport_kem_suite",DepinKemSuiteName(DEPIN_KEM_SUITE));
                info.pushKV("transport_kem_pubkey",HexStr(ek));info.pushKV("transport_key_id",id.transportKeyId);
                info.pushKV("address_types",families);
                UniValue formats(UniValue::VARR);formats.push_back(int(DEPIN_ENVELOPE_FORMAT_PQ));
                info.pushKV("content_formats",formats);return info;
            }
            info.pushKV("address_types",families);
            UniValue formats(UniValue::VARR);formats.push_back(int(DEPIN_ENVELOPE_FORMAT));
            info.pushKV("ecies_formats",formats);return info;
        }
        // These two read the pool and the worker only
        WithoutMainLock unlocked(lockTime);
        return r.method=="depinpoolstats"?depinpoolstats(q):depinmcpstatus(q);
    }
    Enabled();Ready();
    if (r.method=="depinchallenge") {
        CPubKey key;std::string error;
        const auto type=r.args["type"].get_str()=="admin"?DepinChallengeType::ADMIN:DepinChallengeType::RECEIVE;
        if (!CheckDepinChallengeRequest(r.token,r.address,type,r.target.root,key,error)) throw JSONRPCError(RPC_INVALID_REQUEST,error);
        if (!CheckDepinRpcReplay(r,error)) throw JSONRPCError(RPC_INVALID_REQUEST,error);
        if (!g_depinRateLimiter.Allow("challenge|"+r.address,GetTime())) throw JSONRPCError(RPC_MISC_ERROR,"Rate limited: too many challenges for this address");
        Remember(r);
        const auto nonce=g_depinChallenges.Issue(r.token,r.address,type,error);
        if (nonce.empty()) throw JSONRPCError(RPC_MISC_ERROR,error);
        UniValue result(UniValue::VOBJ);result.pushKV("challenge",nonce);result.pushKV("expires_in",DEPIN_CHALLENGE_TIMEOUT);result.pushKV("type",DepinChallengeTypeName(type));return result;
    }
    if (r.method=="depinsubmitmsg" && r.protocol==DEPIN_RPC_PROTOCOL_VERSION_PQ) {
        // Protocol 7: the message came sealed to the transport key with the request
        std::string error;CDepinMessage message;
        if (!DecodeDepinMessage(ParseHex(r.args["message"].get_str()),message,error)) throw JSONRPCError(RPC_DESERIALIZATION_ERROR,error);
        if (!message.IsKemFormat()) throw JSONRPCError(RPC_DESERIALIZATION_ERROR,"The PQ mode takes envelope format 4 only");
        if (message.senderAddress!=r.address) throw JSONRPCError(RPC_INVALID_PARAMETER,"Envelope sender does not match signed message sender");
        bool valid;
        { WithoutMainLock unlocked(lockTime);valid=VerifyDepinMessageSignatureV4(message,message.GetContext()); }
        if (!valid) throw JSONRPCError(RPC_VERIFY_ERROR,"Invalid message signature");
        if (!HasDepinSectionAccess(r.address,message.token,r.target.root,error)) throw JSONRPCError(RPC_VERIFY_ERROR,error);
        if (!CheckDepinRpcReplay(r,error)) throw JSONRPCError(RPC_INVALID_REQUEST,error);
        if (!g_depinRateLimiter.Allow("submit|"+r.address,GetTime())) throw JSONRPCError(RPC_MISC_ERROR,"Rate limited: too many messages from this address");
        Remember(r);
        DepinAdmissionError admission;CDepinAuthorizedMessage authorized;
        if (!pDepinMsgPool->AuthorizeMessage(message,authorized,error,/*skipSignatureCheck=*/true,&admission))
            throw JSONRPCError(admission==DepinAdmissionError::RECIPIENT_NOT_AUTHORIZED?RPC_VERIFY_REJECTED:RPC_MISC_ERROR,error);
        bool stored;
        { WithoutMainLock unlocked(lockTime);stored=pDepinMsgPool->StoreMessage(std::move(authorized),error); }
        if (!stored) throw JSONRPCError(RPC_MISC_ERROR,error);
        UniValue result(UniValue::VOBJ);result.pushKV("result","success");result.pushKV("hash",message.GetHash().ToString());result.pushKV("timestamp",message.timestamp);return result;
    }
    if (r.method=="depinsubmitmsg") {
        CKey key;CPubKey pub;std::string error;
        if (!GetDepinPoolKey(key,pub)) throw JSONRPCError(RPC_MISC_ERROR,"DePIN pool key unavailable");
        CECIESEncryptedMessage envelope;const DepinRecipient poolId(pub.GetID());
        if (!DecodeDepinECIES(ParseHex(r.args["encrypted"].get_str()),MAX_DEPIN_MESSAGE_WIRE_BYTES*2,1,envelope,error,&poolId)) throw JSONRPCError(RPC_DESERIALIZATION_ERROR,error);
        std::string inner;bool opened;
        { WithoutMainLock unlocked(lockTime);opened=ECIESDecryptMessage(envelope,key,poolId.Address(),DepinTransportContext(DepinTransport::SUBMIT),inner,error); }
        if (!opened) throw JSONRPCError(RPC_VERIFY_ERROR,"Failed to decrypt outer privacy shell: "+error);
        if (inner.empty() || inner.size()>MAX_DEPIN_MESSAGE_WIRE_BYTES*2 || !IsHex(inner)) throw JSONRPCError(RPC_INVALID_PARAMETER,"Message must be bounded hex");
        CDepinMessage message;
        if (!DecodeDepinMessage(ParseHex(inner),message,error)) throw JSONRPCError(RPC_DESERIALIZATION_ERROR,error);
        if (message.senderAddress!=r.address) throw JSONRPCError(RPC_INVALID_PARAMETER,"Envelope sender does not match signed message sender");
        if (!VerifyDepinMessageSignature(message)) throw JSONRPCError(RPC_VERIFY_ERROR,"Invalid message signature");
        CPubKey sender;
        if (!CheckAddressHasPublicKey(r.address,sender,error)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,error);
        if (!HasDepinSectionAccess(r.address,message.token,r.target.root,error)) throw JSONRPCError(RPC_VERIFY_ERROR,error);
        // A valid sender cannot use replay to bypass quotas. A refused later
        // admission may burn this operation ID; it never burns someone else's.
        if (!CheckDepinRpcReplay(r,error)) throw JSONRPCError(RPC_INVALID_REQUEST,error);
        if (!g_depinRateLimiter.Allow("submit|"+r.address,GetTime())) throw JSONRPCError(RPC_MISC_ERROR,"Rate limited: too many messages from this address");
        Remember(r);
        // Who may publish, and to whom, is decided here against the tip. The
        // message is stored, in the pool and on disk, without the node lock.
        DepinAdmissionError admission;CDepinAuthorizedMessage authorized;
        if (!pDepinMsgPool->AuthorizeMessage(message,authorized,error,false,&admission))
            throw JSONRPCError(admission==DepinAdmissionError::RECIPIENT_NOT_AUTHORIZED?RPC_VERIFY_REJECTED:RPC_MISC_ERROR,error);
        bool stored;
        { WithoutMainLock unlocked(lockTime);stored=pDepinMsgPool->StoreMessage(std::move(authorized),error); }
        if (!stored) throw JSONRPCError(RPC_MISC_ERROR,error);
        UniValue result(UniValue::VOBJ);result.pushKV("result","success");result.pushKV("hash",message.GetHash().ToString());result.pushKV("timestamp",message.timestamp);return result;
    }
    if (r.method=="depinlistsections") {
        if (r.kind) Access(r);
        std::vector<std::string> sections;std::string error;
        if (!pDepinMsgPool->GetSections(sections,error)) throw JSONRPCError(RPC_MISC_ERROR,error);
        // Which sections the reader may see is decided with cs_main held;
        // their messages are counted afterwards, in one pass and without it
        std::vector<std::pair<std::string,bool> > listed;bool counting=false;
        for (const auto& section:sections) {
            if (r.kind && !IsDepinSectionOrRoot(section,r.token)) continue;
            const bool access=r.kind && HasDepinSectionAccess(r.address,section,r.target.root,error);
            listed.emplace_back(section,access);counting=counting || access;
        }
        std::map<std::string,size_t> held;
        if (counting) { WithoutMainLock unlocked(lockTime);held=pDepinMsgPool->CountMessagesByToken(GetTime()); }
        UniValue entries(UniValue::VARR);
        for (const auto& item:listed) {
            const auto& section=item.first;
            const auto label=GetDepinSectionLabel(section,r.target.root);UniValue entry(UniValue::VOBJ);
            entry.pushKV("name",section);entry.pushKV("label",label);entry.pushKV("depth",label.empty()?0:int(1+std::count(label.begin(),label.end(),'/')));
            if (r.kind) {
                entry.pushKV("access",UniValue(item.second));
                if (item.second) {
                    size_t count=0;
                    for (const auto& token:held) if (IsDepinSectionOrRoot(token.first,section)) count+=token.second;
                    entry.pushKV("messages",int64_t(count));
                }
            }
            entries.push_back(entry);
        }
        UniValue result(UniValue::VOBJ);result.pushKV("sections",entries);
        if (r.kind) { Consume(r);Chain(result,r); }return result;
    }
    Access(r);
    if (r.method=="depinclearmsg") {
        const auto mode=r.args["mode"].get_str();const auto hours=r.args["hours"].get_int64();
        Consume(r);size_t removed=0,remaining=0;std::string error;bool purged;
        {
            WithoutMainLock unlocked(lockTime);
            purged=pDepinMsgPool->Purge(r.token==r.target.root?"":r.token,GetTime(),mode=="all",
                                        mode=="expired"?pDepinMsgPool->GetMessageExpiryTime():hours*3600,removed,error);
            remaining=pDepinMsgPool->Size();
        }
        if (!purged) throw JSONRPCError(RPC_DATABASE_ERROR,error);
        UniValue result(UniValue::VOBJ);result.pushKV("removed",int64_t(removed));result.pushKV("remaining",int64_t(remaining));return result;
    }
    UniValue messages(UniValue::VARR),result(UniValue::VOBJ);std::string error;bool more=false;
    // The reader was authorized above. Going through the pool and encoding
    // the page need the pool lock only: the node keeps validating meanwhile.
    if (r.method=="depinreceivemsg") {
        std::vector<CDepinMessage> page;auto timestamp=r.args["timestamp"].get_int64();if (timestamp) --timestamp;bool read;
        {
            WithoutMainLock unlocked(lockTime);
            read=pDepinMsgPool->GetLegacyPage(r.address,r.token,timestamp,r.args["after_hash"].get_str(),size_t(r.args["limit"].get_int64()),page,more,error);
            if (read) for (const auto& m:page) messages.push_back(Message(m));
        }
        if (!read) throw JSONRPCError(RPC_INVALID_PARAMETER,error);
    } else {
        const auto& cursor=r.args["cursor"];
        const auto after=cursor.isNull()?0:uint64_t(cursor["after_seq"].get_int64());CDepinSequencePage page;bool read;
        {
            WithoutMainLock unlocked(lockTime);
            const auto stream=cursor.isNull()?pDepinMsgPool->GetStreamId():uint256S(cursor["stream_id"].get_str());
            read=pDepinMsgPool->GetSequencePage(r.address,r.token,stream,after,size_t(r.args["limit"].get_int64()),r.args["from_timestamp"].get_int64(),page,error);
            if (read) for (const auto& m:page.messages) { auto entry=Message(m.message);entry.pushKV("sequence",int64_t(m.sequence));messages.push_back(entry); }
        }
        if (!read) throw JSONRPCError(RPC_INVALID_PARAMETER,error);
        UniValue next(UniValue::VOBJ);next.pushKV("version",1);next.pushKV("stream_id",page.stream.ToString());next.pushKV("after_seq",int64_t(page.after));
        next.pushKV("scope",r.token);next.pushKV("address",r.address);next.pushKV("from_timestamp",r.args["from_timestamp"]);result.pushKV("cursor",next);more=page.hasMore;
    }
    // A page can be megabytes: it is copied into the answer without the node lock too
    { WithoutMainLock unlocked(lockTime);result.pushKV("messages",messages);result.pushKV("has_more",UniValue(more)); }
    Consume(r);Chain(result,r);return result;
}

/** Checks and answers a parsed request with cs_main held: its result, or
 *  {"error": ...}. The answer is encrypted and signed by the caller, after the
 *  lock is released, under `identity`. A throw is a transport error. */
std::unique_ptr<UniValue> Answer(const DepinRpcRequest& r, const JSONRPCRequest& request, DepinRpcIdentity& identity,
                                 CPubKey& client, bool& encrypted)
{
    const bool pq=r.protocol==DEPIN_RPC_PROTOCOL_VERSION_PQ;
    std::unique_ptr<UniValue> answer;
    MainLockTime lockTime(r.method);LOCK(cs_main);MainLockTime::Holding holding(lockTime);
    const auto now=DepinRequestClockMillis();ObserveDepinRpcClock(now);identity=GetDepinRpcIdentity();
    // Readiness precedes asset/public-key index work. Early unavailability is
    // a transport error in the classic mode: it cannot be encrypted without
    // consulting that index. The PQ mode encrypts with the key of the request.
    const bool gated=r.kind || r.method=="depinlistsections" || r.method=="depingetancestorrecipients";
    if (gated && !pq) { Enabled();Ready(); }
    // Error bodies for addressed requests are encrypted too. No on-chain key
    // lookup is needed to sign a public query or to disclose a parse failure.
    if (r.kind && !pq) { std::string error;if (!CheckAddressHasPublicKey(r.address,client,error))
        throw DepinRpcError(RPC_INVALID_ADDRESS_OR_KEY,"public_key_unavailable","Address has no revealed public key: "+error); }
    try {
        if (gated && pq) { Enabled();Ready(); }
        const bool samePool=pq?r.target.poolAddress==identity.poolAddress:r.target.poolKey==identity.poolKey;
        if (!r.bootstrap && (r.target.network!=identity.network || !samePool || r.target.root!=identity.root || r.target.instance!=identity.instance))
            throw JSONRPCError(RPC_INVALID_REQUEST,"service_mismatch: network, pool or instance changed");
        if (r.kind && ((r.timestamp>now && r.timestamp-now>DEPIN_REQUEST_WINDOW_MS) || (now>=r.timestamp && now-r.timestamp>DEPIN_REQUEST_WINDOW_MS)))
            throw JSONRPCError(RPC_INVALID_REQUEST,"request_expired: timestamp outside accepted window");
        if (r.kind) {
            std::string error;
            if (r.kind>=2 && r.target.membership.revision==identity.membership.revision && !g_depinChallenges.Matches(r.nonce,r.token,r.address,r.kind==3?DepinChallengeType::ADMIN:DepinChallengeType::RECEIVE,error,now/1000)) throw JSONRPCError(RPC_INVALID_REQUEST,error);
            if (!VerifyDepinChallengeSignature(r.address,r.signature,r.Preimage(),error)) throw JSONRPCError(RPC_INVALID_REQUEST,"signature_invalid: "+error);
            if (!pq && !client.IsFullyValid()) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,"Address has no revealed public key");
            if (r.target.membership.revision!=identity.membership.revision)
                throw DepinRpcError(RPC_INVALID_REQUEST,"membership_stale","DePIN membership changed: refresh the directory and request a new challenge");
        }
        answer.reset(new UniValue(Run(r,request,lockTime)));encrypted=r.kind!=0;
    } catch (const UniValue& error) {
        // Syntax errors preceding a request hash remain JSON-RPC transport
        // errors. Every correlatable operation error has the pool signature.
        auto detail=error;
        if (!detail.exists("data")) {
            const auto code=detail["code"].get_int();const auto message=detail["message"].get_str();
            std::string reason="operation_failed";
            for (const auto* candidate:{"service_mismatch","request_expired","signature_invalid","request_replayed","replay_capacity"})
                if (message.find(candidate)==0) reason=candidate;
            if (message.find("Challenge")!=std::string::npos) reason="challenge_invalid";
            else if (message.find("Rate limited")==0) reason="rate_limited";
            else if (code==RPC_CLIENT_IN_INITIAL_DOWNLOAD) reason="service_not_ready";
            else if (code==RPC_DATABASE_ERROR) reason="storage_failure";
            else if (code==RPC_INVALID_PARAMETER) reason="invalid_parameters";
            detail=DepinRpcError(code,reason,message);
        }
        if (detail["data"]["depin_error"].isStr() && detail["data"]["depin_error"].get_str()=="membership_stale") {
            auto data=detail["data"];data.pushKV("membership_revision",identity.membership.revision);
            data.pushKV("refresh_recipients",UniValue(true));data.pushKV("renew_challenge",UniValue(true));detail.pushKV("data",data);
        }
        answer.reset(new UniValue(UniValue::VOBJ));answer->pushKV("error",detail);encrypted=pq?r.kind!=0:client.IsFullyValid();
    }
    return answer;
}

/** Protocol 7: bootstrap and public requests in clear, private ones sealed to the transport key */
UniValue DepinRpcPQ(const JSONRPCRequest& request)
{
    const UniValue& object=request.params[0];
    const std::string Z32(64,'0');
    if (!object.exists("sealed")) {
        const auto r=ParseDepinRpcRequest(request.strMethod,object);
        if (r.kind) throw DepinRpcError(RPC_INVALID_PARAMETER,"invalid_parameters","DePIN v7: authenticated requests travel sealed to the transport key of the pool");
        if (r.outerHash!=Z32) throw DepinRpcError(RPC_INVALID_PARAMETER,"invalid_parameters","DePIN v7: a public request has no encapsulation: outer_hash must be zero");
        DepinRpcIdentity identity;CPubKey client;bool encrypted=false;
        const auto answer=Answer(r,request,identity,client,encrypted);
        return FinishDepinRpcResponsePQ(*answer,r.method,r.Hash(),Z32,nullptr,identity);
    }
    // Before the sealed request opens: a transport error, without details
    DepinRpcIdentity identity=GetDepinRpcIdentity();
    std::string inner,outerHash;SecureVector responseKey;
    if (!OpenDepinSealedRequest(request.strMethod,object,identity,inner,responseKey,outerHash))
        throw JSONRPCError(RPC_INVALID_REQUEST,"DePIN transport error");
    DepinRpcRequest r;
    try {
        UniValue parsed;
        if (!parsed.read(inner) || !parsed.isObject())
            throw DepinRpcError(RPC_INVALID_PARAMETER,"invalid_parameters","DePIN v7: the sealed request is not a JSON object");
        r=ParseDepinRpcRequest(request.strMethod,parsed);
        if (r.protocol!=DEPIN_RPC_PROTOCOL_VERSION_PQ || r.bootstrap || !r.kind)
            throw DepinRpcError(RPC_INVALID_PARAMETER,"invalid_parameters","DePIN v7: only authenticated requests of protocol 7 travel sealed");
        if (r.outerHash!=outerHash || r.target.network!=object["network"].get_str() ||
            r.target.poolAddress!=object["pool_address"].get_str() || r.target.instance!=object["instance_id"].get_str())
            throw DepinRpcError(RPC_INVALID_PARAMETER,"invalid_parameters","DePIN v7: the signed request is not bound to this encapsulation");
    } catch (const UniValue& error) {
        // Opened, and not a valid request: a signed error, encrypted, for no request hash
        UniValue answer(UniValue::VOBJ);answer.pushKV("error",error);
        return FinishDepinRpcResponsePQ(answer,request.strMethod,Z32,outerHash,&responseKey,identity);
    }
    CPubKey client;bool encrypted=false;
    const auto answer=Answer(r,request,identity,client,encrypted);
    return FinishDepinRpcResponsePQ(*answer,r.method,r.Hash(),outerHash,&responseKey,identity);
}

static std::string DepinMethodHelp(const std::string& method)
{
    // These names share a handler but have different request and response schemas.
    static const std::map<std::string, std::string> help = {
        {"depingetmsginfo", "Discover the pool with protocol, request_id and timestamp_ms. Returns its identity, accepted_protocols and server_time_ms."},
        {"depinpoolstats", "Public query with empty args. Returns message counts, payload sizes and memory use."},
        {"depinmcpstatus", "Public query with empty args. Returns enabled, running and worker statistics when configured."},
        {"depingetkemkeys", "Protocol 7 only. Supply 1 to 50 entries in args.addresses. Returns keys with address and kem_key (null when unavailable)."},
        {"depingetancestorrecipients", "Public token query with optional args.max_results and args.stop_at. Returns eligible ancestor recipients."},
        {"depinchallenge", "Sign a request with args.type set to receive or admin. Returns challenge, expires_in and type."},
        {"depinsubmitmsg", "Submit a signed request with args.encrypted in classic mode or args.message in PQ mode. Returns result, hash and timestamp."},
        {"depinlistsections", "Use empty args. Returns sections with names, labels and depths. A receive challenge enables personal access information."},
        {"depinreceivemsg", "Use a receive challenge and optional args.timestamp, after_hash and limit. Returns messages and has_more."},
        {"depinreceiveseq", "Use a receive challenge and optional args.cursor, limit and from_timestamp. Returns messages, cursor and has_more."},
        {"depinclearmsg", "Use an admin challenge and args.mode (expired, all or hours). Set args.hours for hours mode. Returns removed and remaining."},
    };
    return method + " request\n" + help.at(method) +
        "\nPass one JSON request object. The result above describes the signed response body.\n"
        "The pool serves protocol " + std::to_string(DEPIN_RPC_PROTOCOL_VERSION) + " (classic) or " +
        std::to_string(DEPIN_RPC_PROTOCOL_VERSION_PQ) + " (PQ). Use depinsignrpc on the signing wallet for authenticated requests.\n"
        "See doc/depin-request-signatures.md and doc/depin-pq-mode.md for request and envelope formats.\n";
}

UniValue DepinRpcV4(const JSONRPCRequest& request)
{
    if (request.fHelp) throw std::runtime_error(DepinMethodHelp(request.strMethod));
    if (request.params.size()!=1 || !request.params[0].isObject()) throw DepinRpcError(RPC_INVALID_PARAMETER,"unsupported_protocol","DePIN unsupported_protocol: one protocol "+std::to_string(DepinActiveProtocol())+" request object required");
    // One pool, one mode: a request of the other protocol learns which one to use
    const UniValue& given=request.params[0]["protocol"];
    if (!given.isNum() || given.getValStr()!=std::to_string(DepinActiveProtocol()))
        throw DepinRpcError(RPC_INVALID_PARAMETER,"unsupported_protocol","DePIN unsupported_protocol: this pool serves protocol "+
                            std::to_string(DepinActiveProtocol())+" ("+DepinModeName(GetDepinMode())+" mode)");
    if (IsDepinPQMode()) return DepinRpcPQ(request);
    const auto r=ParseDepinRpcRequest(request.strMethod,request.params[0]);
    // cs_main is held while the request is checked and answered from the
    // chain state. The answer is encrypted and signed after it is released,
    // under the identity it was produced with.
    DepinRpcIdentity identity;CPubKey client;bool encrypted=false;
    const auto answer=Answer(r,request,identity,client,encrypted);
    return FinishDepinRpcResponse(*answer,r,encrypted?&client:nullptr,&identity);
}

#ifdef ENABLE_WALLET
UniValue DepinSignRpc(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size()!=2) throw std::runtime_error("depinsignrpc method request\nSign a complete protocol "+std::to_string(DEPIN_RPC_PROTOCOL_VERSION)+" or "+std::to_string(DEPIN_RPC_PROTOCOL_VERSION_PQ)+" request for the explicit remote destination. Returns request, preimage and request_hash.\nA protocol "+std::to_string(DEPIN_RPC_PROTOCOL_VERSION_PQ)+" request may be signed by a strict PQ address; the caller seals it afterwards (doc/depin-pq-mode.md).\n");
    auto* wallet=GetWalletForJSONRPCRequest(request);if (!EnsureWalletIsAvailable(wallet,request.fHelp)) return NullUniValue;
    const auto method=request.params[0].get_str();const auto object=request.params[1];const auto parsed=ParseDepinRpcRequest(method,object);
    if (!parsed.kind) throw JSONRPCError(RPC_INVALID_PARAMETER,"Public requests do not need a user signature");
    LOCK2(cs_main,wallet->cs_wallet);EnsureWalletIsUnlocked(wallet);
    CKeyID id;CKey key;
    const bool pq=parsed.protocol==DEPIN_RPC_PROTOCOL_VERSION_PQ;
    if (!GetDepinKeyID(*wallet,parsed.address,id,pq) || !wallet->GetKey(id,key))
        throw JSONRPCError(RPC_WALLET_ERROR,pq?"Private key of the address unavailable":"Legacy or strict ECDSA private key unavailable");
    std::string sig,error;if (!SignDepinChallengePreimage(key,parsed.Preimage(),sig,error,parsed.address)) throw JSONRPCError(RPC_WALLET_ERROR,error);
    UniValue signedRequest(UniValue::VOBJ);
    for (size_t n=0;n<object.size();++n) signedRequest.pushKV(object.getKeys()[n],object.getKeys()[n]=="signature"?UniValue(sig):object.getValues()[n]);
    UniValue result(UniValue::VOBJ);result.pushKV("request",signedRequest);result.pushKV("preimage",parsed.Preimage());result.pushKV("request_hash",parsed.Hash());return result;
}
#endif
}

void RegisterDepinRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]={
        {"depin messaging","depingetmsginfo",&DepinRpcV4,{"request"}},
        {"depin messaging","depinchallenge",&DepinRpcV4,{"request"}},
        {"depin messaging","depinpoolstats",&DepinRpcV4,{"request"}},
        {"depin messaging","depinsubmitmsg",&DepinRpcV4,{"request"}},
        {"depin messaging","depinreceiveseq",&DepinRpcV4,{"request"}},
        {"depin messaging","depinreceivemsg",&DepinRpcV4,{"request"}},
        {"depin messaging","depinmcpstatus",&DepinRpcV4,{"request"}},
        {"depin messaging","depingetancestorrecipients",&DepinRpcV4,{"request"}},
        {"depin messaging","depinlistsections",&DepinRpcV4,{"request"}},
        {"depin messaging","depinclearmsg",&DepinRpcV4,{"request"}},
        {"depin messaging","depingetkemkeys",&DepinRpcV4,{"request"}},
#ifdef ENABLE_WALLET
        {"depin messaging","depinsignrpc",&DepinSignRpc,{"method","request"}},
#endif
    };
    for (const auto& command:commands) table.appendCommand(command.name,&command);
}
