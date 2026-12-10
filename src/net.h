// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2026 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/******************************************************************************
 * Copyright © 2014-2019 The SuperNET Developers.                             *
 *                                                                            *
 * See the AUTHORS, DEVELOPER-AGREEMENT and LICENSE files at                  *
 * the top-level directory of this distribution for the individual copyright  *
 * holder information and the developer policies on copyright and licensing.  *
 *                                                                            *
 * Unless otherwise agreed in a custom licensing agreement, no part of the    *
 * SuperNET software, including this file may be copied, modified, propagated *
 * or distributed except according to the terms contained in the LICENSE file *
 *                                                                            *
 * Removal or modification of this copyright notice is prohibited.            *
 *                                                                            *
 ******************************************************************************/

#ifndef BITCOIN_NET_H
#define BITCOIN_NET_H

#include "addrdb.h"
#include "bloom.h"
#include "compat.h"
#include "hash.h"
#include "i2p.h"
#include "limitedmap.h"
#include "mruset.h"
#include "netbase.h"
#include "protocol.h"
#include "random.h"
#include "streams.h"
#include "sync.h"
#include "uint256.h"
#include "util/strencodings.h"
#include "util.h"

#include <atomic>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <set>
#include <stdint.h>

#ifndef _WIN32
#include <arpa/inet.h>
#endif

#include <boost/filesystem/path.hpp>
#include <boost/foreach.hpp>
#include <boost/signals2/signal.hpp>

// Enable OpenSSL Support for Zen
#include <openssl/bio.h>
#include <openssl/ssl.h>

class CAddrInfo;
class CAddrMan;
class CBlockIndex;
class CScheduler;
class CNode;

namespace boost {
    class thread_group;
} // namespace boost

/** Time between pings automatically sent out for latency probing and keepalive (in seconds). */
static const int PING_INTERVAL = 2 * 60;
/** Retry Time between pings automatically sent out for latency probing and keepalive (in seconds). */
static const int MAX_PING_RETRY = 20;
/** Time after which to disconnect, after waiting for a ping response (or inactivity). */
static const int TIMEOUT_INTERVAL = 20 * 60;
/** The maximum number of entries in an 'inv' protocol message */
static const unsigned int MAX_INV_SZ = 5000;
/** The maximum number of new addresses to accumulate before announcing. */
static const unsigned int MAX_ADDR_TO_SEND = 1000;
/** The maximum rate of address records we're willing to process on average. Can be bypassed using
 *  the NetPermissionFlags::Addr permission. */
static constexpr double MAX_ADDR_RATE_PER_SECOND{0.1};
/** The soft limit of the address processing token bucket (the regular MAX_ADDR_RATE_PER_SECOND
 *  based increments won't go above this, but the MAX_ADDR_TO_SEND increment following GETADDR
 *  is exempt from this limit. */
static constexpr size_t MAX_ADDR_PROCESSING_TOKEN_BUCKET{MAX_ADDR_TO_SEND};
/** Maximum length of incoming protocol messages (no message over 2 MiB is currently acceptable). */
static const unsigned int MAX_PROTOCOL_MESSAGE_LENGTH = (_MAX_BLOCK_SIZE + 24); // 24 is msgheader size
/** Maximum length of strSubVer in `version` message */
static const unsigned int MAX_SUBVERSION_LENGTH = 256;
/** -listen default */
static const bool DEFAULT_LISTEN = true;
/** The maximum number of entries in mapAskFor */
static const size_t MAPASKFOR_MAX_SZ = MAX_INV_SZ;
/** The maximum number of entries in setAskFor (larger due to getdata latency)*/
static const size_t SETASKFOR_MAX_SZ = 2 * MAX_INV_SZ;
/** The maximum number of peer connections to maintain. */
static const unsigned int DEFAULT_MAX_PEER_CONNECTIONS = 384;
/** The default maximum number of inbound connections accepted from a single source IP (eclipse-attack mitigation). Does not apply to peers accepted via the dedicated Tor listener - see ShouldRejectForInboundFromIPCap. */
static const int DEFAULT_MAX_INBOUND_FROMIP = 2;
/** Whether locally-originated transactions are relayed only to outbound Tor/I2P peers by default, to avoid a clearnet IP address being the first observed source of a transaction. Falls back to relaying via all peers if no such peer is currently connected - see ShouldRestrictRelayToPrivacyPeers. */
static const bool DEFAULT_PRIVATE_TX_RELAY = true;
/** Whether -privatetxrelay is allowed to fall back to relaying via all peers when no privacy peer is currently connected. If disabled, a locally-originated transaction simply isn't relayed this round when no privacy peer is available (it will still be retried automatically once one connects, or via the wallet's periodic rebroadcast) rather than ever touching a clearnet peer. */
static const bool DEFAULT_PRIVATE_TX_RELAY_FALLBACK = true;
/** Whether to maintain a pool of short-lived, burn-after-use I2P identities (see g_i2p_relay_pool) used only for relaying locally-originated transactions, separate from the node's normal permanent I2P identity (m_i2p_sam_session), to prevent a peer from linking multiple transactions to one persistent I2P destination over time. When disabled, locally-originated relay falls back to using the normal I2P identity like any other privacy peer. */
static const bool DEFAULT_I2P_IDENTITY_ROTATION = true;
/** Minimum number of warmed, ready-with-peers I2P relay-pool identities to keep in reserve - see g_i2p_relay_pool. */
static const int DEFAULT_I2P_POOL_MIN_RESERVE = 12;
/** Maximum number of concurrent I2P relay-pool identities. */
static const int DEFAULT_I2P_POOL_MAX_SIZE = 16;
/** Seconds a newly-generated I2P relay-pool identity is given to warm up (build tunnels/publish its leaseset) before it's eligible to transition WARMING -> READY. */
static const int64_t I2P_POOL_WARMUP_PERIOD = 3 * 60;
/** Minimum number of connected peers a WARMING I2P relay-pool identity must have before it can transition to READY - tunnels being built isn't enough on its own, it needs someone to actually relay to. */
static const int I2P_POOL_MIN_PEERS_FOR_READY = 2;
/** Seconds an I2P relay-pool identity is kept alive after being selected for a locally-originated transaction relay, before being retired - long enough for the peer's GETDATA round-trip to complete, comfortably inside the mapRelay cache TTL (15 minutes) so nothing is lost by keeping this shorter. */
static const int64_t I2P_POOL_DRAIN_PERIOD = 10 * 60;
/** Minimum and maximum lifespan, in seconds, for an I2P relay-pool identity's backstop expiry (enforced even if the identity is never used for a relay). The 24h span between them is sized to fit DEFAULT_I2P_POOL_MAX_SIZE identities' backstop expiries at least I2P_POOL_MIN_STAGGER apart without any two being forced to collide at the window's edge (span / stagger + 1 must stay >= the largest pool size expected to run this - see ComputeI2PPoolStaggeredExpiry). */
static const int64_t I2P_POOL_MIN_LIFETIME = 6 * 60 * 60;
static const int64_t I2P_POOL_MAX_LIFETIME = 30 * 60 * 60;
/** Minimum separation, in seconds, enforced between any two I2P relay-pool identities' backstop expiry times, so the pool never has all (or, for a single-interface I2P-only node, its only) identities expire close together. */
static const int64_t I2P_POOL_MIN_STAGGER = 60 * 60;
/** How often the I2P relay-pool maintenance scheduler task runs (retirement, warmup transitions, replenishment). */
static const int64_t I2P_POOL_TICK_INTERVAL = 60;
/** Minimum and maximum random delay, in milliseconds, inserted before each outbound dial attempt the I2P relay-pool top-up thread makes. Per-slot candidate selection is no longer globally deduplicated across identities (see ShouldDisconnectForI2PPoolRotation's use in ThreadI2PPoolTopUp) - the same well-known remote address can legitimately be selected by several different pool slots in one tick, and without this they'd all connect to it back-to-back with no delay. That's both impolite to the remote peer and a real signal for an adversary watching for several nominally-unrelated identities connecting within the same instant. */
static const int64_t I2P_POOL_TOPUP_DIAL_JITTER_MIN_MS = 1000;
static const int64_t I2P_POOL_TOPUP_DIAL_JITTER_MAX_MS = 6000;
/** The period before a network upgrade activates, where connections to upgrading peers are preferred (in blocks). */
static const int NETWORK_UPGRADE_PEER_PREFERENCE_BLOCK_PERIOD = 24 * 24 * 3;

extern std::atomic<bool> fNetworkActive;

unsigned int ReceiveFloodSize();
unsigned int SendBufferSize();

void AddOneShot(const std::string& strDest);
void AddressCurrentlyConnected(const CService& addr);
CNode* FindNode(const CNetAddr& ip);
CNode* FindNode(const CSubNet& subNet);
CNode* FindNode(const std::string& addrName);
CNode* FindNode(const CService& ip);
//! i2p_pool_idx: when >= 0 and addrConnect is an I2P address, dial through
//! that index into g_i2p_relay_pool instead of the node's normal/permanent
//! I2P identity (m_i2p_sam_session). Ignored for non-I2P addresses.
CNode* ConnectNode(CAddress addrConnect, const char *pszDest = NULL, bool fAddNode = false, int i2p_pool_idx = -1);
//! i2p_pool_idx: see ConnectNode().
bool OpenNetworkConnection(const CAddress& addrConnect, CSemaphoreGrant *grantOutbound = NULL, const char *strDest = NULL, bool fOneShot = false, bool fAddNode = false, int i2p_pool_idx = -1);
unsigned short GetListenPort();
bool BindListenPort(const CService &bindAddr, std::string& strError, bool fWhitelisted = false);
void LoadPeers();
//! Whether a filename matches CAddrDB::Write()'s orphaned temp-file
//! pattern (peers.dat.XXXX, 4 hex digits) - see LoadPeers()'s startup
//! cleanup for why these can accumulate.
bool IsStalePeersDatTempFilename(const std::string& filename);
void DumpAddresses();
//! Remove terrible (stale/never-successful) addresses from addrman - see
//! CAddrMan::SweepTerrible() for what qualifies.
void SweepTerribleAddresses();
// Returns false if TLS credentials/initialization failed - the caller must
// treat that as a fatal startup error, since there is no plaintext fallback
// to run networking without them.
bool StartNode(boost::thread_group& threadGroup, CScheduler& scheduler);
bool StopNode();
void SocketSendData(CNode *pnode);
SSL_CTX* create_context(bool server_side);
EVP_PKEY *generate_key();
X509 *generate_x509(EVP_PKEY *pkey);
bool write_to_disk(EVP_PKEY *pkey, X509 *x509);
void configure_context(SSL_CTX *ctx, bool server_side);

// OpenSSL related variables for metrics.cpp
static std::string routingsecrecy;
static std::string cipherdescription;
static std::string securitylevel;
static std::string validationdescription;

void GetBanned(banmap_t &banmap);
void SetBanned(const banmap_t &banmap);

    //!check is the banlist has unwritten changes
bool BannedSetIsDirty();
    //!set the "dirty" flag for the banlist
void SetBannedSetDirty(bool dirty=true);
    //!clean unused entries (if bantime has expired)
void SweepBanned();

//! Makes an accepted connection a peer, completing its TLS handshake on the
//! calling thread. For the I2P accept threads, which each wait on their own
//! session anyway, and for -plaintextpeer connections, which have no
//! handshake; the listening sockets are otherwise served by CInboundHandshakes.
void CreateNodeFromAcceptedSocket(SOCKET hSocket,
                                            bool whitelisted,
                                            const CAddress& addr,
                                            bool fOnionListener = false,
                                            int i2p_pool_idx = -1,
                                            uint32_t i2p_pool_generation = 0);

//! How many connections may be in their TLS handshake at once on each kind of
//! listener. A pending handshake costs only a socket and its TLS state, so
//! many may wait; when a pool is full, a new connection pushes out a pending
//! one (see SelectPendingHandshakeToEvict).
//!
//! Clearnet connections that aren't whitelisted.
static const int MAX_PENDING_CLEARNET_HANDSHAKES = 128;
//! Clearnet connections from -whitelist or -whitebind, in a pool of their own
//! so that other connections can't push them out.
static const int MAX_PENDING_WHITELISTED_HANDSHAKES = 16;
//! Connections from the Tor listener.
static const int MAX_PENDING_ONION_HANDSHAKES = 32;
//! The sockets pending handshakes may hold, on top of the connection slots.
static const int MAX_PENDING_INBOUND_HANDSHAKES =
    MAX_PENDING_CLEARNET_HANDSHAKES + MAX_PENDING_WHITELISTED_HANDSHAKES + MAX_PENDING_ONION_HANDSHAKES;
//! On clearnet, when every network group holds about as many pending
//! handshakes as the newcomer's, as when an attacker spreads over many
//! groups, only a handshake at least this old can be pushed out, and the
//! newcomer is refused if none is. An honest handshake finishes well within
//! it, so such a flood never pushes out one in progress. A group holding two
//! or more beyond the newcomer's loses its oldest whatever its age.
//!
//! Tor connections all share one network group, so this doesn't apply to
//! them: a minimum age would let a few connections per that age keep every
//! honest one out, where pushing out the oldest at once makes an attacker
//! outpace honest handshakes as they arrive.
static const int MIN_PENDING_HANDSHAKE_AGE_MILLIS = 2000;

//! What choosing a pending handshake to push out needs to know of one.
struct PendingHandshakeInfo {
    std::vector<unsigned char> group; //!< its network group
    int64_t nTimeAdmitted;
};

//! Chooses which pending handshake a new connection pushes out of a full
//! pool, as an index into vPending, which must not be empty: the oldest of
//! the network group with the most pending handshakes, ties going to the
//! group whose oldest is oldest. Connections crowded into a few groups push
//! out each other, so keeping others out takes many groups.
size_t SelectPendingHandshakeToEvict(const std::vector<PendingHandshakeInfo>& vPending);

//! What a pool of pending handshakes does with a new connection.
struct PendingHandshakeRoom {
    bool fAdmit;
    int nEvict; //!< the pending handshake to push out first, or -1
};

//! Decides whether a pool of pending handshakes takes a connection from
//! newGroup at nNow. A pool with room takes it. A full pool pushes out the
//! oldest of its most crowded group (see SelectPendingHandshakeToEvict) when
//! that group holds at least two more than the newcomer's; otherwise only a
//! handshake at least nMinAgeMillis old, chosen the same way among those,
//! and with none the connection is refused.
PendingHandshakeRoom ChoosePendingHandshakeRoom(const std::vector<PendingHandshakeInfo>& vPending,
                                                const std::vector<unsigned char>& newGroup,
                                                int64_t nNow,
                                                size_t nPoolSize,
                                                int64_t nMinAgeMillis);

//! A clearnet address whose inbound TLS handshakes fail or run out of time
//! this many times within HANDSHAKE_FAILURE_WINDOW_SECONDS has its inbound
//! connections refused for HANDSHAKE_REFUSAL_SECONDS. Abuse before a
//! handshake finishes never reaches the protocol's misbehaviour score, so
//! nothing else would stop it. Only new inbound connections are refused:
//! established peers and outbound connections are untouched, so a refusal
//! can't be used to cut an honest node off from the network.
static const int HANDSHAKE_FAILURES_BEFORE_REFUSAL = 10;
static const int HANDSHAKE_FAILURE_WINDOW_SECONDS = 5 * 60;
static const int HANDSHAKE_REFUSAL_SECONDS = 30 * 60;
//! An IPv6 /64, which one host can hold whole, is refused as a whole once
//! that many failures within the window come from at least this many of its
//! addresses, as from an attacker rotating through it. Each address counts
//! for at most its share of the failures, so one address failing often and
//! a few stray failures from others sharing the /64 don't refuse it.
static const int HANDSHAKE_FAILING_ADDRESSES_PER_SLASH64 = 3;

//! Counts failed inbound TLS handshakes, per address and per IPv6 /64.
class CHandshakeFailureTracker
{
public:
    //! The address a failure is held against. An IPv6 address carrying an
    //! IPv4 one (NAT64, 6to4, Teredo) is the IPv4 address: such addresses
    //! share /64s across unrelated hosts, or give one host many /64s.
    static CNetAddr GetFailureAddress(const CNetAddr& addr);

    CHandshakeFailureTracker(int nFailuresBeforeRefusal,
                             int64_t nWindowMillis,
                             int nAddressesPerSlash64 = HANDSHAKE_FAILING_ADDRESSES_PER_SLASH64,
                             size_t nMaxSources = 4096);
    //! Records a failure from addr at nNow. Returns the range to refuse once
    //! failures are frequent enough: the address, or the IPv6 /64 holding it
    //! once enough of its addresses have failed. Otherwise an invalid range.
    CSubNet RecordFailure(const CNetAddr& addr, int64_t nNow);
    size_t GetSourceCount() const;

private:
    void Prune(int64_t nNow);

    const size_t nFailuresBeforeRefusal;
    const int64_t nWindowMillis;
    const size_t nAddressesPerSlash64;
    const size_t nMaxSources;
    std::map<CSubNet, std::deque<int64_t>> mapAddressFailures;
    std::map<CSubNet, std::map<CNetAddr, std::deque<int64_t>>> mapSlash64Failures;
};

//! Accepts connections on its listening sockets and runs their TLS handshakes
//! without ever waiting on one: each pending handshake takes a step whenever
//! its socket is ready, until it completes, fails, or reaches its deadline.
//! StartNode runs one on its own thread for the clearnet listeners and one
//! for the Tor listener, so a slow, silent or flooding client holds up
//! neither established peers nor the other kind of listener.
class CInboundHandshakes
{
public:
    //! A negative nMaxPending or nMinEvictAgeMillis takes the default for the
    //! kind of listener. fExemptUnroutable keeps addresses that aren't
    //! routable on the internet (loopback, private and shared ranges, where
    //! a proxy or health checker may sit) from being refused for failed
    //! handshakes; tests connecting over loopback clear it.
    explicit CInboundHandshakes(bool fOnion,
                                int nMaxPending = -1,
                                int nMaxPendingWhitelisted = MAX_PENDING_WHITELISTED_HANDSHAKES,
                                int nTimeoutSeconds = DEFAULT_CONNECT_TIMEOUT / 1000,
                                int nMinEvictAgeMillis = -1,
                                int nFailuresBeforeRefusal = HANDSHAKE_FAILURES_BEFORE_REFUSAL,
                                bool fExemptUnroutable = true);
    //! Closes every pending connection. The listening sockets aren't its own.
    ~CInboundHandshakes();

    void AddListenSocket(SOCKET hSocket, bool fWhitelisted);
    bool HasListenSockets() const;
    //! Waits up to nWaitMillis for a socket to be ready, then accepts new
    //! connections, advances ready handshakes and drops expired ones.
    void RunOnce(int nWaitMillis);
    //! Calls RunOnce until the thread is interrupted, then closes every
    //! pending connection.
    void Run();
    void CloseAll();
    size_t GetPendingCount() const;

private:
    struct Pending {
        SOCKET hSocket;
        SSL* ssl;
        CAddress addr;
        std::vector<unsigned char> group;
        bool fWhitelisted;
        bool fWantWrite; //!< the handshake waits for room to write, not for data
        bool fNew;       //!< accepted during this pass, so not in its select() sets
        int64_t nTimeAdmitted;
        int64_t nDeadline;
    };

    void Accept(SOCKET hListenSocket, bool fListenWhitelisted);
    void Advance(std::list<Pending>::iterator it);
    //! fFailed: the client's handshake failed or ran out of time, which
    //! counts toward refusing its address.
    void Close(std::list<Pending>::iterator it, const std::string& strReason, bool fFailed = false);
    void RecordHandshakeFailure(const CAddress& addr, bool fWhitelisted);
    //! Whether addr's inbound connections are refused for failed handshakes.
    bool IsRefused(const CNetAddr& addr, int64_t nNow);

    const bool fOnion;
    const int nMaxPending;
    const int nMaxPendingWhitelisted;
    const int64_t nTimeoutMillis;
    const int64_t nMinEvictAgeMillis;
    const bool fExemptUnroutable;
    CHandshakeFailureTracker failureTracker;
    //! Ranges refused for failed handshakes, and until when (steady clock).
    std::map<CSubNet, int64_t> mapRefused;
    //! When the last pass ended, and when the last stall on this side ended,
    //! such as a long wait for cs_main: a handshake whose deadline passed
    //! during a stall isn't held against its client.
    int64_t nLastPassEndMillis = 0;
    int64_t nLastStallEndMillis = 0;
    int64_t nLastAcceptErrorLog = 0;
    std::vector<std::pair<SOCKET, bool>> vListenSockets;
    std::list<Pending> lPending;
    std::atomic<size_t> nPendingCount;
};

//! Starts the handshake threads for the listening sockets. Called by StartNode.
void StartInboundHandshakeThreads(boost::thread_group& threadGroup);
//! Binds a dedicated, loopback-only listening socket used exclusively as the
//! local forwarding target for Tor's onion-service connections - see net.cpp.
bool BindOnionListenPort(std::string& strError);
//! Port bound by BindOnionListenPort, or 0 if it hasn't been called/succeeded.
unsigned short GetOnionListenPort();
typedef int NodeId;

enum NumConnections {
    CONNECTIONS_NONE = 0,
    CONNECTIONS_IN = (1U << 0),
    CONNECTIONS_OUT = (1U << 1),
    CONNECTIONS_ALL = (CONNECTIONS_IN | CONNECTIONS_OUT),
};

size_t GetNodeCount(NumConnections num);

bool GetNetworkActive();
void SetNetworkActive(bool active);

class CNodeStats;
void CopyNodeStats(std::vector<CNodeStats>& vstats);

struct CSerializedNetMsg
{
    CSerializedNetMsg() = default;
    CSerializedNetMsg(CSerializedNetMsg&&) = default;
    CSerializedNetMsg& operator=(CSerializedNetMsg&&) = default;
    // No copying, only moves.
    CSerializedNetMsg(const CSerializedNetMsg& msg) = delete;
    CSerializedNetMsg& operator=(const CSerializedNetMsg&) = delete;

    std::vector<unsigned char> data;
    std::string m_type;
};

struct CombinerAll
{
    typedef bool result_type;

    template<typename I>
    bool operator()(I first, I last) const
    {
        while (first != last) {
            if (!(*first)) return false;
            ++first;
        }
        return true;
    }
};

// Signals for message handling
struct CNodeSignals
{
    boost::signals2::signal<int ()> GetHeight;
    boost::signals2::signal<bool (CNode*), CombinerAll> ProcessMessages;
    boost::signals2::signal<bool (CNode*, bool), CombinerAll> SendMessages;
    boost::signals2::signal<void (NodeId, const CNode*)> InitializeNode;
    boost::signals2::signal<void (NodeId)> FinalizeNode;
};


CNodeSignals& GetNodeSignals();


enum
{
    LOCAL_NONE,   // unknown
    LOCAL_IF,     // address a local interface listens on
    LOCAL_BIND,   // address explicit bound to
    LOCAL_UPNP,   // unused (was: address reported by UPnP)
    LOCAL_MANUAL, // address explicitly specified (-externalip=)

    LOCAL_MAX
};

//! Whether two addresses share the same underlying IP, ignoring port - see
//! net.cpp for why this must not compare ports.
bool SameNetAddr(const CNetAddr& a, const CNetAddr& b);
//! Whether a new inbound connection should be rejected by the per-source-IP
//! inbound cap - see net.cpp for the dedicated-Tor-listener exemption.
bool ShouldRejectForInboundFromIPCap(int nInboundThisIP, int nMaxInboundFromIP, bool fOnionListener);
//! Whether an existing inbound peer should count toward the per-source-IP
//! cap for a new connection attempt - see net.cpp for the I2P per-identity
//! scoping rationale.
bool ShouldCountTowardInboundFromIPCap(bool fIsI2P, int existingPoolIdx, uint32_t existingPoolGeneration, int newPoolIdx, uint32_t newPoolGeneration);
//! Whether a new inbound connection should be hard-rejected for being a
//! local (loopback), non-Tor connection - see net.cpp.
bool ShouldRejectLocalNonOnionInbound(const CNetAddr& addr, bool fOnionListener, bool fAllowLocalIp);
//! Whether an inbound connection from addr may skip TLS under
//! -plaintextpeer - never true for a Tor hidden-service connection, see
//! net.cpp.
bool ShouldExemptInboundFromTls(const CNetAddr& addr, bool fOnionListener);
bool IsPeerAddrLocalGood(CNode *pnode);
void AdvertizeLocal(CNode *pnode);
bool AddLocal(const CService& addr, int nScore = LOCAL_NONE);
bool AddLocal(const CNetAddr& addr, int nScore = LOCAL_NONE);
bool RemoveLocal(const CService& addr);
bool SeenLocal(const CService& addr);
bool IsLocal(const CService& addr);
bool GetLocal(CService &addr, const CNetAddr *paddrPeer = NULL);
/**
 * Mark a network as reachable or unreachable (no automatic connects to it)
 * @note Networks are reachable by default
 */
void SetReachable(enum Network net, bool reachable);
/** @returns true if the network is reachable, false otherwise */
bool IsReachable(enum Network net);
/** @returns true if the address is in a reachable network, false otherwise */
bool IsReachable(const CNetAddr& addr);
CAddress GetLocalAddress(const CNetAddr *paddrPeer = NULL);

//! Minimum number of outbound connections ThreadOpenConnections tries to keep
//! on every currently-reachable network (IPv4/IPv6/Tor/I2P/CJDNS), so a
//! multi-interface node doesn't end up with all its outbound slots on
//! whichever network happens to be best represented in addrman. IPv4 carries a
//! higher floor of its own (MIN_OUTBOUND_IPV4) - see GetMinOutboundForNetwork.
static const int MIN_OUTBOUND_PER_REACHABLE_NETWORK = 2;

//! IPv4 is the network nearly every peer can reach, so the node keeps dialing IPv4 peers until it
//! has this many before settling for just the diversity minimum. A higher floor here means a node
//! whose other networks are thin or down still builds a solid IPv4 backbone.
static const int MIN_OUTBOUND_IPV4 = 6;

//! The outbound floor for one network: MIN_OUTBOUND_IPV4 for IPv4, otherwise the shared
//! MIN_OUTBOUND_PER_REACHABLE_NETWORK.
int GetMinOutboundForNetwork(Network net);

//! How many candidates ThreadOpenConnections will search through while
//! restricting itself to under-target networks before giving up on the
//! diversity target for this pass and accepting any reachable candidate -
//! prevents starving all connections when an under-represented network
//! genuinely has no usable addresses in addrman yet.
static const int DIVERSITY_TRY_BUDGET = 40;

/**
 * Given the current outbound connection count per network, return the set of
 * currently-reachable networks (IPv4/IPv6/Tor/I2P/CJDNS) that haven't yet
 * reached their outbound floor (see GetMinOutboundForNetwork).
 */
std::set<Network> GetUnderTargetReachableNetworks(const std::map<Network, int>& outboundCountByNetwork);

/**
 * Whether a connection candidate on `net` should be skipped this attempt in
 * favor of giving under-represented reachable networks a chance to reach
 * their target first. Always false once `underTargetNetworks` is empty (every
 * reachable network already met its target) or `nTries` has exceeded the
 * diversity search budget (give up enforcing rather than find no candidate
 * at all).
 */
bool ShouldSkipForNetworkDiversity(Network net, const std::set<Network>& underTargetNetworks,
                                    int nTries, int nDiversityTryBudget = DIVERSITY_TRY_BUDGET);

//! First and longest delay, in seconds, a dialer waits after consecutive failures to reach the
//! local daemon it dials through (the I2P router, the Tor daemon) - see GetDialBackoffSeconds.
static const int64_t DIAL_BACKOFF_BASE_SECONDS = 5;
static const int64_t DIAL_BACKOFF_MAX_SECONDS = 60;

//! A candidate tried within this many seconds is only dialed again when no
//! other usable candidate exists - see PickDialCandidate.
static const int64_t DIAL_RECENT_TRY_SECONDS = 600;

/**
 * How long a dialer should stay idle after nConsecutiveFailures failures in a row to reach the
 * external daemon it dials through: 0 with no failures, then DIAL_BACKOFF_BASE_SECONDS doubling
 * per failure up to DIAL_BACKOFF_MAX_SECONDS.
 *
 * With that daemon not running every dial fails immediately, so without a backoff the dialer
 * thread would keep selecting candidates it cannot possibly reach, once a second, forever.
 */
int64_t GetDialBackoffSeconds(int nConsecutiveFailures);

/**
 * Backoff state for one external daemon that peers are dialed through (I2P router, Tor daemon).
 * One instance per daemon, so trouble with one never pauses dialing through the other. Thread-safe.
 */
class CDialBackoff
{
public:
    //! Record a failed attempt to reach the daemon, extending the backoff.
    void NoteFailure(int64_t nNow);

    //! Record that the daemon answered (whether or not the remote peer did), clearing the backoff.
    void NoteReachable();

    //! Whether dialing through the daemon should currently be skipped because it was recently
    //! unreachable.
    bool IsSuspended(int64_t nNow) const;

private:
    mutable CCriticalSection cs; // leaf lock: nothing else is acquired while it is held
    int nFailures = 0;           // guarded by cs
    int64_t nResumeTime = 0;     // guarded by cs
};

//! Backoff for dialing through the local I2P (SAM) router: failed attempts to reach it, cleared by
//! any answer from it. (Consulted by the I2P dialer threads.)
void NoteI2PProxyFailure(int64_t nNow);
void NoteI2PProxyReachable();
bool IsI2PDialingSuspended(int64_t nNow);

//! Same for the Tor daemon's SOCKS port: a failure is the TCP connection to it being refused or
//! failing (daemon dead, not started yet, crashed); any SOCKS answer - even an error for one
//! onion peer - clears it. (Consulted by ThreadOpenTorConnections.)
void NoteTorProxyFailure(int64_t nNow);
void NoteTorProxyReachable();
bool IsTorDialingSuspended(int64_t nNow);

//! Per-network backoff for the secondary networks the regular dialer dials directly (IPv6/CJDNS). A
//! failure is an outbound connect() that failed for a reason other than a proxy being down; any
//! successful connect clears it. Unlike the I2P/Tor backoffs these do not stop the network being
//! dialed - they only drop it from the regular dialer's diversity set (see
//! GetUnderTargetNetworksForRegularDialer), so a network that is reachable in config but has no
//! working route on this host (e.g. IPv6 on an IPv4-only host, where every dial fails at once)
//! stops commanding the diversity budget against candidates that can only fail. IPv4 is never
//! tracked (it is the backbone network and must always keep its priority), and calls for any other
//! network are no-ops. (Consulted by ThreadOpenConnections.)
void NoteNetworkDialFailure(Network net, int64_t nNow);
void NoteNetworkDialReachable(Network net);
bool IsNetworkDialSuspended(Network net, int64_t nNow);

/**
 * Choose the I2P peer to dial from candidates already in random order (see
 * CAddrMan::SelectCandidates). Candidates rejected by fUsable are never
 * chosen. Among the usable ones the first not tried within the last
 * DIAL_RECENT_TRY_SECONDS wins; if every usable candidate was tried
 * recently the first of those is used, so a small pool of known I2P
 * addresses is still redialed rather than left idle.
 * @return true and sets addrOut if a candidate was chosen
 */
bool PickDialCandidate(const std::vector<CAddrInfo>& vCandidates, int64_t nNow,
                       const std::function<bool(const CAddrInfo&)>& fUsable, CAddress& addrOut);

//! Outbound connection slots reserved for Tor peers by default, dialed by their own thread from
//! their own semaphore so they never compete with regular (clearnet) peer discovery - see
//! ThreadOpenTorConnections and -toroutbound.
static const int DEFAULT_TOR_OUTBOUND = 8;

//! Upper bound on -toroutbound. ThreadOpenTorConnections() connects to at most one peer per
//! network group, and Tor addresses are grouped by the first 4 bits of the address
//! (CNetAddr::GetGroup), so it can never fill more than 16 slots. (Peers added through -addnode or
//! -seednode aren't subject to the group rule, and each one that is an onion peer takes up a
//! group, so in practice keep -toroutbound comfortably below 16.) The group rule is a cap here,
//! not Sybil resistance: grinding an onion address into a chosen group takes about 16 tries.
static const int MAX_TOR_OUTBOUND = 16;

/**
 * Number of outbound slots to reserve for Tor given the configured -toroutbound value: never
 * negative, never more than MAX_TOR_OUTBOUND, and never more than the node's total connection
 * budget (an operator running a very small -maxconnections must not get a reservation larger
 * than the whole budget).
 */
int GetTorOutboundReserve(int nConfigured, int nMaxConnections);

/**
 * Whether Tor peers are dialed on the dedicated Tor thread (instead of the regular dialer):
 * only when slots are reserved for it AND a clearnet (IPv4/IPv6) network is also reachable. On a
 * node that can only reach Tor - or Tor and I2P/CJDNS - (-onlynet=onion) the regular dialer must
 * keep dialing onion peers too, otherwise the node would drop from its full regular outbound
 * budget to the reserved slots.
 */
bool UseDedicatedTorSlots(int nTorOutboundReserved, bool fClearnetReachable);

/**
 * Networks whose outbound count is below the diversity floor, as far as the *regular* dialer is
 * concerned: like GetUnderTargetReachableNetworks(), but without Tor when Tor is dialed by its
 * own thread - the regular dialer can't fix a Tor shortfall, so steering it toward onion
 * candidates it will then skip would only waste its search budget. Also without any network
 * currently in dial backoff (see IsNetworkDialSuspended), so a reachable-but-unroutable network
 * can't keep the set non-empty and starve the networks the node can actually reach.
 *
 * The nNow overload takes the current time for the backoff check; the other uses GetTime().
 */
std::set<Network> GetUnderTargetNetworksForRegularDialer(const std::map<Network, int>& outboundCountByNetwork,
                                                         bool fDedicatedTor, int64_t nNow);
std::set<Network> GetUnderTargetNetworksForRegularDialer(const std::map<Network, int>& outboundCountByNetwork,
                                                         bool fDedicatedTor);

//! Whether the regular dialer should leave a candidate on `net` to the dedicated Tor thread.
bool ShouldSkipForDedicatedTor(Network net, bool fDedicatedTor);

/**
 * Whether the operator's -onlynet setting allows outbound connections on `net`: true when
 * -onlynet isn't given, otherwise only if `net` is one of the networks it lists.
 *
 * Reachability of the excluded networks is switched off at startup, but several things later turn
 * a network back on because a proxy or daemon for it is available (-proxy, -onion=<addr> and
 * -i2psam in init, and Tor's control code once it has authenticated with the Tor daemon). Each of
 * them has to ask this first - otherwise -onlynet=ipv4 would still dial Tor or I2P peers.
 */
bool IsOnlyNetPermitted(Network net);


extern bool fDiscover;
extern bool fListen;
extern uint64_t nLocalServices;
extern uint64_t nLocalHostNonce;
extern CAddrMan addrman;
/** Maximum number of connections to simultaneously allow (aka connection slots) */
extern int nMaxConnections;
//! Connection slots reserved for outbound peers. Inbound peers may use the
//! rest of nMaxConnections.
extern const int MAX_OUTBOUND_CONNECTIONS;
extern bool bOverrideMaxConnections;
/** Maximum number of inbound connections accepted from a single source IP - see DEFAULT_MAX_INBOUND_FROMIP. */
extern int nMaxInboundFromIP;
/** Whether to restrict relay of locally-originated transactions to outbound Tor/I2P peers - see DEFAULT_PRIVATE_TX_RELAY. */
extern bool fPrivateTxRelay;
/** Whether -privatetxrelay may fall back to clearnet peers - see DEFAULT_PRIVATE_TX_RELAY_FALLBACK. */
extern bool fPrivateTxRelayFallback;
/** Whether to maintain the I2P relay pool - see DEFAULT_I2P_IDENTITY_ROTATION. */
extern bool fI2PIdentityRotation;
extern int nI2PPoolMinReserve;
extern int nI2PPoolMaxSize;
//! Configured -toroutbound (see GetTorOutboundReserve for the effective value).
extern int nTorOutbound;

extern std::vector<CNode*> vNodes;
extern CCriticalSection cs_vNodes;
extern std::map<CInv, CDataStream> mapRelay;
extern std::deque<std::pair<int64_t, CInv> > vRelayExpiration;
extern CCriticalSection cs_mapRelay;
extern limitedmap<CInv, int64_t> mapAlreadyAskedFor;

extern std::vector<std::string> vAddedNodes;
extern CCriticalSection cs_vAddedNodes;

extern NodeId nLastNodeId;
extern CCriticalSection cs_nLastNodeId;

extern SSL_CTX *tls_ctx_server;
extern SSL_CTX *tls_ctx_client;

extern std::unique_ptr<i2p::sam::Session> m_i2p_sam_session;

//! State machine for a single I2P relay-pool identity slot - see
//! g_i2p_relay_pool below and net.cpp for the lifecycle this drives.
enum class I2PPoolIdentityState : uint8_t { WARMING, READY, ACTIVE };

//! A single burn-after-use I2P identity used only for relaying our own
//! (locally-originated) transactions - never for general P2P duty, and
//! never the same identity as m_i2p_sam_session (the node's normal,
//! permanent I2P identity). See the "Rotating burn-after-use I2P
//! identities for transaction relay" design: an identity here is generated
//! fresh, given time to warm up and acquire peers, used for at most one
//! locally-originated transaction relay, then retired and replaced.
struct I2PPoolIdentitySlot {
    //! shared_ptr, not unique_ptr: every reader (ThreadI2PPoolAcceptIncoming,
    //! ThreadI2PPoolCheck, OpenNetworkConnection's pool-dial path) briefly
    //! locks cs_i2p_relay_pool just to obtain this, then calls a
    //! long-running Session method (Listen/Accept/Check/Connect, each
    //! potentially blocking for minutes) without holding the lock - holding
    //! cs_i2p_relay_pool for the full call would freeze every other slot's
    //! threads and TickI2PRelayPool() itself for as long as one slot's SAM
    //! round trip takes. A raw pointer captured that way goes dangling if
    //! TickI2PRelayPool()'s retirement step (slot.session.reset(), then
    //! immediately ActivateI2PPoolSlot() allocating a new Session - likely
    //! reusing the same freed memory) runs in the gap between the pointer
    //! being captured and being used. Readers copy this shared_ptr (not
    //! .get()) while holding the lock, which pins the actual Session object
    //! alive for as long as their copy exists, regardless of the slot's own
    //! reference being reset out from under them meanwhile.
    std::shared_ptr<i2p::sam::Session> session;
    I2PPoolIdentityState state{I2PPoolIdentityState::WARMING};
    //! WARMING -> READY becomes possible once now() >= nWarmupDeadline
    //! (subject also to having enough peers - see HasEnoughPeersForReady).
    int64_t nWarmupDeadline{0};
    //! Backstop retirement time, enforced regardless of state - covers a
    //! slot that warms up but is never selected for use.
    int64_t nHardExpiryTime{0};
    //! Set when the slot transitions to ACTIVE (selected for a locally-
    //! originated transaction relay); the slot is retired once now() is
    //! past this AND state == ACTIVE. Meaningless while WARMING/READY.
    int64_t nDrainDeadline{0};
    //! Number of locally-originated transactions relayed through this
    //! slot since it was last (re)generated. 0 while READY; becomes 1 the
    //! moment the slot is selected (burn-after-use).
    uint32_t nLocalRelayCount{0};
    //! Bumped every time this slot index is retired and regenerated, so a
    //! CNode tagged with a stale (idx, generation) pair from before a
    //! rotation is never confused with the slot's current identity.
    uint32_t nGeneration{0};
    //! Address this slot is currently advertising via AddLocal (if any),
    //! tracked here (rather than re-querying the Session) so retirement
    //! can RemoveLocal() it without needing new Session accessors.
    CService lastAdvertisedAddr;
    //! Number of currently-connected peers (inbound accepted or outbound
    //! dialed) tied to this slot - maintained by the accept/dial paths,
    //! consulted by the WARMING->READY transition and by relay selection.
    int nPeerCount{0};
};

extern std::vector<I2PPoolIdentitySlot> g_i2p_relay_pool;
extern CCriticalSection cs_i2p_relay_pool;

/** Subversion as sent to the P2P network in `version` messages */
extern std::string strSubVersion;

struct LocalServiceInfo {
    int nScore;
    int nPort;
};

extern CCriticalSection cs_mapLocalHost;
extern std::map<CNetAddr, LocalServiceInfo> mapLocalHost;

typedef std::map<std::string, uint64_t> mapMsgCmdSize; //command, total bytes

class CNodeStats
{
public:
    NodeId nodeid;
    uint64_t nServices;
    bool fTLSEstablished;
    bool fTLSVerified;
    int64_t nLastSend;
    int64_t nLastRecv;
    int64_t nTimeConnected;
    int64_t nTimeOffset;
    std::string addrName;
    int nVersion;
    std::string cleanSubVer;
    bool fInbound;
    int nStartingHeight;
    uint64_t nSendBytes;
    uint64_t nRecvBytes;
    bool fWhitelisted;
    bool fAddNode;
    double dPingTime;
    double dPingWait;
    double dMinPing;
    std::string addrLocal;
    std::string addrFromPeer;
    // Whether this inbound connection was accepted on the dedicated
    // Tor-forwarding listener (see BindOnionListenPort in net.cpp) - i.e.
    // is verifiably a Tor onion-service peer, as opposed to just having a
    // loopback addr for some other reason.
    bool m_inbound_onion{false};
    // Index into g_i2p_relay_pool this connection is tied to, or -1 if
    // this isn't an I2P relay-pool connection (either not I2P at all, or
    // I2P via the node's normal/permanent identity rather than the pool).
    int m_i2p_pool_idx{-1};
    uint32_t m_i2p_pool_generation{0};
    uint64_t m_addr_processed{0};
    uint64_t m_addr_rate_limited{0};
    // Network the peer's address belongs to (ipv4, ipv6, onion, i2p, ...)
    std::string m_network;
    // Address of this peer
    CAddress addr;
    // Bind address of our side of the connection
    // CAddress addrBind; // https://github.com/bitcoin/bitcoin/commit/a7e3c2814c8e49197889a4679461be42254e5c51
    uint32_t m_mapped_as;

    /**
     * Whether the peer has signaled support for receiving ADDRv2 (BIP155)
     * messages, implying a preference to receive ADDRv2 instead of ADDR ones.
     */
    bool m_wants_addrv2;
};




class CNetMessage {
public:
    bool in_data;                   // parsing header (false) or data (true)

    CDataStream hdrbuf;             // partially received header
    CMessageHeader hdr;             // complete header
    unsigned int nHdrPos;

    CDataStream vRecv;              // received message data
    unsigned int nDataPos;

    int64_t nTime;                  // time (in microseconds) of message receipt.

    CNetMessage(const CMessageHeader::MessageStartChars& pchMessageStartIn, int nTypeIn, int nVersionIn) : hdrbuf(nTypeIn, nVersionIn), hdr(pchMessageStartIn), vRecv(nTypeIn, nVersionIn) {
        hdrbuf.resize(24);
        in_data = false;
        nHdrPos = 0;
        nDataPos = 0;
        nTime = 0;
    }

    bool complete() const
    {
        if (!in_data)
            return false;
        return (hdr.nMessageSize == nDataPos);
    }

    void SetVersion(int nVersionIn)
    {
        hdrbuf.SetVersion(nVersionIn);
        vRecv.SetVersion(nVersionIn);
    }

    int readHeader(const char *pch, unsigned int nBytes);
    int readData(const char *pch, unsigned int nBytes);
};


/** The TransportSerializer prepares messages for the network transport
 */
class TransportSerializer {
public:
    // prepare message for transport (header construction, error-correction computation, payload encryption, etc.)
    virtual void prepareForTransport(CSerializedNetMsg& msg, std::vector<unsigned char>& header) = 0;
    virtual ~TransportSerializer() {}
};

class V1TransportSerializer  : public TransportSerializer {
public:
    void prepareForTransport(CSerializedNetMsg& msg, std::vector<unsigned char>& header) override;
};


/** Information about a peer */
class CNode
{
public:
    // OpenSSL
    SSL *ssl;

    //Message Transport Serializer
    std::unique_ptr<TransportSerializer> m_serializer;

    // socket
    uint64_t nServices;
    SOCKET hSocket;
    CCriticalSection cs_hSocket;
    CDataStream ssSend;
    //! Whether the message being built relays transactions, so its trace line
    //! needs sensitive as well as net. Set by BeginMessage().
    bool fSendTraceSensitive;
    size_t nSendSize; // total size of all vSendMsg entries
    size_t nSendOffset; // offset inside the first vSendMsg already sent
    uint64_t nSendBytes;
    std::deque<CSerializeData> vSendMsg;
    CCriticalSection cs_vSend;

    std::deque<CInv> vRecvGetData;
    std::deque<CNetMessage> vRecvMsg;
    CCriticalSection cs_vRecvMsg;
    uint64_t nRecvBytes;
    int nRecvVersion;

    int64_t nLastSend;
    int64_t nLastRecv;
    int64_t nTimeConnected;
    int64_t nTimeOffset;
    uint32_t prevtimes[16];
    // Address of this peer
    CAddress addr;
    // Bind address of our side of the connection
    // const CAddress addrBind; // https://github.com/bitcoin/bitcoin/commit/a7e3c2814c8e49197889a4679461be42254e5c51
    std::string addrName;
    CService addrLocal;
    // Peer's self-reported address, as sent in its VERSION message's
    // addrFrom field. Unauthenticated (self-reported) - never used for
    // addrman/trust decisions, only for display/debugging.
    CService addrFromPeer;
    int nVersion;
    int lasthdrsreq;
    /** Timestamps (seconds) of the last GETBLOCKS and GETHEADERS received from this peer,
     *  used to enforce a minimum inter-request interval. */
    int64_t nLastGetBlocksRecv;
    int64_t nLastGetHeadersRecv;
    /** Timestamp of last ALERT relayed to this peer, for rate limiting. */
    int64_t nLastAlertRelayed;
    // strSubVer is whatever byte array we read from the wire. However, this field is intended
    // to be printed out, displayed to humans in various forms and so on. So we sanitize it and
    // store the sanitized version in cleanSubVer. The original should be used when dealing with
    // the network or wire types and the cleaned string used when displayed or logged.
    std::string strSubVer, cleanSubVer;
    bool fWhitelisted; // This peer can bypass DoS banning.
    bool fOneShot;
    bool fAddNode;     // This peer is from -addnode
    bool fClient;
    bool fInbound;
    bool fNetworkNode;
    bool fSuccessfullyConnected;
    bool fDisconnect;
    // We use fRelayTxes for two purposes -
    // a) it allows us to not relay tx invs before receiving the peer's version message
    // b) the peer may tell us in its version message that we should not relay tx invs
    //    until it has initialized its bloom filter.
    bool fRelayTxes;
    bool fSentAddr;
    CSemaphoreGrant grantOutbound;
    CCriticalSection cs_filter;
    CBloomFilter* pfilter;
    int nRefCount;
    NodeId id;

    /**
     * Whether the peer has signaled support for receiving ADDRv2 (BIP155)
     * messages, implying a preference to receive ADDRv2 instead of ADDR ones.
     */
    bool m_wants_addrv2{false};

    /**
     * Whether this inbound connection was accepted on the dedicated
     * Tor-forwarding listener (see BindOnionListenPort in net.cpp), i.e. is
     * genuinely a Tor onion-service peer rather than some other process
     * connecting via loopback. Always false for outbound connections.
     */
    bool m_inbound_onion{false};

    /**
     * Index into g_i2p_relay_pool this connection (inbound or outbound) is
     * tied to, or -1 if this isn't an I2P relay-pool connection - either
     * not I2P at all, or I2P via the node's normal/permanent identity
     * (m_i2p_sam_session) rather than the burn-after-use pool. Peers
     * tagged here are only ever used as relay targets for locally-
     * originated transactions, never for general P2P duty differently
     * than any other peer.
     */
    int m_i2p_pool_idx{-1};
    uint32_t m_i2p_pool_generation{0};

protected:

    // Denial-of-service detection/prevention
    // Key is IP address, value is banned-until-time
    // static std::map<CSubNet, int64_t> setBanned;
    // static CCriticalSection cs_setBanned;

    // Whitelisted ranges. Any node connecting from these is automatically
    // whitelisted (as well as those connecting to whitelisted binds).
    static std::vector<CSubNet> vWhitelistedRange;
    static CCriticalSection cs_vWhitelistedRange;

    // -plaintextpeer: exact addresses (never ranges - this is a deliberate
    // per-IP exception, not a general bypass) TLS is not required for, e.g.
    // local pool software that will never speak it. Stored as each address's
    // canonical ToStringIP() form, computed once at init, so a config entry
    // written in a non-canonical form (long-form IPv6, IPv4-mapped, etc.)
    // still matches at connection time.
    static std::vector<std::string> vPlaintextPeers;
    static CCriticalSection cs_vPlaintextPeers;

    // Basic fuzz-testing
    void Fuzz(int nChance); // modifies ssSend

    enum class eTlsOption {
        FALLBACK_UNSET = 0,
        FALLBACK_FALSE = 1,
        FALLBACK_TRUE = 2
    };
    static eTlsOption tlsValidate;

public:
    uint256 hashContinue;
    int nStartingHeight;

    // flood relay
    std::vector<CAddress> vAddrToSend;
    CRollingBloomFilter addrKnown;
    bool fGetAddr;
    std::set<uint256> setKnown;

    /** Number of addr messages that can be processed from this peer. Start at 1 to
     *  permit self-announcement. */
    double m_addr_token_bucket{1.0};
    /** When m_addr_token_bucket was last updated */
    int64_t m_addr_token_timestamp{GetTimeMicros()};
    /** Total number of addresses that were dropped due to rate limiting. */
    std::atomic<uint64_t> m_addr_rate_limited{0};
    /** Total number of addresses that were processed (excludes rate limited ones). */
    std::atomic<uint64_t> m_addr_processed{0};

    // inventory based relay
    mruset<CInv> setInventoryKnown;
    std::vector<CInv> vInventoryToSend;
    CCriticalSection cs_inventory;
    std::set<uint256> setAskFor;
    std::multimap<int64_t, CInv> mapAskFor;

    // Ping time measurement:
    // The pong reply we're expecting, or 0 if no pong expected.
    uint64_t nPingNonceSent;
    // Time (in usec) the last ping was sent, or 0 if no ping was ever sent.
    int64_t nPingUsecStart;
    // Last measured round-trip time.
    int64_t nPingUsecTime;
    // Best measured round-trip time.
    int64_t nMinPingUsecTime;
    // Whether a ping is requested.
    bool fPingQueued;
    // Times has ping been retried
    int64_t nPingRetry;

    CNode(SOCKET hSocketIn, const CAddress &addrIn, const std::string &addrNameIn = "", bool fInboundIn = false, SSL *sslIn = NULL);
    ~CNode();

private:
    // Network usage totals
    static CCriticalSection cs_totalBytesRecv;
    static CCriticalSection cs_totalBytesSent;
    static uint64_t nTotalBytesRecv;
    static uint64_t nTotalBytesSent;

    CNode(const CNode&);
    void operator=(const CNode&);

    mapMsgCmdSize mapSendBytesPerMsgCmd GUARDED_BY(cs_vSend);

public:

    NodeId GetId() const {
      return id;
    }

    int GetRefCount()
    {
        assert(nRefCount >= 0);
        return nRefCount;
    }

    // requires LOCK(cs_vRecvMsg)
    uint64_t GetTotalRecvSize() const
    {
        uint64_t total = 0;
        BOOST_FOREACH(const CNetMessage &msg, vRecvMsg)
            total += msg.vRecv.size() + 24;
        return total;
    }

    // Requires cs_vRecvMsg. An incomplete first message must be allowed to finish.
    bool CanReceiveMessages() const
    {
        return vRecvMsg.empty() || !vRecvMsg.front().complete() ||
            GetTotalRecvSize() <= ReceiveFloodSize();
    }

    // Requires cs_hSocket. Add this peer's eligible socket events to select().
    void SetSocketSelectEvents(fd_set& recv, fd_set& send);

    // requires LOCK(cs_vRecvMsg)
    bool ReceiveMsgBytes(const char *pch, unsigned int nBytes);

    // requires LOCK(cs_vRecvMsg)
    void SetRecvVersion(int nVersionIn)
    {
        nRecvVersion = nVersionIn;
        BOOST_FOREACH(CNetMessage &msg, vRecvMsg)
            msg.SetVersion(nVersionIn);
    }

    CNode* AddRef()
    {
        nRefCount++;
        return this;
    }

    void Release()
    {
        nRefCount--;
    }



    void AddAddressKnown(const CAddress& _addr)
    {
        addrKnown.insert(_addr.GetKey());
    }

    void PushAddress(const CAddress& _addr)
    {
        // Whether the peer supports the address in `_addr`. For example,
        // nodes that do not implement BIP155 cannot receive Tor v3 addresses
        // because they require ADDRv2 (BIP155) encoding.
        const bool addr_format_supported = m_wants_addrv2 || _addr.IsAddrV1Compatible();

        // Known checking here is only to save space from duplicates.
        // SendMessages will filter it again for knowns that were added
        // after addresses were pushed.
        if (_addr.IsValid() && !addrKnown.contains(_addr.GetKey()) && addr_format_supported) {
            if (vAddrToSend.size() >= MAX_ADDR_TO_SEND) {
                vAddrToSend[insecure_rand() % vAddrToSend.size()] = _addr;
            } else {
                vAddrToSend.push_back(_addr);
            }
        }
    }


    void AddInventoryKnown(const CInv& inv)
    {
        {
            LOCK(cs_inventory);
            setInventoryKnown.insert(inv);
        }
    }

    void PushInventory(const CInv& inv)
    {
        {
            LOCK(cs_inventory);
            if (!setInventoryKnown.count(inv))
                vInventoryToSend.push_back(inv);
        }
    }

    void AskFor(const CInv& inv);

    // TODO: Document the postcondition of this function.  Is cs_vSend locked?
    void BeginMessage(const char* pszCommand) ACQUIRE(cs_vSend);

    // TODO: Document the precondition of this function.  Is cs_vSend locked?
    void AbortMessage() RELEASE(cs_vSend);

    // TODO: Document the precondition of this function.  Is cs_vSend locked?
    void EndMessage() RELEASE(cs_vSend);

    void PushAddrMessage(CSerializedNetMsg&& msg);

    void PushVersion();


    void PushMessage(const char* pszCommand)
    {
        //fprintf(stderr,"push.(%s)\n",pszCommand);
        try
        {
            BeginMessage(pszCommand);
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1>
    void PushMessage(const char* pszCommand, const T1& a1)
    {
        //fprintf(stderr,"push.(%s)\n",pszCommand);
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7, typename T8>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7, const T8& a8)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7 << a8;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    template<typename T1, typename T2, typename T3, typename T4, typename T5, typename T6, typename T7, typename T8, typename T9>
    void PushMessage(const char* pszCommand, const T1& a1, const T2& a2, const T3& a3, const T4& a4, const T5& a5, const T6& a6, const T7& a7, const T8& a8, const T9& a9)
    {
        try
        {
            BeginMessage(pszCommand);
            ssSend << a1 << a2 << a3 << a4 << a5 << a6 << a7 << a8 << a9;
            EndMessage();
        }
        catch (...)
        {
            AbortMessage();
            throw;
        }
    }

    void CloseSocketDisconnect(bool sendShutDownSSL = true);

    // Denial-of-service detection/prevention
    // The idea is to detect peers that are behaving
    // badly and disconnect/ban them, but do it in a
    // one-coding-mistake-won't-shatter-the-entire-network
    // way.
    // IMPORTANT:  There should be nothing I can give a
    // node that it will forward on that will make that
    // node's peers drop it. If there is, an attacker
    // can isolate a node and/or try to split the network.
    // Dropping a node for sending stuff that is invalid
    // now but might be valid in a later version is also
    // dangerous, because it can cause a network split
    // between nodes running old code and nodes running
    // new code.
    static void ClearBanned(); // needed for unit testing
    static bool IsBanned(CNetAddr ip);
    static bool IsBanned(CSubNet subnet);
    static void Ban(const CNetAddr &ip, const BanReason& reason, int64_t bantimeoffset = 0, bool sinceUnixEpoch = false);
    static void Ban(const CSubNet &subNet, const BanReason& reason, int64_t bantimeoffset = 0, bool sinceUnixEpoch = false);
    static bool Unban(const CNetAddr &ip);
    static bool Unban(const CSubNet &ip);
    static void GetBanned(std::map<CSubNet, int64_t> &banmap);

    void copyStats(CNodeStats &stats, const std::vector<bool> &m_asmap);

    static bool IsWhitelistedRange(const CNetAddr &ip);
    static void AddWhitelistedRange(const CSubNet &subnet);

    // -plaintextpeer lookup. strAddrIP must already be in ToStringIP() form.
    // Never true for a Tor hidden-service inbound connection - every such
    // connection is forwarded to 127.0.0.1 locally regardless of who the
    // real remote peer is, so that address can't be trusted to identify it;
    // callers on the inbound accept path must gate this on !fOnionListener
    // themselves rather than rely on this function to know about it.
    static bool IsPlaintextPeer(const std::string &strAddrIP);
    static void AddPlaintextPeer(const std::string &strAddrIP);

    // Network stats
    static void RecordBytesRecv(uint64_t bytes);
    static void RecordBytesSent(uint64_t bytes);

    static uint64_t GetTotalBytesRecv();
    static uint64_t GetTotalBytesSent();

    // returns the value of the tlsvalidate flag set at zend startup (see init.cpp)
    static bool GetTlsValidate();
};

// Addnode connection management functions
bool HasAvailableAddNodeSlots();
int GetAddNodeConnectionCount();
bool IsAddNodeAddress(const CService& addr);

class CTransaction;
//! fLocalOrigin: true if this transaction was created by this node (wallet
//! send, sendrawtransaction, a CC module, etc.) rather than received from a
//! peer. Locally-originated transactions are, by default, relayed only to
//! outbound Tor/I2P peers - see ShouldRestrictRelayToPrivacyPeers. Leave
//! false (the default) when relaying a transaction that arrived from a
//! peer, so it continues to propagate to all peers as before.
//! True for the messages that relay transactions: tx, inv, getdata, notfound,
//! mempool and reject. The node sends its own transactions but never receives
//! them, so a trace of these messages would tell its own transactions from
//! other nodes'; they are traced only under net together with sensitive.
bool IsTransactionRelayMessage(const std::string& strCommand);

void RelayTransaction(const CTransaction& tx, bool fLocalOrigin = false);
void RelayTransaction(const CTransaction& tx, const CDataStream& ss, bool fLocalOrigin = false);
//! Whether a connection counts as a "privacy" peer - i.e. one we can relay
//! our own transactions to without exposing our clearnet IP address as the
//! observed source. Tor and I2P work differently here: an inbound Tor
//! connection always arrives loopback-forwarded from the local Tor daemon
//! (see ShouldRejectForInboundFromIPCap), so its addr is never a real,
//! checkable .onion address - only outbound Tor peers qualify. I2P inbound
//! connections, by contrast, carry the real remote I2P address (via SAM's
//! STREAM ACCEPT), so both inbound and outbound I2P peers qualify.
bool IsPrivacyPeer(bool fInbound, const CNetAddr& addr);
//! Number of currently-connected privacy peers - see IsPrivacyPeer.
int GetPrivacyPeerCount();
//! Whether a relay of a locally-originated transaction should be
//! restricted to privacy peers only. False whenever the transaction isn't
//! locally-originated or the feature is disabled. True whenever there's at
//! least one privacy peer connected. When there are currently zero privacy
//! peers: true (still restrict - i.e. relay to nobody this round) unless
//! fAllowFallback is set, in which case false, so the caller falls back to
//! relaying via all peers rather than never propagating the transaction at
//! all. Either way, an unrelayed transaction isn't lost - it's retried
//! automatically once a privacy peer connects, or via the wallet's
//! periodic rebroadcast.
bool ShouldRestrictRelayToPrivacyPeers(bool fLocalOrigin, bool fPrivateTxRelayEnabled, int nPrivacyPeers, bool fAllowFallback);

//! Compute a new backstop-expiry timestamp for an I2P relay-pool identity
//! being (re)generated at nNow, drawn from [nNow + I2P_POOL_MIN_LIFETIME,
//! nNow + I2P_POOL_MAX_LIFETIME] using nRandSource, then pushed out if
//! necessary so it lands at least I2P_POOL_MIN_STAGGER seconds from every
//! entry in vOtherExpiries (the current expiry of every other live pool
//! slot) - actively enforced, not left to chance, so the pool can never
//! have multiple identities expire close together. If satisfying the
//! stagger margin would push the result outside the lifetime window, the
//! lifetime floor/ceiling takes priority (documented trade-off - see
//! net.cpp). nRandSource is an injected random value (not read internally)
//! so this function is pure and deterministic for testing.
int64_t ComputeI2PPoolStaggeredExpiry(int64_t nNow, const std::vector<int64_t>& vOtherExpiries, int64_t nRandSource);

//! Per-slot info consulted by SelectI2PPoolIdentityForRelay(); mirrors the
//! fields of I2PPoolIdentitySlot that matter for selection, so the
//! selection algorithm can be tested without constructing real slots.
struct I2PPoolSlotSelectionInfo {
    I2PPoolIdentityState state;
    int nPeerCount;
    //! Only meaningful when state == ACTIVE; used to find the
    //! least-recently-activated slot under degradation (smallest deadline
    //! drained soonest, i.e. was activated first).
    int64_t nDrainDeadline;
};

//! Select which I2P relay-pool slot (by index into vSlots) a locally-
//! originated transaction should be relayed through. Prefers a READY slot
//! with at least one peer (round-robin among ties via nRoundRobinCounter);
//! if none is available, degrades to the least-recently-activated ACTIVE
//! slot with at least one peer (reuse rather than starve); returns -1 if
//! the whole pool currently has no usable slot (caller falls through to
//! the existing ShouldRestrictRelayToPrivacyPeers()/fallback logic).
int SelectI2PPoolIdentityForRelay(const std::vector<I2PPoolSlotSelectionInfo>& vSlots, uint32_t nRoundRobinCounter);

//! Whether an I2P relay-pool identity should be retired now: either its
//! hard backstop expiry has passed (regardless of state - covers a slot
//! that warmed up but was never selected), or it's ACTIVE and past its
//! post-selection drain deadline.
bool ShouldRetireI2PPoolIdentity(I2PPoolIdentityState state, int64_t nHardExpiryTime, int64_t nDrainDeadline, int64_t nNow);

//! Whether a WARMING I2P relay-pool identity has satisfied both conditions
//! to become READY: its warmup deadline has passed, and it has
//! accumulated enough peers to actually be useful for a relay.
bool ShouldPromoteI2PPoolIdentityToReady(int64_t nWarmupDeadline, int nPeerCount, int64_t nNow, int nMinPeersForReady);

//! Whether a CNode tagged with (nodePoolIdx, nodePoolGeneration) should be
//! disconnected as part of retiring pool slot rotatingIdx at its current
//! generation nCurrentGeneration. The generation check (beyond just the
//! index match) documents intent and guards against a CNode carrying a
//! stale tag from a slot's previous lifetime being mismatched with its
//! current one.
bool ShouldDisconnectForI2PPoolRotation(int nodePoolIdx, uint32_t nodePoolGeneration, int rotatingIdx, uint32_t nCurrentGeneration);

/** Access to the (IP) address database (peers.dat) */
class CAddrDB
{
private:
    boost::filesystem::path pathAddr;
public:
    CAddrDB();
    bool Write(const CAddrMan& addr);
    bool Read(CAddrMan& addr);
};

#endif // BITCOIN_NET_H
