// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <gtest/gtest.h>

#include "gtest/gtestutils.h"
#include "main.h"
#include "net.h"
#include "netbase.h"
#include "tls/tlsmanager.h"
#include "util.h"
#include "util/sock.h"

#include <openssl/rsa.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <deque>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

extern tls::TLSManager tlsmanager;

namespace {

using Clock = std::chrono::steady_clock;

template <typename Predicate>
bool WaitUntil(Predicate predicate, std::chrono::milliseconds timeout = std::chrono::milliseconds(5000))
{
    const Clock::time_point deadline = Clock::now() + timeout;
    while (!predicate()) {
        if (Clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
}

// A TLS server context with a certificate made in memory. Nothing is written
// to disk.
SSL_CTX* MakeServerContext()
{
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> keyContext(
        EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* rawKey = nullptr;
    if (!context || !keyContext || EVP_PKEY_keygen_init(keyContext.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(keyContext.get(), 2048) <= 0 ||
        EVP_PKEY_keygen(keyContext.get(), &rawKey) <= 0) {
        return nullptr;
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(rawKey, EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> certificate(X509_new(), X509_free);
    if (!certificate || !X509_set_version(certificate.get(), 2) ||
        !ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1) ||
        !X509_gmtime_adj(X509_get_notBefore(certificate.get()), 0) ||
        !X509_gmtime_adj(X509_get_notAfter(certificate.get()), 3600) ||
        !X509_set_pubkey(certificate.get(), key.get())) {
        return nullptr;
    }
    X509_NAME* name = X509_get_subject_name(certificate.get());
    const unsigned char commonName[] = "inbound-handshake-test";
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, commonName, -1, -1, 0) ||
        !X509_set_issuer_name(certificate.get(), name) ||
        !X509_sign(certificate.get(), key.get(), EVP_sha256()) ||
        !SSL_CTX_use_certificate(context.get(), certificate.get()) ||
        !SSL_CTX_use_PrivateKey(context.get(), key.get())) {
        return nullptr;
    }
    return context.release();
}

// Completes a TLS handshake as a client on a blocking socket.
bool ClientHandshake(SOCKET hSocket)
{
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!context) {
        return false;
    }
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_NONE, nullptr);
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(context.get()), SSL_free);
    return ssl && SSL_set_fd(ssl.get(), hSocket) == 1 && SSL_connect(ssl.get()) == 1;
}

// Joins a thread however the scope is left, so a failed assertion can't
// destroy a joinable std::thread.
struct JoinOnExit {
    std::thread& thread;
    ~JoinOnExit()
    {
        if (thread.joinable()) {
            thread.join();
        }
    }
};

// Gives up a blocking receive, such as a client's handshake, after a while,
// so a server that never answers fails the test instead of hanging it.
void SetReceiveTimeout(SOCKET hSocket, int nSeconds)
{
    struct timeval timeout;
    timeout.tv_sec = nSeconds;
    timeout.tv_usec = 0;
    setsockopt(hSocket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
}

// Whether the server closed the connection, as it does a refused one. Reads
// past anything the server sent first, such as TLS records.
bool ClosedByServer(const Sock& client)
{
    SetReceiveTimeout(client.Get(), 3);
    char buffer[4096];
    while (true) {
        const ssize_t received = ::recv(client.Get(), buffer, sizeof(buffer), 0);
        if (received == 0) {
            return true;
        }
        if (received < 0) {
            return false;
        }
    }
}

class InboundHandshakeTest : public BitcoinBasicTestingSetup
{
protected:
    void SetUp() override
    {
        BitcoinBasicTestingSetup::SetUp();
#ifdef SIGPIPE
        // The node ignores SIGPIPE; a write to a closed connection here
        // would otherwise end the test binary.
        oldSigpipe = std::signal(SIGPIPE, SIG_IGN);
#endif
        hadAllowLocalIp = mapArgs.count("-allowlocalip") != 0;
        if (hadAllowLocalIp) {
            oldAllowLocalIp = mapArgs["-allowlocalip"];
        }
        mapArgs["-allowlocalip"] = "1";
        oldMaxConnections = nMaxConnections;
        oldMaxInboundFromIP = nMaxInboundFromIP;
        oldNetworkActive = fNetworkActive;
        nMaxConnections = DEFAULT_MAX_PEER_CONNECTIONS;
        nMaxInboundFromIP = 1000;
        oldServerContext = tls_ctx_server;

        serverContext = MakeServerContext();
        ASSERT_NE(nullptr, serverContext) << ERR_error_string(ERR_get_error(), nullptr);
        tls_ctx_server = serverContext;

        for (Listener* pListener : {&listener, &whitelistedListener}) {
            pListener->socket = Sock(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
            ASSERT_NE(INVALID_SOCKET, pListener->socket.Get());
            pListener->address.sin_family = AF_INET;
            pListener->address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            ASSERT_EQ(0, ::bind(pListener->socket.Get(), reinterpret_cast<sockaddr*>(&pListener->address), sizeof(pListener->address)));
            ASSERT_EQ(0, ::listen(pListener->socket.Get(), 256));
            socklen_t length = sizeof(pListener->address);
            ASSERT_EQ(0, ::getsockname(pListener->socket.Get(), reinterpret_cast<sockaddr*>(&pListener->address), &length));
        }
        address = listener.address;

        {
            LOCK(cs_vNodes);
            initialNodes.insert(vNodes.begin(), vNodes.end());
        }
    }

    void TearDown() override
    {
        // Pending connections first, then the peers that were added, while
        // their clients are still connected.
        handshakes.reset();
        std::vector<CNode*> added;
        {
            LOCK(cs_vNodes);
            for (auto it = vNodes.begin(); it != vNodes.end();) {
                if (initialNodes.count(*it)) {
                    ++it;
                    continue;
                }
                added.push_back(*it);
                it = vNodes.erase(it);
            }
        }
        for (CNode* pnode : added) {
            delete pnode;
        }
        clients.clear();

        tls_ctx_server = oldServerContext;
        if (serverContext) {
            SSL_CTX_free(serverContext);
        }
        fNetworkActive = oldNetworkActive;
        nMaxConnections = oldMaxConnections;
        nMaxInboundFromIP = oldMaxInboundFromIP;
        if (hadAllowLocalIp) {
            mapArgs["-allowlocalip"] = oldAllowLocalIp;
        } else {
            mapArgs.erase("-allowlocalip");
        }
#ifdef SIGPIPE
        std::signal(SIGPIPE, oldSigpipe);
#endif
        BitcoinBasicTestingSetup::TearDown();
    }

    // The object under test, serving the test listeners. Tests drive it one
    // pass at a time with RunOnce, so nothing runs on another thread.
    CInboundHandshakes& StartHandshakes(bool fOnion = false,
                                        int nMaxPending = -1,
                                        int nMaxPendingWhitelisted = MAX_PENDING_WHITELISTED_HANDSHAKES,
                                        int nTimeoutSeconds = DEFAULT_CONNECT_TIMEOUT / 1000,
                                        int nMinEvictAgeMillis = -1,
                                        int nFailuresBeforeRefusal = HANDSHAKE_FAILURES_BEFORE_REFUSAL,
                                        bool fExemptUnroutable = true)
    {
        handshakes.reset(new CInboundHandshakes(fOnion, nMaxPending, nMaxPendingWhitelisted, nTimeoutSeconds,
                                                nMinEvictAgeMillis, nFailuresBeforeRefusal, fExemptUnroutable));
        handshakes->AddListenSocket(listener.socket.Get(), false);
        handshakes->AddListenSocket(whitelistedListener.socket.Get(), true);
        return *handshakes;
    }

    // Runs passes until the condition holds or the time is up.
    template <typename Predicate>
    bool Pump(Predicate predicate, std::chrono::milliseconds timeout = std::chrono::milliseconds(5000))
    {
        const Clock::time_point deadline = Clock::now() + timeout;
        while (!predicate()) {
            if (Clock::now() >= deadline) {
                return false;
            }
            handshakes->RunOnce(10);
        }
        return true;
    }

    // Connects a client and accepts the connection directly, returning the
    // server's socket and the client's address. For tests of the TLS wait.
    SOCKET Connect(Sock& client, CAddress& addr)
    {
        client = Sock(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        SetReceiveTimeout(client.Get(), 5);
        EXPECT_EQ(0, ::connect(client.Get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)));
        struct sockaddr_storage peer;
        socklen_t length = sizeof(peer);
        SOCKET hSocket = ::accept(listener.socket.Get(), reinterpret_cast<sockaddr*>(&peer), &length);
        EXPECT_NE(INVALID_SOCKET, hSocket);
        EXPECT_TRUE(addr.SetSockAddr(reinterpret_cast<const sockaddr*>(&peer)));
        return hSocket;
    }

    // Connects a client to a test listener and returns it once a pass has
    // accepted the connection: it is then pending, or was refused.
    Sock& ConnectClient(bool fWhitelisted = false)
    {
        clients.emplace_back(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        Sock& client = clients.back();
        SetReceiveTimeout(client.Get(), 5);
        const sockaddr_in& target = fWhitelisted ? whitelistedListener.address : listener.address;
        EXPECT_EQ(0, ::connect(client.Get(), reinterpret_cast<const sockaddr*>(&target), sizeof(target)));
        // The connection may reach the listen queue a moment after connect()
        // returns. Once it is there, each pass accepts at most one connection
        // per listener, so run passes until the queue is empty again.
        const SOCKET hListen = fWhitelisted ? whitelistedListener.socket.Get() : listener.socket.Get();
        EXPECT_TRUE(ListenQueueReady(hListen, 2000));
        EXPECT_TRUE(Pump([&] { return !ListenQueueReady(hListen, 0); }));
        return client;
    }

    static bool ListenQueueReady(SOCKET hListen, int nWaitMillis)
    {
        fd_set fdset;
        FD_ZERO(&fdset);
        FD_SET(hListen, &fdset);
        struct timeval wait;
        wait.tv_sec = nWaitMillis / 1000;
        wait.tv_usec = (nWaitMillis % 1000) * 1000;
        return ::select(static_cast<int>(hListen) + 1, &fdset, nullptr, nullptr, &wait) == 1;
    }

    // Sends something that isn't TLS, so the handshake fails.
    static void SendGarbage(const Sock& client)
    {
        const char request[] = "GET / HTTP/1.0\r\n\r\n";
        ::send(client.Get(), request, sizeof(request) - 1, MSG_NOSIGNAL);
    }

    // Connects a client that completes its handshake while passes run.
    // Returns whether the client's handshake succeeded.
    bool ConnectHandshakingClient()
    {
        clients.emplace_back(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        const SOCKET hClient = clients.back().Get();
        SetReceiveTimeout(hClient, 5);
        EXPECT_EQ(0, ::connect(hClient, reinterpret_cast<const sockaddr*>(&listener.address), sizeof(listener.address)));
        std::atomic<bool> fDone(false);
        std::atomic<bool> fResult(false);
        std::thread client([&] {
            fResult = ClientHandshake(hClient);
            fDone = true;
        });
        JoinOnExit join{client};
        Pump([&] { return fDone.load(); });
        client.join();
        // The server side finishes in the pass after the client's last flight.
        handshakes->RunOnce(10);
        return fResult;
    }

    // Inbound peers without a socket, from one network group, that eviction
    // may choose among. Removed with the other added peers.
    std::vector<CNode*> AddIdleInboundPeers(int nPeers)
    {
        std::vector<CNode*> peers;
        for (int i = 1; i <= nPeers; i++) {
            const std::string strAddr = "10.1.0." + std::to_string(i);
            CNode* pnode = new CNode(INVALID_SOCKET, CAddress(LookupNumeric(strAddr.c_str(), 7770)), "", true);
            pnode->AddRef();
            peers.push_back(pnode);
        }
        LOCK(cs_vNodes);
        vNodes.insert(vNodes.end(), peers.begin(), peers.end());
        return peers;
    }

    static size_t CountDisconnecting(const std::vector<CNode*>& peers)
    {
        size_t nDisconnecting = 0;
        for (const CNode* pnode : peers) {
            if (pnode->fDisconnect) {
                nDisconnecting++;
            }
        }
        return nDisconnecting;
    }

    // Peers added from the listeners, that is with a connection.
    size_t AddedConnectedPeers()
    {
        LOCK(cs_vNodes);
        size_t nAdded = 0;
        for (CNode* pnode : vNodes) {
            if (!initialNodes.count(pnode) && pnode->fInbound && pnode->hSocket != INVALID_SOCKET) {
                nAdded++;
            }
        }
        return nAdded;
    }

    // Whether the server still holds the connection open.
    static bool StillOpen(const Sock& client)
    {
        char byte;
        const ssize_t received = ::recv(client.Get(), &byte, 1, MSG_PEEK | MSG_DONTWAIT);
        return received < 0 && (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEAGAIN);
    }

    struct Listener {
        Sock socket;
        sockaddr_in address{};
    };

    SSL_CTX* serverContext = nullptr;
    Listener listener;
    Listener whitelistedListener;
    sockaddr_in address{};
    std::unique_ptr<CInboundHandshakes> handshakes;
    std::deque<Sock> clients;

private:
    bool hadAllowLocalIp = false;
    std::string oldAllowLocalIp;
    int oldMaxConnections = 0;
    int oldMaxInboundFromIP = 0;
    bool oldNetworkActive = true;
    SSL_CTX* oldServerContext = nullptr;
#ifdef SIGPIPE
    void (*oldSigpipe)(int) = SIG_DFL;
#endif
    std::set<CNode*> initialNodes;
};

// Saves the ban list and restores it in memory when the test ends. The bans
// these tests make are for misbehaving, which aren't written to the banlist
// file, so nothing is left on disk.
struct RestoreBans {
    banmap_t saved;
    RestoreBans()
    {
        GetBanned(saved);
    }
    ~RestoreBans()
    {
        SetBanned(saved);
        SetBannedSetDirty(false);
    }
};

bool IsLoopbackBanned()
{
    return CNode::IsBanned(CNetAddr(LookupNumeric("127.0.0.1", 0)));
}

CNetAddr Addr(const char* pszAddr)
{
    return CNetAddr(LookupNumeric(pszAddr, 0));
}

PendingHandshakeInfo Info(const std::string& strGroup, int64_t nTimeAdmitted)
{
    return PendingHandshakeInfo{std::vector<unsigned char>(strGroup.begin(), strGroup.end()), nTimeAdmitted};
}

} // namespace

// The wait for a TLS handshake has one deadline for the whole handshake. A
// client that keeps sending a byte at a time of a handshake it never finishes
// doesn't extend it.
TEST_F(InboundHandshakeTest, HandshakeWaitHasOneDeadline)
{
    Sock client;
    CAddress addr;
    SOCKET hSocket = Connect(client, addr);
    ASSERT_TRUE(SetSocketNonBlocking(hSocket, true));
    SSL* ssl = SSL_new(serverContext);
    ASSERT_NE(nullptr, ssl);
    ASSERT_EQ(1, SSL_set_fd(ssl, hSocket));

    std::atomic<bool> fStop(false);
    std::thread trickle([&] {
        // A handshake record header announcing more bytes than ever follow.
        const unsigned char header[] = {0x16, 0x03, 0x01, 0x02, 0x00};
        ::send(client.Get(), reinterpret_cast<const char*>(header), sizeof(header), MSG_NOSIGNAL);
        const Clock::time_point end = Clock::now() + std::chrono::seconds(4);
        while (!fStop && Clock::now() < end) {
            const char byte = 0x01;
            ::send(client.Get(), &byte, 1, MSG_NOSIGNAL);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });
    JoinOnExit join{trickle};

    unsigned long err_code = 0;
    const Clock::time_point start = Clock::now();
    const int result = tlsmanager.waitFor(tls::SSL_ACCEPT, hSocket, ssl, 1, err_code);
    const Clock::duration elapsed = Clock::now() - start;
    fStop = true;
    trickle.join();

    EXPECT_EQ(-1, result);
    EXPECT_EQ(static_cast<unsigned long>(tls::TLSManager::SELECT_TIMEDOUT), err_code);
    EXPECT_LT(elapsed, std::chrono::milliseconds(1800));
    SSL_free(ssl);
    CloseSocket(hSocket);
}

// Closing a TLS connection sends its close_notify once and never waits to.
// A peer that stopped reading, leaving no room in the send buffer, can't hold
// the closing thread.
TEST_F(InboundHandshakeTest, ShutdownDoesNotWaitForAPeerThatStoppedReading)
{
    Sock client(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    const int nSmallBuffer = 4096;
    setsockopt(client.Get(), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&nSmallBuffer), sizeof(nSmallBuffer));
    SetReceiveTimeout(client.Get(), 5);
    ASSERT_EQ(0, ::connect(client.Get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)));
    SOCKET hSocket = ::accept(listener.socket.Get(), nullptr, nullptr);
    ASSERT_NE(INVALID_SOCKET, hSocket);
    setsockopt(hSocket, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&nSmallBuffer), sizeof(nSmallBuffer));
    ASSERT_TRUE(SetSocketNonBlocking(hSocket, true));

    // The client completes the handshake, then never reads again.
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> clientContext(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    ASSERT_NE(nullptr, clientContext);
    SSL_CTX_set_verify(clientContext.get(), SSL_VERIFY_NONE, nullptr);
    std::unique_ptr<SSL, decltype(&SSL_free)> clientSsl(SSL_new(clientContext.get()), SSL_free);
    ASSERT_NE(nullptr, clientSsl);
    ASSERT_EQ(1, SSL_set_fd(clientSsl.get(), client.Get()));
    SSL* ssl = SSL_new(serverContext);
    ASSERT_NE(nullptr, ssl);
    ASSERT_EQ(1, SSL_set_fd(ssl, hSocket));

    std::atomic<int> clientResult(0);
    std::thread clientThread([&] { clientResult = SSL_connect(clientSsl.get()); });
    int accepted = 0;
    {
        JoinOnExit join{clientThread};
        unsigned long err_code = 0;
        accepted = tlsmanager.waitFor(tls::SSL_ACCEPT, hSocket, ssl, 5, err_code);
    }
    ASSERT_EQ(1, accepted);
    ASSERT_EQ(1, clientResult.load());

    // Fill the socket's send buffer underneath TLS, so the close_notify has
    // no room and no TLS record is left half written. The stream is being
    // closed, so the raw bytes do no harm. A socket that refuses a large
    // write may still take a small one, so each pass finishes a byte at a
    // time. And the system frees room again for a while as the client
    // acknowledges what it has buffered, so passes repeat until a pause frees
    // none: from then on, nothing makes room until the client reads.
    const std::vector<char> chunk(16384, 'x');
    bool fStable = false;
    for (int nRound = 0; nRound < 50 && !fStable; nRound++) {
        size_t nWritten = 0;
        for (size_t nSize : {chunk.size(), static_cast<size_t>(1)}) {
            while (true) {
                const ssize_t nSent = ::send(hSocket, chunk.data(), nSize, MSG_NOSIGNAL);
                if (nSent < 0) {
                    ASSERT_TRUE(WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEAGAIN);
                    break;
                }
                nWritten += nSent;
            }
        }
        fStable = nRound > 0 && nWritten == 0;
        if (!fStable) {
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }
    }
    ASSERT_TRUE(fStable);

    unsigned long err_code = 0;
    const Clock::time_point start = Clock::now();
    tlsmanager.waitFor(tls::SSL_SHUTDOWN, hSocket, ssl, 3, err_code);
    EXPECT_LT(Clock::now() - start, std::chrono::milliseconds(1000));
    SSL_free(ssl);
    CloseSocket(hSocket);
}


// A pass waits on every pending handshake at once and never on one of them,
// so many silent clients cost a pass no more than its wait.
TEST_F(InboundHandshakeTest, ManySilentClientsNeverHoldUpAPass)
{
    StartHandshakes();
    const int nClients = 100;
    for (int i = 0; i < nClients; i++) {
        ConnectClient();
    }
    EXPECT_EQ(static_cast<size_t>(nClients), handshakes->GetPendingCount());

    const Clock::time_point start = Clock::now();
    handshakes->RunOnce(50);
    EXPECT_LT(Clock::now() - start, std::chrono::milliseconds(500));
    EXPECT_EQ(static_cast<size_t>(nClients), handshakes->GetPendingCount());
}

// A client that completes its handshake becomes an inbound peer, while many
// others stay silent.
TEST_F(InboundHandshakeTest, CompletedHandshakeBecomesAPeer)
{
    StartHandshakes();
    for (int i = 0; i < 50; i++) {
        ConnectClient();
    }
    EXPECT_TRUE(ConnectHandshakingClient());
    EXPECT_TRUE(Pump([this] { return AddedConnectedPeers() == 1; }));
    EXPECT_EQ(50u, handshakes->GetPendingCount());
}

// A handshake has one deadline. A client that keeps sending a byte at a time
// of a handshake it never finishes is dropped when it passes, and no pass
// waits for the rest of its handshake meanwhile.
TEST_F(InboundHandshakeTest, TricklingClientIsDroppedAtItsDeadline)
{
    StartHandshakes(false, -1, MAX_PENDING_WHITELISTED_HANDSHAKES, 1);
    Sock& client = ConnectClient();
    ASSERT_EQ(1u, handshakes->GetPendingCount());

    std::atomic<bool> fStop(false);
    std::thread trickle([&] {
        // A handshake record header announcing more bytes than ever follow.
        const unsigned char header[] = {0x16, 0x03, 0x01, 0x02, 0x00};
        ::send(client.Get(), reinterpret_cast<const char*>(header), sizeof(header), MSG_NOSIGNAL);
        while (!fStop) {
            const char byte = 0x01;
            ::send(client.Get(), &byte, 1, MSG_NOSIGNAL);
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    });
    JoinOnExit join{trickle};

    // Each pass waits longer than the gap between bytes, so the socket is
    // ready on every pass: the deadline must hold even then.
    const Clock::time_point start = Clock::now();
    Clock::duration longestPass{0};
    while (handshakes->GetPendingCount() > 0 && Clock::now() - start < std::chrono::milliseconds(4000)) {
        const Clock::time_point passStart = Clock::now();
        handshakes->RunOnce(200);
        longestPass = std::max(longestPass, Clock::now() - passStart);
    }
    EXPECT_LT(longestPass, std::chrono::milliseconds(500));
    EXPECT_EQ(0u, handshakes->GetPendingCount());
    EXPECT_LT(Clock::now() - start, std::chrono::milliseconds(1800));
    fStop = true;
}

// A full pool takes a new connection by pushing out the oldest pending
// handshake of its most crowded network group. Loopback clients all share
// one group, so here that is the oldest of all. The minimum age is off.
TEST_F(InboundHandshakeTest, FullPoolPushesOutTheOldest)
{
    StartHandshakes(false, 4, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, 0);
    for (int i = 0; i < 4; i++) {
        ConnectClient();
    }
    Sock& newest = ConnectClient();
    EXPECT_EQ(4u, handshakes->GetPendingCount());
    EXPECT_TRUE(ClosedByServer(clients.front()));
    EXPECT_TRUE(StillOpen(newest));
}

// Connections crowded into one network group push out each other, not a
// lone connection from another group, however old it is.
TEST_F(InboundHandshakeTest, CrowdedGroupPushesOutItself)
{
    // The crowded group's name sorts last, so its choice doesn't rest on
    // the order the groups are kept in.
    const std::vector<PendingHandshakeInfo> vPending = {
        Info("lone", 1), Info("z-crowd", 2), Info("z-crowd", 3), Info("z-crowd", 4), Info("pair", 5), Info("pair", 6)};
    EXPECT_EQ(1u, SelectPendingHandshakeToEvict(vPending));
}

// Between groups of the same size, the one whose oldest entry is oldest
// loses that entry.
TEST_F(InboundHandshakeTest, EqualGroupsLoseTheirOldestEntry)
{
    const std::vector<PendingHandshakeInfo> vPending = {
        Info("a", 7), Info("b", 3), Info("a", 5), Info("b", 9)};
    EXPECT_EQ(1u, SelectPendingHandshakeToEvict(vPending));
    EXPECT_EQ(0u, SelectPendingHandshakeToEvict({Info("only", 4)}));
}

// Whitelisted connections have a pool of their own, which other connections
// filling theirs can't push them out of. With no minimum age, a single pool
// would push them out.
TEST_F(InboundHandshakeTest, WhitelistedPoolIsKept)
{
    StartHandshakes(false, 2, 2, DEFAULT_CONNECT_TIMEOUT / 1000, 0);
    Sock& firstWhitelisted = ConnectClient(true);
    Sock& secondWhitelisted = ConnectClient(true);
    for (int i = 0; i < 5; i++) {
        ConnectClient();
    }
    EXPECT_EQ(4u, handshakes->GetPendingCount());
    EXPECT_TRUE(StillOpen(firstWhitelisted));
    EXPECT_TRUE(StillOpen(secondWhitelisted));
}

// The Tor listener's pool is its own and takes no per-address limit: every
// Tor connection arrives from the same local address.
TEST_F(InboundHandshakeTest, TorPoolIgnoresThePerAddressLimit)
{
    nMaxInboundFromIP = 2;
    StartHandshakes(true, 3);
    for (int i = 0; i < 3; i++) {
        ConnectClient();
    }
    EXPECT_EQ(3u, handshakes->GetPendingCount());
    ConnectClient();
    EXPECT_EQ(3u, handshakes->GetPendingCount());
    EXPECT_TRUE(ClosedByServer(clients.front()));
}

// The per-address limit counts handshakes in progress as well as peers.
TEST_F(InboundHandshakeTest, PerAddressLimitCountsHandshakesInProgress)
{
    nMaxInboundFromIP = 2;
    StartHandshakes();
    ConnectClient();
    ConnectClient();
    EXPECT_TRUE(ClosedByServer(ConnectClient()));
    EXPECT_EQ(2u, handshakes->GetPendingCount());
}

// A free inbound slot doesn't keep anyone out while handshakes are in
// progress: whoever finishes first gets it.
TEST_F(InboundHandshakeTest, FreeSlotGoesToWhoeverFinishesFirst)
{
    StartHandshakes();
    nMaxConnections = MAX_OUTBOUND_CONNECTIONS + 1;
    ConnectClient();
    EXPECT_TRUE(ConnectHandshakingClient());
    EXPECT_TRUE(Pump([this] { return AddedConnectedPeers() == 1; }));
    EXPECT_EQ(1u, handshakes->GetPendingCount());
}

// With every inbound slot taken by a peer, a connection is admitted without
// evicting anyone. A peer is evicted only once its handshake has finished, so
// a connection that never finishes it pushes out no one.
TEST_F(InboundHandshakeTest, EvictionWaitsForTheHandshake)
{
    StartHandshakes();
    const int nPeers = 20;
    const std::vector<CNode*> peers = AddIdleInboundPeers(nPeers);
    nMaxConnections = MAX_OUTBOUND_CONNECTIONS + nPeers;

    ConnectClient();
    EXPECT_EQ(1u, handshakes->GetPendingCount());
    for (int i = 0; i < 10; i++) {
        handshakes->RunOnce(10);
    }
    EXPECT_EQ(0u, CountDisconnecting(peers));

    EXPECT_TRUE(ConnectHandshakingClient());
    EXPECT_TRUE(Pump([this] { return AddedConnectedPeers() == 1; }));
    EXPECT_EQ(1u, CountDisconnecting(peers));
}

// With every inbound slot taken and no peer that could be evicted, a
// connection is refused at once, before any handshake.
TEST_F(InboundHandshakeTest, FullWithNoPeerToEvictRefusesAtOnce)
{
    StartHandshakes();
    nMaxConnections = MAX_OUTBOUND_CONNECTIONS;
    EXPECT_TRUE(ClosedByServer(ConnectClient()));
    EXPECT_EQ(0u, handshakes->GetPendingCount());

    // A lone peer is always kept, being the only one from its network group.
    AddIdleInboundPeers(1);
    nMaxConnections = MAX_OUTBOUND_CONNECTIONS + 1;
    EXPECT_TRUE(ClosedByServer(ConnectClient()));
    EXPECT_EQ(0u, handshakes->GetPendingCount());
}

// Turning the network off while a handshake is in progress drops the
// connection when the handshake finishes, instead of adding a peer.
TEST_F(InboundHandshakeTest, NetworkTurnedOffDuringHandshakeDropsTheConnection)
{
    StartHandshakes();
    clients.emplace_back(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    const SOCKET hClient = clients.back().Get();
    SetReceiveTimeout(hClient, 5);
    ASSERT_EQ(0, ::connect(hClient, reinterpret_cast<const sockaddr*>(&listener.address), sizeof(listener.address)));
    ASSERT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 1; }));
    fNetworkActive = false;

    std::atomic<bool> fDone(false);
    std::atomic<bool> fResult(false);
    std::thread client([&] {
        fResult = ClientHandshake(hClient);
        fDone = true;
    });
    JoinOnExit join{client};
    Pump([&] { return fDone.load() && handshakes->GetPendingCount() == 0; });
    client.join();

    EXPECT_TRUE(fResult.load());
    EXPECT_TRUE(ClosedByServer(clients.back()));
    EXPECT_EQ(0u, AddedConnectedPeers());
}

// Banning an address while its handshake is in progress drops the
// connection when the handshake finishes.
TEST_F(InboundHandshakeTest, BanDuringHandshakeDropsTheConnection)
{
    // A ban for misbehaving, unlike a manual one, isn't written to the
    // banlist file, and the list is restored in memory afterwards, so the
    // test leaves no file behind.
    RestoreBans restoreBans;

    StartHandshakes();
    clients.emplace_back(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    const SOCKET hClient = clients.back().Get();
    SetReceiveTimeout(hClient, 5);
    ASSERT_EQ(0, ::connect(hClient, reinterpret_cast<const sockaddr*>(&listener.address), sizeof(listener.address)));
    ASSERT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 1; }));
    CNode::Ban(CNetAddr(LookupNumeric("127.0.0.1", 0)), BanReasonNodeMisbehaving);

    std::atomic<bool> fDone(false);
    std::atomic<bool> fResult(false);
    std::thread client([&] {
        fResult = ClientHandshake(hClient);
        fDone = true;
    });
    JoinOnExit join{client};
    Pump([&] { return fDone.load() && handshakes->GetPendingCount() == 0; });
    client.join();

    EXPECT_TRUE(fResult.load());
    EXPECT_TRUE(ClosedByServer(clients.back()));
    EXPECT_EQ(0u, AddedConnectedPeers());
}

// A handshake thread stops promptly when interrupted and closes every
// connection still in its handshake.
TEST_F(InboundHandshakeTest, StoppingThreadClosesPendingConnections)
{
    StartHandshakes();
    boost::thread_group threads;
    CInboundHandshakes* pHandshakes = handshakes.get();
    threads.create_thread([pHandshakes] {
        try {
            pHandshakes->Run();
        } catch (const boost::thread_interrupted&) {
        }
    });
    for (int i = 0; i < 3; i++) {
        clients.emplace_back(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        SetReceiveTimeout(clients.back().Get(), 5);
        ASSERT_EQ(0, ::connect(clients.back().Get(), reinterpret_cast<const sockaddr*>(&listener.address), sizeof(listener.address)));
    }
    ASSERT_TRUE(WaitUntil([pHandshakes] { return pHandshakes->GetPendingCount() == 3; }));

    const Clock::time_point start = Clock::now();
    threads.interrupt_all();
    threads.join_all();
    EXPECT_LT(Clock::now() - start, std::chrono::milliseconds(1000));
    EXPECT_EQ(0u, pHandshakes->GetPendingCount());
    for (const Sock& client : clients) {
        EXPECT_TRUE(ClosedByServer(client));
    }
}

// A full clearnet pool pushes out no handshake younger than the minimum age,
// which an honest handshake finishes well within; it refuses the newcomer
// instead.
TEST_F(InboundHandshakeTest, YoungHandshakesAreNotPushedOut)
{
    StartHandshakes(false, 4, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, 60000);
    for (int i = 0; i < 4; i++) {
        ConnectClient();
    }
    EXPECT_TRUE(ClosedByServer(ConnectClient()));
    EXPECT_EQ(4u, handshakes->GetPendingCount());
    for (size_t i = 0; i < 4; i++) {
        EXPECT_TRUE(StillOpen(clients[i]));
    }
}

// The room decision: a pool with room admits. A full one pushes out the
// oldest of its most crowded group when that group holds at least two more
// than the newcomer's, however young; otherwise only a handshake old enough,
// chosen among the old enough, or it refuses.
TEST_F(InboundHandshakeTest, RoomDecision)
{
    const std::vector<unsigned char> newcomer{'n'};

    // Room: admitted, no one pushed out.
    PendingHandshakeRoom room = ChoosePendingHandshakeRoom({Info("a", 100)}, newcomer, 1000, 2, 5000);
    EXPECT_TRUE(room.fAdmit);
    EXPECT_EQ(-1, room.nEvict);

    // Exactly two more than the newcomer's group: the crowded group's oldest
    // goes, however young.
    const std::vector<PendingHandshakeInfo> vTwoMore = {
        Info("x", 980), Info("x", 970), Info("x", 990), Info("n", 960)};
    room = ChoosePendingHandshakeRoom(vTwoMore, newcomer, 1000, 4, 5000);
    EXPECT_TRUE(room.fAdmit);
    EXPECT_EQ(1, room.nEvict);

    // Only one more: the minimum age applies, and nothing is old enough.
    const std::vector<PendingHandshakeInfo> vOneMore = {
        Info("x", 980), Info("x", 970), Info("n", 990), Info("y", 960)};
    room = ChoosePendingHandshakeRoom(vOneMore, newcomer, 1000, 4, 5000);
    EXPECT_FALSE(room.fAdmit);

    // Groups about equally full: among the handshakes old enough, "b" is the
    // most crowded, though "a" ties it over the whole pool and is older.
    const std::vector<PendingHandshakeInfo> vSpread = {
        Info("a", 100), Info("a", 990), Info("b", 200), Info("b", 300), Info("n", 950)};
    room = ChoosePendingHandshakeRoom(vSpread, newcomer, 1000, 5, 500);
    EXPECT_TRUE(room.fAdmit);
    EXPECT_EQ(2, room.nEvict);
    room = ChoosePendingHandshakeRoom(vSpread, newcomer, 1000, 5, 5000);
    EXPECT_FALSE(room.fAdmit);
}

// The tracker returns the address to refuse once it has failed the set
// number of times within the window, then forgets it. Failures that have
// left the window don't add up.
TEST_F(InboundHandshakeTest, FailureTrackerCountsWithinTheWindow)
{
    CHandshakeFailureTracker tracker(3, 1000);
    const CNetAddr addr = Addr("203.0.113.5");
    EXPECT_FALSE(tracker.RecordFailure(addr, 0).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(addr, 100).IsValid());
    const CSubNet refuse = tracker.RecordFailure(addr, 200);
    EXPECT_EQ(CSubNet(addr).ToString(), refuse.ToString());
    EXPECT_EQ(0u, tracker.GetSourceCount());

    EXPECT_FALSE(tracker.RecordFailure(addr, 1000).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(addr, 2100).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(addr, 3200).IsValid());
}

// One IPv6 address failing is refused alone, not with the /64 it shares.
// Failures from enough of a /64's addresses refuse the whole /64.
TEST_F(InboundHandshakeTest, IPv6Slash64IsRefusedOnlyWhenManyOfItsAddressesFail)
{
    CHandshakeFailureTracker lone(3, 1000, 3);
    const CNetAddr attacker = Addr("2a01:4f8:1:2::1");
    lone.RecordFailure(attacker, 0);
    lone.RecordFailure(attacker, 10);
    EXPECT_EQ(CSubNet(attacker).ToString(), lone.RecordFailure(attacker, 20).ToString());

    CHandshakeFailureTracker rotating(3, 1000, 3);
    EXPECT_FALSE(rotating.RecordFailure(Addr("2a01:4f8:1:2::1"), 0).IsValid());
    EXPECT_FALSE(rotating.RecordFailure(Addr("2a01:4f8:1:2::2"), 10).IsValid());
    const CSubNet refuse = rotating.RecordFailure(Addr("2a01:4f8:1:2::3"), 20);
    EXPECT_EQ(CSubNet(Addr("2a01:4f8:1:2::"), 64).ToString(), refuse.ToString());
    EXPECT_TRUE(refuse.Match(Addr("2a01:4f8:1:2:ffff::9")));
    EXPECT_FALSE(refuse.Match(Addr("2a01:4f8:1:3::1")));
}

// A flood of sources failing once can't make the tracker forget a source
// that keeps failing, nor grow it without bound.
TEST_F(InboundHandshakeTest, RepeatOffenderSurvivesAFloodOfOneOffs)
{
    CHandshakeFailureTracker tracker(3, 1000, 3, 2);
    const CNetAddr offender = Addr("203.0.113.9");
    tracker.RecordFailure(offender, 0);
    tracker.RecordFailure(offender, 10);
    for (int i = 1; i <= 5; i++) {
        tracker.RecordFailure(Addr(("198.51.100." + std::to_string(i)).c_str()), 20);
        EXPECT_LE(tracker.GetSourceCount(), 2u);
    }
    EXPECT_EQ(CSubNet(offender).ToString(), tracker.RecordFailure(offender, 30).ToString());
}

// A source whose handshakes keep failing has its next connection refused
// before any handshake. Only inbound connections are refused: the node-wide
// ban list is untouched. Unroutable addresses are normally exempt, so this
// loopback test turns the exemption off.
TEST_F(InboundHandshakeTest, RepeatedHandshakeFailuresRefuseTheSource)
{
    RestoreBans restoreBans;
    StartHandshakes(false, -1, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, -1, 3, false);
    for (int i = 0; i < 3; i++) {
        SendGarbage(ConnectClient());
        EXPECT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 0; }));
    }
    EXPECT_TRUE(ClosedByServer(ConnectClient()));
    EXPECT_EQ(0u, handshakes->GetPendingCount());
    EXPECT_FALSE(IsLoopbackBanned());
}

// A handshake that runs out of time counts as a failure.
TEST_F(InboundHandshakeTest, ExpiredHandshakeCountsAsAFailure)
{
    StartHandshakes(false, -1, MAX_PENDING_WHITELISTED_HANDSHAKES, 1, -1, 1, false);
    ConnectClient();
    EXPECT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 0; }, std::chrono::milliseconds(4000)));
    EXPECT_TRUE(ClosedByServer(ConnectClient()));
    EXPECT_EQ(0u, handshakes->GetPendingCount());
}

// Failures that aren't the client's, or that can't be pinned on it, don't
// count: from an unroutable address such as loopback, where a proxy or
// health checker may sit; whitelisted; pushed out of a full pool; or over
// Tor. The next connection is still taken.
TEST_F(InboundHandshakeTest, FailuresThatDontCount)
{
    StartHandshakes(false, -1, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, -1, 2);
    for (int i = 0; i < 3; i++) {
        SendGarbage(ConnectClient());
        EXPECT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 0; }));
    }
    ConnectClient();
    EXPECT_EQ(1u, handshakes->GetPendingCount());

    StartHandshakes(false, -1, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, -1, 2, false);
    for (int i = 0; i < 3; i++) {
        SendGarbage(ConnectClient(true));
        EXPECT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 0; }));
    }
    ConnectClient();
    EXPECT_EQ(1u, handshakes->GetPendingCount());

    StartHandshakes(false, 1, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, 0, 2, false);
    for (int i = 0; i < 4; i++) {
        ConnectClient();
    }
    EXPECT_EQ(1u, handshakes->GetPendingCount());
    EXPECT_TRUE(StillOpen(clients.back()));

    StartHandshakes(true, -1, MAX_PENDING_WHITELISTED_HANDSHAKES, DEFAULT_CONNECT_TIMEOUT / 1000, -1, 2, false);
    for (int i = 0; i < 3; i++) {
        SendGarbage(ConnectClient());
        EXPECT_TRUE(Pump([this] { return handshakes->GetPendingCount() == 0; }));
    }
    ConnectClient();
    EXPECT_EQ(1u, handshakes->GetPendingCount());
}

// An attacker rotating through a /64, failing just short of the limit from
// each address in turn, gets the /64 refused once enough addresses add up.
TEST_F(InboundHandshakeTest, RotatingThroughASlash64IsRefused)
{
    CHandshakeFailureTracker tracker(10, 1000, 3);
    int64_t nNow = 0;
    for (const char* pszAddr : {"2a01:4f8:1:2::a", "2a01:4f8:1:2::b"}) {
        for (int i = 0; i < 9; i++) {
            EXPECT_FALSE(tracker.RecordFailure(Addr(pszAddr), nNow++).IsValid());
        }
    }
    EXPECT_FALSE(tracker.RecordFailure(Addr("2a01:4f8:1:2::c"), nNow++).IsValid());
    EXPECT_EQ(CSubNet(Addr("2a01:4f8:1:2::"), 64).ToString(),
              tracker.RecordFailure(Addr("2a01:4f8:1:2::c"), nNow++).ToString());
}

// One address failing often, with a stray failure each from a couple of
// others sharing its /64, doesn't get the /64 refused.
TEST_F(InboundHandshakeTest, OneAddressAndStrayNeighboursDontRefuseTheSlash64)
{
    CHandshakeFailureTracker tracker(10, 1000, 3);
    for (int i = 0; i < 9; i++) {
        EXPECT_FALSE(tracker.RecordFailure(Addr("2a01:4f8:1:2::a"), i).IsValid());
    }
    EXPECT_FALSE(tracker.RecordFailure(Addr("2a01:4f8:1:2::b"), 20).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(Addr("2a01:4f8:1:2::c"), 30).IsValid());
}

// An IPv6 address carrying an IPv4 one, as through NAT64, counts as that
// IPv4 address rather than toward the /64 its translator shares.
TEST_F(InboundHandshakeTest, IPv4CarriedInIPv6CountsAsTheIPv4Address)
{
    EXPECT_EQ(Addr("1.2.3.4").ToString(),
              CHandshakeFailureTracker::GetFailureAddress(Addr("64:ff9b::102:304")).ToString());

    CHandshakeFailureTracker tracker(3, 1000, 3);
    EXPECT_FALSE(tracker.RecordFailure(Addr("64:ff9b::102:304"), 0).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(Addr("64:ff9b::506:708"), 1).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(Addr("64:ff9b::90a:b0c"), 2).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(Addr("64:ff9b::102:304"), 3).IsValid());
    EXPECT_EQ(CSubNet(Addr("1.2.3.4")).ToString(), tracker.RecordFailure(Addr("64:ff9b::102:304"), 4).ToString());
}

// Failures from a /64's addresses that have left the window no longer count
// toward refusing it.
TEST_F(InboundHandshakeTest, Slash64FailuresLeaveTheWindow)
{
    CHandshakeFailureTracker tracker(10, 1000, 3);
    for (const char* pszAddr : {"2a01:4f8:1:2::a", "2a01:4f8:1:2::b"}) {
        for (int i = 0; i < 4; i++) {
            tracker.RecordFailure(Addr(pszAddr), 0);
        }
    }
    EXPECT_FALSE(tracker.RecordFailure(Addr("2a01:4f8:1:2::c"), 2000).IsValid());
    EXPECT_FALSE(tracker.RecordFailure(Addr("2a01:4f8:1:2::c"), 2001).IsValid());
}
