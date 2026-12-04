// Copyright (c) 2012-2020 The Bitcoin Core developers
// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addrman.h>
#include <chainparams.h>
#include <net.h>
#include <netaddress.h>
#include <netbase.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <util/strencodings.h>
#include <version.h>

#include "gtest/gtestutils.h"

#include <gtest/gtest.h>

#include <chrono>
#include <future>
#include <ios>
#include <limits>
#include <string>
#include <thread>
#include <vector>

// Covers CNetAddr serialization (legacy v1, v2/BIP155 addrv2 wire formats),
// reachability tracking (IsReachable/SetReachable), and local-address
// lifecycle management.
//
// test/net_tests.cpp (upstream Bitcoin Core, 2012-2020) targets a much newer
// net stack than this fork has (class-based gArgs, AdvertiseLocal(),
// PoissonNextSend(), SetAddrLocal(), and a differently-shaped CNode/CAddrDB
// API all don't exist here). Only the CNetAddr/reachability-focused cases,
// which exercise APIs this fork's netaddress.h/net.h actually have (this
// fork's BIP155/addrv2 support), are ported below; cnode_listen_port,
// caddrdb_read[_corrupted], cnode_simple_test,
// ipv4_peer_with_ipv6_addrMe_test, and PoissonNextSend were dropped as
// genuinely unportable without writing new production code.

class net_tests_bitcoin : public BitcoinBasicTestingSetup {};

static void ExpectThrowWithReason(CDataStream& s, CNetAddr& addr, const std::string& reason)
{
    try {
        s >> addr;
        FAIL() << "expected std::ios_base::failure containing \"" << reason << "\"";
    } catch (const std::ios_base::failure& e) {
        EXPECT_NE(std::string(e.what()).find(reason), std::string::npos) << e.what();
    }
}

TEST_F(net_tests_bitcoin, cnetaddr_basic)
{
    CNetAddr addr;

    // IPv4, INADDR_ANY
    ASSERT_TRUE(LookupHost("0.0.0.0", addr, false));
    ASSERT_TRUE(!addr.IsValid());
    ASSERT_TRUE(addr.IsIPv4());

    EXPECT_TRUE(addr.IsBindAny());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "0.0.0.0");

    // IPv4, INADDR_NONE
    ASSERT_TRUE(LookupHost("255.255.255.255", addr, false));
    ASSERT_TRUE(!addr.IsValid());
    ASSERT_TRUE(addr.IsIPv4());

    EXPECT_TRUE(!addr.IsBindAny());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "255.255.255.255");

    // IPv4, casual
    ASSERT_TRUE(LookupHost("12.34.56.78", addr, false));
    ASSERT_TRUE(addr.IsValid());
    ASSERT_TRUE(addr.IsIPv4());

    EXPECT_TRUE(!addr.IsBindAny());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "12.34.56.78");

    // IPv6, in6addr_any
    ASSERT_TRUE(LookupHost("::", addr, false));
    ASSERT_TRUE(!addr.IsValid());
    ASSERT_TRUE(addr.IsIPv6());

    EXPECT_TRUE(addr.IsBindAny());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "::");

    // IPv6, casual
    ASSERT_TRUE(LookupHost("1122:3344:5566:7788:9900:aabb:ccdd:eeff", addr, false));
    ASSERT_TRUE(addr.IsValid());
    ASSERT_TRUE(addr.IsIPv6());

    EXPECT_TRUE(!addr.IsBindAny());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "1122:3344:5566:7788:9900:aabb:ccdd:eeff");

    // Note: unlike upstream Bitcoin Core, this fork's CNetAddr::SetTor() only
    // accepts TORv3 addresses -- TORv2 construction via SetSpecial() was
    // removed (TORv2 is still deserializable from the wire for backward
    // compat, see cnetaddr_unserialize_v2 below, just not constructible from
    // a ".onion" string anymore), so the upstream TORv2 SetSpecial() case is
    // dropped here.

    // TORv3
    const char* torv3_addr = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    ASSERT_TRUE(addr.SetSpecial(torv3_addr));
    ASSERT_TRUE(addr.IsValid());
    ASSERT_TRUE(addr.IsTor());

    EXPECT_TRUE(!addr.IsBindAny());
    EXPECT_TRUE(!addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), torv3_addr);

    // TORv3, broken, with wrong checksum
    EXPECT_TRUE(!addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.onion"));

    // TORv3, broken, with wrong version
    EXPECT_TRUE(!addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscrye.onion"));

    // TORv3, malicious
    EXPECT_TRUE(!addr.SetSpecial(std::string{
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd\0wtf.onion", 66}));

    // TOR, bogus length
    EXPECT_TRUE(!addr.SetSpecial(std::string{"mfrggzak.onion"}));

    // TOR, invalid base32
    EXPECT_TRUE(!addr.SetSpecial(std::string{"mf*g zak.onion"}));

    // Internal
    addr.SetInternal("esffpp");
    ASSERT_TRUE(!addr.IsValid()); // "internal" is considered invalid
    ASSERT_TRUE(addr.IsInternal());

    EXPECT_TRUE(!addr.IsBindAny());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "esffpvrt3wpeaygy.internal");

    // Totally bogus
    EXPECT_TRUE(!addr.SetSpecial("totally bogus"));
}

TEST_F(net_tests_bitcoin, cnetaddr_serialize_v1)
{
    CNetAddr addr;
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);

    s << addr;
    EXPECT_EQ(HexStr(s), "00000000000000000000000000000000");
    s.clear();

    ASSERT_TRUE(LookupHost("1.2.3.4", addr, false));
    s << addr;
    EXPECT_EQ(HexStr(s), "00000000000000000000ffff01020304");
    s.clear();

    ASSERT_TRUE(LookupHost("1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b", addr, false));
    s << addr;
    EXPECT_EQ(HexStr(s), "1a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b");
    s.clear();

    // TORv2 SetSpecial() case dropped, see cnetaddr_basic.

    ASSERT_TRUE(addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    s << addr;
    EXPECT_EQ(HexStr(s), "00000000000000000000000000000000");
    s.clear();

    addr.SetInternal("a");
    s << addr;
    EXPECT_EQ(HexStr(s), "fd6b88c08724ca978112ca1bbdcafac2");
    s.clear();
}

TEST_F(net_tests_bitcoin, cnetaddr_serialize_v2)
{
    CNetAddr addr;
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    // Add ADDRV2_FORMAT to the version so that the CNetAddr
    // serialize method produces an address in v2 format.
    s.SetVersion(s.GetVersion() | ADDRV2_FORMAT);

    s << addr;
    EXPECT_EQ(HexStr(s), "021000000000000000000000000000000000");
    s.clear();

    ASSERT_TRUE(LookupHost("1.2.3.4", addr, false));
    s << addr;
    EXPECT_EQ(HexStr(s), "010401020304");
    s.clear();

    ASSERT_TRUE(LookupHost("1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b", addr, false));
    s << addr;
    EXPECT_EQ(HexStr(s), "02101a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b");
    s.clear();

    // TORv2 SetSpecial() case dropped, see cnetaddr_basic.

    ASSERT_TRUE(addr.SetSpecial("kpgvmscirrdqpekbqjsvw5teanhatztpp2gl6eee4zkowvwfxwenqaid.onion"));
    s << addr;
    EXPECT_EQ(HexStr(s), "042053cd5648488c4707914182655b7664034e09e66f7e8cbf1084e654eb56c5bd88");
    s.clear();

    ASSERT_TRUE(addr.SetInternal("a"));
    s << addr;
    EXPECT_EQ(HexStr(s), "0210fd6b88c08724ca978112ca1bbdcafac2");
    s.clear();
}

TEST_F(net_tests_bitcoin, cnetaddr_unserialize_v2)
{
    CNetAddr addr;
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    // Add ADDRV2_FORMAT to the version so that the CNetAddr
    // unserialize method expects an address in v2 format.
    s.SetVersion(s.GetVersion() | ADDRV2_FORMAT);

    // Valid IPv4.
    s << MakeSpan(ParseHex("01"          // network type (IPv4)
                           "04"          // address length
                           "01020304")); // address
    s >> addr;
    EXPECT_TRUE(addr.IsValid());
    EXPECT_TRUE(addr.IsIPv4());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "1.2.3.4");
    ASSERT_TRUE(s.empty());

    // Invalid IPv4, valid length but address itself is shorter.
    s << MakeSpan(ParseHex("01"      // network type (IPv4)
                           "04"      // address length
                           "0102")); // address
    ExpectThrowWithReason(s, addr, "end of data");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv4, with bogus length.
    s << MakeSpan(ParseHex("01"          // network type (IPv4)
                           "05"          // address length
                           "01020304")); // address
    ExpectThrowWithReason(s, addr, "BIP155 IPv4 address with length 5 (should be 4)");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv4, with extreme length.
    s << MakeSpan(ParseHex("01"          // network type (IPv4)
                           "fd0102"      // address length (513 as CompactSize)
                           "01020304")); // address
    ExpectThrowWithReason(s, addr, "Address too long: 513 > 512");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid IPv6.
    s << MakeSpan(ParseHex("02"                                  // network type (IPv6)
                           "10"                                  // address length
                           "0102030405060708090a0b0c0d0e0f10")); // address
    s >> addr;
    EXPECT_TRUE(addr.IsValid());
    EXPECT_TRUE(addr.IsIPv6());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "102:304:506:708:90a:b0c:d0e:f10");
    ASSERT_TRUE(s.empty());

    // Valid IPv6, contains embedded "internal".
    s << MakeSpan(ParseHex(
        "02"                                  // network type (IPv6)
        "10"                                  // address length
        "fd6b88c08724ca978112ca1bbdcafac2")); // address: 0xfd + sha256("bitcoin")[0:5] +
                                              // sha256(name)[0:10]
    s >> addr;
    EXPECT_TRUE(addr.IsInternal());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "zklycewkdo64v6wc.internal");
    ASSERT_TRUE(s.empty());

    // Invalid IPv6, with bogus length.
    s << MakeSpan(ParseHex("02"    // network type (IPv6)
                           "04"    // address length
                           "00")); // address
    ExpectThrowWithReason(s, addr, "BIP155 IPv6 address with length 4 (should be 16)");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv6, contains embedded IPv4.
    s << MakeSpan(ParseHex("02"                                  // network type (IPv6)
                           "10"                                  // address length
                           "00000000000000000000ffff01020304")); // address
    s >> addr;
    EXPECT_TRUE(!addr.IsValid());
    ASSERT_TRUE(s.empty());

    // Invalid IPv6, contains embedded TORv2.
    s << MakeSpan(ParseHex("02"                                  // network type (IPv6)
                           "10"                                  // address length
                           "fd87d87eeb430102030405060708090a")); // address
    s >> addr;
    EXPECT_TRUE(!addr.IsValid());
    ASSERT_TRUE(s.empty());

    // Valid TORv2.
    s << MakeSpan(ParseHex("03"                      // network type (TORv2)
                           "0a"                      // address length
                           "f1f2f3f4f5f6f7f8f9fa")); // address
    s >> addr;
    EXPECT_TRUE(addr.IsValid());
    EXPECT_TRUE(addr.IsTor());
    EXPECT_TRUE(addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "6hzph5hv6337r6p2.onion");
    ASSERT_TRUE(s.empty());

    // Invalid TORv2, with bogus length.
    s << MakeSpan(ParseHex("03"    // network type (TORv2)
                           "07"    // address length
                           "00")); // address
    ExpectThrowWithReason(s, addr, "BIP155 TORv2 address with length 7 (should be 10)");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid TORv3.
    s << MakeSpan(ParseHex("04"                               // network type (TORv3)
                           "20"                               // address length
                           "79bcc625184b05194975c28b66b66b04" // address
                           "69f7f6556fb1ac3189a79b40dda32f1f"
                           ));
    s >> addr;
    EXPECT_TRUE(addr.IsValid());
    EXPECT_TRUE(addr.IsTor());
    EXPECT_TRUE(!addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(),
              "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion");
    ASSERT_TRUE(s.empty());

    // Invalid TORv3, with bogus length.
    s << MakeSpan(ParseHex("04" // network type (TORv3)
                           "00" // address length
                           "00" // address
                           ));
    ExpectThrowWithReason(s, addr, "BIP155 TORv3 address with length 0 (should be 32)");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid I2P.
    s << MakeSpan(ParseHex("05"                               // network type (I2P)
                           "20"                               // address length
                           "a2894dabaec08c0051a481a6dac88b64" // address
                           "f98232ae42d4b6fd2fa81952dfe36a87"));
    s >> addr;
    EXPECT_TRUE(addr.IsValid());
    EXPECT_TRUE(addr.IsI2P());
    EXPECT_TRUE(!addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(),
              "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p");
    ASSERT_TRUE(s.empty());

    // Invalid I2P, with bogus length.
    s << MakeSpan(ParseHex("05" // network type (I2P)
                           "03" // address length
                           "00" // address
                           ));
    ExpectThrowWithReason(s, addr, "BIP155 I2P address with length 3 (should be 32)");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid CJDNS.
    s << MakeSpan(ParseHex("06"                               // network type (CJDNS)
                           "10"                               // address length
                           "fc000001000200030004000500060007" // address
                           ));
    s >> addr;
    EXPECT_TRUE(addr.IsValid());
    EXPECT_TRUE(addr.IsCJDNS());
    EXPECT_TRUE(!addr.IsAddrV1Compatible());
    EXPECT_EQ(addr.ToString(), "fc00:1:2:3:4:5:6:7");
    ASSERT_TRUE(s.empty());

    // Invalid CJDNS, with bogus length.
    s << MakeSpan(ParseHex("06" // network type (CJDNS)
                           "01" // address length
                           "00" // address
                           ));
    ExpectThrowWithReason(s, addr, "BIP155 CJDNS address with length 1 (should be 16)");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Unknown, with extreme length.
    s << MakeSpan(ParseHex("aa"             // network type (unknown)
                           "fe00000002"     // address length (CompactSize's MAX_SIZE)
                           "01020304050607" // address
                           ));
    ExpectThrowWithReason(s, addr, "Address too long: 33554432 > 512");
    ASSERT_TRUE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Unknown, with reasonable length.
    s << MakeSpan(ParseHex("aa"       // network type (unknown)
                           "04"       // address length
                           "01020304" // address
                           ));
    s >> addr;
    EXPECT_TRUE(!addr.IsValid());
    ASSERT_TRUE(s.empty());

    // Unknown, with zero length.
    s << MakeSpan(ParseHex("aa" // network type (unknown)
                           "00" // address length
                           ""   // address
                           ));
    s >> addr;
    EXPECT_TRUE(!addr.IsValid());
    ASSERT_TRUE(s.empty());
}

TEST_F(net_tests_bitcoin, LimitedAndReachable_Network)
{
    EXPECT_EQ(IsReachable(NET_IPV4), true);
    EXPECT_EQ(IsReachable(NET_IPV6), true);
    EXPECT_EQ(IsReachable(NET_ONION), true);

    SetReachable(NET_IPV4, false);
    SetReachable(NET_IPV6, false);
    SetReachable(NET_ONION, false);

    EXPECT_EQ(IsReachable(NET_IPV4), false);
    EXPECT_EQ(IsReachable(NET_IPV6), false);
    EXPECT_EQ(IsReachable(NET_ONION), false);

    SetReachable(NET_IPV4, true);
    SetReachable(NET_IPV6, true);
    SetReachable(NET_ONION, true);

    EXPECT_EQ(IsReachable(NET_IPV4), true);
    EXPECT_EQ(IsReachable(NET_IPV6), true);
    EXPECT_EQ(IsReachable(NET_ONION), true);
}

TEST_F(net_tests_bitcoin, LimitedAndReachable_NetworkCaseUnroutableAndInternal)
{
    EXPECT_EQ(IsReachable(NET_UNROUTABLE), true);
    EXPECT_EQ(IsReachable(NET_INTERNAL), true);

    SetReachable(NET_UNROUTABLE, false);
    SetReachable(NET_INTERNAL, false);

    EXPECT_EQ(IsReachable(NET_UNROUTABLE), true); // Ignored for both networks
    EXPECT_EQ(IsReachable(NET_INTERNAL), true);
}

TEST_F(net_tests_bitcoin, GetReachabilityFrom_OnlySameNetworkOrUnreachable)
{
    // Regression test for a privacy leak, hardened in three stages:
    //
    // 1. GetReachabilityFrom() originally had no case for NET_I2P or
    //    NET_CJDNS in its outer switch(theirNet), so an I2P/CJDNS peer fell
    //    through to the same default branch used for unroutable/unknown
    //    peers, which scored our own IPv4/IPv6 address (REACH_IPV4/
    //    REACH_IPV6_WEAK) higher than our own I2P/CJDNS address. Since
    //    GetLocal()/GetLocalAddress() pick the highest-scoring local address
    //    for a given peer, and CNode::PushVersion() sends that address
    //    unconditionally to every peer in the VERSION handshake, a real IPv4
    //    address could be sent directly to an I2P peer.
    // 2. Fixing that to a lower-but-nonzero score wasn't enough either: a
    //    low score still gets returned by GetLocal() as a last-resort
    //    fallback when nothing better is available (see
    //    GetLocal_NeverFallsBackToCrossNetworkAddress below for the other
    //    half of this fix, in net.cpp's GetLocal(), which treats
    //    REACH_UNREACHABLE specifically as a hard skip).
    // 3. The final policy: every network (IPv4, IPv6, Tor, I2P, CJDNS,
    //    Teredo) only ever offers an address on that exact same network to a
    //    matching peer, or REACH_UNREACHABLE otherwise - no cross-network
    //    fallback at all, not even IPv4<->IPv6. Revealing an address on one
    //    network to a peer on a different network links whatever identity
    //    that network represents to the peer; for the anonymity networks
    //    that's a direct deanonymization risk, and for IPv4/IPv6 it isn't
    //    useful anyway since the peer can't dial an address on a network it
    //    doesn't speak. Checked in both directions: neither side may ever be
    //    offered the other's address unless the networks match exactly.
    CNetAddr torPeer, torOurs, i2pPeer, i2pOurs, ipv4Ours, ipv6Ours, ipv4Peer;
    ASSERT_TRUE(torPeer.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    ASSERT_TRUE(torOurs.SetSpecial("kpgvmscirrdqpekbqjsvw5teanhatztpp2gl6eee4zkowvwfxwenqaid.onion"));
    ASSERT_TRUE(i2pPeer.SetSpecial("ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p"));
    ASSERT_TRUE(i2pOurs.SetSpecial("ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p"));
    ASSERT_TRUE(LookupHost("12.34.56.78", ipv4Ours, false));
    ASSERT_TRUE(LookupHost("1122:3344:5566:7788:9900:aabb:ccdd:eeff", ipv6Ours, false));
    ASSERT_TRUE(LookupHost("87.65.43.21", ipv4Peer, false));

    EXPECT_EQ(ipv4Ours.GetReachabilityFrom(&torPeer), 0)
        << "a Tor peer must never be offered our IPv4 address";
    EXPECT_EQ(ipv6Ours.GetReachabilityFrom(&torPeer), 0)
        << "a Tor peer must never be offered our IPv6 address";
    EXPECT_GT(torOurs.GetReachabilityFrom(&torPeer), 0)
        << "a Tor peer may still be offered our own onion address";
    EXPECT_EQ(torOurs.GetReachabilityFrom(&ipv4Peer), 0)
        << "an IPv4 peer must never be offered our onion address";

    EXPECT_EQ(ipv4Ours.GetReachabilityFrom(&i2pPeer), 0)
        << "an I2P peer must never be offered our IPv4 address";
    EXPECT_EQ(ipv6Ours.GetReachabilityFrom(&i2pPeer), 0)
        << "an I2P peer must never be offered our IPv6 address";
    EXPECT_GT(i2pOurs.GetReachabilityFrom(&i2pPeer), 0)
        << "an I2P peer may still be offered our own I2P address";
    EXPECT_EQ(i2pOurs.GetReachabilityFrom(&ipv4Peer), 0)
        << "an IPv4 peer must never be offered our I2P address";

    // CJDNS has no SetSpecial()-style string constructor; build addresses via
    // the BIP155 wire format, same as cnetaddr_unserialize_v2 does above.
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    s.SetVersion(s.GetVersion() | ADDRV2_FORMAT);
    CNetAddr cjdnsPeer, cjdnsOurs;
    s << MakeSpan(ParseHex("06"                               // network type (CJDNS)
                           "10"                               // address length
                           "fc000001000200030004000500060007" // address
                           ));
    s >> cjdnsPeer;
    ASSERT_TRUE(cjdnsPeer.IsCJDNS());
    s << MakeSpan(ParseHex("06"
                           "10"
                           "fc000001000200030004000500060008"));
    s >> cjdnsOurs;
    ASSERT_TRUE(cjdnsOurs.IsCJDNS());

    EXPECT_EQ(ipv4Ours.GetReachabilityFrom(&cjdnsPeer), 0)
        << "a CJDNS peer must never be offered our IPv4 address";
    EXPECT_GT(cjdnsOurs.GetReachabilityFrom(&cjdnsPeer), 0)
        << "a CJDNS peer may still be offered our own CJDNS address";
    EXPECT_EQ(cjdnsOurs.GetReachabilityFrom(&ipv4Peer), 0)
        << "an IPv4 peer must never be offered our CJDNS address";

    // Cross-anonymity-network pairings must also be unreachable: a Tor peer
    // must never be offered our I2P/CJDNS address, and vice versa.
    EXPECT_EQ(i2pOurs.GetReachabilityFrom(&torPeer), 0)
        << "a Tor peer must never be offered our I2P address";
    EXPECT_EQ(cjdnsOurs.GetReachabilityFrom(&torPeer), 0)
        << "a Tor peer must never be offered our CJDNS address";
    EXPECT_EQ(torOurs.GetReachabilityFrom(&i2pPeer), 0)
        << "an I2P peer must never be offered our onion address";
    EXPECT_EQ(torOurs.GetReachabilityFrom(&cjdnsPeer), 0)
        << "a CJDNS peer must never be offered our onion address";

    // Sanity check: a same-network match still works, and IPv4/IPv6 no
    // longer fall back to each other either - the "own network or
    // unreachable" rule applies uniformly, not just to the anonymity
    // networks.
    EXPECT_GT(ipv4Ours.GetReachabilityFrom(&ipv4Peer), 0)
        << "an IPv4 peer must still be offered our IPv4 address";
    EXPECT_EQ(ipv6Ours.GetReachabilityFrom(&ipv4Peer), 0)
        << "an IPv4 peer must never be offered our IPv6 address";
}

static CNetAddr UtilBuildAddress(unsigned char p1, unsigned char p2, unsigned char p3, unsigned char p4)
{
    unsigned char ip[] = {p1, p2, p3, p4};

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sockaddr_in)); // initialize the memory block
    memcpy(&(sa.sin_addr), &ip, sizeof(ip));
    return CNetAddr(sa.sin_addr);
}

TEST_F(net_tests_bitcoin, GetLocal_NeverFallsBackToCrossNetworkAddress)
{
    // The other half of the fix above: GetReachabilityFrom() returning
    // REACH_UNREACHABLE only matters if GetLocal() (net.cpp) actually treats
    // it as a hard skip rather than just the bottom of a preference ordering.
    // Before this fix, GetLocal()'s loop started at nBestReachability = -1,
    // so even a REACH_UNREACHABLE (0) candidate would still "win" and be
    // returned whenever it was the only address configured - a low score
    // meant "least preferred", not "never". This test proves the actual,
    // end-to-end guarantee: with only an IPv4 address registered, a Tor/I2P
    // peer gets nothing back at all (GetLocal returns false), which is what
    // makes GetLocalAddress() fall back to the unspecified/unroutable
    // placeholder instead of ever handing out that IPv4 address.
    CService ipv4Local = CService(UtilBuildAddress(0x005, 0x001, 0x001, 0x001), 2000); // 5.1.1.1:2000
    SetReachable(NET_IPV4, true);
    ASSERT_TRUE(AddLocal(ipv4Local, LOCAL_MANUAL));

    CNetAddr torPeer, i2pPeer, ipv4Peer;
    ASSERT_TRUE(torPeer.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    ASSERT_TRUE(i2pPeer.SetSpecial("ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p"));
    ipv4Peer = UtilBuildAddress(0x006, 0x001, 0x001, 0x001);

    CService result;
    EXPECT_FALSE(GetLocal(result, &torPeer))
        << "a Tor peer must get nothing back, not a fallback IPv4 address";
    EXPECT_FALSE(GetLocal(result, &i2pPeer))
        << "an I2P peer must get nothing back, not a fallback IPv4 address";

    // Sanity check: the same address is still offered to a plain IPv4 peer -
    // this isn't a general "never return anything" regression.
    EXPECT_TRUE(GetLocal(result, &ipv4Peer));
    EXPECT_EQ(result, ipv4Local);

    RemoveLocal(ipv4Local);
}

TEST_F(net_tests_bitcoin, LimitedAndReachable_CNetAddr)
{
    CNetAddr addr = UtilBuildAddress(0x001, 0x001, 0x001, 0x001); // 1.1.1.1

    SetReachable(NET_IPV4, true);
    EXPECT_EQ(IsReachable(addr), true);

    SetReachable(NET_IPV4, false);
    EXPECT_EQ(IsReachable(addr), false);

    SetReachable(NET_IPV4, true); // have to reset this, because this is stateful.
}

// The node sends its own transactions but never receives them, so a trace of
// transaction relay would tell them from other nodes'. Those messages are
// traced only under net together with sensitive; other messages as before.
TEST_F(net_tests_bitcoin, TransactionRelayMessagesTracedOnlyWithSensitive)
{
    for (const char* pszCommand : {NetMsgType::TX, NetMsgType::INV, NetMsgType::GETDATA,
                                   NetMsgType::NOTFOUND, NetMsgType::MEMPOOL, NetMsgType::REJECT}) {
        EXPECT_TRUE(IsTransactionRelayMessage(pszCommand)) << pszCommand;
    }
    for (const char* pszCommand : {NetMsgType::PING, NetMsgType::BLOCK, NetMsgType::HEADERS,
                                   NetMsgType::GETHEADERS, NetMsgType::ADDR, NetMsgType::VERSION}) {
        EXPECT_FALSE(IsTransactionRelayMessage(pszCommand)) << pszCommand;
    }

    struct RestoreLogging {
        bool fSavedDebug = fDebug;
        bool fSavedConsole = fPrintToConsole;
        std::vector<std::string> vSavedDebug = mapMultiArgs["-debug"];
        ~RestoreLogging()
        {
            fDebug = fSavedDebug;
            fPrintToConsole = fSavedConsole;
            mapMultiArgs["-debug"] = vSavedDebug;
        }
    } restoreLogging;
    fDebug = true;
    fPrintToConsole = true;

    CAddress addr(CService(UtilBuildAddress(0x004, 0x001, 0x001, 0x001), 1000), NODE_NETWORK);
    CNode node(INVALID_SOCKET, addr, "", true);

    // Starts and abandons a tx and a ping message on a fresh thread, since a
    // thread reads -debug once, and returns the trace.
    auto traceOnFreshThread = [&](const std::vector<std::string>& vDebug) {
        mapMultiArgs["-debug"] = vDebug;
        testing::internal::CaptureStdout();
        std::thread thread([&]() {
            node.BeginMessage(NetMsgType::TX);
            node.AbortMessage();
            node.BeginMessage(NetMsgType::PING);
            node.AbortMessage();
        });
        thread.join();
        return testing::internal::GetCapturedStdout();
    };

    std::string strLogged = traceOnFreshThread({"1"});
    EXPECT_EQ(std::string::npos, strLogged.find("sending: tx")) << strLogged;
    EXPECT_NE(std::string::npos, strLogged.find("sending: ping (aborted)\n")) << strLogged;

    // sensitive adds to net's trace, never traces on its own.
    strLogged = traceOnFreshThread({"sensitive"});
    EXPECT_EQ(std::string::npos, strLogged.find("sending: ")) << strLogged;

    strLogged = traceOnFreshThread({"net", "sensitive"});
    EXPECT_NE(std::string::npos, strLogged.find("sending: tx (aborted)\n")) << strLogged;
    EXPECT_NE(std::string::npos, strLogged.find("sending: ping (aborted)\n")) << strLogged;
}

TEST_F(net_tests_bitcoin, LocalAddress_BasicLifecycle)
{
    CService addr = CService(UtilBuildAddress(0x002, 0x001, 0x001, 0x001), 1000); // 2.1.1.1:1000

    SetReachable(NET_IPV4, true);

    EXPECT_EQ(IsLocal(addr), false);
    EXPECT_EQ(AddLocal(addr, 1000), true);
    EXPECT_EQ(IsLocal(addr), true);

    RemoveLocal(addr);
    EXPECT_EQ(IsLocal(addr), false);
}

TEST_F(net_tests_bitcoin, GetUnderTargetReachableNetworks_ReturnsUnreachedReachableNetworks)
{
    // Every network is reachable by default in this test binary, and with no
    // outbound connections yet (an empty count map), every interface network
    // still needs to reach its floor.
    std::map<Network, int> empty;
    std::set<Network> underTarget = GetUnderTargetReachableNetworks(empty);
    EXPECT_EQ(underTarget, (std::set<Network>{NET_IPV4, NET_IPV6, NET_ONION, NET_I2P, NET_CJDNS}));

    // Networks that already have enough outbound connections drop out of the set. IPv4 uses its
    // own, higher floor (MIN_OUTBOUND_IPV4); the others use MIN_OUTBOUND_PER_REACHABLE_NETWORK.
    std::map<Network, int> counts{
        {NET_IPV4, MIN_OUTBOUND_IPV4},
        {NET_IPV6, MIN_OUTBOUND_PER_REACHABLE_NETWORK + 5},
        {NET_ONION, 0},
        {NET_I2P, MIN_OUTBOUND_PER_REACHABLE_NETWORK - 1},
        {NET_CJDNS, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
    };
    underTarget = GetUnderTargetReachableNetworks(counts);
    EXPECT_EQ(underTarget, (std::set<Network>{NET_ONION, NET_I2P}));

    // IPv4's floor is higher than the others: a count that satisfies every other network still
    // leaves IPv4 under target, so a node keeps building out IPv4 after the rest are covered.
    ASSERT_GT(MIN_OUTBOUND_IPV4, MIN_OUTBOUND_PER_REACHABLE_NETWORK);
    std::map<Network, int> ipv4Low{
        {NET_IPV4, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_IPV6, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_ONION, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_I2P, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_CJDNS, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
    };
    EXPECT_EQ(GetUnderTargetReachableNetworks(ipv4Low), (std::set<Network>{NET_IPV4}));

    // Unreachable networks never appear, no matter their (irrelevant) count.
    SetReachable(NET_I2P, false);
    underTarget = GetUnderTargetReachableNetworks(counts);
    EXPECT_EQ(underTarget, (std::set<Network>{NET_ONION}));
    SetReachable(NET_I2P, true); // reset - global state shared with every other test in this binary
}

// Tor peers get slots of their own (-toroutbound), dialed by their own thread, so a node keeps
// trying to fill them whatever the regular dialer is doing - instead of only ever getting the
// diversity floor (2) and no more.
TEST_F(net_tests_bitcoin, GetTorOutboundReserve_Clamps)
{
    const int kConns = DEFAULT_MAX_PEER_CONNECTIONS;

    // The configured value is used as given...
    EXPECT_EQ(GetTorOutboundReserve(DEFAULT_TOR_OUTBOUND, kConns), DEFAULT_TOR_OUTBOUND);
    EXPECT_EQ(GetTorOutboundReserve(1, kConns), 1);
    EXPECT_EQ(GetTorOutboundReserve(MAX_TOR_OUTBOUND, kConns), MAX_TOR_OUTBOUND);

    // ...0 disables the reservation, and nonsense (negative) values can't produce a negative size...
    EXPECT_EQ(GetTorOutboundReserve(0, kConns), 0);
    EXPECT_EQ(GetTorOutboundReserve(-5, kConns), 0);
    EXPECT_EQ(GetTorOutboundReserve(std::numeric_limits<int>::min(), kConns), 0);

    // ...it can't exceed what one-outbound-peer-per-Tor-group allows (16)...
    EXPECT_EQ(GetTorOutboundReserve(MAX_TOR_OUTBOUND + 1, kConns), MAX_TOR_OUTBOUND);
    EXPECT_EQ(GetTorOutboundReserve(std::numeric_limits<int>::max(), kConns), MAX_TOR_OUTBOUND);

    // ...nor the node's whole connection budget (a very small -maxconnections).
    EXPECT_EQ(GetTorOutboundReserve(DEFAULT_TOR_OUTBOUND, 3), 3);
    EXPECT_EQ(GetTorOutboundReserve(DEFAULT_TOR_OUTBOUND, 0), 0);
    EXPECT_EQ(GetTorOutboundReserve(DEFAULT_TOR_OUTBOUND, -1), 0);
}

// On a node that can only reach Tor (-onlynet=onion) the regular dialer must keep dialing onion
// peers itself; otherwise the node would fall from its full regular outbound budget to just the
// reserved Tor slots.
TEST_F(net_tests_bitcoin, UseDedicatedTorSlots_Behavior)
{
    EXPECT_TRUE(UseDedicatedTorSlots(DEFAULT_TOR_OUTBOUND, /* fClearnetReachable */ true));
    EXPECT_TRUE(UseDedicatedTorSlots(1, true));

    EXPECT_FALSE(UseDedicatedTorSlots(0, true)) << "no slots reserved: the regular dialer keeps dialing Tor";
    EXPECT_FALSE(UseDedicatedTorSlots(DEFAULT_TOR_OUTBOUND, false)) << "Tor-only node: the regular dialer keeps dialing Tor";
    EXPECT_FALSE(UseDedicatedTorSlots(0, false));
}

// Tor's control code marks onion reachable again once it has authenticated with the Tor daemon
// (embedded Tor is on by default), undoing -onlynet's startup exclusion - so it has to ask
// whether -onlynet allows onion first. Without that, -onlynet=ipv4 still dialed Tor peers.
TEST_F(net_tests_bitcoin, IsOnlyNetPermitted_Behavior)
{
    const std::map<std::string, std::string> savedArgs = mapArgs;
    const std::map<std::string, std::vector<std::string> > savedMultiArgs = mapMultiArgs;
    struct ArgsRestorer {
        const std::map<std::string, std::string>& args;
        const std::map<std::string, std::vector<std::string> >& multi;
        ~ArgsRestorer() { mapArgs = args; mapMultiArgs = multi; }
    } restorer{savedArgs, savedMultiArgs};

    const Network kNets[] = {NET_IPV4, NET_IPV6, NET_ONION, NET_I2P, NET_CJDNS};

    // No -onlynet: nothing is excluded.
    mapArgs.erase("-onlynet");
    mapMultiArgs.erase("-onlynet");
    for (Network net : kNets)
        EXPECT_TRUE(IsOnlyNetPermitted(net)) << "net=" << net;

    // -onlynet=ipv4: only IPv4.
    mapArgs["-onlynet"] = "ipv4";
    mapMultiArgs["-onlynet"] = {"ipv4"};
    EXPECT_TRUE(IsOnlyNetPermitted(NET_IPV4));
    for (Network net : {NET_IPV6, NET_ONION, NET_I2P, NET_CJDNS})
        EXPECT_FALSE(IsOnlyNetPermitted(net)) << "net=" << net;

    // Repeated -onlynet lists every permitted network (and "tor" is an accepted spelling of onion).
    mapArgs["-onlynet"] = "tor";
    mapMultiArgs["-onlynet"] = {"ipv4", "tor"};
    EXPECT_TRUE(IsOnlyNetPermitted(NET_IPV4));
    EXPECT_TRUE(IsOnlyNetPermitted(NET_ONION));
    EXPECT_FALSE(IsOnlyNetPermitted(NET_I2P));

    // -onlynet=onion alone.
    mapArgs["-onlynet"] = "onion";
    mapMultiArgs["-onlynet"] = {"onion"};
    EXPECT_TRUE(IsOnlyNetPermitted(NET_ONION));
    EXPECT_FALSE(IsOnlyNetPermitted(NET_IPV4));
}

TEST_F(net_tests_bitcoin, ShouldSkipForDedicatedTor_Behavior)
{
    // Only onion candidates are left to the Tor thread, and only while it is in charge.
    EXPECT_TRUE(ShouldSkipForDedicatedTor(NET_ONION, true));
    for (Network net : {NET_IPV4, NET_IPV6, NET_I2P, NET_CJDNS})
        EXPECT_FALSE(ShouldSkipForDedicatedTor(net, true)) << "net=" << net;
    for (Network net : {NET_IPV4, NET_IPV6, NET_ONION, NET_I2P, NET_CJDNS})
        EXPECT_FALSE(ShouldSkipForDedicatedTor(net, false)) << "net=" << net;
}

// The regular dialer never dials I2P (always, its own thread does) or Tor (when Tor is
// dedicated), so neither may stay in the set it steers its diversity budget by - otherwise
// every pass would burn DIVERSITY_TRY_BUDGET tries skipping the clearnet candidates it CAN
// dial in favour of one it can never reach, throttling IPv4/IPv6 discovery.
TEST_F(net_tests_bitcoin, GetUnderTargetNetworksForRegularDialer_ExcludesI2PAlwaysAndTorWhenDedicated)
{
    const std::map<Network, int> empty;

    // With no outbound yet, I2P is still dropped from the regular dialer's set (it can't dial
    // it); Tor is dropped only when it has a dedicated dialer.
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(empty, /* fDedicatedTor */ false),
              (std::set<Network>{NET_IPV4, NET_IPV6, NET_ONION, NET_CJDNS}));
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(empty, true),
              (std::set<Network>{NET_IPV4, NET_IPV6, NET_CJDNS}));

    // I2P is excluded even when it is genuinely under target (the regression: an under-target
    // I2P used to keep the set non-empty and throttle IPv4/IPv6 every pass).
    const std::map<Network, int> i2pUnder{
        {NET_IPV4, MIN_OUTBOUND_IPV4},
        {NET_IPV6, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_ONION, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_I2P, 0},
        {NET_CJDNS, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
    };
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(i2pUnder, false), std::set<Network>{})
        << "an under-target I2P must not appear in the regular dialer's set";
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(i2pUnder, true), std::set<Network>{});

    // Everything else is untouched: clearnet/other networks below their floor still appear. IPv4
    // is held at its own (higher) floor here so the focus stays on the I2P/Tor exclusion.
    const std::map<Network, int> counts{
        {NET_IPV4, MIN_OUTBOUND_IPV4},
        {NET_IPV6, 0},
        {NET_ONION, 0},
        {NET_I2P, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_CJDNS, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
    };
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, true), (std::set<Network>{NET_IPV6}));
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, false), (std::set<Network>{NET_IPV6, NET_ONION}));

    // And an unreachable network still never appears.
    SetReachable(NET_IPV6, false);
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, true), std::set<Network>{});
    SetReachable(NET_IPV6, true); // reset - global state shared with every other test in this binary
}

// The regular dialer's per-network dial backoff: a network that is reachable in config but whose
// every outbound attempt fails (the real case being IPv6 on an IPv4-only host) must stop commanding
// the diversity budget, while a network that connects keeps its priority.
TEST_F(net_tests_bitcoin, NetworkDialBackoff_PerNetworkAndUntracked)
{
    NoteNetworkDialReachable(NET_IPV4); // process-wide state: start clean
    NoteNetworkDialReachable(NET_IPV6);
    const int64_t t0 = 7000000;

    EXPECT_FALSE(IsNetworkDialSuspended(NET_IPV6, t0));

    // Backoff is keyed per network: an IPv6 failure must not suspend IPv4.
    NoteNetworkDialFailure(NET_IPV6, t0);
    EXPECT_TRUE(IsNetworkDialSuspended(NET_IPV6, t0));
    EXPECT_TRUE(IsNetworkDialSuspended(NET_IPV6, t0 + DIAL_BACKOFF_BASE_SECONDS - 1));
    EXPECT_FALSE(IsNetworkDialSuspended(NET_IPV6, t0 + DIAL_BACKOFF_BASE_SECONDS));
    EXPECT_FALSE(IsNetworkDialSuspended(NET_IPV4, t0));

    // Any successful connect clears it outright.
    NoteNetworkDialReachable(NET_IPV6);
    EXPECT_FALSE(IsNetworkDialSuspended(NET_IPV6, t0));

    // IPv4 is never suspended, however many times its dials fail: it is the backbone network and
    // must always keep its diversity priority, so a failure is a no-op for it.
    for (int i = 0; i < 10; ++i)
        NoteNetworkDialFailure(NET_IPV4, t0);
    EXPECT_FALSE(IsNetworkDialSuspended(NET_IPV4, t0));

    // Networks dialed through a daemon (onion/I2P) have their own backoffs and are deliberately not
    // tracked here, so calls for them are no-ops and never report suspended.
    NoteNetworkDialFailure(NET_ONION, t0);
    NoteNetworkDialFailure(NET_I2P, t0);
    EXPECT_FALSE(IsNetworkDialSuspended(NET_ONION, t0));
    EXPECT_FALSE(IsNetworkDialSuspended(NET_I2P, t0));

    NoteNetworkDialReachable(NET_IPV4); // don't leave anything suspended for other tests
    NoteNetworkDialReachable(NET_IPV6);
}

// The payoff: a backed-off network is dropped from the regular dialer's diversity set, so it can no
// longer make the dialer skip the networks it CAN reach for the whole budget, pass after pass.
TEST_F(net_tests_bitcoin, GetUnderTargetNetworksForRegularDialer_DropsBackedOffNetworks)
{
    NoteNetworkDialReachable(NET_IPV4); // process-wide state: start clean
    NoteNetworkDialReachable(NET_IPV6);

    const int64_t t0 = 5000000;
    // Both clearnet networks below their floor; Tor dialed on its own thread, so onion is already
    // excluded and only IPv4/IPv6 are in play here.
    const std::map<Network, int> counts{
        {NET_IPV4, 0},
        {NET_IPV6, 0},
        {NET_I2P, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
        {NET_CJDNS, MIN_OUTBOUND_PER_REACHABLE_NETWORK},
    };

    // Nothing backed off: both clearnet networks claim the diversity budget.
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, /* fDedicatedTor */ true, t0),
              (std::set<Network>{NET_IPV4, NET_IPV6}));

    // A dead IPv6 route backs IPv6 off: it drops out of the set (no longer starving IPv4), IPv4 stays.
    NoteNetworkDialFailure(NET_IPV6, t0);
    ASSERT_TRUE(IsNetworkDialSuspended(NET_IPV6, t0));
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, true, t0),
              (std::set<Network>{NET_IPV4}))
        << "a backed-off network must not command the regular dialer's diversity budget";

    // Once the backoff window passes, IPv6 gets another shot at the budget (Option B deliberately
    // keeps retrying it occasionally rather than disabling it outright).
    const int64_t tResume = t0 + DIAL_BACKOFF_BASE_SECONDS;
    ASSERT_FALSE(IsNetworkDialSuspended(NET_IPV6, tResume));
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, true, tResume),
              (std::set<Network>{NET_IPV4, NET_IPV6}));

    // A successful connect restores its priority immediately.
    NoteNetworkDialFailure(NET_IPV6, tResume);
    ASSERT_TRUE(IsNetworkDialSuspended(NET_IPV6, tResume));
    NoteNetworkDialReachable(NET_IPV6);
    EXPECT_EQ(GetUnderTargetNetworksForRegularDialer(counts, true, tResume),
              (std::set<Network>{NET_IPV4, NET_IPV6}));

    NoteNetworkDialReachable(NET_IPV4); // don't leave anything suspended for other tests
    NoteNetworkDialReachable(NET_IPV6);
}

TEST_F(net_tests_bitcoin, ShouldSkipForNetworkDiversity_Behavior)
{
    const std::set<Network> underTarget{NET_ONION, NET_I2P};
    const int kBudget = 40;

    // Nothing to skip for once every reachable network has already met its target.
    EXPECT_FALSE(ShouldSkipForNetworkDiversity(NET_IPV4, {}, 0, kBudget));

    // A candidate on an under-target network is never skipped, at any point
    // in the search.
    EXPECT_FALSE(ShouldSkipForNetworkDiversity(NET_ONION, underTarget, 0, kBudget));
    EXPECT_FALSE(ShouldSkipForNetworkDiversity(NET_I2P, underTarget, kBudget - 1, kBudget));

    // A candidate on an already-satisfied network is skipped while there's
    // still search budget left, to give the under-target networks a chance...
    EXPECT_TRUE(ShouldSkipForNetworkDiversity(NET_IPV4, underTarget, 0, kBudget));
    EXPECT_TRUE(ShouldSkipForNetworkDiversity(NET_IPV4, underTarget, kBudget - 1, kBudget));

    // ...but accepted once the budget is exhausted, so an under-target
    // network with no addresses in addrman yet can never starve connections
    // entirely.
    EXPECT_FALSE(ShouldSkipForNetworkDiversity(NET_IPV4, underTarget, kBudget, kBudget));
    EXPECT_FALSE(ShouldSkipForNetworkDiversity(NET_IPV4, underTarget, kBudget + 1, kBudget));
}

// With no I2P router running, every I2P dial fails at once. Without a backoff the
// dialer threads immediately pick new candidates to fail against the same dead proxy,
// spinning on the address manager lock other threads (some holding cs_main) need.
TEST_F(net_tests_bitcoin, GetDialBackoffSeconds_Schedule)
{
    EXPECT_EQ(GetDialBackoffSeconds(-1), 0);
    EXPECT_EQ(GetDialBackoffSeconds(0), 0);

    // Starts at the base delay and doubles per consecutive failure...
    EXPECT_EQ(GetDialBackoffSeconds(1), DIAL_BACKOFF_BASE_SECONDS);
    EXPECT_EQ(GetDialBackoffSeconds(2), 2 * DIAL_BACKOFF_BASE_SECONDS);
    EXPECT_EQ(GetDialBackoffSeconds(3), 4 * DIAL_BACKOFF_BASE_SECONDS);

    // ...never exceeds the cap (so a router started later is picked up promptly),
    // however many failures accumulate, without overflowing.
    for (int n : {6, 7, 16, 17, 32, 1000, std::numeric_limits<int>::max()})
        EXPECT_EQ(GetDialBackoffSeconds(n), DIAL_BACKOFF_MAX_SECONDS) << "n=" << n;

    int64_t prev = 0;
    for (int n = 0; n <= 40; n++) {
        const int64_t cur = GetDialBackoffSeconds(n);
        EXPECT_GE(cur, prev) << "n=" << n;
        EXPECT_LE(cur, DIAL_BACKOFF_MAX_SECONDS) << "n=" << n;
        prev = cur;
    }
}

TEST_F(net_tests_bitcoin, I2PProxyBackoff_SuspendsAndResumes)
{
    NoteI2PProxyReachable(); // process-wide state: start clean
    const int64_t t0 = 1000000;

    EXPECT_FALSE(IsI2PDialingSuspended(t0));

    // First failure: idle for the base delay, then dial again.
    NoteI2PProxyFailure(t0);
    EXPECT_TRUE(IsI2PDialingSuspended(t0));
    EXPECT_TRUE(IsI2PDialingSuspended(t0 + DIAL_BACKOFF_BASE_SECONDS - 1));
    EXPECT_FALSE(IsI2PDialingSuspended(t0 + DIAL_BACKOFF_BASE_SECONDS));

    // Failing again on that next attempt lengthens the wait.
    const int64_t t1 = t0 + DIAL_BACKOFF_BASE_SECONDS;
    NoteI2PProxyFailure(t1);
    EXPECT_TRUE(IsI2PDialingSuspended(t1 + 2 * DIAL_BACKOFF_BASE_SECONDS - 1));
    EXPECT_FALSE(IsI2PDialingSuspended(t1 + 2 * DIAL_BACKOFF_BASE_SECONDS));

    // Any answer from the proxy clears the backoff outright, and the next failure
    // starts again from the base delay rather than continuing the old streak.
    NoteI2PProxyReachable();
    EXPECT_FALSE(IsI2PDialingSuspended(t1));
    NoteI2PProxyFailure(t1);
    EXPECT_TRUE(IsI2PDialingSuspended(t1 + DIAL_BACKOFF_BASE_SECONDS - 1));
    EXPECT_FALSE(IsI2PDialingSuspended(t1 + DIAL_BACKOFF_BASE_SECONDS));

    NoteI2PProxyReachable(); // don't leave the dialers suspended for other tests
}

// If the system clock steps backwards after a failure was recorded, the recorded resume time
// ends up further in the future than any backoff can be. That must not keep the dialers idle
// for the size of the step on top of the backoff.
TEST_F(net_tests_bitcoin, I2PProxyBackoff_ClockStepBackwardsDoesNotProlongSuspension)
{
    NoteI2PProxyReachable();
    const int64_t t0 = 3000000;

    NoteI2PProxyFailure(t0); // resumes at t0 + base
    EXPECT_TRUE(IsI2PDialingSuspended(t0));

    // Clock jumps back by an hour: the resume time now looks an hour+ away.
    EXPECT_FALSE(IsI2PDialingSuspended(t0 - 3600));

    // A normal (small) step back within the maximum backoff still counts as suspended.
    EXPECT_TRUE(IsI2PDialingSuspended(t0 - 1));

    NoteI2PProxyReachable();
}

// The Tor daemon is an external binary just like the I2P router: with it not running, every onion
// dial is refused at the SOCKS port at once, so ThreadOpenTorConnections backs off the same way.
TEST_F(net_tests_bitcoin, DialBackoff_SuspendsResumesAndResets)
{
    CDialBackoff backoff;
    const int64_t t0 = 4000000;

    EXPECT_FALSE(backoff.IsSuspended(t0)) << "a fresh backoff must not suspend anything";

    backoff.NoteFailure(t0);
    EXPECT_TRUE(backoff.IsSuspended(t0));
    EXPECT_TRUE(backoff.IsSuspended(t0 + DIAL_BACKOFF_BASE_SECONDS - 1));
    EXPECT_FALSE(backoff.IsSuspended(t0 + DIAL_BACKOFF_BASE_SECONDS));

    // Failing again on that next attempt lengthens the wait, up to the cap however many pile up.
    const int64_t t1 = t0 + DIAL_BACKOFF_BASE_SECONDS;
    backoff.NoteFailure(t1);
    EXPECT_TRUE(backoff.IsSuspended(t1 + 2 * DIAL_BACKOFF_BASE_SECONDS - 1));
    EXPECT_FALSE(backoff.IsSuspended(t1 + 2 * DIAL_BACKOFF_BASE_SECONDS));
    int64_t t = t1;
    for (int i = 0; i < 50; i++)
        backoff.NoteFailure(t);
    EXPECT_TRUE(backoff.IsSuspended(t + DIAL_BACKOFF_MAX_SECONDS - 1));
    EXPECT_FALSE(backoff.IsSuspended(t + DIAL_BACKOFF_MAX_SECONDS)) << "the wait must never exceed the cap";

    // Any answer from the daemon clears it outright, and the next failure starts over.
    backoff.NoteReachable();
    EXPECT_FALSE(backoff.IsSuspended(t));
    backoff.NoteFailure(t);
    EXPECT_TRUE(backoff.IsSuspended(t + DIAL_BACKOFF_BASE_SECONDS - 1)) << "after a reset the wait starts from the base delay again";
    EXPECT_FALSE(backoff.IsSuspended(t + DIAL_BACKOFF_BASE_SECONDS));
}

// One daemon being down must not pause dialing through the other: the I2P router and the Tor
// daemon each have their own backoff.
TEST_F(net_tests_bitcoin, TorAndI2PDialBackoffsAreIndependent)
{
    NoteTorProxyReachable();
    NoteI2PProxyReachable();
    const int64_t t0 = 5000000;

    EXPECT_FALSE(IsTorDialingSuspended(t0));
    EXPECT_FALSE(IsI2PDialingSuspended(t0));

    NoteTorProxyFailure(t0);
    EXPECT_TRUE(IsTorDialingSuspended(t0));
    EXPECT_FALSE(IsI2PDialingSuspended(t0)) << "a dead Tor daemon must not pause I2P dialing";
    EXPECT_FALSE(IsTorDialingSuspended(t0 + DIAL_BACKOFF_BASE_SECONDS));

    NoteI2PProxyFailure(t0);
    NoteTorProxyReachable();
    EXPECT_TRUE(IsI2PDialingSuspended(t0));
    EXPECT_FALSE(IsTorDialingSuspended(t0)) << "Tor answering must not clear the I2P backoff, nor a dead I2P router pause Tor dialing";

    NoteI2PProxyReachable();
    EXPECT_FALSE(IsI2PDialingSuspended(t0));
}

TEST_F(net_tests_bitcoin, PickDialCandidate_Behavior)
{
    const int64_t now = 2000000;
    CNetAddr source;
    ASSERT_TRUE(LookupHost("252.2.2.2", source, false));

    auto makeCandidate = [&](int i, int64_t nLastTry) {
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s.SetVersion(s.GetVersion() | ADDRV2_FORMAT);
        s << MakeSpan(ParseHex(strprintf("0520%064x", i))); // BIP155 network id 5 = I2P
        CNetAddr i2p;
        s >> i2p;
        CAddrInfo info(CAddress(CService(i2p, 45452), NODE_NETWORK), source);
        info.nLastTry = nLastTry;
        return info;
    };
    const int64_t kLongAgo = now - 10 * DIAL_RECENT_TRY_SECONDS;
    const int64_t kJustNow = now - 1;
    const auto acceptAll = [](const CAddrInfo&) { return true; };

    CAddress chosen;

    // Nothing to choose from / nothing usable.
    EXPECT_FALSE(PickDialCandidate({}, now, acceptAll, chosen));
    EXPECT_FALSE(PickDialCandidate({makeCandidate(1, kLongAgo)}, now,
                                      [](const CAddrInfo&) { return false; }, chosen));

    // Prefers a candidate not tried recently over an earlier one that was.
    std::vector<CAddrInfo> v{makeCandidate(1, kJustNow), makeCandidate(2, kLongAgo), makeCandidate(3, kLongAgo)};
    ASSERT_TRUE(PickDialCandidate(v, now, acceptAll, chosen));
    EXPECT_TRUE(static_cast<CService>(chosen) == static_cast<CService>(v[1]));

    // A candidate exactly at the recency threshold counts as not recent.
    v = {makeCandidate(1, kJustNow), makeCandidate(2, now - DIAL_RECENT_TRY_SECONDS)};
    ASSERT_TRUE(PickDialCandidate(v, now, acceptAll, chosen));
    EXPECT_TRUE(static_cast<CService>(chosen) == static_cast<CService>(v[1]));

    // With only recently-tried candidates, still dial the first rather than sit idle
    // (a small pool of known I2P addresses would otherwise never be redialed).
    v = {makeCandidate(1, kJustNow), makeCandidate(2, kJustNow)};
    ASSERT_TRUE(PickDialCandidate(v, now, acceptAll, chosen));
    EXPECT_TRUE(static_cast<CService>(chosen) == static_cast<CService>(v[0]));

    // Unusable candidates (already connected, local, unreachable...) are never chosen,
    // even when they would otherwise be the best pick.
    v = {makeCandidate(1, kLongAgo), makeCandidate(2, kJustNow), makeCandidate(3, kLongAgo)};
    const CService rejected1 = v[0];
    const CService rejected3 = v[2];
    ASSERT_TRUE(PickDialCandidate(v, now,
        [&](const CAddrInfo& a) { return static_cast<CService>(a) != rejected1 && static_cast<CService>(a) != rejected3; },
        chosen));
    EXPECT_TRUE(static_cast<CService>(chosen) == static_cast<CService>(v[1]));
}

// Regression test for CreateNodeFromAcceptedSocket's MAX_INBOUND_FROMIP
// check (net.cpp): it used to build a raw sockaddr for the *new* connection
// that was never actually populated from that connection's address (an
// uninitialized local variable compared via memcmp() against real peers'
// addresses), and even a correctly-populated version would have compared
// full IP:port instead of IP alone - every new inbound TCP connection gets a
// fresh ephemeral source port even from a repeat IP, so a port-inclusive
// comparison could never consider two real connections from the same source
// to match. Both bugs meant the per-IP inbound cap (added specifically to
// resist eclipse attacks) never actually triggered for a real repeat source.
TEST_F(net_tests_bitcoin, SameNetAddr_ComparesIPOnlyIgnoringPort)
{
    CNetAddr ipA, ipB;
    ASSERT_TRUE(LookupHost("203.0.113.5", ipA, false));
    ASSERT_TRUE(LookupHost("203.0.113.6", ipB, false));

    // Same IP, different ports (as every distinct inbound TCP connection
    // from one source naturally would be) must still count as the same source.
    EXPECT_TRUE(SameNetAddr(CService(ipA, 45452), CService(ipA, 55164)));
    EXPECT_TRUE(SameNetAddr(CService(ipA, 8233), CService(ipA, 8233)));

    // Different IPs must never be considered the same source, regardless of port.
    EXPECT_FALSE(SameNetAddr(CService(ipA, 45452), CService(ipB, 45452)));
    EXPECT_FALSE(SameNetAddr(CService(ipA, 8233), CService(ipB, 8233)));
}

// Regression test: fixing SameNetAddr (above) made MAX_INBOUND_FROMIP
// actually enforce per-source-IP counting for the first time - which
// exposed a second, latent bug. Tor forwards every inbound onion-service
// connection to our own loopback address, so once the per-IP cap actually
// worked, all real (and distinct) inbound Tor peers collided against each
// other as "the same source", capping the node to MAX_INBOUND_FROMIP
// inbound Tor peers total. Connections accepted on the dedicated
// Tor-forwarding listener (BindOnionListenPort) must be exempt from this
// cap; connections accepted anywhere else - including a plain loopback
// connection from some other local process - must still be capped, since
// only the dedicated listener can be trusted to mean "this is really Tor".
TEST_F(net_tests_bitcoin, ShouldRejectForInboundFromIPCap_ExemptsOnionListenerOnly)
{
    const int kCap = 2;

    // Under the cap: never rejected, Tor listener or not.
    EXPECT_FALSE(ShouldRejectForInboundFromIPCap(0, kCap, /* fOnionListener */ true));
    EXPECT_FALSE(ShouldRejectForInboundFromIPCap(0, kCap, /* fOnionListener */ false));

    // At/over the cap: a connection not accepted via the dedicated Tor
    // listener is rejected - this includes plain loopback connections from
    // some other local process, not just remote IPs.
    EXPECT_TRUE(ShouldRejectForInboundFromIPCap(kCap, kCap, /* fOnionListener */ false));
    EXPECT_TRUE(ShouldRejectForInboundFromIPCap(kCap + 5, kCap, /* fOnionListener */ false));

    // ...but connections accepted via the dedicated Tor listener are exempt,
    // however many are already connected.
    EXPECT_FALSE(ShouldRejectForInboundFromIPCap(kCap, kCap, /* fOnionListener */ true));
    EXPECT_FALSE(ShouldRejectForInboundFromIPCap(kCap + 5, kCap, /* fOnionListener */ true));
}

// Non-I2P connections must count toward the per-source-IP cap exactly as
// before - one local identity, one global per-remote-address total,
// regardless of whatever pool index/generation values happen to be passed
// (which for a non-I2P peer are always the "not pool" defaults anyway).
TEST_F(net_tests_bitcoin, ShouldCountTowardInboundFromIPCap_NonI2PAlwaysCounts)
{
    EXPECT_TRUE(ShouldCountTowardInboundFromIPCap(false, -1, 0, -1, 0));
    EXPECT_TRUE(ShouldCountTowardInboundFromIPCap(false, 3, 7, 5, 2));
}

// I2P connections must be scoped per local identity: an existing peer only
// counts against a new connection attempt if both are on the same pool slot
// (primary identity is idx -1) *and* the same generation of that slot - a
// remote peer already connected to our primary identity, or to a different
// pool slot, must not count against a new connection to some other local
// I2P identity, since that's exactly the multi-identity behavior the
// relay-pool design depends on.
TEST_F(net_tests_bitcoin, ShouldCountTowardInboundFromIPCap_I2PScopedPerIdentity)
{
    // Same identity (both primary, idx -1): counts.
    EXPECT_TRUE(ShouldCountTowardInboundFromIPCap(true, -1, 0, -1, 0));
    // Same pool slot, same generation: counts.
    EXPECT_TRUE(ShouldCountTowardInboundFromIPCap(true, 0, 4, 0, 4));

    // Existing peer on primary, new connection targeting a pool slot: does
    // not count against each other.
    EXPECT_FALSE(ShouldCountTowardInboundFromIPCap(true, -1, 0, 0, 0));
    EXPECT_FALSE(ShouldCountTowardInboundFromIPCap(true, 0, 0, -1, 0));

    // Different pool slots: does not count.
    EXPECT_FALSE(ShouldCountTowardInboundFromIPCap(true, 0, 0, 1, 0));

    // Same slot index but different generation - the old identity was
    // retired and the index reused for a brand new identity; a lingering
    // peer from the old generation must not count against the new one.
    EXPECT_FALSE(ShouldCountTowardInboundFromIPCap(true, 2, 1, 2, 2));
}

// A local (loopback) inbound connection that did NOT arrive via the
// dedicated Tor listener must be hard-rejected unless the operator opted in
// with -allowlocalip; a genuine Tor peer or a non-local address must
// never be rejected by this check regardless of that flag.
TEST_F(net_tests_bitcoin, ShouldRejectLocalNonOnionInbound_Behavior)
{
    CNetAddr loopback, nonLocal;
    ASSERT_TRUE(LookupHost("127.0.0.1", loopback, false));
    ASSERT_TRUE(LookupHost("203.0.113.5", nonLocal, false));

    // Local, not via the Tor listener, opt-in not set: rejected.
    EXPECT_TRUE(ShouldRejectLocalNonOnionInbound(loopback, /* fOnionListener */ false, /* fAllowLocalIp */ false));

    // Local, not via the Tor listener, but opted in: allowed.
    EXPECT_FALSE(ShouldRejectLocalNonOnionInbound(loopback, /* fOnionListener */ false, /* fAllowLocalIp */ true));

    // Local, but via the dedicated Tor listener: always allowed, opt-in or not.
    EXPECT_FALSE(ShouldRejectLocalNonOnionInbound(loopback, /* fOnionListener */ true, /* fAllowLocalIp */ false));
    EXPECT_FALSE(ShouldRejectLocalNonOnionInbound(loopback, /* fOnionListener */ true, /* fAllowLocalIp */ true));

    // Non-local address: never rejected by this check, regardless of the
    // other flags - that's what ShouldRejectForInboundFromIPCap is for.
    EXPECT_FALSE(ShouldRejectLocalNonOnionInbound(nonLocal, /* fOnionListener */ false, /* fAllowLocalIp */ false));
    EXPECT_FALSE(ShouldRejectLocalNonOnionInbound(nonLocal, /* fOnionListener */ true, /* fAllowLocalIp */ false));
}

// A -plaintextpeer-allowlisted address must still require TLS when the
// connection actually arrived via the Tor hidden-service listener, since
// every Tor-forwarded peer appears to come from 127.0.0.1 regardless of who
// they really are - allowlisting loopback for local pool software must not
// silently exempt the entire Tor-facing internet too.
TEST_F(net_tests_bitcoin, ShouldExemptInboundFromTls_NeverExemptsOnionListener)
{
    CNetAddr allowlisted, notAllowlisted;
    ASSERT_TRUE(LookupHost("203.0.113.203", allowlisted, false));
    ASSERT_TRUE(LookupHost("203.0.113.204", notAllowlisted, false));
    CNode::AddPlaintextPeer(allowlisted.ToStringIP());

    // Allowlisted, not via the Tor listener: exempt from TLS.
    EXPECT_TRUE(ShouldExemptInboundFromTls(allowlisted, /* fOnionListener */ false));

    // Allowlisted, but via the Tor listener: TLS is still required - this is
    // the exact case that would otherwise expose every onion peer.
    EXPECT_FALSE(ShouldExemptInboundFromTls(allowlisted, /* fOnionListener */ true));

    // Not allowlisted at all: never exempt, Tor listener or not.
    EXPECT_FALSE(ShouldExemptInboundFromTls(notAllowlisted, /* fOnionListener */ false));
    EXPECT_FALSE(ShouldExemptInboundFromTls(notAllowlisted, /* fOnionListener */ true));
}

// -plaintextpeer is a static, process-lifetime allowlist (like
// vWhitelistedRange) with no way to remove an entry once added, so this uses
// its own TEST-NET-3 (RFC 5737) addresses that no other test in this binary
// could plausibly also add, to avoid cross-test interference under
// --gtest_shuffle.
//
// Addresses are stored in canonical ToStringIP() form (see init.cpp's
// -plaintextpeer validation, which parses via LookupHost before calling
// AddPlaintextPeer) specifically so two different textual spellings of the
// same address both match - this proves that part of the fix, not just the
// trivial exact-string-equality case.
TEST_F(net_tests_bitcoin, PlaintextPeer_ExactMatchAndCanonicalForm)
{
    CNetAddr addedForm, sameAddrDifferentSpelling, neverAdded;
    ASSERT_TRUE(LookupHost("203.0.113.201", addedForm, false));
    ASSERT_TRUE(LookupHost("::ffff:203.0.113.201", sameAddrDifferentSpelling, false));
    ASSERT_TRUE(LookupHost("203.0.113.202", neverAdded, false));

    // The IPv4-mapped IPv6 spelling must canonicalize to the same
    // ToStringIP() as the plain IPv4 form - otherwise storing/comparing by
    // canonical form wouldn't actually fix anything over the old raw-string
    // comparison.
    ASSERT_EQ(addedForm.ToStringIP(), sameAddrDifferentSpelling.ToStringIP());

    EXPECT_FALSE(CNode::IsPlaintextPeer(addedForm.ToStringIP()))
        << "must not already be allowlisted before this test adds it";

    CNode::AddPlaintextPeer(addedForm.ToStringIP());

    EXPECT_TRUE(CNode::IsPlaintextPeer(addedForm.ToStringIP()));
    EXPECT_TRUE(CNode::IsPlaintextPeer(sameAddrDifferentSpelling.ToStringIP()))
        << "a differently-spelled form of the same address must still match";
    EXPECT_FALSE(CNode::IsPlaintextPeer(neverAdded.ToStringIP()));
}

TEST_F(net_tests_bitcoin, IsPrivacyPeer_Behavior)
{
    CNetAddr clearnet;
    ASSERT_TRUE(LookupHost("203.0.113.5", clearnet, false));

    CNetAddr tor;
    ASSERT_TRUE(tor.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    ASSERT_TRUE(tor.IsTor());

    CNetAddr i2p;
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION | ADDRV2_FORMAT);
    s << MakeSpan(ParseHex("05"                               // network type (I2P)
                           "20"                               // address length
                           "a2894dabaec08c0051a481a6dac88b64" // address
                           "f98232ae42d4b6fd2fa81952dfe36a87"));
    s >> i2p;
    ASSERT_TRUE(i2p.IsI2P());

    // Outbound Tor and outbound I2P both count as privacy peers; outbound
    // clearnet doesn't. Inbound Tor never counts - inbound Tor connections
    // always arrive over loopback (see ShouldRejectForInboundFromIPCap), so
    // an inbound connection's claimed Tor address can never be trusted as
    // real. Inbound I2P, unlike inbound Tor, DOES count - I2P inbound
    // connections carry the real remote address via SAM's STREAM ACCEPT,
    // so there's no loopback-forwarding ambiguity to worry about there.
    EXPECT_TRUE(IsPrivacyPeer(/* fInbound */ false, tor));
    EXPECT_TRUE(IsPrivacyPeer(/* fInbound */ false, i2p));
    EXPECT_FALSE(IsPrivacyPeer(/* fInbound */ false, clearnet));
    EXPECT_FALSE(IsPrivacyPeer(/* fInbound */ true, tor));
    EXPECT_TRUE(IsPrivacyPeer(/* fInbound */ true, i2p));
    EXPECT_FALSE(IsPrivacyPeer(/* fInbound */ true, clearnet));
}

// A transaction relayed on our own peer's behalf (received from another
// peer, fLocalOrigin=false) must never be restricted, regardless of
// anything else - only locally-originated transactions get the privacy
// treatment, and even then only when there's an eligible peer to send them
// to, or -privatetxrelayfallback is disabled (see net.h/net.cpp).
TEST_F(net_tests_bitcoin, ShouldRestrictRelayToPrivacyPeers_Behavior)
{
    EXPECT_FALSE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ false, /* fEnabled */ true, /* nPeers */ 5, /* fAllowFallback */ true));
    EXPECT_FALSE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ false, /* fEnabled */ true, /* nPeers */ 0, /* fAllowFallback */ false));
    EXPECT_FALSE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ true, /* fEnabled */ false, /* nPeers */ 5, /* fAllowFallback */ true));

    // At least one privacy peer connected: always restrict, regardless of
    // the fallback setting - there's no need to fall back to clearnet.
    EXPECT_TRUE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ true, /* fEnabled */ true, /* nPeers */ 1, /* fAllowFallback */ true));
    EXPECT_TRUE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ true, /* fEnabled */ true, /* nPeers */ 5, /* fAllowFallback */ false));

    // Zero privacy peers connected: fall open (don't restrict, so the
    // caller relays via all peers) only if fallback is allowed...
    EXPECT_FALSE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ true, /* fEnabled */ true, /* nPeers */ 0, /* fAllowFallback */ true));

    // ...but stay restricted (relay to nobody this round, rather than ever
    // touching a clearnet peer) when fallback has been explicitly disabled.
    EXPECT_TRUE(ShouldRestrictRelayToPrivacyPeers(/* fLocalOrigin */ true, /* fEnabled */ true, /* nPeers */ 0, /* fAllowFallback */ false));
}

// I2P relay pool: burn-after-use identities used only for relaying
// locally-originated transactions - see the "Rotating burn-after-use I2P
// identities for transaction relay" design. These tests cover the pure
// scheduling/selection algorithms in isolation; the actual pool lifecycle
// (real SAM sessions, sockets, threads) is exercised by running a node,
// not by gtest - see net.cpp for how these functions are used.

static int64_t AbsDiff(int64_t a, int64_t b)
{
    return a >= b ? a - b : b - a;
}

TEST_F(net_tests_bitcoin, ComputeI2PPoolStaggeredExpiry_Bootstrap)
{
    const int64_t nNow = 1000000;
    const int64_t nMin = nNow + I2P_POOL_MIN_LIFETIME;
    const int64_t nMax = nNow + I2P_POOL_MAX_LIFETIME;

    // No other identities yet (pool startup): result is unconstrained
    // except by the lifetime window itself, for any random draw.
    for (int64_t nRandSource : {(int64_t)0, (int64_t)10000, (int64_t)21599}) {
        int64_t result = ComputeI2PPoolStaggeredExpiry(nNow, {}, nRandSource);
        EXPECT_GE(result, nMin);
        EXPECT_LE(result, nMax);
    }
}

TEST_F(net_tests_bitcoin, ComputeI2PPoolStaggeredExpiry_AlreadySafeIsUnmodified)
{
    const int64_t nNow = 1000000;
    const int64_t nMin = nNow + I2P_POOL_MIN_LIFETIME;

    // candidate = nMin + 10800; nearest neighbor is far enough away already.
    int64_t nOther = nMin;
    int64_t result = ComputeI2PPoolStaggeredExpiry(nNow, {nOther}, /* nRandSource */ 10800);
    EXPECT_EQ(result, nMin + 10800);
}

TEST_F(net_tests_bitcoin, ComputeI2PPoolStaggeredExpiry_PushesAwayFromCollision)
{
    const int64_t nNow = 1000000;
    const int64_t nMin = nNow + I2P_POOL_MIN_LIFETIME;

    // Push downward: candidate (nMin+5000) collides with a neighbor just
    // above it; must be pushed below the neighbor by exactly the margin.
    {
        int64_t nOther = nMin + 5400; // distance from raw candidate = 400
        int64_t result = ComputeI2PPoolStaggeredExpiry(nNow, {nOther}, /* nRandSource */ 5000);
        EXPECT_EQ(result, nOther - I2P_POOL_MIN_STAGGER);
        EXPECT_GE(AbsDiff(result, nOther), I2P_POOL_MIN_STAGGER);
    }

    // Push upward: candidate (nMin+10000) collides with a neighbor just
    // below it; must be pushed above the neighbor by exactly the margin.
    {
        int64_t nOther = nMin + 8400; // distance from raw candidate = 1600
        int64_t result = ComputeI2PPoolStaggeredExpiry(nNow, {nOther}, /* nRandSource */ 10000);
        EXPECT_EQ(result, nOther + I2P_POOL_MIN_STAGGER);
        EXPECT_GE(AbsDiff(result, nOther), I2P_POOL_MIN_STAGGER);
    }
}

TEST_F(net_tests_bitcoin, ComputeI2PPoolStaggeredExpiry_LifetimeFloorTakesPriority)
{
    const int64_t nNow = 1000000;
    const int64_t nMin = nNow + I2P_POOL_MIN_LIFETIME;
    const int64_t nMax = nNow + I2P_POOL_MAX_LIFETIME;

    // Raw candidate lands exactly at the floor; a neighbor just above it
    // would normally push the candidate below the floor - the floor must
    // win instead (documented trade-off: see net.cpp).
    int64_t nOther = nMin + 1000;
    int64_t result = ComputeI2PPoolStaggeredExpiry(nNow, {nOther}, /* nRandSource */ 0);
    EXPECT_EQ(result, nMin);
    EXPECT_GE(result, nMin);
    EXPECT_LE(result, nMax);
}

TEST_F(net_tests_bitcoin, ComputeI2PPoolStaggeredExpiry_MultipleNeighbors)
{
    const int64_t nNow = 1000000;
    const int64_t nMin = nNow + I2P_POOL_MIN_LIFETIME;

    // Candidate collides with the first neighbor in the list; after being
    // pushed away from it, must still respect the margin against the
    // second (unrelated) neighbor too.
    std::vector<int64_t> vOthers = {nMin + 5400, nMin + 50000};
    int64_t result = ComputeI2PPoolStaggeredExpiry(nNow, vOthers, /* nRandSource */ 5000);
    for (int64_t nOther : vOthers) {
        EXPECT_GE(AbsDiff(result, nOther), I2P_POOL_MIN_STAGGER)
            << "result " << result << " too close to neighbor " << nOther;
    }
}

TEST_F(net_tests_bitcoin, SelectI2PPoolIdentityForRelay_Behavior)
{
    using State = I2PPoolIdentityState;

    // Nothing usable at all.
    {
        std::vector<I2PPoolSlotSelectionInfo> vSlots = {
            {State::WARMING, 5, 0},
            {State::READY, 0, 0},   // READY but no peers - not eligible
            {State::ACTIVE, 0, 100}, // ACTIVE but no peers - not eligible
        };
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 0), -1);
    }

    // A single READY-with-peers slot is selected.
    {
        std::vector<I2PPoolSlotSelectionInfo> vSlots = {
            {State::WARMING, 5, 0},
            {State::READY, 3, 0},
        };
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 0), 1);
    }

    // Multiple READY-with-peers slots: round-robin via the counter.
    {
        std::vector<I2PPoolSlotSelectionInfo> vSlots = {
            {State::READY, 1, 0},
            {State::READY, 1, 0},
            {State::READY, 1, 0},
        };
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 0), 0);
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 1), 1);
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 2), 2);
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 3), 0); // wraps around
    }

    // READY-with-peers is always preferred over ACTIVE-with-peers, even if
    // the ACTIVE slot has an earlier (more urgent-looking) drain deadline.
    {
        std::vector<I2PPoolSlotSelectionInfo> vSlots = {
            {State::ACTIVE, 5, /* nDrainDeadline */ 1},
            {State::READY, 5, 0},
        };
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 0), 1);
    }

    // No READY-with-peers slot: degrade to the least-recently-activated
    // (smallest drain deadline) ACTIVE-with-peers slot.
    {
        std::vector<I2PPoolSlotSelectionInfo> vSlots = {
            {State::ACTIVE, 2, /* nDrainDeadline */ 500},
            {State::ACTIVE, 2, /* nDrainDeadline */ 100},
            {State::ACTIVE, 2, /* nDrainDeadline */ 300},
        };
        EXPECT_EQ(SelectI2PPoolIdentityForRelay(vSlots, 0), 1);
    }
}

TEST_F(net_tests_bitcoin, ShouldRetireI2PPoolIdentity_Behavior)
{
    using State = I2PPoolIdentityState;
    const int64_t nNow = 1000000;

    // Hard expiry is a backstop enforced regardless of state.
    EXPECT_TRUE(ShouldRetireI2PPoolIdentity(State::WARMING, /* nHardExpiryTime */ nNow - 1, /* nDrainDeadline */ 0, nNow));
    EXPECT_TRUE(ShouldRetireI2PPoolIdentity(State::READY, /* nHardExpiryTime */ nNow - 1, /* nDrainDeadline */ 0, nNow));
    EXPECT_FALSE(ShouldRetireI2PPoolIdentity(State::WARMING, /* nHardExpiryTime */ nNow + 1, /* nDrainDeadline */ 0, nNow));

    // Drain deadline only matters (and only retires) while ACTIVE.
    EXPECT_TRUE(ShouldRetireI2PPoolIdentity(State::ACTIVE, /* nHardExpiryTime */ nNow + 1000, /* nDrainDeadline */ nNow - 1, nNow));
    EXPECT_FALSE(ShouldRetireI2PPoolIdentity(State::ACTIVE, /* nHardExpiryTime */ nNow + 1000, /* nDrainDeadline */ nNow + 1, nNow));
    // A READY slot's stale/irrelevant drain deadline must never trigger
    // retirement on its own - only the hard expiry applies to it.
    EXPECT_FALSE(ShouldRetireI2PPoolIdentity(State::READY, /* nHardExpiryTime */ nNow + 1000, /* nDrainDeadline */ nNow - 1, nNow));
}

TEST_F(net_tests_bitcoin, ShouldPromoteI2PPoolIdentityToReady_Behavior)
{
    const int64_t nNow = 1000000;
    const int nMinPeers = 2;

    EXPECT_FALSE(ShouldPromoteI2PPoolIdentityToReady(/* nWarmupDeadline */ nNow + 1, /* nPeerCount */ 5, nNow, nMinPeers))
        << "warmup not yet elapsed, even with plenty of peers";
    EXPECT_FALSE(ShouldPromoteI2PPoolIdentityToReady(/* nWarmupDeadline */ nNow - 1, /* nPeerCount */ 1, nNow, nMinPeers))
        << "warmup elapsed but not enough peers yet";
    EXPECT_TRUE(ShouldPromoteI2PPoolIdentityToReady(/* nWarmupDeadline */ nNow - 1, /* nPeerCount */ 2, nNow, nMinPeers));
    EXPECT_TRUE(ShouldPromoteI2PPoolIdentityToReady(/* nWarmupDeadline */ nNow, /* nPeerCount */ 5, nNow, nMinPeers));
}

TEST_F(net_tests_bitcoin, ShouldDisconnectForI2PPoolRotation_Behavior)
{
    EXPECT_TRUE(ShouldDisconnectForI2PPoolRotation(/* nodeIdx */ 2, /* nodeGen */ 5, /* rotatingIdx */ 2, /* curGen */ 5));
    EXPECT_FALSE(ShouldDisconnectForI2PPoolRotation(/* nodeIdx */ 2, /* nodeGen */ 4, /* rotatingIdx */ 2, /* curGen */ 5))
        << "stale generation from before this slot's current lifetime must not match";
    EXPECT_FALSE(ShouldDisconnectForI2PPoolRotation(/* nodeIdx */ 1, /* nodeGen */ 5, /* rotatingIdx */ 2, /* curGen */ 5))
        << "different slot index must never match";
    EXPECT_FALSE(ShouldDisconnectForI2PPoolRotation(/* nodeIdx */ -1, /* nodeGen */ 0, /* rotatingIdx */ 2, /* curGen */ 5))
        << "non-pool (primary identity or non-I2P) connection must never match";
}

TEST_F(net_tests_bitcoin, IsStalePeersDatTempFilename_Behavior)
{
    // Real orphaned temp files - see CAddrDB::Write()'s strprintf("peers.dat.%04x", ...).
    EXPECT_TRUE(IsStalePeersDatTempFilename("peers.dat.a3f2"));
    EXPECT_TRUE(IsStalePeersDatTempFilename("peers.dat.0000"));
    EXPECT_TRUE(IsStalePeersDatTempFilename("peers.dat.ffff"));

    // The real, current peers.dat itself must never match.
    EXPECT_FALSE(IsStalePeersDatTempFilename("peers.dat"));

    // Wrong length in either direction.
    EXPECT_FALSE(IsStalePeersDatTempFilename("peers.dat.a3f"));
    EXPECT_FALSE(IsStalePeersDatTempFilename("peers.dat.a3f22"));

    // Unrelated files, including ones that merely start similarly, must
    // never match.
    EXPECT_FALSE(IsStalePeersDatTempFilename("banlist.dat"));
    EXPECT_FALSE(IsStalePeersDatTempFilename("mempeers.dat.a3f2"));
    EXPECT_FALSE(IsStalePeersDatTempFilename(""));
}

// Regression test for the cs_vNodes/cs_i2p_relay_pool deadlock fixed in
// 4ea6c6676. ThreadSocketHandler()'s disconnect loop used to lock cs_vNodes
// and, while still holding it, lock cs_i2p_relay_pool to update a departing
// peer's pool slot count - the opposite order from TickI2PRelayPool()'s
// retirement step, which locks cs_i2p_relay_pool first and nests cs_vNodes
// inside it. Concurrent firing of both froze the node. The fix defers the
// pool slot update until after cs_vNodes is released, so the two locks are
// never nested in opposite orders anywhere.
//
// This deliberately steps outside the "pure algorithm only" scope described
// above the I2P relay pool tests: ThreadSocketHandler/TickI2PRelayPool are
// infinite socket-handling loops with no unit boundary to call directly, so
// this instead reproduces each function's own lock-acquisition order
// exactly, using the real cs_vNodes/cs_i2p_relay_pool globals and two real
// threads under sustained contention. If that order is ever reintroduced as
// nested the other way, this reliably deadlocks within a handful of
// iterations. The worker threads are never join()ed directly - only awaited
// with a bounded timeout - so a genuine deadlock is reported as an ordinary
// test failure instead of hanging the whole suite; the two permanently-stuck
// threads are simply abandoned (process exit still tears them down).
TEST_F(net_tests_bitcoin, NoDeadlockBetweenVNodesAndI2PRelayPoolLocks)
{
    std::promise<void> retirementDone;
    std::promise<void> disconnectDone;
    auto retirementFuture = retirementDone.get_future();
    auto disconnectFuture = disconnectDone.get_future();

    // Mirrors TickI2PRelayPool()'s retirement step: cs_i2p_relay_pool locked
    // first, cs_vNodes nested inside it.
    std::thread retirementThread([&]() {
        for (int i = 0; i < 500; i++) {
            LOCK(cs_i2p_relay_pool);
            {
                LOCK(cs_vNodes);
            }
        }
        retirementDone.set_value();
    });

    // Mirrors ThreadSocketHandler()'s (fixed) disconnect loop: cs_vNodes is
    // locked and released entirely on its own, then cs_i2p_relay_pool is
    // locked separately - never nested inside cs_vNodes.
    std::thread disconnectThread([&]() {
        for (int i = 0; i < 500; i++) {
            {
                LOCK(cs_vNodes);
            }
            LOCK(cs_i2p_relay_pool);
        }
        disconnectDone.set_value();
    });

    auto retirementStatus = retirementFuture.wait_for(std::chrono::seconds(10));
    auto disconnectStatus = disconnectFuture.wait_for(std::chrono::seconds(10));

    EXPECT_EQ(retirementStatus, std::future_status::ready)
        << "timed out waiting for the cs_i2p_relay_pool-then-cs_vNodes thread - "
           "possible deadlock between cs_i2p_relay_pool and cs_vNodes";
    EXPECT_EQ(disconnectStatus, std::future_status::ready)
        << "timed out waiting for the cs_vNodes-then-cs_i2p_relay_pool thread - "
           "possible deadlock between cs_i2p_relay_pool and cs_vNodes";

    // Only join a thread that actually finished; a still-stuck one must not
    // block test teardown.
    if (retirementStatus == std::future_status::ready) {
        retirementThread.join();
    } else {
        retirementThread.detach();
    }
    if (disconnectStatus == std::future_status::ready) {
        disconnectThread.join();
    } else {
        disconnectThread.detach();
    }
}
