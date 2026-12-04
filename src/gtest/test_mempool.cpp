// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <gtest/gtest.h>
#include <gtest/gtest-spi.h>

#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "main.h"
#include "primitives/transaction.h"
#include "txmempool.h"
#include "policy/fees.h"
#include "util.h"

#include "gtest/gtestutils.h"

// AcceptToMemoryPool() acceptance-policy tests: checks the specific rejection
// reasons returned for invalid/non-standard/already-known transactions, plus
// a priority-overflow regression case. Complementary to test_mempool_bitcoin.cpp,
// which covers CTxMemPool's container mechanics (remove/cascade, indexing).
//
// AcceptToMemoryPool() reads the global pcoinsTip directly (via CCoinsViewMemPool) to
// check view.HaveCoins(); it's null by default (or left dangling by an earlier test in
// the same process that deleted its own pcoinsTip without re-nulling it), causing a
// null-pointer crash. Call this at the start of any test that reaches AcceptToMemoryPool
// to point pcoinsTip at an always-empty view (GTestCoinsViewDB's HaveCoins() returns
// false), so these tests reach their intended rejection reasons instead of crashing or
// short-circuiting on "already have coins". Static duration: static init order across
// translation units is unspecified, and pcoinsTip is mutated by other tests at runtime,
// so this must be (re-)assigned explicitly rather than relying on static initialization.
static void EnsureEmptyPcoinsTip() {
    static GTestCoinsViewDB baseView;
    static CCoinsViewCache view(&baseView);
    pcoinsTip = &view;
}

// Like EnsureEmptyPcoinsTip, but recognizes GetValidTransaction()'s two hardcoded
// input prevout hashes (...0...01, ...0...02) as existing, unspent, single-output
// coins - needed by tests whose tx actually reaches AcceptToMemoryPool's "do all
// inputs exist" check and is meant to be rejected by a later, specific rule rather
// than a generic missing-inputs short-circuit. Still reports false for any other
// hash (in particular the transaction's own hash), so the "already have coins"
// check above it doesn't false-positive.
//
// GetBestBlock() must resolve to a real mapBlockIndex entry: ContextualCheckInputs
// -> GetSpendHeight() does mapBlockIndex.find(inputs.GetBestBlock())->second
// unconditionally, so an unresolvable hash (e.g. the null hash) segfaults on the
// end() iterator. EnsurePcoinsTipWithValidInputs() below sets up a matching fake
// tip once and this class just reports its hash.
class FakeCoinsViewValidInputs : public CCoinsView {
public:
    uint256 tipHash;

    // CCoinsViewCache::HaveCoins()/FetchCoins() consult GetCoins(), not HaveCoins()
    // directly - the hash check has to live here for it to actually take effect.
    bool GetCoins(const uint256 &txid, CCoins &coins) const {
        if (txid != uint256S("0000000000000000000000000000000000000000000000000000000000000001") &&
            txid != uint256S("0000000000000000000000000000000000000000000000000000000000000002")) {
            return false;
        }
        CCoins newCoins;
        newCoins.vout.resize(1);
        newCoins.vout[0].nValue = COIN;
        // GetValidTransaction()'s vin scriptSigs are empty, so the matching
        // scriptPubKey needs to require no unlocking data at all to pass real
        // script verification in ContextualCheckInputs.
        newCoins.vout[0].scriptPubKey = CScript() << OP_TRUE;
        newCoins.nHeight = 1;
        coins.swap(newCoins);
        return true;
    }
    bool HaveCoins(const uint256 &txid) const {
        return txid == uint256S("0000000000000000000000000000000000000000000000000000000000000001") ||
               txid == uint256S("0000000000000000000000000000000000000000000000000000000000000002");
    }
    uint256 GetBestBlock() const { return tipHash; }
    uint256 GetBestAnchor(ShieldedType type) const { uint256 a; return a; }
};

static void EnsurePcoinsTipWithValidInputs() {
    static FakeCoinsViewValidInputs baseView;
    static CCoinsViewCache view(&baseView);
    static CBlockIndex* fakeTip = nullptr;
    // A test that unloads the block index frees every entry in mapBlockIndex,
    // this one included, so look it up again rather than trusting the pointer.
    BlockMap::iterator it = fakeTip == nullptr ? mapBlockIndex.end() : mapBlockIndex.find(baseView.tipHash);
    if (it == mapBlockIndex.end() || it->second != fakeTip) {
        CBlock block;
        fakeTip = new CBlockIndex(block);
        fakeTip->nHeight = 1;
        baseView.tipHash = block.GetHash();
        mapBlockIndex[baseView.tipHash] = fakeTip;
    }
    chainActive.SetTip(fakeTip);
    pcoinsTip = &view;
}

// Subclass of CTransaction which doesn't call UpdateHash when constructing
// from a CMutableTransaction. This enables us to create a CTransaction with
// bad values (e.g. nVersion=0) which normally trigger an exception (now routed
// through the Rust digest FFI) during construction, so the intended downstream
// consensus-level rejection can be exercised instead.
class UNSAFE_CTransaction : public CTransaction {
    public:
        UNSAFE_CTransaction(const CMutableTransaction &tx) : CTransaction(tx, true) {}
};

static void CreateJoinSplitSignature(CMutableTransaction& mtx, uint32_t consensusBranchId) {
    // Generate an ephemeral keypair.
    uint256 joinSplitPubKey;
    unsigned char joinSplitPrivKey[crypto_sign_SECRETKEYBYTES];
    crypto_sign_keypair(joinSplitPubKey.begin(), joinSplitPrivKey);
    mtx.joinSplitPubKey = joinSplitPubKey;

    // Compute the correct hSig.
    // TODO: #966.
    static const uint256 one(uint256S("0000000000000000000000000000000000000000000000000000000000000001"));
    // Empty output script.
    CScript scriptCode;
    CTransaction signTx(mtx);
    std::vector<CTxOut> allPrevOutputs;
    PrecomputedTransactionData txdata(signTx, allPrevOutputs);
    uint256 dataToBeSigned = SignatureHash(scriptCode, signTx, NOT_AN_INPUT, SIGHASH_ALL, 0, consensusBranchId, txdata);
    if (dataToBeSigned == one) {
        throw std::runtime_error("SignatureHash failed");
    }

    // Add the signature
    assert(crypto_sign_detached(&mtx.joinSplitSig[0], NULL,
                         dataToBeSigned.begin(), 32,
                         joinSplitPrivKey
                        ) == 0);
}

CMutableTransaction GetValidTransaction() {
    uint32_t consensusBranchId = SPROUT_BRANCH_ID;

    CMutableTransaction mtx;
    mtx.vin.resize(2);
    mtx.vin[0].prevout.hash = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    mtx.vin[0].prevout.n = 0;
    mtx.vin[1].prevout.hash = uint256S("0000000000000000000000000000000000000000000000000000000000000002");
    mtx.vin[1].prevout.n = 0;
    mtx.vout.resize(2);
    // mtx.vout[0].scriptPubKey =
    mtx.vout[0].nValue = 0;
    mtx.vout[1].nValue = 0;
    mtx.vjoinsplit.resize(2);
    mtx.vjoinsplit[0].nullifiers.at(0) = uint256S("0000000000000000000000000000000000000000000000000000000000000000");
    mtx.vjoinsplit[0].nullifiers.at(1) = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    mtx.vjoinsplit[1].nullifiers.at(0) = uint256S("0000000000000000000000000000000000000000000000000000000000000002");
    mtx.vjoinsplit[1].nullifiers.at(1) = uint256S("0000000000000000000000000000000000000000000000000000000000000003");

    CreateJoinSplitSignature(mtx, consensusBranchId);
    return mtx;
}

// Fake the input of transaction 5295156213414ed77f6e538e7e8ebe14492156906b9fe995b242477818789364
// - 532639cc6bebed47c1c69ae36dd498c68a012e74ad12729adbd3dbb56f8f3f4a, 0
class FakeCoinsViewDB : public CCoinsView {
public:
    FakeCoinsViewDB() {}

    bool GetSproutAnchorAt(const uint256 &rt, SproutMerkleTree &tree) const {
        return false;
    }

    bool GetSaplingFrontierAnchorAt(const uint256 &rt, SaplingMerkleFrontier &tree) const {
        return false;
    }

     bool GetIronwoodFrontierAnchorAt(const uint256 &rt, IronwoodMerkleFrontier &tree) const {
        return false;
    }

    bool GetNullifier(const uint256 &nf, ShieldedType type) const {
        return false;
    }

    bool GetCoins(const uint256 &txid, CCoins &coins) const {
        CTxOut txOut;
        txOut.nValue = 4288035;
        CCoins newCoins;
        newCoins.vout.resize(2);
        newCoins.vout[0] = txOut;
        newCoins.nHeight = 92045;
        coins.swap(newCoins);
        return true;
    }

    bool HaveCoins(const uint256 &txid) const {
        return true;
    }

    uint256 GetBestBlock() const {
        uint256 a;
        return a;
    }

    uint256 GetBestAnchor(ShieldedType type) const {
        uint256 a;
        return a;
    }

    bool BatchWrite(CCoinsMap &mapCoins,
                    const uint256 &hashBlock,
                    const uint256 &hashSproutAnchor,
                    const uint256 &hashSaplingAnchor,
                    const uint256 &hashSaplingFrontierAnchor,
                    const uint256 &hashIronwoodFrontierAnchor,
                    CAnchorsSproutMap &mapSproutAnchors,
                    CAnchorsSaplingMap &mapSaplingAnchors,
                    CAnchorsSaplingFrontierMap &mapSaplingFrontierAnchors,
                    CAnchorsIronwoodFrontierMap &mapIronwoodFrontierAnchors,
                    CNullifiersMap &mapSproutNullifiers,
                    CNullifiersMap &mapSaplingNullifiers,
                    CNullifiersMap &mapIronwoodNullifiers,
                    CHistoryCacheMap &historyCacheMap) {
        return false;
    }

    bool GetStats(CCoinsStats &stats) const {
        return false;
    }
};

TEST(Mempool, PriorityStatsDoNotCrash) {
    // Test for security issue 2017-04-11.a
    // https://z.cash/blog/security-announcement-2017-04-12.html

    // Trigger transaction in block 92046
    std::string triggerTx = "02000000014a3f8f6fb5dbd3db9a7212ad742e018ac698d46de39ac6c147edeb6bcc392653000000006b483045022100da0514afd80d3bbd0743458efe3b2abd18f727b4268b124c3885094c26ea09cd02207d37d7934ec90618fc5a345cb2a6d1755d8b1a432ea1df517a85e36628449196012103e9b41072e9d2cbe04e6b22a6ac4862ec3f5a76b3823b071ded0dfd5455a0803fffffffff000000000001236e4100000000000000000000000000cf592f6776810cf9fb961d80e683f5529a6b34894b00446c396022512a02dc2e96918294bffdc988a2627d9b12a9f3176b671e286fc62e3c7441cf35ea5e03d561bd5817ca5827cb2761f88dde280a6da5281af2cc69053816f31abd2170722f72c258c7c6b865c97ff8ae53b697f3b77c239a73e1d0296c2c73d21c3b50059d82866cf9f6e2f5dbbf9b4de9caa3cf836080373311978e1f1b1150ce564336ebf0fd502c2e783ff23252fba4efbb110c28c4fbe31efb6a67bc24c0ad8fd8346c5c9ed1791b555b3e43a309aa8d855a294847368ebdf30365d4dfa9b25dd8ed7adf272ecc08f4756fb9d93b8e20d45548dd4aeab6abb76a2081b6e36a9af9d38ebae378df422f40589769c07a3c12e5da253330314cbc4beaa863fac7ab10055d0310089a44c45179a39b2c4e210cec2e053f54983d744abed49f66959f45785ea90325a310fba15f946e245a0e64caec303f2a3e1d457e3e3ca5d892956c1a93b05e0b0373cf862d7bbb5908148b475c03eec96c9b9ecc7d2d78716d2c2e8ccf96175b25738dfb5b0d356a7e30604ee014c6be1db5e43af0fa6ad3f4e917a9f84b4d6f030cad0ffe0738e1effe570b0552b407ca9c26023b74b99f431cc28b79116f717703158404e343b1b47a0556f593441dc64758930f19e84d5ee468fd9a7958c6c63503054f60680f7147e88bf6da65415450230ef7437481023fc5d94872d5aa18bf3b0212b4c0d938e6c84debb8a4e65f99970c59193873a72b2440f19a652073abd960021bfef4e1e52b8f353c6e517bb97053afd4c8035defc27c3fd16faba5bc924a4179f69cfdcdb82253b5f6472a99d4b78ad2c6c18c45ed4dda5bf2adc019c99b55702f4e7b3fcaeb6f3b84ad411d36e901cba9d49ac1d6b916aa88794fb23501aeb0c585cbc2bed952846f41a03bd5c74dfe004e7ac21f7a20d32b009ccf6f70b3e577d25c679421225522b6290d5fa00a5d9a02b97a62aab60e040a03efa946d87c5e65dbf10d66df5b0834c262c31c23f3c2643451e614695003fb3a95bf21444bebb45cdcb8169245e34a76f754c89c3a90f36598a71ef4645eef4c82f1fb322536097fcf0cbe061e80ae887dbb88d8ed910be9ef18b8794930addab1a140b16c4b50f93926b1e5df03ee6e4b5ec6d7f0ed49fbbae50330ae94c5ae9182f4b58870022e423e7d80adccdb90680f7a7fe11a4ed4fe005a0af2d22bf9e7d1bef7caf4f37f5777e4aa6c9b9ea44f5973575c20fb3482fe357c19fc0c20594f492f5694e3e8eb3599e968fd23b5bdd6c4bf5aee1374b38aafe59dd5af83011e642a9427b5ff03e7a4cce92ee201a0fac0acb69d6ad3b7e4c26dfefaa53a737889e759c4b5695c1a7fd5d988e531acf66dae5067f252a25a102d92916b2d84c730645e15a78d3dce1c787634f6f7323cb949a5b6ad004e208cb8c6b734761629c13b9974dc80b082f83357f3bc703d835acbbf72aba225ffe69396c151d2646fac9bd1acc184dd047ebfaadc6b60a9185ce80c7bc8ac5dbb2219cbc0d35af91673b95d28335f0ee2774b8084871d54ca8eab3a285e4b4adf3f34b4263d67474bb5de2e1e37aa7a4ecbd5b49575caaa9e7208c2b9871946b11f2c54cd1ca7660dff44cf206e7da46ab57dd49ec0aa06ded7980f1557cc7c84023690b4df77f26d6b4eff7553b9a8628c28e8e5c38c6170bc61af0969b072586fa740f68ab33c0f62d0507cc8fe41c680b2f077e49cc2691048006311b46cd5ed18e63089f11c115b797ed5fbcd86836a4da2ab90a00745077f2f13bc9e390fc2f92b941d4fb70a3f098548953566141670317fc17e0ba81e98b8a94919992fb008c5480f4018f3a1ea673fe94a6ba3363656a944855d7c799ccb73d95d4ed6ce04c26f79c4cf79f883f0f810519f28eabe8cf6d833f24227f5074763c7b80f1431e5463cc07eff2f1d6cbfaf0411d38e62528a39b093ed7b51fa8c1008e5c1ce4bf39e67b1703554cefef44b71457bfddf43d23a54fa0145fa0e716d02a5304d85345a2b4ebf98c5010d0df468c8cbfc2db22083b0f5a74d4324ee74b46daa5ab70f2575ef5390e6aa2acb8d3b3eb2065e8c06fd6276aca283f5850e7a8b4da37455430df55621e4af59bb355ba2db0ac6cae6ceed2f538ec8c928ee895bd190fd9c1dff4956bad27d567023bc847dd64d83bac399f8d10248a077c9b2f50d5dda4789e09eae4ed8609da085b6370f6529f3c7b8b13442f9a1cc93565734a81c38c6360235ba23ddf87d1b44413c24b363552a322b01d88d1cae6c5ccd88f8cef15776035934fd24adce913282983d9b55181b382ed61242fb4a5e459c3cad8d38626ef8ccdccb9899d5962dec3f3cc2422f109d902e764186cf166ed88c383f428f195dd5fec4f781bcd2308dec66927f41c9e06369c6806ed8ec9a59c096b29b2a74dc85f4f7cd77a23650c0662b5c2602ef5e41cdc13d16074500aac461f823e3bba7178bcffa000db4ffc9b1618395824ffbee1cad1d9c138a20e0b8bbea2d9a07fade932f81c3daf2d64c4991daf4a1b8b531f9b958a252c6c38cd463342aef3e03e3dae3370581d6cddf5af3ef1585780cf83db1909a1daca156018cd2f7483e53a5fccda49640de60b24523617c7ae84ec5fa987ba8a108";
    CTransaction tx;
    ASSERT_TRUE(DecodeHexTx(tx, triggerTx));
    ASSERT_EQ(tx.GetHash().GetHex(), "5295156213414ed77f6e538e7e8ebe14492156906b9fe995b242477818789364");

    // Fake its inputs
    FakeCoinsViewDB fakeDB;
    CCoinsViewCache view(&fakeDB);

    CTxMemPool testPool(CFeeRate(0));

    // Values taken from core dump (parameters of entry)
    CAmount nFees = 0;
    int64_t nTime = 0x58e5fed9;
    unsigned int nHeight = 92045;
    double dPriority = view.GetPriority(tx, nHeight);

    CTxMemPoolEntry entry(tx, nFees, nTime, dPriority, nHeight, true, false, SPROUT_BRANCH_ID);

    // This should not crash
    EXPECT_TRUE(testPool.addUnchecked(tx.GetHash(), entry));

    EXPECT_EQ(dPriority, MAX_PRIORITY);
}

CCriticalSection& get_cs_main(); // in main.cpp

TEST(Mempool, TxInputLimit) {
    SelectParams(CBaseChainParams::REGTEST);
    EnsureEmptyPcoinsTip();

    CTxMemPool pool(::minRelayTxFee);
    bool missingInputs;

    // Create an obviously-invalid transaction
    // We intentionally set tx.nVersion = 0 to reliably trigger an error, as
    // it's the first check that occurs after the -mempooltxinputlimit check,
    // and it means that we don't have to mock out a lot of global state.
    CMutableTransaction mtx;
    mtx.nVersion = 0;
    mtx.vin.resize(10);

    // Check it fails as expected
    CValidationState state1;
    UNSAFE_CTransaction tx1(mtx);
    LOCK( get_cs_main() );
    EXPECT_FALSE(AcceptToMemoryPool(pool, state1, tx1, false, &missingInputs));
    EXPECT_EQ(state1.GetRejectReason(), "bad-txns-version-too-low");

    // Set a limit
    mapArgs["-mempooltxinputlimit"] = "10";

    // Check it still fails as expected
    CValidationState state2;
    EXPECT_FALSE(AcceptToMemoryPool(pool, state2, tx1, false, &missingInputs));
    EXPECT_EQ(state2.GetRejectReason(), "bad-txns-version-too-low");

    // Resize the transaction
    mtx.vin.resize(11);

    // Check it now fails due to exceeding the limit
    CValidationState state3;
    UNSAFE_CTransaction tx3(mtx);
    EXPECT_FALSE(AcceptToMemoryPool(pool, state3, tx3, false, &missingInputs));
    // The -mempooltxinputlimit check doesn't set a reason
    EXPECT_EQ(state3.GetRejectReason(), "");

    // Activate Overwinter
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    // Check it no longer fails due to exceeding the limit
    CValidationState state4;
    EXPECT_FALSE(AcceptToMemoryPool(pool, state4, tx3, false, &missingInputs));
    EXPECT_EQ(state4.GetRejectReason(), "bad-txns-version-too-low");

    // Deactivate Overwinter
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);

    // Check it now fails due to exceeding the limit
    CValidationState state5;
    EXPECT_FALSE(AcceptToMemoryPool(pool, state5, tx3, false, &missingInputs));
    // The -mempooltxinputlimit check doesn't set a reason
    EXPECT_EQ(state5.GetRejectReason(), "");

    // Clear the limit
    mapArgs.erase("-mempooltxinputlimit");

    // Check it no longer fails due to exceeding the limit
    CValidationState state6;
    EXPECT_FALSE(AcceptToMemoryPool(pool, state6, tx3, false, &missingInputs));
    EXPECT_EQ(state6.GetRejectReason(), "bad-txns-version-too-low");
}

// Valid overwinter v3 format tx gets rejected because overwinter hasn't activated yet.
TEST(Mempool, OverwinterNotActiveYet) {
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    // This tx's inputs must appear to exist so AcceptToMemoryPool reaches the
    // overwinter-activation check instead of short-circuiting on missing inputs.
    EnsurePcoinsTipWithValidInputs();

    CTxMemPool pool(::minRelayTxFee);
    bool missingInputs;
    CMutableTransaction mtx = GetValidTransaction();
    mtx.vjoinsplit.resize(0); // no joinsplits
    mtx.fOverwintered = true;
    mtx.nVersion = OVERWINTER_TX_VERSION;
    mtx.nVersionGroupId = OVERWINTER_VERSION_GROUP_ID;
    mtx.nExpiryHeight = 0;
    CValidationState state1;

    CTransaction tx1(mtx);
    LOCK( get_cs_main() );
    EXPECT_FALSE(AcceptToMemoryPool(pool, state1, tx1, false, &missingInputs));
    EXPECT_EQ(state1.GetRejectReason(), "tx-overwinter-not-active");

    // Revert to default
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

// treasurechest_attack_vectors.md #10 / dos_vulnerability_analysis.md VULN-11:
// AcceptToMemoryPool() used to let shielded (JoinSplit) transactions paying
// >= ASYNC_RPC_OPERATION_DEFAULT_MINERS_FEE (10000 zatoshis) skip the
// size-based GetMinRelayFee() check entirely. That call-site branch was
// removed; GetMinRelayFee() itself was already tx-type-agnostic (it only
// looks at nBytes and the tx's mempool fee-delta, never vjoinsplit), so pin
// that down directly: it returns the identical fee for a joinsplit-bearing
// and a plain transaction of equal size, both under and over the
// free-transaction size floor - i.e. there is no shielded-specific exemption
// left anywhere on this path.
//
// (Reproducing the removed bypass end-to-end through AcceptToMemoryPool
// itself isn't practical here: the size-based fee only becomes nonzero for
// transactions >= DEFAULT_BLOCK_PRIORITY_SIZE - 1000 (~999000 bytes), and
// building a real ~1MB joinsplit transaction requires actual Sprout proof
// generation.)
TEST(Mempool, GetMinRelayFeeIgnoresJoinSplitsAndScalesWithSize) {
    CMutableTransaction mtxPlain = GetValidTransaction();
    mtxPlain.vjoinsplit.resize(0);
    CTransaction txPlain(mtxPlain);

    CMutableTransaction mtxShielded = GetValidTransaction(); // carries vjoinsplit
    CTransaction txShielded(mtxShielded);

    // Below the free-transaction-size floor, both fall into the free area
    // (fAllowFree=true): min fee is 0 for either, joinsplits or not.
    EXPECT_EQ(GetMinRelayFee(txPlain, 1000, true), 0);
    EXPECT_EQ(GetMinRelayFee(txShielded, 1000, true), 0);

    // Past that floor, the real size-based fee applies identically to both,
    // and for a size representative of a large tx it comfortably exceeds the
    // old fixed 10000-zatoshi bypass threshold.
    unsigned int nLargeSize = DEFAULT_BLOCK_PRIORITY_SIZE;
    CAmount plainFee = GetMinRelayFee(txPlain, nLargeSize, true);
    CAmount shieldedFee = GetMinRelayFee(txShielded, nLargeSize, true);
    EXPECT_EQ(plainFee, shieldedFee);
    EXPECT_GT(plainFee, 10000); // old ASYNC_RPC_OPERATION_DEFAULT_MINERS_FEE bypass threshold
}

