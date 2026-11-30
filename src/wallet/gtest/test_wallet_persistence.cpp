// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <gtest/gtest.h>

#include "gtest/gtestutils.h"
#include "random.h"
#include "wallet/walletdb.h"

#include <functional>
#include <atomic>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <thread>

// Use real Berkeley DB transactions. Failure injection leaves commit's handle
// consumed, as Berkeley DB does, and snapshots check the complete durable DB.
class PersistenceFaultDB : public CWalletDB
{
public:
    using SnapshotType = std::vector<std::pair<std::vector<char>, std::vector<char>>>;
    explicit PersistenceFaultDB(const std::string& file) : CWalletDB(file) {}

    std::string failure;
    bool throwFailure = false;
    bool failureReached = false;
    int plaintextWrites = 0;
    int aborts = 0;
    std::function<void()> beforeCommit;

    bool HasTransaction(const uint256& hash, bool encrypted)
    {
        return Exists(std::make_pair(std::string(encrypted ? "ctx" : "tx"), hash));
    }
    bool HasArchive(const uint256& hash, bool encrypted)
    {
        return Exists(std::make_pair(std::string(encrypted ? "carctx" : "arctx"), hash));
    }
    bool ReadOrderCounter(int64_t& next)
    {
        return Read(std::string("orderposnext"), next);
    }
    bool ReadTransaction(const uint256& hash, CWalletTx& transaction)
    {
        return Read(std::make_pair(std::string("tx"), hash), transaction);
    }
    // Store a transaction record as an earlier client version wrote it.
    bool WriteTransactionFromVersion(const uint256& hash, const CWalletTx& transaction, int version)
    {
        CDataStream stored(SER_DISK, version);
        stored << transaction;
        return Write(std::make_pair(std::string("tx"), hash), StoredBytes{std::vector<char>(stored.begin(), stored.end())});
    }
    struct StoredBytes {
        std::vector<char> bytes;
        template <typename Stream> void Serialize(Stream& s) const { s.write(bytes.data(), bytes.size()); }
    };
    bool WriteUnreadableTransaction(const uint256& hash)
    {
        return Write(std::make_pair(std::string("tx"), hash), std::vector<unsigned char>{1, 2, 3});
    }
    bool HasSaplingOutPoint(const uint256& key, bool encrypted = false)
    {
        return Exists(std::make_pair(std::string(encrypted ? "carczsop" : "arczsop"), key));
    }
    bool HasIronwoodOutPoint(const uint256& key, bool encrypted = false)
    {
        return Exists(std::make_pair(std::string(encrypted ? "carcironop" : "arcironop"), key));
    }

    bool TxnBegin() { return Step("begin") && CWalletDB::TxnBegin(); }
    bool TxnAbort() { ++aborts; return CWalletDB::TxnAbort(); }
    bool TxnCommit()
    {
        if (beforeCommit) beforeCommit();
        if (failure == "commit") {
            // A failed commit consumes the transaction; roll the injected one
            // back before returning or throwing instead of leaving it pending.
            TxnAbort();
            return Step("commit");
        }
        return CWalletDB::TxnCommit();
    }

#define PERSISTENCE_WRITE(method, stage, plaintext) \
    template <class... Args> bool method(Args&&... args) { \
        if (!Step(stage)) return false; \
        if (plaintext) ++plaintextWrites; \
        return CWalletDB::method(std::forward<Args>(args)...); \
    }
    PERSISTENCE_WRITE(WriteTx, "transaction", true)
    PERSISTENCE_WRITE(WriteArcTx, "archive", true)
    PERSISTENCE_WRITE(WriteArcSaplingOp, "sapling-outpoint", true)
    PERSISTENCE_WRITE(WriteArcIronwoodOp, "ironwood-outpoint", true)
    PERSISTENCE_WRITE(WriteSaplingPaymentAddress, "sapling-address", true)
    PERSISTENCE_WRITE(WriteIronwoodPaymentAddress, "ironwood-address", true)
    PERSISTENCE_WRITE(WriteBestBlock, "locator", false)
    PERSISTENCE_WRITE(WriteOrderPosNext, "order-counter", false)
    PERSISTENCE_WRITE(WriteSaplingWitnesses, "sapling-witnesses", true)
    PERSISTENCE_WRITE(WriteIronwoodWitnesses, "ironwood-witnesses", true)
    PERSISTENCE_WRITE(WriteCryptedTx, "transaction", false)
    PERSISTENCE_WRITE(WriteCryptedArcTx, "archive", false)
    PERSISTENCE_WRITE(WriteCryptedArcSaplingOp, "sapling-outpoint", false)
    PERSISTENCE_WRITE(WriteCryptedArcIronwoodOp, "ironwood-outpoint", false)
    PERSISTENCE_WRITE(WriteCryptedSaplingPaymentAddress, "sapling-address", false)
    PERSISTENCE_WRITE(WriteCryptedIronwoodPaymentAddress, "ironwood-address", false)
    PERSISTENCE_WRITE(WriteCryptedSaplingWitnesses, "sapling-witnesses", false)
    PERSISTENCE_WRITE(WriteCryptedIronwoodWitnesses, "ironwood-witnesses", false)
#undef PERSISTENCE_WRITE

    SnapshotType Snapshot()
    {
        SnapshotType result;
        Dbc* cursor = GetCursor();
        if (!cursor) throw std::runtime_error("Cannot snapshot test database");
        CDataStream key(SER_DISK, CLIENT_VERSION), value(SER_DISK, CLIENT_VERSION);
        int status = ReadAtCursor(cursor, key, value, DB_FIRST);
        while (status == 0) {
            result.push_back({{key.begin(), key.end()}, {value.begin(), value.end()}});
            status = ReadAtCursor(cursor, key, value, DB_NEXT);
        }
        cursor->close();
        if (status != DB_NOTFOUND) throw std::runtime_error("Cannot finish test database snapshot");
        return result;
    }

private:
    bool Step(const char* stage)
    {
        if (failure != stage) return true;
        failureReached = true;
        if (throwFailure) throw std::runtime_error("Injected wallet persistence failure");
        return false;
    }
};

class PersistenceTestWallet : public CWallet
{
public:
    explicit PersistenceTestWallet(const std::string& filename = "persistence-test.dat") : CWallet(filename) {}
    bool TryKeyStoreLock()
    {
        TRY_LOCK(cs_KeyStore, locked);
        return static_cast<bool>(locked);
    }
    template <class DB> bool Save(DB& db, const CBlockLocator& locator, int height)
    {
        return SetBestChainINTERNAL(db, locator, height);
    }
    template <class DB> void Reorder(DB& db, std::map<std::pair<int, int>, CWalletTx*>& sorted)
    {
        UpdateWalletTransactionOrderINTERNAL(sorted, [&]() -> DB& { return db; });
    }

    bool EnableTestEncryption(const uint256& seed = GetRandHash())
    {
        // Exercise real serialization/encryption without deriving a passphrase
        // key for each injected failure. This wallet contains synthetic data.
        seedEncyptionFP = seed;
        CKeyingMaterial operationalSeed(seed.begin(), seed.end());
        SetOperationalKey(HDSeed(operationalSeed));
        return SetCrypted() && UnlockUnchecked(CKeyingMaterial(32, 7));
    }
    // Encrypted, but without the operational key, as before its passphrase is
    // first given.
    bool EnableTestEncryptionWithoutOperationalKey()
    {
        seedEncyptionFP = GetRandHash();
        return SetCrypted();
    }
    uint256 EncryptionSeed() const { return seedEncyptionFP; }

    // Whether each record is saved as it now stands, in the wallet's form.
    bool Saved(const ArchiveTxPoint& archive) const
    {
        return SavedRecordHash(archive, IsCrypted()) == archive.hashSavedRecord;
    }
    bool SaplingOutPointSaved(const uint256& nullifier) const
    {
        return IsSavedRecord(mapArcSaplingOutPointsSaved, nullifier,
            SavedRecordHash(mapArcSaplingOutPoints.at(nullifier), IsCrypted()));
    }
    bool IronwoodOutPointSaved(const uint256& nullifier) const
    {
        return IsSavedRecord(mapArcIronwoodOutPointsSaved, nullifier,
            SavedRecordHash(mapArcIronwoodOutPoints.at(nullifier), IsCrypted()));
    }

    void PreparePendingWork()
    {
        CMutableTransaction transaction;
        transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
        transaction.vout.emplace_back(1, CScript());
        CWalletTx stored(this, CTransaction(transaction));
        mapWallet.emplace(stored.GetHash(), stored);
        mapArcTxs.emplace(GetRandHash(), ArchiveTxPoint(GetRandHash(), 1));
        mapArcSaplingOutPoints.emplace(GetRandHash(), SaplingOutPoint(GetRandHash(), 0));
        mapArcIronwoodOutPoints.emplace(GetRandHash(), IronwoodOutPoint(GetRandHash(), 0));

        CKeyingMaterial seedBytes(32, 1);
        const HDSeed seed(seedBytes);
        const auto saplingKey = libzcash::SaplingExtendedSpendingKey::Master(seed);
        const auto saplingViewing = saplingKey.ToXFVK();
        libzcash::SaplingIncomingViewingKey saplingIncoming;
        saplingViewing.fvk.DeriveIVK(&saplingIncoming);
        mapUnsavedSaplingIncomingViewingKeys.emplace(saplingKey.DefaultAddress(),
            std::make_pair(saplingIncoming, KeyScope::External));

        const auto ironwoodKey = libzcash::IronwoodExtendedSpendingKeyPirate::Master(seed);
        const auto ironwoodViewing = ironwoodKey.GetXFVK();
        if (!ironwoodViewing) throw std::runtime_error("Cannot derive persistence test viewing key");
        libzcash::IronwoodIncomingViewingKey ironwoodIncoming;
        libzcash::IronwoodPaymentAddress ironwoodAddress;
        if (!ironwoodViewing->fvk.DeriveIVK(&ironwoodIncoming) ||
            !ironwoodKey.sk.DeriveDefaultAddress(&ironwoodAddress)) {
            throw std::runtime_error("Cannot derive persistence test address");
        }
        mapUnsavedIronwoodIncomingViewingKeys.emplace(ironwoodAddress,
            std::make_pair(ironwoodIncoming, KeyScope::External));
        AdvanceTrees(1);
    }

    void AdvanceTrees(int height)
    {
        if (!saplingWallet.CheckpointNoteCommitmentTree(height) ||
            !ironwoodWallet.CheckpointNoteCommitmentTree(height)) {
            throw std::runtime_error("Cannot checkpoint persistence test trees");
        }
    }

    bool Pending() const
    {
        return mapArcTxs.size() == 1 && !Saved(mapArcTxs.begin()->second) &&
            mapArcSaplingOutPoints.size() == 1 && !SaplingOutPointSaved(mapArcSaplingOutPoints.begin()->first) &&
            mapArcIronwoodOutPoints.size() == 1 && !IronwoodOutPointSaved(mapArcIronwoodOutPoints.begin()->first) &&
            mapUnsavedSaplingIncomingViewingKeys.size() == 1 && mapUnsavedIronwoodIncomingViewingKeys.size() == 1;
    }

    bool Clean() const
    {
        return Saved(mapArcTxs.begin()->second) && SaplingOutPointSaved(mapArcSaplingOutPoints.begin()->first) &&
            IronwoodOutPointSaved(mapArcIronwoodOutPoints.begin()->first) && mapUnsavedSaplingIncomingViewingKeys.empty() &&
            mapUnsavedIronwoodIncomingViewingKeys.empty();
    }
};

struct PersistenceFailure {
    bool encrypted;
    const char* stage;
    bool throws;
};

class WalletPersistenceTest : public BitcoinTestingSetup,
                              public ::testing::WithParamInterface<PersistenceFailure>
{
protected:
    void SelectTestParams() override { SelectParams(CBaseChainParams::REGTEST); }
    void SetUp() override
    {
        BitcoinTestingSetup::SetUp();
        wallet = std::make_unique<PersistenceTestWallet>();
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet->LoadWallet(firstRun));
    }
    void TearDown() override
    {
        wallet.reset();
        BitcoinTestingSetup::TearDown();
    }
    bool PrepareCleanup(bool encrypted)
    {
        wallet = std::make_unique<PersistenceTestWallet>(encrypted ? "cleanup-encrypted.dat" : "cleanup-plain.dat");
        LOCK2(cs_main, wallet->cs_wallet);
        bool firstRun;
        if (wallet->LoadWallet(firstRun) != DB_LOAD_OK || (encrypted && !wallet->EnableTestEncryption())) {
            return false;
        }
        wallet->PreparePendingWork();
        PersistenceFaultDB database(wallet->strWalletFile);
        return wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1);
    }
    std::unique_ptr<PersistenceTestWallet> wallet;
};

TEST_P(WalletPersistenceTest, FailurePreservesDurableStateAndRetriesAllPendingRecords)
{
    LOCK2(cs_main, wallet->cs_wallet);
    const auto scenario = GetParam();
    SCOPED_TRACE(::testing::Message() << scenario.encrypted << ", " << scenario.stage << ", " << scenario.throws);
    if (scenario.encrypted) ASSERT_TRUE(wallet->EnableTestEncryption());
    PersistenceFaultDB database(wallet->strWalletFile);
    const CBlockLocator oldLocator(std::vector<uint256>{GetRandHash()});
    const CBlockLocator newLocator(std::vector<uint256>{GetRandHash()});
    wallet->AdvanceTrees(0);
    ASSERT_TRUE(wallet->Save(database, oldLocator, 0));
    const auto original = database.Snapshot();
    wallet->PreparePendingWork();
    ASSERT_TRUE(wallet->Pending());

    database.failure = scenario.stage;
    database.throwFailure = scenario.throws;
    database.beforeCommit = [&] { EXPECT_TRUE(wallet->Pending()); };
    EXPECT_FALSE(wallet->Save(database, newLocator, 1));
    EXPECT_TRUE(database.failureReached);
    EXPECT_EQ(original, database.Snapshot());
    EXPECT_TRUE(wallet->Pending());
    EXPECT_TRUE(wallet->fRunSetBestChain);
    EXPECT_EQ(0, wallet->walletHeight);
    EXPECT_EQ(std::string(scenario.stage) == "begin" ? 0 : 1, database.aborts);

    database.failure.clear();
    database.throwFailure = false;
    ASSERT_TRUE(wallet->Save(database, newLocator, 1));
    EXPECT_TRUE(wallet->Clean());
    EXPECT_FALSE(wallet->fRunSetBestChain);
    EXPECT_EQ(1, wallet->walletHeight);
    CBlockLocator saved;
    ASSERT_TRUE(database.ReadBestBlock(saved));
    EXPECT_EQ(newLocator.vHave, saved.vHave);
    EXPECT_NE(original, database.Snapshot());
    if (scenario.encrypted) EXPECT_EQ(0, database.plaintextWrites);
}

static std::vector<PersistenceFailure> PersistenceFailures()
{
    std::vector<PersistenceFailure> result;
    for (bool encrypted : {false, true}) {
        for (const char* stage : {"begin", "transaction", "archive", "sapling-outpoint", "ironwood-outpoint",
                                 "sapling-address", "ironwood-address", "locator", "order-counter", "sapling-witnesses",
                                 "ironwood-witnesses", "commit"}) {
            result.push_back({encrypted, stage, false});
        }
        // A witness-stage exception used to escape the old transaction catch.
        result.push_back({encrypted, "ironwood-witnesses", true});
        result.push_back({encrypted, "commit", true});
    }
    return result;
}

INSTANTIATE_TEST_CASE_P(AtomicWrites, WalletPersistenceTest, ::testing::ValuesIn(PersistenceFailures()));

// Locking leaves the operational key in place, so a locked wallet saves.
TEST_F(WalletPersistenceTest, LockedEncryptedWalletSavesWithoutPlaintextWrites)
{
    LOCK2(cs_main, wallet->cs_wallet);
    ASSERT_TRUE(wallet->EnableTestEncryption());
    PersistenceFaultDB database(wallet->strWalletFile);
    wallet->AdvanceTrees(0);
    ASSERT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 0));
    wallet->PreparePendingWork();
    ASSERT_TRUE(wallet->Lock());
    ASSERT_TRUE(wallet->IsLocked());

    EXPECT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    EXPECT_TRUE(wallet->Clean());
    EXPECT_FALSE(wallet->fRunSetBestChain);
    EXPECT_EQ(1, wallet->walletHeight);
    EXPECT_EQ(0, database.plaintextWrites);
    EXPECT_EQ(0, database.aborts);
}

TEST_F(WalletPersistenceTest, EncryptedWalletWithoutOperationalKeyDefersWithoutPlaintextWritesOrLosingPendingRecords)
{
    LOCK2(cs_main, wallet->cs_wallet);
    PersistenceFaultDB database(wallet->strWalletFile);
    const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
    wallet->AdvanceTrees(0);
    ASSERT_TRUE(wallet->Save(database, locator, 0));
    const auto original = database.Snapshot();
    database.plaintextWrites = 0;
    wallet->PreparePendingWork();
    ASSERT_TRUE(wallet->EnableTestEncryptionWithoutOperationalKey());

    EXPECT_FALSE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    EXPECT_TRUE(wallet->Pending());
    EXPECT_TRUE(wallet->fRunSetBestChain);
    EXPECT_EQ(0, wallet->walletHeight);
    EXPECT_EQ(original, database.Snapshot());
    EXPECT_EQ(0, database.plaintextWrites);
    EXPECT_EQ(1, database.aborts);
}

TEST_F(WalletPersistenceTest, EncryptionStateRemainsLockedThroughCommit)
{
    LOCK2(cs_main, wallet->cs_wallet);
    ASSERT_TRUE(wallet->EnableTestEncryption());
    PersistenceFaultDB database(wallet->strWalletFile);
    wallet->AdvanceTrees(0);
    bool observed = false;
    database.beforeCommit = [&] {
        std::atomic<bool> acquired{true};
        std::thread probe([&] { acquired = wallet->TryKeyStoreLock(); });
        probe.join();
        EXPECT_FALSE(acquired.load());
        observed = true;
    };
    EXPECT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 0));
    EXPECT_TRUE(observed);
}

TEST_F(WalletPersistenceTest, EraseFailureRetainsTransactionForRetry)
{
    for (bool encrypted : {false, true}) {
        SCOPED_TRACE(encrypted);
        ASSERT_TRUE(PrepareCleanup(encrypted));
        LOCK2(cs_main, wallet->cs_wallet);
        const uint256 txid = wallet->mapWallet.begin()->first;
        const uint256 storageHash = encrypted ? wallet->HashWithFP(txid) : txid;
        const std::string filename = wallet->strWalletFile;
        PersistenceFaultDB database(filename);
        const auto original = database.Snapshot();
        ASSERT_TRUE(database.HasTransaction(storageHash, encrypted));

        // An empty filename exercises CDB::Erase's unavailable-handle failure.
        wallet->strWalletFile.clear();
        EXPECT_FALSE(wallet->EraseFromWallet(txid));
        wallet->strWalletFile = filename;
        EXPECT_EQ(1u, wallet->mapWallet.count(txid));
        EXPECT_EQ(original, database.Snapshot());

        EXPECT_TRUE(wallet->EraseFromWallet(txid));
        EXPECT_EQ(0u, wallet->mapWallet.count(txid));
        EXPECT_FALSE(database.HasTransaction(storageHash, encrypted));
    }
}

TEST_F(WalletPersistenceTest, CleanupFailurePreservesTransactionAndArchiveForRetry)
{
    for (bool encrypted : {false, true}) {
        SCOPED_TRACE(encrypted);
        ASSERT_TRUE(PrepareCleanup(encrypted));
        LOCK2(cs_main, wallet->cs_wallet);
        const uint256 txid = wallet->mapWallet.begin()->first;
        const uint256 archive = wallet->mapArcTxs.begin()->first;
        std::vector<uint256> transactions{txid}, archives{archive};
        const std::string filename = wallet->strWalletFile;
        PersistenceFaultDB database(filename);
        const auto original = database.Snapshot();

        wallet->strWalletFile.clear();
        EXPECT_THROW(wallet->DeleteTransactions(transactions, archives, true), std::runtime_error);
        wallet->strWalletFile = filename;
        EXPECT_EQ(1u, wallet->mapWallet.count(txid));
        EXPECT_EQ(1u, wallet->mapArcTxs.count(archive));
        EXPECT_EQ(original, database.Snapshot());

        EXPECT_TRUE(wallet->DeleteTransactions(transactions, archives, true));
        EXPECT_EQ(0u, wallet->mapWallet.count(txid));
        EXPECT_EQ(0u, wallet->mapArcTxs.count(archive));
    }
}

TEST_F(WalletPersistenceTest, ArchiveOnlyCleanupRetriesAndErasesTheCorrectStorageKey)
{
    for (bool encrypted : {false, true}) {
        SCOPED_TRACE(encrypted);
        ASSERT_TRUE(PrepareCleanup(encrypted));
        LOCK2(cs_main, wallet->cs_wallet);
        const uint256 txid = wallet->mapArcTxs.begin()->first;
        const uint256 storageHash = encrypted ? wallet->HashWithFP(txid) : txid;
        std::vector<uint256> transactions, archives{txid};
        const std::string filename = wallet->strWalletFile;
        PersistenceFaultDB database(filename);
        const auto original = database.Snapshot();
        ASSERT_TRUE(database.HasArchive(storageHash, encrypted));

        wallet->strWalletFile.clear();
        EXPECT_THROW(wallet->DeleteTransactions(transactions, archives, true), std::runtime_error);
        wallet->strWalletFile = filename;
        EXPECT_EQ(1u, wallet->mapArcTxs.count(txid));
        EXPECT_EQ(original, database.Snapshot());

        EXPECT_TRUE(wallet->DeleteTransactions(transactions, archives, true));
        EXPECT_EQ(0u, wallet->mapArcTxs.count(txid));
        EXPECT_FALSE(database.HasArchive(storageHash, encrypted));
        EXPECT_EQ(1u, wallet->mapWallet.size());
    }
}

TEST_F(WalletPersistenceTest, NoOpAndUnavailableCleanupRetainPendingSaveRequests)
{
    LOCK2(cs_main, wallet->cs_wallet);
    wallet->fRunSetBestChain = true;
    EXPECT_FALSE(wallet->DeleteWalletTransactions(nullptr, true));
    EXPECT_TRUE(wallet->fRunSetBestChain);
    ASSERT_TRUE(wallet->EnableTestEncryptionWithoutOperationalKey());
    EXPECT_FALSE(wallet->DeleteWalletTransactions(chainActive.Tip(), true));
    EXPECT_TRUE(wallet->fRunSetBestChain);
}

// Adds count transactions at positions 10, 20, ... and saves them.
static std::vector<uint256> AddSavedTransactions(PersistenceTestWallet& wallet, PersistenceFaultDB& database, int count)
{
    std::vector<uint256> txids;
    for (int i = 0; i < count; ++i) {
        CMutableTransaction transaction;
        transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
        transaction.vout.emplace_back(1, CScript());
        CWalletTx record(&wallet, CTransaction(transaction));
        record.nOrderPos = 10 * (i + 1);
        txids.push_back(record.GetHash());
        wallet.mapWallet.emplace(record.GetHash(), record);
    }
    wallet.nOrderPosNext = 100;
    EXPECT_TRUE(wallet.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    return txids;
}

// The order that reverses the given transactions.
static std::map<std::pair<int, int>, CWalletTx*> Reversed(PersistenceTestWallet& wallet, const std::vector<uint256>& txids)
{
    std::map<std::pair<int, int>, CWalletTx*> sorted;
    for (size_t i = 0; i < txids.size(); ++i) {
        sorted.emplace(std::make_pair(1, static_cast<int>(txids.size() - 1 - i)), &wallet.mapWallet.at(txids[i]));
    }
    return sorted;
}

// Numbering the transactions again can move most of the wallet. Each new
// position is saved at once, record by record, rather than all together in the
// next wallet save. Only a record that matches what is saved, apart from its
// position, is written then; one with other changes waiting keeps them, and its
// new position, for the next wallet save.
TEST_F(WalletPersistenceTest, ReorderedPositionsAreSavedAtOnce)
{
    LOCK2(cs_main, wallet->cs_wallet);
    PersistenceFaultDB database(wallet->strWalletFile);
    const std::vector<uint256> txids = AddSavedTransactions(*wallet, database, 7);
    ASSERT_EQ(0, wallet->nPendingWalletWrites);

    // The last transaction has a change waiting for the next save.
    wallet->mapWallet.at(txids.back()).mapValue["comment"] = "waiting";
    wallet->fRunSetBestChain = false;

    std::map<std::pair<int, int>, CWalletTx*> sorted = Reversed(*wallet, txids);
    wallet->UpdateWalletTransactionOrder(sorted);

    // The counter waits with the waiting record, so it never runs ahead of a
    // position still to be saved.
    int64_t counter = 0;
    ASSERT_TRUE(database.ReadOrderCounter(counter));
    EXPECT_EQ(100, counter);
    EXPECT_EQ(8, wallet->nOrderPosNext);
    for (int i = 0; i < 6; ++i) {
        CWalletTx stored;
        ASSERT_TRUE(database.ReadTransaction(txids[i], stored));
        EXPECT_EQ(7 - i, stored.nOrderPos) << i;
        EXPECT_EQ(CWallet::SavedRecordHash(wallet->mapWallet.at(txids[i]), false),
            wallet->mapWallet.at(txids[i]).hashSavedRecord) << i;
    }
    CWalletTx waiting;
    ASSERT_TRUE(database.ReadTransaction(txids.back(), waiting));
    EXPECT_EQ(70, waiting.nOrderPos);
    EXPECT_EQ(0u, waiting.mapValue.count("comment"));
    EXPECT_EQ(1, wallet->mapWallet.at(txids.back()).nOrderPos);
    EXPECT_EQ(1, wallet->nPendingWalletWrites);
    EXPECT_TRUE(wallet->fRunSetBestChain);

    // The next save writes only the waiting record, position and change together.
    const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
    database.failure = "transaction";
    EXPECT_FALSE(wallet->Save(database, locator, 1));
    EXPECT_TRUE(database.failureReached);
    database.failure.clear();
    ASSERT_TRUE(wallet->Save(database, locator, 1));
    ASSERT_TRUE(database.ReadTransaction(txids.back(), waiting));
    EXPECT_EQ(1, waiting.nOrderPos);
    EXPECT_EQ("waiting", waiting.mapValue["comment"]);
    ASSERT_TRUE(database.ReadOrderCounter(counter));
    EXPECT_EQ(8, counter);

    // Applying an order already in place writes nothing.
    const auto committed = database.Snapshot();
    wallet->UpdateWalletTransactionOrder(sorted);
    EXPECT_FALSE(wallet->fRunSetBestChain);
    EXPECT_EQ(committed, database.Snapshot());
}

// In an encrypted wallet each position is saved encrypted, and the plaintext
// record it replaces is erased.
TEST_F(WalletPersistenceTest, ReorderedPositionsInAnEncryptedWalletAreSavedEncrypted)
{
    LOCK2(cs_main, wallet->cs_wallet);
    ASSERT_TRUE(wallet->EnableTestEncryption());
    PersistenceFaultDB database(wallet->strWalletFile);
    const std::vector<uint256> txids = AddSavedTransactions(*wallet, database, 3);
    std::map<std::pair<int, int>, CWalletTx*> sorted = Reversed(*wallet, txids);
    wallet->Reorder(database, sorted);

    EXPECT_EQ(0, database.plaintextWrites);
    for (const uint256& txid : txids) {
        EXPECT_FALSE(database.HasTransaction(txid, false));
        EXPECT_TRUE(database.HasTransaction(wallet->HashWithFP(txid), true));
        EXPECT_EQ(CWallet::SavedRecordHash(wallet->mapWallet.at(txid), true), wallet->mapWallet.at(txid).hashSavedRecord);
    }
    // Saved as they now stand: the next save writes no transaction.
    database.failure = "transaction";
    EXPECT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    EXPECT_FALSE(database.failureReached);
}

// A position that cannot be saved is reported, and is left to the next wallet
// save, which writes it.
TEST_F(WalletPersistenceTest, ReorderedPositionThatCannotBeSavedIsLeftToTheSave)
{
    LOCK2(cs_main, wallet->cs_wallet);
    PersistenceFaultDB database(wallet->strWalletFile);
    const std::vector<uint256> txids = AddSavedTransactions(*wallet, database, 3);
    const auto original = database.Snapshot();
    std::map<std::pair<int, int>, CWalletTx*> sorted = Reversed(*wallet, txids);

    database.failure = "transaction";
    EXPECT_THROW(wallet->Reorder(database, sorted), std::runtime_error);
    EXPECT_TRUE(database.failureReached);
    EXPECT_EQ(original, database.Snapshot());

    database.failure.clear();
    ASSERT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    for (size_t i = 0; i < txids.size(); ++i) {
        CWalletTx stored;
        ASSERT_TRUE(database.ReadTransaction(txids[i], stored));
        EXPECT_EQ(static_cast<int64_t>(txids.size() - i), stored.nOrderPos) << i;
    }
}

// A deletion from the end changes no position, only the next one to give out.
TEST_F(WalletPersistenceTest, ReorderedCounterAloneIsSavedAtOnce)
{
    LOCK2(cs_main, wallet->cs_wallet);
    PersistenceFaultDB database(wallet->strWalletFile);
    const std::vector<uint256> txids = AddSavedTransactions(*wallet, database, 3);
    std::map<std::pair<int, int>, CWalletTx*> sorted;
    for (size_t i = 0; i < txids.size(); ++i) {
        sorted.emplace(std::make_pair(1, static_cast<int>(i)), &wallet->mapWallet.at(txids[i]));
    }
    wallet->UpdateWalletTransactionOrder(sorted);
    int64_t counter = 0;
    ASSERT_TRUE(database.ReadOrderCounter(counter));
    EXPECT_EQ(4, counter);

    sorted.erase(std::prev(sorted.end()));
    wallet->UpdateWalletTransactionOrder(sorted);
    ASSERT_TRUE(database.ReadOrderCounter(counter));
    EXPECT_EQ(3, counter);
}

// Transactions that share a block position - one left with a stale block after
// a reorg, say - are all numbered. One left out would keep an old position,
// which can duplicate a new one.
TEST_F(WalletPersistenceTest, TransactionsSharingABlockPositionAreAllNumbered)
{
    LOCK2(cs_main, wallet->cs_wallet);
    ASSERT_NE(nullptr, chainActive.Tip());
    std::set<int64_t> positions;
    for (int i = 0; i < 3; ++i) {
        CMutableTransaction transaction;
        transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
        transaction.vout.emplace_back(1, CScript());
        CWalletTx record(wallet.get(), CTransaction(transaction));
        record.hashBlock = chainActive.Tip()->GetBlockHash();
        record.nIndex = 0;
        record.nOrderPos = 50;
        wallet->mapWallet.emplace(record.GetHash(), record);
    }

    std::map<std::pair<int, int>, CWalletTx*> sorted;
    int64_t maxOrderPos = 0;
    wallet->ReorderWalletTransactions(sorted, maxOrderPos);
    EXPECT_EQ(wallet->mapWallet.size(), sorted.size());
    wallet->UpdateWalletTransactionOrder(sorted);
    for (const auto& item : wallet->mapWallet) {
        positions.insert(item.second.nOrderPos);
    }
    EXPECT_EQ((std::set<int64_t>{1, 2, 3}), positions);
}

// Cleanup sorts the transactions to decide what to delete, but leaves their
// saved positions alone: deleting leaves gaps without changing the order.
TEST_F(WalletPersistenceTest, CleanupLeavesPositionsAsTheyAre)
{
    LOCK2(cs_main, wallet->cs_wallet);
    PersistenceFaultDB database(wallet->strWalletFile);
    const std::vector<uint256> txids = AddSavedTransactions(*wallet, database, 3);
    const auto original = database.Snapshot();

    const bool previousDeleteEnabled = fTxDeleteEnabled;
    fTxDeleteEnabled = true;
    const bool deleted = wallet->DeleteWalletTransactions(chainActive.Tip(), false);
    fTxDeleteEnabled = previousDeleteEnabled;

    EXPECT_FALSE(deleted);
    for (int i = 0; i < 3; ++i) {
        EXPECT_EQ(10 * (i + 1), wallet->mapWallet.at(txids[i]).nOrderPos) << i;
    }
    EXPECT_EQ(100, wallet->nOrderPosNext);
    EXPECT_EQ(original, database.Snapshot());
}

TEST_F(WalletPersistenceTest, ReorderedPositionsInALockedWalletAreSavedAtOnce)
{
    LOCK2(cs_main, wallet->cs_wallet);
    ASSERT_TRUE(wallet->EnableTestEncryption());
    wallet->PreparePendingWork();
    const uint256 firstHash = wallet->mapWallet.begin()->first;
    wallet->mapWallet.at(firstHash).nOrderPos = 10;
    PersistenceFaultDB database(wallet->strWalletFile);
    ASSERT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    ASSERT_TRUE(wallet->Lock());
    wallet->fRunSetBestChain = false;

    std::map<std::pair<int, int>, CWalletTx*> sorted{{{1, 0}, &wallet->mapWallet.at(firstHash)}};
    wallet->UpdateWalletTransactionOrder(sorted);
    CWalletTx& record = wallet->mapWallet.at(firstHash);
    EXPECT_EQ(1, record.nOrderPos);
    EXPECT_EQ(CWallet::SavedRecordHash(record, true), record.hashSavedRecord);
    EXPECT_FALSE(wallet->fRunSetBestChain);
    EXPECT_EQ(0, wallet->nPendingWalletWrites);
    EXPECT_EQ(0, database.plaintextWrites);
}

TEST_F(WalletPersistenceTest, ReorderedPositionsWithoutTheOperationalKeyWaitForTheSave)
{
    LOCK2(cs_main, wallet->cs_wallet);
    wallet->PreparePendingWork();
    const uint256 firstHash = wallet->mapWallet.begin()->first;
    wallet->mapWallet.at(firstHash).nOrderPos = 10;
    PersistenceFaultDB database(wallet->strWalletFile);
    ASSERT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    ASSERT_TRUE(wallet->EnableTestEncryptionWithoutOperationalKey());
    const auto original = database.Snapshot();

    std::map<std::pair<int, int>, CWalletTx*> sorted{{{1, 0}, &wallet->mapWallet.at(firstHash)}};
    wallet->UpdateWalletTransactionOrder(sorted);
    EXPECT_EQ(1, wallet->mapWallet.at(firstHash).nOrderPos);
    EXPECT_EQ(original, database.Snapshot());
    EXPECT_TRUE(wallet->fRunSetBestChain);
    EXPECT_EQ(1, wallet->nPendingWalletWrites);
}

// Inject a failed commit after rolling back a real Berkeley DB transaction.
// Production and this adapter use the same retry helper without virtualizing
// the database API or retaining the consumed transaction handle.
class RetryCommitFaultDB : public PersistenceFaultDB
{
public:
    explicit RetryCommitFaultDB(const std::string& filename) : PersistenceFaultDB(filename) {}
    using CWalletDB::Write;
    int failuresRemaining = 0;
    int commitAttempts = 0;

    bool TxnCommit()
    {
        ++commitAttempts;
        if (failuresRemaining > 0) {
            --failuresRemaining;
            CWalletDB::TxnAbort();
            return false;
        }
        return CWalletDB::TxnCommit();
    }

    bool ReplacePlaintext(const uint256& txid, const uint256& encryptedId)
    {
        const std::vector<unsigned char> encryptedRecord{1, 2, 3};
        // Match the encrypted transaction writer's durability-before-erase rule.
        if (!WriteTxnINTERNAL(*this, std::make_pair(std::string("ctx"), encryptedId),
            encryptedRecord, "RetryCommitFaultDB")) {
            return false;
        }
        return Erase(std::make_pair(std::string("tx"), txid));
    }
};

TEST_F(WalletPersistenceTest, ProtectedWriteRetriesCommitFailureBeforeReplacingPlaintext)
{
    LOCK2(cs_main, wallet->cs_wallet);
    wallet->PreparePendingWork();
    const auto& transaction = wallet->mapWallet.begin()->second;
    const auto txid = transaction.GetHash();
    const uint256 encryptedId = GetRandHash();
    RetryCommitFaultDB database(wallet->strWalletFile);
    ASSERT_TRUE(database.WriteTx(txid, transaction, false));
    database.failuresRemaining = 1;
    ASSERT_TRUE(database.ReplacePlaintext(txid, encryptedId));
    EXPECT_EQ(2, database.commitAttempts);
    EXPECT_FALSE(database.HasTransaction(txid, false));
    EXPECT_TRUE(database.HasTransaction(encryptedId, true));
}

TEST_F(WalletPersistenceTest, ProtectedWriteRetainsPlaintextWhenEveryCommitFails)
{
    LOCK2(cs_main, wallet->cs_wallet);
    wallet->PreparePendingWork();
    const auto& transaction = wallet->mapWallet.begin()->second;
    const auto txid = transaction.GetHash();
    const uint256 encryptedId = GetRandHash();
    RetryCommitFaultDB database(wallet->strWalletFile);
    ASSERT_TRUE(database.WriteTx(txid, transaction, false));
    const auto original = database.Snapshot();
    database.failuresRemaining = 4;
    EXPECT_FALSE(database.ReplacePlaintext(txid, encryptedId));
    EXPECT_EQ(4, database.commitAttempts);
    EXPECT_EQ(original, database.Snapshot());
    EXPECT_TRUE(database.HasTransaction(txid, false));
    EXPECT_FALSE(database.HasTransaction(encryptedId, true));

    ASSERT_TRUE(database.ReplacePlaintext(txid, encryptedId));
    EXPECT_EQ(5, database.commitAttempts);
    EXPECT_FALSE(database.HasTransaction(txid, false));
    EXPECT_TRUE(database.HasTransaction(encryptedId, true));
}

// Each save writes only the records whose content differs from what is stored,
// so the size of a save follows the wallet's activity rather than its size.
TEST_F(WalletPersistenceTest, SaveWritesOnlyChangedRecords)
{
    for (bool encrypted : {false, true}) {
        SCOPED_TRACE(encrypted);
        wallet = std::make_unique<PersistenceTestWallet>(encrypted ? "changed-encrypted.dat" : "changed-plain.dat");
        LOCK2(cs_main, wallet->cs_wallet);
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet->LoadWallet(firstRun));
        if (encrypted) ASSERT_TRUE(wallet->EnableTestEncryption());
        wallet->PreparePendingWork();
        PersistenceFaultDB database(wallet->strWalletFile);
        const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
        ASSERT_TRUE(wallet->Save(database, locator, 1));
        EXPECT_EQ(0, wallet->nPendingWalletWrites);

        const auto writes = [&](const char* stage) {
            database.failure = stage;
            database.failureReached = false;
            const bool saved = wallet->Save(database, locator, 1);
            EXPECT_EQ(!database.failureReached, saved) << stage;
            database.failure.clear();
            return database.failureReached;
        };

        // Nothing has changed, so no transaction or archive record is written.
        for (const char* stage : {"transaction", "archive", "sapling-outpoint", "ironwood-outpoint"}) {
            EXPECT_FALSE(writes(stage)) << stage;
        }

        // A changed transaction is written once, then is unchanged again.
        wallet->mapWallet.begin()->second.mapValue["comment"] = "changed";
        EXPECT_TRUE(writes("transaction"));
        ASSERT_TRUE(wallet->Save(database, locator, 1));
        EXPECT_FALSE(writes("transaction"));

        // So are a changed archive record and a changed archive outpoint.
        wallet->mapArcTxs.begin()->second.nIndex = 7;
        EXPECT_TRUE(writes("archive"));
        ASSERT_TRUE(wallet->Save(database, locator, 1));
        EXPECT_FALSE(writes("archive"));

        wallet->mapArcIronwoodOutPoints.begin()->second.n = 9;
        EXPECT_TRUE(writes("ironwood-outpoint"));
        ASSERT_TRUE(wallet->Save(database, locator, 1));
        EXPECT_FALSE(writes("ironwood-outpoint"));
    }
}

// A plaintext record in an encrypted wallet differs from what the wallet would
// store, so it is written again, encrypted.
TEST_F(WalletPersistenceTest, EncryptingTheWalletRewritesPlaintextRecords)
{
    LOCK2(cs_main, wallet->cs_wallet);
    wallet->PreparePendingWork();
    PersistenceFaultDB database(wallet->strWalletFile);
    const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
    ASSERT_TRUE(wallet->Save(database, locator, 1));
    const uint256 txid = wallet->mapWallet.begin()->first;
    ASSERT_TRUE(database.HasTransaction(txid, false));

    ASSERT_TRUE(wallet->EnableTestEncryption());
    ASSERT_TRUE(wallet->Save(database, locator, 1));
    EXPECT_FALSE(database.HasTransaction(txid, false));
    EXPECT_TRUE(database.HasTransaction(wallet->HashWithFP(txid), true));
    const uint256 archive = wallet->mapArcTxs.begin()->first;
    EXPECT_FALSE(database.HasArchive(archive, false));
    EXPECT_TRUE(database.HasArchive(wallet->HashWithFP(archive), true));
    const uint256 saplingNullifier = wallet->mapArcSaplingOutPoints.begin()->first;
    EXPECT_FALSE(database.HasSaplingOutPoint(saplingNullifier));
    EXPECT_TRUE(database.HasSaplingOutPoint(wallet->HashWithFP(saplingNullifier), true));
    const uint256 ironwoodNullifier = wallet->mapArcIronwoodOutPoints.begin()->first;
    EXPECT_FALSE(database.HasIronwoodOutPoint(ironwoodNullifier));
    EXPECT_TRUE(database.HasIronwoodOutPoint(wallet->HashWithFP(ironwoodNullifier), true));
}

// Recomputing the nullifiers of transactions the wallet already holds, as
// loading and validation do, leaves their unchanged archive records saved.
TEST_F(WalletPersistenceTest, UnchangedNullifierMappingsStaySaved)
{
    LOCK2(cs_main, wallet->cs_wallet);
    CMutableTransaction transaction;
    transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
    CWalletTx wtx(wallet.get(), CTransaction(transaction));
    const SaplingOutPoint note(wtx.GetHash(), 0);
    const uint256 nullifier = GetRandHash();
    SaplingNoteData noteData;
    noteData.nullifier = nullifier;
    wtx.mapSaplingNoteData[note] = noteData;

    wallet->UpdateNullifierNoteMapWithTx(wtx);
    ASSERT_EQ(1u, wallet->mapArcSaplingOutPoints.count(nullifier));
    EXPECT_FALSE(wallet->SaplingOutPointSaved(nullifier));
    EXPECT_EQ(1, wallet->nPendingWalletWrites);

    PersistenceFaultDB database(wallet->strWalletFile);
    const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
    ASSERT_TRUE(wallet->Save(database, locator, 1));
    EXPECT_TRUE(wallet->SaplingOutPointSaved(nullifier));

    wallet->UpdateNullifierNoteMapWithTx(wtx);
    EXPECT_TRUE(wallet->SaplingOutPointSaved(nullifier));
    EXPECT_EQ(0, wallet->nPendingWalletWrites);
    database.failure = "sapling-outpoint";
    EXPECT_TRUE(wallet->Save(database, locator, 1));
    EXPECT_FALSE(database.failureReached);

    // A nullifier that now maps to a different note is saved again.
    wtx.mapSaplingNoteData.clear();
    wtx.mapSaplingNoteData[SaplingOutPoint(wtx.GetHash(), 1)] = noteData;
    wallet->UpdateNullifierNoteMapWithTx(wtx);
    EXPECT_FALSE(wallet->SaplingOutPointSaved(nullifier));
    EXPECT_EQ(1u, wallet->mapArcSaplingOutPoints.at(nullifier).n);
    EXPECT_FALSE(wallet->Save(database, locator, 1));
    EXPECT_TRUE(database.failureReached);
}

// Records the wallet file already holds are not written again after loading,
// unless the stored records were erased while loading.
TEST_F(WalletPersistenceTest, LoadedRecordsAreNotWrittenAgain)
{
    const std::string filename = "loaded-records.dat";
    uint256 txid, archive, saplingNullifier, ironwoodNullifier;
    PersistenceTestWallet original(filename);
    {
        LOCK2(cs_main, original.cs_wallet);
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, original.LoadWallet(firstRun));
        original.PreparePendingWork();
        original.mapWallet.begin()->second.mapValue["comment"] = "stored";
        PersistenceFaultDB database(filename);
        ASSERT_TRUE(original.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
        txid = original.mapWallet.begin()->first;
        archive = original.mapArcTxs.begin()->first;
        saplingNullifier = original.mapArcSaplingOutPoints.begin()->first;
        ironwoodNullifier = original.mapArcIronwoodOutPoints.begin()->first;
    }

    PersistenceTestWallet reopened(filename);
    LOCK2(cs_main, reopened.cs_wallet);
    bool firstRun;
    ASSERT_EQ(DB_LOAD_OK, reopened.LoadWallet(firstRun));
    ASSERT_EQ(1u, reopened.mapWallet.count(txid));
    ASSERT_EQ(1u, reopened.mapArcTxs.count(archive));
    EXPECT_EQ("stored", reopened.mapWallet.at(txid).mapValue["comment"]);
    EXPECT_TRUE(reopened.Saved(reopened.mapArcTxs.at(archive)));
    EXPECT_TRUE(reopened.SaplingOutPointSaved(saplingNullifier));
    EXPECT_TRUE(reopened.IronwoodOutPointSaved(ironwoodNullifier));

    PersistenceFaultDB database(filename);
    const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
    for (const char* stage : {"transaction", "archive", "sapling-outpoint", "ironwood-outpoint"}) {
        database.failure = stage;
        EXPECT_TRUE(reopened.Save(database, locator, 1)) << stage;
        EXPECT_FALSE(database.failureReached) << stage;
    }
}

// Note data records the version of the client that wrote it, which reading
// ignores. A record written by an earlier version holds the same transaction,
// so loading it with this version must not make the next save rewrite it - or
// every upgrade would rewrite every note-bearing transaction in one save.
TEST_F(WalletPersistenceTest, RecordsWrittenByAnEarlierVersionAreNotWrittenAgain)
{
    const std::string filename = "earlier-version.dat";
    PersistenceTestWallet original(filename);
    uint256 txid;
    {
        LOCK2(cs_main, original.cs_wallet);
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, original.LoadWallet(firstRun));
        CMutableTransaction transaction;
        transaction.fOverwintered = true;
        transaction.nVersion = SAPLING_TX_VERSION;
        transaction.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
        transaction.vout.emplace_back(1, CScript());
        CWalletTx wtx(&original, CTransaction(transaction));
        txid = wtx.GetHash();
        wtx.mapSaplingNoteData[SaplingOutPoint(txid, 0)] = SaplingNoteData();

        CDataStream earlier(SER_DISK, CLIENT_VERSION - 1), current(SER_DISK, CLIENT_VERSION);
        earlier << wtx;
        current << wtx;
        ASSERT_NE(std::vector<char>(earlier.begin(), earlier.end()), std::vector<char>(current.begin(), current.end()));

        PersistenceFaultDB database(filename);
        ASSERT_TRUE(database.WriteTransactionFromVersion(txid, wtx, CLIENT_VERSION - 1));
    }

    PersistenceTestWallet reopened(filename);
    LOCK2(cs_main, reopened.cs_wallet);
    bool firstRun;
    ASSERT_EQ(DB_LOAD_OK, reopened.LoadWallet(firstRun));
    ASSERT_EQ(1u, reopened.mapWallet.count(txid));
    ASSERT_EQ(1u, reopened.mapWallet.at(txid).mapSaplingNoteData.size());
    PersistenceFaultDB database(filename);
    database.failure = "transaction";
    EXPECT_TRUE(reopened.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    EXPECT_FALSE(database.failureReached);
}

// A transaction record that cannot be read makes loading erase every stored
// transaction, archive transaction and archive outpoint and rescan the chain to
// rebuild them. What was loaded is dropped as well, so nothing is left to write
// back in one save, and the saved position is cleared so a restart rescans from
// the start too.
static void ExpectUnreadableRecordClearsTheWallet(const std::string& filename, bool encrypted)
{
    SCOPED_TRACE(encrypted);
    PersistenceTestWallet original(filename);
    {
        LOCK2(cs_main, original.cs_wallet);
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, original.LoadWallet(firstRun));
        if (encrypted) ASSERT_TRUE(original.EnableTestEncryption());
        original.PreparePendingWork();
        PersistenceFaultDB database(filename);
        ASSERT_TRUE(original.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
        ASSERT_TRUE(database.WriteUnreadableTransaction(GetRandHash()));
    }
    // The key each record is stored under, in the form it is stored in.
    const auto stored = [&](const uint256& id) { return encrypted ? original.HashWithFP(id) : id; };
    const uint256 txid = original.mapWallet.begin()->first;
    const uint256 archive = original.mapArcTxs.begin()->first;
    const uint256 saplingNullifier = original.mapArcSaplingOutPoints.begin()->first;
    const uint256 ironwoodNullifier = original.mapArcIronwoodOutPoints.begin()->first;
    {
        PersistenceFaultDB database(filename);
        ASSERT_TRUE(database.HasTransaction(stored(txid), encrypted));
        ASSERT_TRUE(database.HasArchive(stored(archive), encrypted));
        ASSERT_TRUE(database.HasSaplingOutPoint(stored(saplingNullifier), encrypted));
        ASSERT_TRUE(database.HasIronwoodOutPoint(stored(ironwoodNullifier), encrypted));
    }

    const bool hadRescan = mapArgs.count("-rescan") != 0;
    PersistenceTestWallet reopened(filename);
    LOCK2(cs_main, reopened.cs_wallet);
    if (encrypted) ASSERT_TRUE(reopened.EnableTestEncryption(original.EncryptionSeed()));
    bool firstRun;
    const DBErrors loaded = reopened.LoadWallet(firstRun);
    const bool rescanRequested = GetBoolArg("-rescan", false);
    if (!hadRescan) mapArgs.erase("-rescan");
    EXPECT_EQ(DB_LOAD_OK, loaded);
    EXPECT_TRUE(rescanRequested);

    EXPECT_TRUE(reopened.mapWallet.empty());
    EXPECT_TRUE(reopened.mapArcTxs.empty());
    EXPECT_TRUE(reopened.mapArcSaplingOutPoints.empty());
    EXPECT_TRUE(reopened.mapArcIronwoodOutPoints.empty());
    EXPECT_TRUE(reopened.mapArcSaplingOutPointsSaved.empty());
    EXPECT_TRUE(reopened.mapArcIronwoodOutPointsSaved.empty());
    EXPECT_FALSE(reopened.SaveDueToPendingWrites());

    PersistenceFaultDB database(filename);
    EXPECT_FALSE(database.HasTransaction(stored(txid), encrypted));
    EXPECT_FALSE(database.HasArchive(stored(archive), encrypted));
    EXPECT_FALSE(database.HasSaplingOutPoint(stored(saplingNullifier), encrypted));
    EXPECT_FALSE(database.HasIronwoodOutPoint(stored(ironwoodNullifier), encrypted));
    CBlockLocator saved;
    ASSERT_TRUE(database.ReadBestBlock(saved));
    EXPECT_TRUE(saved.vHave.empty());

    for (const char* stage : {"transaction", "archive", "sapling-outpoint", "ironwood-outpoint"}) {
        database.failure = stage;
        EXPECT_TRUE(reopened.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1)) << stage;
        EXPECT_FALSE(database.failureReached) << stage;
    }
}

TEST_F(WalletPersistenceTest, UnreadableRecordClearsTheWalletForARescan)
{
    ExpectUnreadableRecordClearsTheWallet("zapped-plain.dat", false);
    ExpectUnreadableRecordClearsTheWallet("zapped-encrypted.dat", true);
}

// Every zap leaves the wallet to be rebuilt by a rescan, including the zaps init
// runs itself, so each one clears the saved position: a restart before the
// rescan has saved its own still rescans from the start.
TEST_F(WalletPersistenceTest, ZappingClearsTheSavedPosition)
{
    LOCK2(cs_main, wallet->cs_wallet);
    wallet->PreparePendingWork();
    {
        PersistenceFaultDB database(wallet->strWalletFile);
        ASSERT_TRUE(wallet->Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    }
    std::vector<CWalletTx> zapped;
    ASSERT_EQ(DB_LOAD_OK, wallet->ZapWalletTx(zapped));
    PersistenceFaultDB database(wallet->strWalletFile);
    EXPECT_FALSE(database.HasTransaction(wallet->mapWallet.begin()->first, false));
    CBlockLocator saved;
    ASSERT_TRUE(database.ReadBestBlock(saved));
    EXPECT_TRUE(saved.vHave.empty());
}

// Plaintext records loaded into an encrypted wallet - left by an interrupted
// encryption, or beside the encrypted record of the same transaction - are
// written again, encrypted, which erases the plaintext ones.
TEST_F(WalletPersistenceTest, PlaintextRecordsLoadedIntoAnEncryptedWalletAreEncrypted)
{
    const std::string filename = "plaintext-left.dat";
    PersistenceTestWallet original(filename);
    {
        LOCK2(cs_main, original.cs_wallet);
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, original.LoadWallet(firstRun));
        original.PreparePendingWork();
        PersistenceFaultDB database(filename);
        ASSERT_TRUE(original.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    }
    const uint256 txid = original.mapWallet.begin()->first;
    const uint256 archive = original.mapArcTxs.begin()->first;
    const uint256 nullifier = original.mapArcSaplingOutPoints.begin()->first;

    PersistenceTestWallet reopened(filename);
    LOCK2(cs_main, reopened.cs_wallet);
    ASSERT_TRUE(reopened.EnableTestEncryption());
    bool firstRun;
    ASSERT_EQ(DB_LOAD_OK, reopened.LoadWallet(firstRun));
    ASSERT_TRUE(reopened.IsCrypted());
    EXPECT_TRUE(reopened.mapWallet.at(txid).hashSavedRecord.IsNull());
    EXPECT_TRUE(reopened.mapArcTxs.at(archive).hashSavedRecord.IsNull());
    EXPECT_FALSE(reopened.SaplingOutPointSaved(nullifier));

    PersistenceFaultDB database(filename);
    ASSERT_TRUE(reopened.Save(database, CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    EXPECT_FALSE(database.HasTransaction(txid, false));
    EXPECT_TRUE(database.HasTransaction(reopened.HashWithFP(txid), true));
    EXPECT_FALSE(database.HasArchive(archive, false));
    EXPECT_FALSE(database.HasSaplingOutPoint(nullifier));
    EXPECT_EQ(0, database.plaintextWrites);
}

// A save is one database transaction, and the lock table caps how many records
// one transaction can write: one lock per database page it changes. When every
// save rewrote every record, a wallet past that size could not be saved at all,
// and every save shut the node down. Saving only what changed, and saving once
// enough changes are waiting, keeps every save small however large the wallet
// grows, including the first save after it is loaded again. The test
// environment's lock table grows past its configured size where the node's does
// not, so the locks each save takes are measured against that size.
static unsigned int LocksTakenBy(const std::function<bool()>& save)
{
    DB_LOCK_STAT* stat = nullptr;
    if (bitdb->dbenv->lock_stat(&stat, DB_STAT_CLEAR) != 0) throw std::runtime_error("Cannot reset lock statistics");
    free(stat);
    if (!save()) throw std::runtime_error("Save failed");
    if (bitdb->dbenv->lock_stat(&stat, 0) != 0) throw std::runtime_error("Cannot read lock statistics");
    const unsigned int locks = stat->st_maxnlocks;
    free(stat);
    return locks;
}

static unsigned int ConfiguredLocks()
{
    DB_LOCK_STAT* stat = nullptr;
    if (bitdb->dbenv->lock_stat(&stat, 0) != 0) throw std::runtime_error("Cannot read lock statistics");
    const unsigned int locks = stat->st_maxlocks;
    free(stat);
    return locks;
}

TEST_F(WalletPersistenceTest, LargeWalletSavesStayWellInsideTheLockTable)
{
    const std::string filename = "large-wallet.dat";
    // Enough records, each filling much of a page, that the changes allowed to
    // wait each land on a page of their own.
    const int transactions = 4 * WALLET_PENDING_WRITES_SAVE;
    const CBlockLocator locator(std::vector<uint256>{GetRandHash()});
    std::vector<uint256> txids;
    PersistenceTestWallet large(filename);
    {
        LOCK2(cs_main, large.cs_wallet);
        bool firstRun;
        ASSERT_EQ(DB_LOAD_OK, large.LoadWallet(firstRun));
        PersistenceFaultDB database(filename);
        // Small enough to be stored on the page with its key. A larger record
        // goes to overflow pages, which take no locks of their own.
        const std::string comment(1700, 'x');
        unsigned int mostLocks = 0;
        int saves = 0;
        for (int i = 0; i < transactions; ++i) {
            CMutableTransaction transaction;
            transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
            transaction.vout.emplace_back(1, CScript());
            CWalletTx wtx(&large, CTransaction(transaction));
            wtx.mapValue["comment"] = comment;
            ASSERT_TRUE(large.AddToWallet(wtx, false, &database, 0));
            txids.push_back(wtx.GetHash());
            if (large.SaveDueToPendingWrites()) {
                mostLocks = std::max(mostLocks, LocksTakenBy([&] { return large.Save(database, locator, 1); }));
                ++saves;
            }
        }
        EXPECT_GE(saves, 3);
        EXPECT_LT(mostLocks, ConfiguredLocks() / 2);
        ASSERT_TRUE(large.Save(database, locator, 1));
    }

    PersistenceTestWallet reopened(filename);
    LOCK2(cs_main, reopened.cs_wallet);
    bool firstRun;
    ASSERT_EQ(DB_LOAD_OK, reopened.LoadWallet(firstRun));
    ASSERT_EQ(static_cast<size_t>(transactions), reopened.mapWallet.size());
    PersistenceFaultDB database(filename);
    EXPECT_LT(LocksTakenBy([&] { return reopened.Save(database, locator, 1); }), 100u);

    // As many changes as are allowed to wait, spread across the whole wallet,
    // still fit well inside the table.
    for (int i = 0; i < WALLET_PENDING_WRITES_SAVE; ++i) {
        reopened.mapWallet.at(txids[i * (transactions / WALLET_PENDING_WRITES_SAVE)]).mapValue["comment"] = "changed";
    }
    const unsigned int changedLocks = LocksTakenBy([&] { return reopened.Save(database, locator, 1); });
    EXPECT_GT(changedLocks, static_cast<unsigned int>(WALLET_PENDING_WRITES_SAVE / 2));
    EXPECT_LT(changedLocks, ConfiguredLocks() / 2);
}
