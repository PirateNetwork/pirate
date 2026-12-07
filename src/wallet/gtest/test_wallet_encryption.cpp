// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <gtest/gtest.h>

#include "gtest/gtestutils.h"
#include "init.h"
#include "key.h"
#include "key_io.h"
#include "util.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "zcash/Address.hpp"

#include <boost/filesystem.hpp>

#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

// wallet_encryption_audit.md P5/P6/C3/P3: regression tests for on-disk
// wallet-at-rest fixes that don't fit test_wallet_zkeys.cpp's z-key focus:
//  - P5: destdata (per-address labels) round-trips through the encrypted
//    `cdestdata` form instead of leaking in a `destdata` DB key.
//  - P6: the HD chain (seed fingerprint, account counters) round-trips
//    through the encrypted `chdchain` form.
//  - C3 (witness-tree integrity): a tampered encrypted note-commitment-tree
//    blob is detected and rejected, not silently accepted.
//  - P3: the `zkeymeta` purge-routing bug (Sprout metadata records were
//    misrouted during the legacy-record sweep, so they were never erased).

// Each test opens its own database environment in a new folder, so none
// depends on what an earlier test left in a shared one, or on where that one
// was opened.
class WalletEncryptionTests : public ::testing::Test
{
protected:
    void SetUp() override
    {
        fHadDataDir = mapArgs.count("-datadir") > 0;
        if (fHadDataDir)
            strSavedDataDir = mapArgs["-datadir"];
        saved = bitdb;
        folder = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
        boost::filesystem::create_directories(folder);
        bitdb = std::make_shared<CDBEnv>();
        ASSERT_TRUE(bitdb->Open(folder));
    }
    void TearDown() override
    {
        bitdb->Flush(true);
        bitdb = saved;
        if (fHadDataDir)
            mapArgs["-datadir"] = strSavedDataDir;
        else
            mapArgs.erase("-datadir");
        ClearDatadirCache();
        boost::system::error_code ec;
        boost::filesystem::remove_all(folder, ec);
        for (const boost::filesystem::path& dataDir : vDataDirs)
            boost::filesystem::remove_all(dataDir, ec);
    }

    // A new data folder, removed when the test ends.
    boost::filesystem::path MakeTempDataDir()
    {
        boost::filesystem::path pathTemp = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
        boost::filesystem::create_directories(pathTemp);
        mapArgs["-datadir"] = pathTemp.string();
        ClearDatadirCache();
        vDataDirs.push_back(pathTemp);
        return pathTemp;
    }

private:
    bool fHadDataDir = false;
    std::string strSavedDataDir;
    std::vector<boost::filesystem::path> vDataDirs;
    std::shared_ptr<CDBEnv> saved;
    boost::filesystem::path folder;
};

TEST_F(WalletEncryptionTests, DestDataRoundTripsThroughEncryption)
{
    SelectParams(CBaseChainParams::TESTNET);
    MakeTempDataDir();

    bool fFirstRun;
    CWallet wallet("wallet_destdata_test.dat");
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();

    CKey key;
    key.MakeNewKey(true);
    CTxDestination dest = key.GetPubKey().GetID();

    SecureString strWalletPass;
    strWalletPass.reserve(100);
    strWalletPass = "hello";
    ASSERT_TRUE(wallet.EncryptWallet(strWalletPass));
    wallet.Unlock(strWalletPass);

    // Written while encrypted+unlocked: must take the WriteCryptedDestData path.
    ASSERT_TRUE(wallet.AddDestData(dest, "label", "my saved address"));

    // Reload from disk into a fresh wallet object.
    CWallet wallet2("wallet_destdata_test.dat");
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet2.InitalizeCryptedLoad());
    wallet2.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet2.LoadCryptedSeedFromDB());
    ASSERT_TRUE(wallet2.OpenWallet(strWalletPass));
    HDSeed seed2;
    wallet2.GetHDSeed(seed2);
    wallet2.seedEncyptionFP = seed2.EncryptionFingerprint();
    ASSERT_EQ(DB_LOAD_OK, wallet2.LoadWallet(fFirstRun));
    wallet2.Unlock(strWalletPass);

    std::string value;
    ASSERT_TRUE(wallet2.GetDestData(dest, "label", &value));
    EXPECT_EQ(value, "my saved address");
}

TEST_F(WalletEncryptionTests, HDChainRoundTripsThroughEncryption)
{
    SelectParams(CBaseChainParams::TESTNET);
    MakeTempDataDir();

    bool fFirstRun;
    CWallet wallet("wallet_hdchain_test.dat");
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();

    SecureString strWalletPass;
    strWalletPass.reserve(100);
    strWalletPass = "hello";
    ASSERT_TRUE(wallet.EncryptWallet(strWalletPass));
    wallet.Unlock(strWalletPass);

    // Deriving a new Sapling key advances/persists the HD chain while the
    // wallet is encrypted+unlocked, exercising the encrypted chdchain path.
    wallet.GenerateNewSaplingZKey();
    uint256 expectedSeedFp = wallet.GetHDChain().seedFp;
    ASSERT_FALSE(expectedSeedFp.IsNull());

    CWallet wallet2("wallet_hdchain_test.dat");
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet2.InitalizeCryptedLoad());
    wallet2.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet2.LoadCryptedSeedFromDB());
    ASSERT_TRUE(wallet2.OpenWallet(strWalletPass));
    HDSeed seed2;
    wallet2.GetHDSeed(seed2);
    wallet2.seedEncyptionFP = seed2.EncryptionFingerprint();
    ASSERT_EQ(DB_LOAD_OK, wallet2.LoadWallet(fFirstRun));

    EXPECT_EQ(wallet2.GetHDChain().seedFp, expectedSeedFp);
}

TEST_F(WalletEncryptionTests, WitnessTreeTamperIsDetected)
{
    SelectParams(CBaseChainParams::TESTNET);
    MakeTempDataDir();

    bool fFirstRun;
    CWallet wallet("wallet_witnesstree_test.dat");
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();

    SecureString strWalletPass;
    strWalletPass.reserve(100);
    strWalletPass = "hello";
    ASSERT_TRUE(wallet.EncryptWallet(strWalletPass));
    wallet.Unlock(strWalletPass);

    // Stand-in for a serialized note-commitment tree: content doesn't matter,
    // only that chash is bound to it via HashWithFP, matching how the real
    // csaplingwitnessenc record is produced (chash = HashWithFP(serialized tree)).
    // (CHDChain is used as the payload type purely because SerializeForEncryptionInput<T>
    // is a template defined in wallet.cpp - only instantiations already used there,
    // like this one for the HD chain, are linkable from this test binary.)
    CHDChain fakeTree;
    fakeTree.seedFp = GetRandHash();
    CKeyingMaterial vchSecret = wallet.SerializeForEncryptionInput(fakeTree);
    uint256 chash = wallet.HashWithFP(vchSecret);

    std::vector<unsigned char> vchCryptedSecret;
    ASSERT_TRUE(wallet.EncryptWalletDataSecret("csaplingwitnessenc", vchSecret, chash, vchCryptedSecret));

    // Untampered: decrypts and verifies.
    CKeyingMaterial decrypted;
    ASSERT_TRUE(wallet.DecryptSaplingWitnessTree(chash, vchCryptedSecret, decrypted));
    EXPECT_EQ(decrypted, vchSecret);

    // Tampered ciphertext: must fail closed (decrypt error, or a plaintext
    // that no longer matches chash), never silently accepted.
    std::vector<unsigned char> tampered = vchCryptedSecret;
    ASSERT_FALSE(tampered.empty());
    tampered[0] ^= 0xFF;
    CKeyingMaterial tamperedResult;
    EXPECT_FALSE(wallet.DecryptSaplingWitnessTree(chash, tampered, tamperedResult));
}

TEST_F(WalletEncryptionTests, ZkeymetaPurgeRoutingErasesRecord)
{
    SelectParams(CBaseChainParams::TESTNET);
    MakeTempDataDir();

    bool fFirstRun;
    CWallet wallet("wallet_zkeymeta_test.dat");
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));

    libzcash::SproutSpendingKey sk = libzcash::SproutSpendingKey::random();
    libzcash::SproutPaymentAddress addr = sk.address();
    libzcash::ReceivingKey rk = sk.receiving_key();
    std::vector<unsigned char> vchCryptedSecret = {0x01, 0x02, 0x03};
    CKeyMetadata keyMeta(GetTime());

    {
        CWalletDB walletdb("wallet_zkeymeta_test.dat");
        ASSERT_TRUE(walletdb.WriteCryptedZKey(addr, rk, vchCryptedSecret, keyMeta));
    }

    // Before the fix, a "zkeymeta" record's address was pushed into the
    // czkey list instead of the zkeymeta list, so the zkeymeta erase loop in
    // ZapOldRecords() never fired and the record survived indefinitely.
    {
        CWalletDB walletdb("wallet_zkeymeta_test.dat");
        std::vector<uint256> vArcSproutNullifier;
        std::vector<libzcash::SproutViewingKey> vSproutViewingKeys;
        std::vector<libzcash::SproutPaymentAddress> vSproutPaymentAddresses;
        std::vector<libzcash::SproutPaymentAddress> vCSproutPaymentAddresses;
        std::vector<libzcash::SproutPaymentAddress> vSproutMetaData;
        ASSERT_EQ(DB_LOAD_OK, walletdb.FindOldRecordsToZap(&wallet, vArcSproutNullifier,
            vSproutViewingKeys, vSproutPaymentAddresses, vCSproutPaymentAddresses, vSproutMetaData));
        ASSERT_EQ(vSproutMetaData.size(), 1u);
        EXPECT_EQ(vSproutMetaData[0], addr);
    }

    ASSERT_EQ(DB_LOAD_OK, wallet.ZapOldRecords());

    // Re-scan: the zkeymeta record must actually be gone now.
    {
        CWalletDB walletdb("wallet_zkeymeta_test.dat");
        std::vector<uint256> vArcSproutNullifier;
        std::vector<libzcash::SproutViewingKey> vSproutViewingKeys;
        std::vector<libzcash::SproutPaymentAddress> vSproutPaymentAddresses;
        std::vector<libzcash::SproutPaymentAddress> vCSproutPaymentAddresses;
        std::vector<libzcash::SproutPaymentAddress> vSproutMetaData;
        ASSERT_EQ(DB_LOAD_OK, walletdb.FindOldRecordsToZap(&wallet, vArcSproutNullifier,
            vSproutViewingKeys, vSproutPaymentAddresses, vCSproutPaymentAddresses, vSproutMetaData));
        EXPECT_EQ(vSproutMetaData.size(), 0u);
        EXPECT_EQ(vCSproutPaymentAddresses.size(), 0u);
    }
}

// Opens an encrypted wallet file as startup does: the passphrase first, then
// the load.
static void OpenEncryptedWallet(CWallet& wallet, const SecureString& passphrase)
{
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet.InitalizeCryptedLoad());
    wallet.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadCryptedSeedFromDB());
    ASSERT_TRUE(wallet.OpenWallet(passphrase));
    HDSeed seed;
    ASSERT_TRUE(wallet.GetHDSeed(seed));
    wallet.seedEncyptionFP = seed.EncryptionFingerprint();
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
}

// Creates an encrypted wallet file, left unlocked.
static void CreateEncryptedWallet(CWallet& wallet, const SecureString& passphrase)
{
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();
    ASSERT_TRUE(wallet.EncryptWallet(passphrase));
    ASSERT_TRUE(wallet.Unlock(passphrase));
}

static SecureString Passphrase(const char* text)
{
    SecureString passphrase;
    passphrase.reserve(100);
    passphrase = text;
    return passphrase;
}

static libzcash::SaplingPaymentAddress TestShieldedAddress(unsigned char fill)
{
    CKeyingMaterial seedBytes(32, fill);
    return libzcash::SaplingExtendedSpendingKey::Master(HDSeed(seedBytes)).DefaultAddress();
}

// Reads and writes wallet records directly.
class EncryptionTestDB : public CWalletDB
{
public:
    explicit EncryptionTestDB(const std::string& file, const char* pszMode = "r+") : CWalletDB(file, pszMode) {}
    using CWalletDB::Erase;
    using CWalletDB::Exists;
    using CWalletDB::Read;
    using CWalletDB::Write;
};

// The operational key exists only once the wallet has been opened with its
// passphrase. Until then no record can be written or read.
TEST_F(WalletEncryptionTests, OperationalKeyNeedsThePassphrase)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("operational key");
    {
        CWallet wallet("wallet_opkey_passphrase.dat");
        CreateEncryptedWallet(wallet, passphrase);
    }

    CWallet wallet("wallet_opkey_passphrase.dat");
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet.InitalizeCryptedLoad());
    wallet.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadCryptedSeedFromDB());
    EXPECT_TRUE(wallet.IsWalletDataLocked());
    CKeyingMaterial secret(40, 5);
    std::vector<unsigned char> crypted;
    EXPECT_FALSE(wallet.EncryptWalletDataSecret("cname", secret, GetRandHash(), crypted));

    EXPECT_FALSE(wallet.OpenWallet(Passphrase("wrong")));
    EXPECT_TRUE(wallet.IsWalletDataLocked());

    ASSERT_TRUE(wallet.OpenWallet(passphrase));
    EXPECT_FALSE(wallet.IsWalletDataLocked());
    EXPECT_TRUE(wallet.EncryptWalletDataSecret("cname", secret, GetRandHash(), crypted));
}

// Locking clears the master key but leaves the operational key: records are
// still written and read, while spending keys stay out of reach. What is
// written while locked loads again.
TEST_F(WalletEncryptionTests, LockedWalletWritesItsRecords)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("locked writes");

    CKey key;
    key.MakeNewKey(true);
    const CTxDestination dest = key.GetPubKey().GetID();
    const libzcash::PaymentAddress shielded = TestShieldedAddress(3);
    {
        CWallet wallet("wallet_opkey_locked.dat");
        CreateEncryptedWallet(wallet, passphrase);
        ASSERT_TRUE(wallet.Lock());
        ASSERT_TRUE(wallet.IsLocked());
        ASSERT_FALSE(wallet.IsWalletDataLocked());

        EXPECT_TRUE(wallet.SetAddressBook(dest, "friend", "send"));
        EXPECT_TRUE(wallet.SetZAddressBook(shielded, "shielded friend", "send", false));

        CKeyingMaterial secret(40, 5);
        std::vector<unsigned char> crypted;
        EXPECT_FALSE(wallet.EncryptSerializedWalletObjects(secret, GetRandHash(), crypted));
        EXPECT_TRUE(wallet.EncryptWalletDataSecret("cname", secret, GetRandHash(), crypted));
        EXPECT_TRUE(wallet.IsLocked());
    }

    CWallet reloaded("wallet_opkey_locked.dat");
    OpenEncryptedWallet(reloaded, passphrase);
    LOCK(reloaded.cs_wallet);
    ASSERT_EQ(1u, reloaded.mapAddressBook.count(dest));
    EXPECT_EQ("friend", reloaded.mapAddressBook.at(dest).name);
    ASSERT_EQ(1u, reloaded.mapZAddressBook.count(shielded));
    EXPECT_EQ("shielded friend", reloaded.mapZAddressBook.at(shielded).name);
}

// A record under the operational key decrypts only as the type and under the
// hash it was written with, and only as written, and is never encrypted the
// same way twice.
TEST_F(WalletEncryptionTests, OperationalRecordIsBoundToItsHash)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);

    CWallet wallet("wallet_opkey_bound.dat");
    CreateEncryptedWallet(wallet, Passphrase("bound"));
    // Locked, so nothing can fall back to the master key.
    ASSERT_TRUE(wallet.Lock());

    const CKeyingMaterial secret(40, 5);
    const uint256 chash = GetRandHash();
    std::vector<unsigned char> crypted, again;
    ASSERT_TRUE(wallet.EncryptWalletDataSecret("cname", secret, chash, crypted));
    ASSERT_TRUE(wallet.EncryptWalletDataSecret("cname", secret, chash, again));
    EXPECT_NE(crypted, again);

    CKeyingMaterial out;
    ASSERT_TRUE(wallet.DecryptWalletDataSecret("cname", crypted, chash, out));
    EXPECT_EQ(secret, out);
    EXPECT_FALSE(wallet.DecryptWalletDataSecret("cname", crypted, GetRandHash(), out));
    // Records of different types can share a hash and a layout, as a name and
    // a purpose do; one cannot be read as the other.
    EXPECT_FALSE(wallet.DecryptWalletDataSecret("cpurpose", crypted, chash, out));
    // So are types whose names have the same length.
    std::vector<unsigned char> purpose;
    ASSERT_TRUE(wallet.EncryptWalletDataSecret("cpurpose", secret, chash, purpose));
    EXPECT_FALSE(wallet.DecryptWalletDataSecret("ccscript", purpose, chash, out));
    for (size_t position : {size_t(0), size_t(20), crypted.size() - 1}) {
        std::vector<unsigned char> tampered = crypted;
        tampered[position] ^= 0x01;
        EXPECT_FALSE(wallet.DecryptWalletDataSecret("cname", tampered, chash, out)) << position;
    }
    std::vector<unsigned char> truncated(crypted.begin(), crypted.end() - 1);
    EXPECT_FALSE(wallet.DecryptWalletDataSecret("cname", truncated, chash, out));
}

// A wallet encrypted by an older version has its records under the master key.
// Loading it reads them, raises its minimum version so older versions refuse
// it, and moves every record to the operational key; after that they read with
// the wallet locked. A record that cannot be read is left as it is.
TEST_F(WalletEncryptionTests, MasterKeyRecordsAreMovedToTheOperationalKey)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("move records");
    const std::string filename = "wallet_opkey_move.dat";

    CKey key;
    key.MakeNewKey(true);
    const std::string strAddress = EncodeDestination(CTxDestination(key.GetPubKey().GetID()));
    const int64_t nPool = 1000;
    uint256 nameHash, poolHash, chainHash;
    const uint256 unreadableHash = GetRandHash();
    {
        CWallet wallet(filename);
        CreateEncryptedWallet(wallet, passphrase);
        EncryptionTestDB db(filename);

        // Records as an older version wrote them, under the master key.
        std::string name = "older";
        nameHash = wallet.HashWithFP(strAddress);
        std::vector<unsigned char> crypted;
        ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(wallet.SerializeForEncryptionInput(strAddress, name), nameHash, crypted));
        ASSERT_TRUE(db.WriteCryptedName(strAddress, nameHash, crypted));

        CKeyPool keypool(key.GetPubKey());
        poolHash = wallet.HashWithFP(keypool);
        ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(wallet.SerializeForEncryptionInput(keypool), poolHash, crypted));
        ASSERT_TRUE(db.WriteCryptedPool(nPool, poolHash, crypted));

        CHDChain chain = wallet.GetHDChain();
        chainHash = wallet.HashWithFP(chain.seedFp);
        ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(wallet.SerializeForEncryptionInput(chain), chainHash, crypted));
        ASSERT_TRUE(db.WriteCryptedHDChain(chainHash, crypted));

        ASSERT_TRUE(db.Erase(std::string("operationalkeymigrated")));
        ASSERT_TRUE(db.WriteMinVersion(FEATURE_LATEST));
    }

    CWallet wallet(filename);
    OpenEncryptedWallet(wallet, passphrase);
    {
        LOCK(wallet.cs_wallet);
        ASSERT_EQ(1u, wallet.mapAddressBook.count(DecodeDestination(strAddress)));
        EXPECT_EQ("older", wallet.mapAddressBook.at(DecodeDestination(strAddress)).name);
    }
    EncryptionTestDB db(filename);
    int nMinVersion = 0;
    ASSERT_TRUE(db.Read(std::string("minversion"), nMinVersion));
    EXPECT_EQ(FEATURE_WALLETDATAKEY, nMinVersion);
    EXPECT_FALSE(db.ReadOperationalKeyMigrated());
    ASSERT_TRUE(db.Write(std::make_pair(std::string("cname"), unreadableHash), std::vector<unsigned char>(47, 9)));

    ASSERT_TRUE(wallet.MigrateToOperationalKey());
    EXPECT_TRUE(db.ReadOperationalKeyMigrated());

    ASSERT_TRUE(wallet.Lock());
    CKeyingMaterial out;
    std::vector<unsigned char> nameRecord;
    ASSERT_TRUE(db.Read(std::make_pair(std::string("cname"), nameHash), nameRecord));
    EXPECT_TRUE(wallet.DecryptWalletDataSecret("cname", nameRecord, nameHash, out));
    std::pair<uint256, std::vector<unsigned char>> poolRecord, chainRecord;
    ASSERT_TRUE(db.Read(std::make_pair(std::string("cpool"), nPool), poolRecord));
    EXPECT_TRUE(wallet.DecryptWalletDataSecret("cpool", poolRecord.second, poolHash, out));
    ASSERT_TRUE(db.Read(std::string("chdchain"), chainRecord));
    EXPECT_TRUE(wallet.DecryptWalletDataSecret("chdchain", chainRecord.second, chainHash, out));

    std::vector<unsigned char> unreadable;
    ASSERT_TRUE(db.Read(std::make_pair(std::string("cname"), unreadableHash), unreadable));
    EXPECT_EQ(std::vector<unsigned char>(47, 9), unreadable);

    // Done once: a second load leaves the records alone.
    EXPECT_TRUE(wallet.MigrateToOperationalKey());
    std::vector<unsigned char> nameRecordAgain;
    ASSERT_TRUE(db.Read(std::make_pair(std::string("cname"), nameHash), nameRecordAgain));
    EXPECT_EQ(nameRecord, nameRecordAgain);
}

// Encrypting a wallet also encrypts its shielded address book, and marks the
// wallet as needing this version.
TEST_F(WalletEncryptionTests, EncryptWalletEncryptsTheShieldedAddressBook)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("shielded book");
    const std::string filename = "wallet_opkey_zbook.dat";
    const libzcash::PaymentAddress shielded = TestShieldedAddress(4);
    const std::string strShielded = EncodePaymentAddress(shielded);
    {
        bool fFirstRun;
        CWallet wallet(filename);
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
        ASSERT_TRUE(wallet.SetZAddressBook(shielded, "contact", "send", false));
        ASSERT_TRUE(EncryptionTestDB(filename).Exists(std::make_pair(std::string("zname"), strShielded)));
        ASSERT_TRUE(wallet.EncryptWallet(passphrase));
    }

    EncryptionTestDB db(filename);
    EXPECT_FALSE(db.Exists(std::make_pair(std::string("zname"), strShielded)));
    EXPECT_FALSE(db.Exists(std::make_pair(std::string("zpurpose"), strShielded)));
    EXPECT_TRUE(db.ReadOperationalKeyMigrated());
    int nMinVersion = 0;
    ASSERT_TRUE(db.Read(std::string("minversion"), nMinVersion));
    EXPECT_EQ(FEATURE_WALLETDATAKEY, nMinVersion);

    CWallet reloaded(filename);
    OpenEncryptedWallet(reloaded, passphrase);
    LOCK(reloaded.cs_wallet);
    ASSERT_EQ(1u, reloaded.mapZAddressBook.count(shielded));
    EXPECT_EQ("contact", reloaded.mapZAddressBook.at(shielded).name);
}

// Encrypting a wallet replaces its key pool with a full one.
TEST_F(WalletEncryptionTests, EncryptWalletFillsTheKeyPool)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);

    CWallet wallet("wallet_opkey_pool.dat");
    CreateEncryptedWallet(wallet, Passphrase("key pool"));
    LOCK(wallet.cs_wallet);
    EXPECT_EQ((unsigned int)std::max(GetArg("-keypool", 100), (int64_t)0), wallet.GetKeyPoolSize());
}

// A script or watch-only record whose content does not match its hash is
// refused, as every other record type's is.
TEST_F(WalletEncryptionTests, ScriptRecordsMustMatchTheirHash)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);

    CWallet wallet("wallet_opkey_scripts.dat");
    CreateEncryptedWallet(wallet, Passphrase("scripts"));

    CKey key;
    key.MakeNewKey(true);
    const CScript script = GetScriptForDestination(key.GetPubKey().GetID());
    const uint256 matching = wallet.HashWithFP(*(const CScriptBase*)(&script));
    const uint256 other = GetRandHash();
    CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << *(const CScriptBase*)(&script);
    const CKeyingMaterial secret(ss.begin(), ss.end());

    // A record as an older version wrote it, under the master key, but filed
    // under a hash that is not its own.
    std::vector<unsigned char> crypted;
    ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, other, crypted));
    LOCK(wallet.cs_wallet);
    EXPECT_FALSE(wallet.LoadCryptedCScript(other, crypted));
    EXPECT_FALSE(wallet.LoadCryptedWatchOnly(other, crypted));

    ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, matching, crypted));
    EXPECT_TRUE(wallet.LoadCryptedCScript(matching, crypted));
    EXPECT_TRUE(wallet.LoadCryptedWatchOnly(matching, crypted));
}

// Deleting an address book entry of an encrypted wallet removes its stored
// name, purpose and destination data, so it stays deleted after a restart.
TEST_F(WalletEncryptionTests, DeletedAddressBookEntryStaysDeleted)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("delete contact");
    const std::string filename = "wallet_opkey_delete.dat";

    CKey key;
    key.MakeNewKey(true);
    const CTxDestination dest = key.GetPubKey().GetID();
    CKey keptKey;
    keptKey.MakeNewKey(true);
    const CTxDestination kept = keptKey.GetPubKey().GetID();
    {
        CWallet wallet(filename);
        CreateEncryptedWallet(wallet, passphrase);
        ASSERT_TRUE(wallet.SetAddressBook(dest, "former contact", "send"));
        ASSERT_TRUE(wallet.SetAddressBook(kept, "contact", "send"));
        {
            LOCK(wallet.cs_wallet);
            ASSERT_TRUE(wallet.AddDestData(dest, "label", "saved"));
        }
        ASSERT_TRUE(wallet.DelAddressBook(dest));
    }

    CWallet reloaded(filename);
    OpenEncryptedWallet(reloaded, passphrase);
    LOCK(reloaded.cs_wallet);
    EXPECT_EQ(0u, reloaded.mapAddressBook.count(dest));
    EXPECT_FALSE(reloaded.GetDestData(dest, "label", nullptr));
    ASSERT_EQ(1u, reloaded.mapAddressBook.count(kept));
    EXPECT_EQ("contact", reloaded.mapAddressBook.at(kept).name);
}

// An address book record that cannot be read is skipped with a warning, and
// adds no entry of its own.
TEST_F(WalletEncryptionTests, UnreadableAddressBookRecordIsSkipped)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("unreadable contact");
    const std::string filename = "wallet_opkey_unreadable.dat";

    CKey key;
    key.MakeNewKey(true);
    const CTxDestination dest = key.GetPubKey().GetID();
    {
        CWallet wallet(filename);
        CreateEncryptedWallet(wallet, passphrase);
        ASSERT_TRUE(wallet.SetAddressBook(dest, "contact", "send"));
        EncryptionTestDB db(filename);
        for (const char* type : {"cname", "cpurpose", "czname", "czpurpose"}) {
            ASSERT_TRUE(db.Write(std::make_pair(std::string(type), GetRandHash()), std::vector<unsigned char>(47, 9)));
        }
    }

    CWallet reloaded(filename);
    ASSERT_EQ(DB_LOAD_CRYPTED, reloaded.InitalizeCryptedLoad());
    reloaded.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadCryptedSeedFromDB());
    ASSERT_TRUE(reloaded.OpenWallet(passphrase));
    HDSeed seed;
    ASSERT_TRUE(reloaded.GetHDSeed(seed));
    reloaded.seedEncyptionFP = seed.EncryptionFingerprint();
    bool fFirstRun;
    EXPECT_EQ(DB_NONCRITICAL_ERROR, reloaded.LoadWallet(fFirstRun));

    LOCK(reloaded.cs_wallet);
    for (const auto& entry : reloaded.mapAddressBook) {
        EXPECT_TRUE(IsValidDestination(entry.first));
    }
    for (const auto& entry : reloaded.mapZAddressBook) {
        EXPECT_FALSE(std::holds_alternative<libzcash::InvalidEncoding>(entry.first));
    }
    ASSERT_EQ(1u, reloaded.mapAddressBook.count(dest));
    EXPECT_EQ("contact", reloaded.mapAddressBook.at(dest).name);
}

// The move to the operational key covers every encrypted record type other
// than the spending keys and the HD seed, and leaves those under the master key.
TEST_F(WalletEncryptionTests, MoveCoversEveryRecordTypeButTheSpendingKeys)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("every record");
    const std::string filename = "wallet_opkey_every.dat";
    {
        CWallet wallet(filename);
        CreateEncryptedWallet(wallet, passphrase);
    }

    CWallet wallet(filename);
    OpenEncryptedWallet(wallet, passphrase);
    const CKeyingMaterial secret(40, 6);
    const std::vector<std::string> hashKeyed = {
        "ctx", "carctx", "carczsop", "carcironop",
        "csapextfvk", "cironextfvk", "csapzaddr", "cironzaddr",
        "csapzdivaddr", "cironzdivaddr", "csapzlastdiv", "cironzlastdiv",
        "ccscript", "cwatchs", "cname", "cpurpose", "czname", "czpurpose",
        "cdestdata", "csaplingwitness", "cironwoodwitness"};
    const std::vector<std::string> single = {
        "cdefaultkey", "chdchain", "csaplingwitnessenc", "cironwoodwitnessenc"};
    const std::vector<std::string> spending = {"ckeymeta", "csapzkeymeta", "cironzkeymeta"};
    std::map<std::string, uint256> hashes;
    const int64_t nPool = 5000;
    {
        // Records as an older version wrote them, under the master key.
        EncryptionTestDB db(filename);
        ASSERT_TRUE(db.Erase(std::string("operationalkeymigrated")));
        std::vector<unsigned char> crypted;
        for (const auto& type : hashKeyed) {
            hashes[type] = GetRandHash();
            ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, hashes[type], crypted));
            ASSERT_TRUE(db.WriteEncryptedRecord(type, hashes[type], crypted));
        }
        for (const auto& type : single) {
            hashes[type] = GetRandHash();
            ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, hashes[type], crypted));
            ASSERT_TRUE(db.WriteEncryptedRecord(type, std::make_pair(hashes[type], crypted)));
        }
        hashes["cpool"] = GetRandHash();
        ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, hashes["cpool"], crypted));
        ASSERT_TRUE(db.WriteCryptedPool(nPool, hashes["cpool"], crypted));
        for (const auto& type : spending) {
            hashes[type] = GetRandHash();
            ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, hashes[type], crypted));
            ASSERT_TRUE(db.WriteEncryptedRecord(type, hashes[type], crypted));
        }
    }

    ASSERT_TRUE(wallet.MigrateToOperationalKey());
    ASSERT_TRUE(wallet.Lock());

    EncryptionTestDB db(filename);
    CKeyingMaterial out;
    for (const auto& type : hashKeyed) {
        std::vector<unsigned char> record;
        ASSERT_TRUE(db.ReadEncryptedRecord(type, hashes[type], record)) << type;
        ASSERT_TRUE(wallet.DecryptWalletDataSecret(type, record, hashes[type], out)) << type;
        EXPECT_EQ(secret, out) << type;
    }
    for (const auto& type : single) {
        std::pair<uint256, std::vector<unsigned char>> record;
        ASSERT_TRUE(db.ReadEncryptedRecord(type, record)) << type;
        ASSERT_TRUE(wallet.DecryptWalletDataSecret(type, record.second, hashes[type], out)) << type;
        EXPECT_EQ(secret, out) << type;
    }
    std::pair<uint256, std::vector<unsigned char>> pool;
    ASSERT_TRUE(db.ReadCryptedPool(nPool, pool));
    ASSERT_TRUE(wallet.DecryptWalletDataSecret("cpool", pool.second, hashes["cpool"], out));
    EXPECT_EQ(secret, out);
    for (const auto& type : spending) {
        std::vector<unsigned char> record;
        ASSERT_TRUE(db.ReadEncryptedRecord(type, hashes[type], record)) << type;
        EXPECT_FALSE(wallet.DecryptWalletDataSecret(type, record, hashes[type], out)) << type;
    }
}

// Only the wallet's owner creates addresses: a locked wallet hands out no key
// pool key and creates no shielded address, though its records stay readable.
// A key pool entry still under the master key is left out of the pool listing
// while locked, and handed out once unlocked.
TEST_F(WalletEncryptionTests, LockedWalletCreatesNoAddresses)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("no new addresses");
    const std::string filename = "wallet_opkey_noaddress.dat";

    CWallet wallet(filename);
    CreateEncryptedWallet(wallet, passphrase);
    LOCK2(cs_main, wallet.cs_wallet);
    ASSERT_GT(wallet.setKeyPool.size(), 1u);

    // Diversified addresses come from a primary key kept in memory, which needs
    // no passphrase; the first call adds the account key, the second makes it
    // the primary key.
    for (int i = 0; i < 2; i++) {
        ASSERT_NO_THROW(wallet.GenerateNewSaplingDiversifiedAddress());
        ASSERT_NO_THROW(wallet.GenerateNewIronwoodDiversifiedAddress(false));
    }

    // Put the oldest entry back under the master key, as an older version wrote it.
    const int64_t nLegacy = *wallet.setKeyPool.begin();
    {
        EncryptionTestDB db(filename);
        std::pair<uint256, std::vector<unsigned char>> record;
        ASSERT_TRUE(db.ReadCryptedPool(nLegacy, record));
        CKeyingMaterial secret;
        ASSERT_TRUE(wallet.DecryptWalletDataSecret("cpool", record.second, record.first, secret));
        std::vector<unsigned char> crypted;
        ASSERT_TRUE(wallet.EncryptSerializedWalletObjects(secret, record.first, crypted));
        ASSERT_TRUE(db.WriteCryptedPool(nLegacy, record.first, crypted));
    }
    ASSERT_TRUE(wallet.Lock());
    ASSERT_FALSE(wallet.IsWalletDataLocked());

    const size_t nPoolSize = wallet.setKeyPool.size();
    int64_t nIndex = 0;
    CKeyPool keypool;
    wallet.ReserveKeyFromKeyPool(nIndex, keypool);
    EXPECT_EQ(-1, nIndex);
    EXPECT_EQ(nPoolSize, wallet.setKeyPool.size());
    CPubKey pubkey;
    EXPECT_FALSE(wallet.GetKeyFromPool(pubkey));
    EXPECT_THROW(wallet.GenerateNewKey(), std::runtime_error);
    EXPECT_THROW(wallet.GenerateNewSaplingZKey(), std::runtime_error);
    EXPECT_THROW(wallet.GenerateNewSaplingDiversifiedAddress(), std::runtime_error);
    EXPECT_THROW(wallet.GenerateNewIronwoodZKey(false), std::runtime_error);
    EXPECT_THROW(wallet.GenerateNewIronwoodDiversifiedAddress(false), std::runtime_error);
    EXPECT_EQ(nPoolSize, wallet.setKeyPool.size());

    std::set<CKeyID> reserved;
    EXPECT_NO_THROW(wallet.GetAllReserveKeys(reserved));
    EXPECT_EQ(nPoolSize - 1, reserved.size());

    ASSERT_TRUE(wallet.Unlock(passphrase));
    wallet.ReserveKeyFromKeyPool(nIndex, keypool);
    EXPECT_EQ(nLegacy, nIndex);
    EXPECT_TRUE(keypool.vchPubKey.IsValid());
    EXPECT_NO_THROW(wallet.GenerateNewSaplingDiversifiedAddress());
}

// Wallets encrypted by earlier versions kept the shielded address book in
// plaintext. Loading such a wallet and moving it encrypts those entries and
// leaves no plaintext record; the entries load as before.
TEST_F(WalletEncryptionTests, PlaintextAddressBookIsEncryptedOnLoad)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("plaintext book");
    const std::string filename = "wallet_opkey_plainbook.dat";

    CKey key;
    key.MakeNewKey(true);
    const CTxDestination dest = key.GetPubKey().GetID();
    const std::string strAddress = EncodeDestination(dest);
    const libzcash::PaymentAddress shielded = TestShieldedAddress(5);
    const std::string strShielded = EncodePaymentAddress(shielded);
    {
        CWallet wallet(filename);
        CreateEncryptedWallet(wallet, passphrase);
        EncryptionTestDB db(filename);
        ASSERT_TRUE(db.WriteShieldedName(strShielded, "shielded contact"));
        ASSERT_TRUE(db.WriteShieldedPurpose(strShielded, "send"));
        ASSERT_TRUE(db.WriteName(strAddress, "contact"));
        ASSERT_TRUE(db.WritePurpose(strAddress, "send"));
    }

    {
        CWallet wallet(filename);
        OpenEncryptedWallet(wallet, passphrase);
        {
            LOCK(wallet.cs_wallet);
            EXPECT_EQ(1u, wallet.setPlaintextAddressBook.count(dest));
            EXPECT_EQ(1u, wallet.setPlaintextZAddressBook.count(shielded));
        }
        ASSERT_TRUE(wallet.MigrateAddressBookToEncrypted());
        LOCK(wallet.cs_wallet);
        EXPECT_TRUE(wallet.setPlaintextAddressBook.empty());
        EXPECT_TRUE(wallet.setPlaintextZAddressBook.empty());
    }
    {
        EncryptionTestDB db(filename);
        EXPECT_FALSE(db.Exists(std::make_pair(std::string("zname"), strShielded)));
        EXPECT_FALSE(db.Exists(std::make_pair(std::string("zpurpose"), strShielded)));
        EXPECT_FALSE(db.Exists(std::make_pair(std::string("name"), strAddress)));
        EXPECT_FALSE(db.Exists(std::make_pair(std::string("purpose"), strAddress)));
    }

    CWallet reloaded(filename);
    OpenEncryptedWallet(reloaded, passphrase);
    LOCK(reloaded.cs_wallet);
    EXPECT_TRUE(reloaded.setPlaintextZAddressBook.empty());
    ASSERT_EQ(1u, reloaded.mapZAddressBook.count(shielded));
    EXPECT_EQ("shielded contact", reloaded.mapZAddressBook.at(shielded).name);
    EXPECT_EQ("send", reloaded.mapZAddressBook.at(shielded).purpose);
    ASSERT_EQ(1u, reloaded.mapAddressBook.count(dest));
    EXPECT_EQ("contact", reloaded.mapAddressBook.at(dest).name);
}

// Exposes the diversified-address maps the keystore keeps to itself.
class RoundTripWallet : public CWallet
{
public:
    explicit RoundTripWallet(const std::string& filename) : CWallet(filename) {}
    using CWallet::mapSaplingPaymentAddresses;
    using CWallet::mapLastSaplingDiversifierPath;
    using CWallet::mapIronwoodPaymentAddresses;
    using CWallet::mapLastIronwoodDiversifierPath;
};

// Every record a locked wallet writes, through the wallet's own writers, loads
// again: each writer and its loader agree on the record and its type.
TEST_F(WalletEncryptionTests, RecordsWrittenWhileLockedLoadAgain)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("round trip");
    const std::string filename = "wallet_opkey_roundtrip.dat";

    CKeyingMaterial seedBytes(32, 8);
    const HDSeed viewingSeed(seedBytes);
    const auto saplingKey = libzcash::SaplingExtendedSpendingKey::Master(viewingSeed);
    const auto saplingViewing = saplingKey.ToXFVK();
    libzcash::SaplingIncomingViewingKey saplingIvk;
    saplingViewing.fvk.DeriveIVK(&saplingIvk);
    const libzcash::SaplingPaymentAddress saplingAddress = saplingKey.DefaultAddress();
    const auto ironwoodKey = libzcash::IronwoodExtendedSpendingKeyPirate::Master(viewingSeed);
    const auto ironwoodViewingOpt = ironwoodKey.GetXFVK();
    ASSERT_TRUE(ironwoodViewingOpt);
    const auto ironwoodViewing = ironwoodViewingOpt.value();
    libzcash::IronwoodIncomingViewingKey ironwoodIvk;
    ASSERT_TRUE(ironwoodViewing.fvk.DeriveIVK(&ironwoodIvk));
    libzcash::IronwoodPaymentAddress ironwoodAddress;
    ASSERT_TRUE(ironwoodViewing.fvk.DeriveDefaultAddress(&ironwoodAddress));
    blob88 path;
    path.begin()[0] = 7;

    CKey key;
    key.MakeNewKey(true);
    const CTxDestination dest = key.GetPubKey().GetID();
    const CScript script = GetScriptForDestination(dest);
    CKey watchedKey;
    watchedKey.MakeNewKey(true);
    const CScript watched = GetScriptForDestination(watchedKey.GetPubKey().GetID());
    CKey defaultKey;
    defaultKey.MakeNewKey(true);
    CHDChain chain;
    uint256 txid;
    const uint256 archive = GetRandHash();
    const uint256 saplingNullifier = GetRandHash();
    const uint256 ironwoodNullifier = GetRandHash();
    {
        CWallet wallet(filename);
        CreateEncryptedWallet(wallet, passphrase);
        ASSERT_TRUE(wallet.Lock());
        LOCK2(cs_main, wallet.cs_wallet);
        chain = wallet.GetHDChain();
        chain.saplingAccountCounter += 3;

        ASSERT_TRUE(wallet.AddSaplingExtendedFullViewingKey(saplingViewing));
        ASSERT_TRUE(wallet.AddSaplingIncomingViewingKey(saplingIvk, saplingAddress));
        ASSERT_TRUE(wallet.AddSaplingDiversifiedAddress(saplingAddress, saplingIvk, path));
        ASSERT_TRUE(wallet.AddLastSaplingDiversifierUsed(saplingIvk, path));
        ASSERT_TRUE(wallet.AddIronwoodExtendedFullViewingKey(ironwoodViewing));
        ASSERT_TRUE(wallet.AddIronwoodIncomingViewingKey(ironwoodIvk, ironwoodAddress, KeyScope::External));
        ASSERT_TRUE(wallet.AddIronwoodDiversifiedAddress(ironwoodAddress, ironwoodIvk, path));
        ASSERT_TRUE(wallet.AddLastIronwoodDiversifierUsed(ironwoodIvk, path));
        ASSERT_TRUE(wallet.AddCScript(script));
        ASSERT_TRUE(wallet.AddWatchOnly(watched));
        ASSERT_TRUE(wallet.SetAddressBook(dest, "contact", "send"));
        ASSERT_TRUE(wallet.AddDestData(dest, "label", "saved"));
        ASSERT_TRUE(wallet.SetZAddressBook(saplingAddress, "shielded contact", "send", false));
        ASSERT_TRUE(wallet.SetDefaultKey(defaultKey.GetPubKey()));
        ASSERT_TRUE(wallet.WriteHDChainToDisk(chain));

        // Transactions, archive records and outpoints go with a save.
        CMutableTransaction transaction;
        transaction.vin.emplace_back(COutPoint(GetRandHash(), 0));
        transaction.vout.emplace_back(1, CScript());
        CWalletTx stored(&wallet, CTransaction(transaction));
        txid = stored.GetHash();
        wallet.mapWallet.emplace(txid, stored);
        wallet.mapArcTxs.emplace(archive, ArchiveTxPoint(GetRandHash(), 1));
        wallet.mapArcSaplingOutPoints.emplace(saplingNullifier, SaplingOutPoint(GetRandHash(), 0));
        wallet.mapArcIronwoodOutPoints.emplace(ironwoodNullifier, IronwoodOutPoint(GetRandHash(), 0));
        ASSERT_TRUE(wallet.SetBestChain(CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
        ASSERT_TRUE(wallet.IsLocked());
    }

    RoundTripWallet reloaded(filename);
    OpenEncryptedWallet(reloaded, passphrase);
    LOCK(reloaded.cs_wallet);
    EXPECT_EQ(1u, reloaded.mapWallet.count(txid));
    EXPECT_EQ(1u, reloaded.mapArcTxs.count(archive));
    EXPECT_EQ(1u, reloaded.mapArcSaplingOutPoints.count(saplingNullifier));
    EXPECT_EQ(1u, reloaded.mapArcIronwoodOutPoints.count(ironwoodNullifier));
    EXPECT_TRUE(reloaded.HaveSaplingFullViewingKey(saplingIvk));
    EXPECT_TRUE(reloaded.HaveSaplingIncomingViewingKey(saplingAddress));
    EXPECT_EQ(1u, reloaded.mapSaplingPaymentAddresses.count(saplingAddress));
    ASSERT_EQ(1u, reloaded.mapLastSaplingDiversifierPath.count(saplingIvk));
    EXPECT_EQ(path, reloaded.mapLastSaplingDiversifierPath.at(saplingIvk));
    EXPECT_TRUE(reloaded.HaveIronwoodFullViewingKey(ironwoodIvk));
    EXPECT_TRUE(reloaded.HaveIronwoodIncomingViewingKey(ironwoodAddress));
    EXPECT_EQ(1u, reloaded.mapIronwoodPaymentAddresses.count(ironwoodAddress));
    ASSERT_EQ(1u, reloaded.mapLastIronwoodDiversifierPath.count(ironwoodIvk));
    EXPECT_EQ(path, reloaded.mapLastIronwoodDiversifierPath.at(ironwoodIvk));
    EXPECT_TRUE(reloaded.HaveCScript(CScriptID(script)));
    EXPECT_TRUE(reloaded.HaveWatchOnly(watched));
    ASSERT_EQ(1u, reloaded.mapAddressBook.count(dest));
    EXPECT_EQ("contact", reloaded.mapAddressBook.at(dest).name);
    EXPECT_EQ("send", reloaded.mapAddressBook.at(dest).purpose);
    std::string value;
    EXPECT_TRUE(reloaded.GetDestData(dest, "label", &value));
    EXPECT_EQ("saved", value);
    ASSERT_EQ(1u, reloaded.mapZAddressBook.count(libzcash::PaymentAddress(saplingAddress)));
    EXPECT_EQ("shielded contact", reloaded.mapZAddressBook.at(libzcash::PaymentAddress(saplingAddress)).name);
    EXPECT_EQ(defaultKey.GetPubKey(), reloaded.vchDefaultKey);
    EXPECT_EQ(chain.saplingAccountCounter, reloaded.GetHDChain().saplingAccountCounter);
}

// Fails to save a master key record, as on a full disk.
class MasterKeySaveFailingWallet : public CWallet
{
public:
    explicit MasterKeySaveFailingWallet(const std::string& filename) : CWallet(filename) {}
    bool fFailMasterKeySave = false;

protected:
    bool WriteMasterKeyRecord(unsigned int nID, const CMasterKey& kMasterKey) override
    {
        if (fFailMasterKeySave) {
            return false;
        }
        return CWallet::WriteMasterKeyRecord(nID, kMasterKey);
    }
};

// A changed passphrase is saved: once the wallet file is opened again, only
// the new passphrase opens it.
TEST_F(WalletEncryptionTests, ChangedPassphraseIsSaved)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString oldPassphrase = Passphrase("old passphrase");
    const SecureString newPassphrase = Passphrase("new passphrase");
    {
        CWallet wallet("wallet_change_passphrase.dat");
        CreateEncryptedWallet(wallet, oldPassphrase);
        ASSERT_TRUE(wallet.Lock());
        std::string strFailReason;
        ASSERT_TRUE(wallet.ChangeWalletPassphrase(oldPassphrase, newPassphrase, strFailReason));
        EXPECT_TRUE(strFailReason.empty());
        EXPECT_TRUE(wallet.IsLocked());
    }

    CWallet wallet("wallet_change_passphrase.dat");
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet.InitalizeCryptedLoad());
    wallet.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadCryptedSeedFromDB());
    std::string strFailReason;
    EXPECT_FALSE(wallet.OpenWallet(oldPassphrase, strFailReason));
    EXPECT_TRUE(strFailReason.empty());
    EXPECT_TRUE(wallet.OpenWallet(newPassphrase, strFailReason));
}

// When the new passphrase can't be saved, the change is refused with a reason
// that isn't "wrong passphrase", and the old passphrase still opens the wallet,
// both now and once the file is opened again.
TEST_F(WalletEncryptionTests, PassphraseIsNotChangedWhenItCannotBeSaved)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString oldPassphrase = Passphrase("old passphrase");
    const SecureString newPassphrase = Passphrase("new passphrase");
    {
        MasterKeySaveFailingWallet wallet("wallet_change_passphrase_fails.dat");
        CreateEncryptedWallet(wallet, oldPassphrase);
        ASSERT_TRUE(wallet.Lock());
        wallet.fFailMasterKeySave = true;
        std::string strFailReason;
        EXPECT_FALSE(wallet.ChangeWalletPassphrase(oldPassphrase, newPassphrase, strFailReason));
        EXPECT_FALSE(strFailReason.empty());
        EXPECT_TRUE(wallet.IsLocked());

        EXPECT_FALSE(wallet.Unlock(newPassphrase, strFailReason));
        EXPECT_TRUE(strFailReason.empty());
        EXPECT_TRUE(wallet.Unlock(oldPassphrase, strFailReason));

        // A wallet that was unlocked stays unlocked.
        EXPECT_FALSE(wallet.ChangeWalletPassphrase(oldPassphrase, newPassphrase, strFailReason));
        EXPECT_FALSE(strFailReason.empty());
        EXPECT_FALSE(wallet.IsLocked());
    }

    CWallet wallet("wallet_change_passphrase_fails.dat");
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet.InitalizeCryptedLoad());
    wallet.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadCryptedSeedFromDB());
    std::string strFailReason;
    EXPECT_FALSE(wallet.OpenWallet(newPassphrase, strFailReason));
    EXPECT_TRUE(strFailReason.empty());
    EXPECT_TRUE(wallet.OpenWallet(oldPassphrase, strFailReason));
}

// A passphrase that can't be checked, because deriving the key failed, is not
// reported as a wrong one.
TEST_F(WalletEncryptionTests, KeyDerivationFailureIsNotAWrongPassphrase)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("passphrase");
    CWallet wallet("wallet_key_derivation_fails.dat");
    CreateEncryptedWallet(wallet, passphrase);
    ASSERT_TRUE(wallet.Lock());

    std::string strFailReason;
    EXPECT_FALSE(wallet.Unlock(Passphrase("wrong"), strFailReason));
    EXPECT_TRUE(strFailReason.empty());

    // A scrypt cost the derivation refuses, standing in for one that runs out
    // of memory.
    {
        LOCK(wallet.cs_wallet);
        ASSERT_EQ(1u, wallet.mapMasterKeys.size());
        CMasterKey& kMasterKey = wallet.mapMasterKeys.begin()->second;
        kMasterKey.nDerivationMethod = WALLET_DERIVATION_METHOD_SCRYPT;
        kMasterKey.nDeriveIterations = 3;
    }
    EXPECT_FALSE(wallet.Unlock(passphrase, strFailReason));
    EXPECT_FALSE(strFailReason.empty());
    EXPECT_FALSE(wallet.OpenWallet(passphrase, strFailReason));
    EXPECT_FALSE(strFailReason.empty());
    EXPECT_FALSE(wallet.ChangeWalletPassphrase(passphrase, Passphrase("new passphrase"), strFailReason));
    EXPECT_FALSE(strFailReason.empty());
}

// An encrypted wallet whose passphrase opens its master key, holding the given
// seed record in place of a real one. The master key uses a single round of
// the legacy derivation so each attempt is quick.
static void MakeWalletWithSeedRecord(CWallet& wallet, const SecureString& passphrase,
                                     const CKeyingMaterial& vMasterKey, const uint256& seedFp,
                                     const std::vector<unsigned char>& vchSeedRecord)
{
    CMasterKey kMasterKey;
    kMasterKey.vchSalt.assign(WALLET_CRYPTO_SALT_SIZE, 0x5a);
    kMasterKey.nDerivationMethod = WALLET_DERIVATION_METHOD_SHA512;
    kMasterKey.nDeriveIterations = 1;
    CCrypter crypter;
    ASSERT_TRUE(crypter.SetKeyFromPassphrase(passphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod));
    ASSERT_TRUE(crypter.Encrypt(vMasterKey, kMasterKey.vchCryptedKey));
    wallet.SetDBCrypted();
    {
        LOCK(wallet.cs_wallet);
        wallet.mapMasterKeys[1] = kMasterKey;
    }
    ASSERT_TRUE(wallet.LoadCryptedHDSeed(seedFp, vchSeedRecord));
}

// Encrypts bytes under the master key, as the wallet encrypts its seed record.
static std::vector<unsigned char> EncryptUnderMasterKey(const CKeyingMaterial& vMasterKey, const uint256& iv,
                                                        const CKeyingMaterial& vchPlaintext)
{
    CCrypter crypter;
    std::vector<unsigned char> vchCiphertext;
    EXPECT_TRUE(crypter.SetKey(vMasterKey, std::vector<unsigned char>(iv.begin(), iv.end())));
    EXPECT_TRUE(crypter.Encrypt(vchPlaintext, vchCiphertext));
    return vchCiphertext;
}

// Seed records that a correct passphrase can't open: one that doesn't decrypt
// under the master key, one that decrypts to too few bytes to read, and one
// that reads but holds a seed that doesn't decrypt to its fingerprint.
static std::vector<std::vector<unsigned char>> DamagedSeedRecords(const CKeyingMaterial& vMasterKey, const uint256& seedFp)
{
    std::vector<std::vector<unsigned char>> vRecords;
    vRecords.push_back(std::vector<unsigned char>(64, 0x5a));
    vRecords.push_back(EncryptUnderMasterKey(vMasterKey, seedFp, CKeyingMaterial(5, 0x01)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << uint256S("0x99") << std::vector<unsigned char>(48, 0x33);
    vRecords.push_back(EncryptUnderMasterKey(vMasterKey, seedFp, CKeyingMaterial(ss.begin(), ss.end())));
    return vRecords;
}

// A correct passphrase whose wallet seed can't be decrypted is reported as a
// damaged wallet, not as a wrong passphrase, and a wrong passphrase is still
// reported as wrong.
TEST_F(WalletEncryptionTests, DamagedSeedIsNotAWrongPassphrase)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const SecureString passphrase = Passphrase("passphrase");
    const SecureString wrongPassphrase = Passphrase("wrong");
    const CKeyingMaterial vMasterKey(WALLET_CRYPTO_KEY_SIZE, 0x42);
    const uint256 seedFp = uint256S("0x1234");

    const std::vector<std::vector<unsigned char>> vRecords = DamagedSeedRecords(vMasterKey, seedFp);
    for (size_t i = 0; i < vRecords.size(); i++) {
        SCOPED_TRACE(i);
        CWallet wallet(strprintf("wallet_damaged_seed_%u.dat", i));
        MakeWalletWithSeedRecord(wallet, passphrase, vMasterKey, seedFp, vRecords[i]);

        std::string strFailReason;
        EXPECT_FALSE(wallet.OpenWallet(wrongPassphrase, strFailReason));
        EXPECT_TRUE(strFailReason.empty());
        EXPECT_FALSE(wallet.OpenWallet(passphrase, strFailReason));
        EXPECT_NE(std::string::npos, strFailReason.find("may be damaged"));

        // Unlock and ChangeWalletPassphrase report the same way whenever the
        // keys under a cleanly decrypted master key don't decrypt. Here the
        // wallet was never opened, so they read the stored record as the seed.
        EXPECT_FALSE(wallet.Unlock(wrongPassphrase, strFailReason));
        EXPECT_TRUE(strFailReason.empty());
        EXPECT_FALSE(wallet.Unlock(passphrase, strFailReason));
        EXPECT_NE(std::string::npos, strFailReason.find("may be damaged"));

        EXPECT_FALSE(wallet.ChangeWalletPassphrase(wrongPassphrase, Passphrase("new passphrase"), strFailReason));
        EXPECT_TRUE(strFailReason.empty());
        EXPECT_FALSE(wallet.ChangeWalletPassphrase(passphrase, Passphrase("new passphrase"), strFailReason));
        EXPECT_NE(std::string::npos, strFailReason.find("may be damaged"));
        EXPECT_TRUE(wallet.IsLocked());
    }
}

// A wallet that is already open is reported as open, not as damaged or as a
// wrong passphrase, and stays open and usable.
TEST_F(WalletEncryptionTests, OpenWalletTwiceSaysItIsOpen)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    struct RestorePassphrase {
        SecureString* pSaved = strOpeningWalletPassphrase;
        ~RestorePassphrase()
        {
            if (strOpeningWalletPassphrase != pSaved) {
                delete strOpeningWalletPassphrase;
            }
            strOpeningWalletPassphrase = pSaved;
        }
    } restorePassphrase;
    const SecureString passphrase = Passphrase("passphrase");
    {
        CWallet wallet("wallet_open_twice.dat");
        CreateEncryptedWallet(wallet, passphrase);
    }

    CWallet wallet("wallet_open_twice.dat");
    ASSERT_EQ(DB_LOAD_CRYPTED, wallet.InitalizeCryptedLoad());
    wallet.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadCryptedSeedFromDB());
    std::string strFailReason;
    ASSERT_TRUE(wallet.OpenWallet(passphrase, strFailReason));
    ASSERT_TRUE(wallet.Lock());

    for (const SecureString& attempt : {passphrase, Passphrase("wrong")}) {
        EXPECT_FALSE(wallet.OpenWallet(attempt, strFailReason));
        EXPECT_NE(std::string::npos, strFailReason.find("already open"));
    }
    EXPECT_TRUE(wallet.Unlock(passphrase, strFailReason));
    HDSeed seed;
    EXPECT_TRUE(wallet.GetHDSeed(seed));
}

// Startup sometimes has to load an encrypted wallet a second time and open it
// again with the passphrase that opened it first. That passphrase is freed
// either way, and a failure stops startup with its cause instead of being
// ignored.
TEST_F(WalletEncryptionTests, ReloadedWalletIsReopenedOrStartupStops)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    struct RestorePassphrase {
        SecureString* pSaved = strOpeningWalletPassphrase;
        ~RestorePassphrase() { strOpeningWalletPassphrase = pSaved; }
    } restorePassphrase;
    const SecureString passphrase = Passphrase("passphrase");
    {
        CWallet wallet("wallet_reopen.dat");
        CreateEncryptedWallet(wallet, passphrase);
    }
    auto loadAgain = [](CWallet& wallet) {
        ASSERT_EQ(DB_LOAD_CRYPTED, wallet.InitalizeCryptedLoad());
        wallet.SetDBCrypted();
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadCryptedSeedFromDB());
    };
    std::string strError;

    {
        CWallet wallet("wallet_reopen.dat");
        loadAgain(wallet);
        strOpeningWalletPassphrase = new SecureString(passphrase);
        EXPECT_TRUE(ReopenReloadedWallet(&wallet, strError));
        EXPECT_TRUE(strError.empty());
        EXPECT_FALSE(wallet.IsLocked());
        HDSeed seed;
        EXPECT_TRUE(wallet.GetHDSeed(seed));
        EXPECT_EQ(nullptr, strOpeningWalletPassphrase);
    }

    {
        CWallet wallet("wallet_reopen.dat");
        loadAgain(wallet);
        strOpeningWalletPassphrase = new SecureString(Passphrase("not this one"));
        EXPECT_FALSE(ReopenReloadedWallet(&wallet, strError));
        EXPECT_NE(std::string::npos, strError.find("no longer does"));
        EXPECT_NE(std::string::npos, strError.find("-rescan"));
        EXPECT_TRUE(wallet.IsLocked());
        EXPECT_EQ(nullptr, strOpeningWalletPassphrase);
    }

    {
        CWallet wallet("wallet_reopen.dat");
        loadAgain(wallet);
        strOpeningWalletPassphrase = nullptr;
        EXPECT_FALSE(ReopenReloadedWallet(&wallet, strError));
        EXPECT_NE(std::string::npos, strError.find("was not kept"));
        EXPECT_TRUE(wallet.IsLocked());
    }

    // A damaged seed is named as the cause, not reported as "HD seed not found"
    // or as a passphrase that no longer opens the wallet.
    {
        const CKeyingMaterial vMasterKey(WALLET_CRYPTO_KEY_SIZE, 0x42);
        const uint256 seedFp = uint256S("0x1234");
        CWallet wallet("wallet_reopen_damaged.dat");
        MakeWalletWithSeedRecord(wallet, passphrase, vMasterKey, seedFp, DamagedSeedRecords(vMasterKey, seedFp)[0]);
        strOpeningWalletPassphrase = new SecureString(passphrase);
        EXPECT_FALSE(ReopenReloadedWallet(&wallet, strError));
        EXPECT_NE(std::string::npos, strError.find("may be damaged"));
        EXPECT_EQ(std::string::npos, strError.find("no longer does"));
        EXPECT_EQ(nullptr, strOpeningWalletPassphrase);
    }
}

// Fails encryption partway through: a script that cannot be stored, or a
// watch-only script whose store throws.
class FailingEncryptionWallet : public CWallet
{
public:
    explicit FailingEncryptionWallet(const std::string& filename) : CWallet(filename) {}
    bool fThrow = false;
    // Runs as encryption fails.
    std::function<void()> onFailure;
    bool AddCScript(const CScript& redeemScript) override
    {
        if (!IsCrypted())
            return CWallet::AddCScript(redeemScript);
        if (onFailure)
            onFailure();
        return false;
    }
    bool AddWatchOnly(const CScript& dest) override
    {
        if (fThrow && IsCrypted())
            throw std::runtime_error("watch-only store failed");
        return CWallet::AddWatchOnly(dest);
    }
};

static int WalletFileUseCount(const std::string& filename)
{
    LOCK(bitdb->cs_db);
    auto it = bitdb->mapFileUseCount.find(filename);
    return it == bitdb->mapFileUseCount.end() ? 0 : it->second;
}

static std::string FileContents(const boost::filesystem::path& path)
{
    std::ifstream file(path.string(), std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

// Where a database metadata page holds the file id, and its size.
static const size_t FILE_ID_OFFSET = 52;
static const size_t FILE_ID_SIZE = 20;

// contents with its file id replaced by other's in each metadata page where
// other carries its own.
static std::string WithFileIdOf(std::string contents, const std::string& other)
{
    if (contents.size() < FILE_ID_OFFSET + FILE_ID_SIZE || other.size() < FILE_ID_OFFSET + FILE_ID_SIZE)
        return contents;
    const std::string id = contents.substr(FILE_ID_OFFSET, FILE_ID_SIZE);
    const std::string replacement = other.substr(FILE_ID_OFFSET, FILE_ID_SIZE);
    for (size_t pos = contents.find(id); pos != std::string::npos; pos = contents.find(id, pos + FILE_ID_SIZE)) {
        if (other.compare(pos, FILE_ID_SIZE, replacement) == 0)
            contents.replace(pos, FILE_ID_SIZE, replacement);
    }
    return contents;
}

// After encryption failed partway, the wallet file is as it was before
// encryption began, apart from a new file id, nothing the part-encrypted wallet does afterwards reaches
// it, and the next start loads it unencrypted with what it held.
static void ExpectUnencryptedWalletRestored(CWallet& wallet, const std::string& filename,
                                            const std::string& before, const CScript& script, bool fWatchOnly)
{
    EXPECT_TRUE(wallet.HasFailedEncryption());
    EXPECT_TRUE(wallet.GetKeptEncryptionBackup().empty());
    // Restoring waits for every handle on the file to close, the encryption
    // handle included.
    EXPECT_EQ(0, WalletFileUseCount(filename));
    const boost::filesystem::path path = bitdb->FilePath(filename);
    const std::string restored = FileContents(path);
    ASSERT_GE(restored.size(), FILE_ID_OFFSET + FILE_ID_SIZE);
    // The restored copy has a new file id and is otherwise the same bytes.
    EXPECT_NE(before.substr(FILE_ID_OFFSET, FILE_ID_SIZE), restored.substr(FILE_ID_OFFSET, FILE_ID_SIZE));
    EXPECT_EQ(WithFileIdOf(before, restored), restored);

    {
        LOCK2(cs_main, wallet.cs_wallet);
        EXPECT_TRUE(wallet.SetBestChain(CBlockLocator(std::vector<uint256>{GetRandHash()}), 1));
    }
    EXPECT_FALSE(CWalletDB(filename).WriteName("address", "name"));
    EXPECT_FALSE(wallet.EncryptWallet(Passphrase("again")));
    // A backup or rewrite would checkpoint the file, writing back any page
    // cached from the part-encrypted file it replaced.
    const boost::filesystem::path backup = path.parent_path() / ("backup_" + filename);
    EXPECT_FALSE(BackupWallet(wallet, backup.string()));
    EXPECT_FALSE(boost::filesystem::exists(backup));
    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_EQ(restored, FileContents(path));
    for (const auto& entry : boost::filesystem::directory_iterator(path.parent_path())) {
        EXPECT_EQ(std::string::npos, entry.path().filename().string().find("unencrypted_walletbackup"));
    }
    EXPECT_FALSE(boost::filesystem::exists(bitdb->FilePath(filename + ".restore")));

    // As on the next start. The restored copy has its own file id, so no page
    // cached from the part-encrypted file is read back.
    {
        LOCK(bitdb->cs_db);
        bitdb->setDetachedFiles.erase(filename);
    }
    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    EXPECT_FALSE(reloaded.IsCrypted());
    LOCK(reloaded.cs_wallet);
    HDSeed seed;
    EXPECT_TRUE(reloaded.GetHDSeed(seed));
    if (fWatchOnly) {
        EXPECT_TRUE(reloaded.HaveWatchOnly(script));
    } else {
        EXPECT_TRUE(reloaded.HaveCScript(CScriptID(script)));
    }
}

// The wallet file as encryption will find it.
static std::string FileBeforeEncryption(const std::string& filename, const boost::filesystem::path& dir)
{
    const boost::filesystem::path copy = dir / ("before_" + filename);
    EXPECT_TRUE(bitdb->BackupFile(filename, copy));
    const std::string contents = FileContents(copy);
    boost::filesystem::remove(copy);
    return contents;
}

// An encryption that fails partway puts the unencrypted wallet file back.
TEST_F(WalletEncryptionTests, FailedEncryptionRestoresTheUnencryptedWallet)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_encrypt_fails.dat";

    FailingEncryptionWallet wallet(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();
    CKey key;
    key.MakeNewKey(true);
    const CScript script = GetScriptForDestination(key.GetPubKey().GetID());
    {
        LOCK(wallet.cs_wallet);
        ASSERT_TRUE(wallet.AddCScript(script));
    }
    const std::string before = FileBeforeEncryption(filename, dir);
    ASSERT_FALSE(before.empty());

    EXPECT_FALSE(wallet.EncryptWallet(Passphrase("fails")));
    ExpectUnencryptedWalletRestored(wallet, filename, before, script, false);
}

// An encryption that throws partway does the same, and the throw goes no
// further.
TEST_F(WalletEncryptionTests, ThrownEncryptionRestoresTheUnencryptedWallet)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_encrypt_throws.dat";

    FailingEncryptionWallet wallet(filename);
    wallet.fThrow = true;
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();
    CKey key;
    key.MakeNewKey(true);
    const CScript script = GetScriptForDestination(key.GetPubKey().GetID());
    {
        LOCK(wallet.cs_wallet);
        ASSERT_TRUE(wallet.AddWatchOnly(script));
    }
    const std::string before = FileBeforeEncryption(filename, dir);
    ASSERT_FALSE(before.empty());

    EXPECT_FALSE(wallet.EncryptWallet(Passphrase("throws")));
    ExpectUnencryptedWalletRestored(wallet, filename, before, script, true);
}

// Opens a database environment of its own in a folder for one test, so the
// test can change that folder without touching the shared one.
struct ScopedDbEnv
{
    std::shared_ptr<CDBEnv> saved = bitdb;
    explicit ScopedDbEnv(const boost::filesystem::path& folder)
    {
        bitdb = std::make_shared<CDBEnv>();
        ok = bitdb->Open(folder);
    }
    ~ScopedDbEnv()
    {
        bitdb->Flush(true);
        bitdb = saved;
    }
    bool ok = false;
};

// Whether a read-only folder stops this process from creating files in it;
// root, or a process allowed to override file permissions, is not stopped.
static bool ReadOnlyFolderStopsUs(const boost::filesystem::path& folder)
{
    const boost::filesystem::path probe = folder / "probe";
    if (chmod(folder.string().c_str(), S_IRUSR | S_IXUSR) != 0)
        return false;
    FILE* file = fopen(probe.string().c_str(), "w");
    const bool fStopped = file == NULL;
    if (file) {
        fclose(file);
        unlink(probe.string().c_str());
    }
    chmod(folder.string().c_str(), S_IRWXU);
    return fStopped;
}

// When the unencrypted wallet cannot be put back either, its copy is kept and
// named, so it can be moved into place before the next start.
TEST_F(WalletEncryptionTests, UnrestorableWalletKeepsItsUnencryptedCopy)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    struct stat folderStat;
    ASSERT_EQ(0, stat(dir.string().c_str(), &folderStat));
    if (!ReadOnlyFolderStopsUs(dir)) {
        std::cout << "Not run: a read-only folder does not stop this process" << std::endl;
        chmod(dir.string().c_str(), folderStat.st_mode & 07777);
        return;
    }
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_encrypt_unrestorable.dat";
    ASSERT_EQ((dir / filename).string(), bitdb->FilePath(filename).string());

    // Puts the folder's mode back however the test ends.
    struct RestoreMode {
        const boost::filesystem::path& folder;
        mode_t mode;
        ~RestoreMode() { chmod(folder.string().c_str(), mode); }
    } restoreMode{dir, static_cast<mode_t>(folderStat.st_mode & 07777)};

    FailingEncryptionWallet wallet(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();
    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(wallet.cs_wallet);
        ASSERT_TRUE(wallet.AddCScript(GetScriptForDestination(key.GetPubKey().GetID())));
    }
    const std::string before = FileBeforeEncryption(filename, dir);
    ASSERT_FALSE(before.empty());
    // The database keeps writing through the descriptors it already has; only
    // the restore, which creates its copy beside the file, is refused.
    wallet.onFailure = [&dir]() { ASSERT_EQ(0, chmod(dir.string().c_str(), S_IRUSR | S_IXUSR)); };

    EXPECT_FALSE(wallet.EncryptWallet(Passphrase("unrestorable")));
    chmod(dir.string().c_str(), S_IRWXU);
    EXPECT_TRUE(wallet.HasFailedEncryption());
    const std::string kept = wallet.GetKeptEncryptionBackup();
    ASSERT_FALSE(kept.empty());
    EXPECT_EQ(before, FileContents(kept));
    EXPECT_FALSE(boost::filesystem::exists(dir / (filename + ".restore")));
    EXPECT_FALSE(CWalletDB(filename).WriteName("address", "name"));
}

// Finds the copies a rewrite moved aside for a wallet file.
static std::vector<boost::filesystem::path> CopiesMovedAside(const std::string& filename)
{
    const std::string prefix = filename + ".rewrite-";
    std::vector<boost::filesystem::path> copies;
    boost::system::error_code ec;
    for (boost::filesystem::directory_iterator it(bitdb->FilePath(filename).parent_path(), ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().string().compare(0, prefix.size(), prefix) == 0)
            copies.push_back(it->path());
    }
    return copies;
}

// Removes the files a test names however it ends, so a later run starts with
// none of them.
struct RemoveOnExit
{
    std::vector<boost::filesystem::path> paths;
    ~RemoveOnExit()
    {
        boost::system::error_code ec;
        for (const boost::filesystem::path& path : paths)
            boost::filesystem::remove(path, ec);
    }
};

// Removes the copies a rewrite moved aside for a wallet file however the test
// ends.
struct RemoveCopiesMovedAside
{
    const std::string filename;
    ~RemoveCopiesMovedAside()
    {
        boost::system::error_code ec;
        for (const boost::filesystem::path& path : CopiesMovedAside(filename))
            boost::filesystem::remove(path, ec);
    }
};

// Sets the mock time for one test.
struct ScopedMockTime
{
    explicit ScopedMockTime(int64_t nTime) { SetMockTime(nTime); }
    ~ScopedMockTime() { SetMockTime(0); }
};

// A copy an earlier rewrite left behind is not merged into the next one, but
// it may be an earlier wallet: the rewrite moves it aside whole, and the next
// start names it.
TEST_F(WalletEncryptionTests, RewriteMovesAnEarlierCopyAside)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_rewrite_stale.dat";
    ASSERT_EQ((dir / filename).string(), bitdb->FilePath(filename).string());
    RemoveCopiesMovedAside removeCopies{filename};
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }
    {
        EncryptionTestDB stale(filename + ".rewrite", "cr+");
        ASSERT_TRUE(stale.Write(std::string("stale"), 1));
    }
    bitdb->Flush(false);
    const std::string earlierCopy = FileContents(bitdb->FilePath(filename + ".rewrite"));
    ASSERT_FALSE(earlierCopy.empty());

    ASSERT_TRUE(CDB::Rewrite(filename));
    {
        EncryptionTestDB db(filename);
        EXPECT_FALSE(db.Exists(std::string("stale")));
        EXPECT_TRUE(db.Exists(std::string("version")));
    }
    bitdb->Flush(false);
    EXPECT_FALSE(boost::filesystem::exists(bitdb->FilePath(filename + ".rewrite")));
    const std::vector<boost::filesystem::path> copies = CopiesMovedAside(filename);
    ASSERT_EQ(1u, copies.size());
    EXPECT_EQ(earlierCopy, FileContents(copies[0]));

    std::string warning, error;
    CWallet::Verify(filename, warning, error);
    EXPECT_TRUE(error.empty());
    EXPECT_NE(std::string::npos, warning.find(copies[0].string()));
    EXPECT_NE(std::string::npos, warning.find(bitdb->FilePath(filename).string()));
}

// A copy is never moved aside over a file already there under the name it
// would take.
TEST_F(WalletEncryptionTests, RewriteMovesAnEarlierCopyAsideUnderAFreeName)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_rewrite_taken.dat";
    ASSERT_EQ((dir / filename).string(), bitdb->FilePath(filename).string());
    RemoveCopiesMovedAside removeCopies{filename};
    const int64_t nTime = 1700000000;
    ScopedMockTime mockTime(nTime);
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }
    {
        EncryptionTestDB stale(filename + ".rewrite", "cr+");
        ASSERT_TRUE(stale.Write(std::string("stale"), 1));
    }
    bitdb->Flush(false);
    const std::string earlierCopy = FileContents(bitdb->FilePath(filename + ".rewrite"));
    const boost::filesystem::path taken = bitdb->FilePath(strprintf("%s.rewrite-%d", filename, nTime));
    std::ofstream(taken.string(), std::ios::binary) << "already here";

    ASSERT_TRUE(CDB::Rewrite(filename));
    EXPECT_EQ("already here", FileContents(taken));
    EXPECT_EQ(earlierCopy, FileContents(bitdb->FilePath(strprintf("%s.rewrite-%d-1", filename, nTime))));
    EXPECT_EQ(2u, CopiesMovedAside(filename).size());
}

// A wallet file that links to a file that is not there would open as a new,
// empty one; a rewrite leaves the link alone.
TEST_F(WalletEncryptionTests, RewriteRefusesALinkToAMissingFile)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_rewrite_dangling.dat";
    const boost::filesystem::path pathWallet = bitdb->FilePath(filename);
    ASSERT_EQ((dir / filename).string(), pathWallet.string());
    const boost::filesystem::path target = dir / "wallet_rewrite_dangling_target.dat";
    RemoveOnExit removeFiles{{pathWallet, target, bitdb->FilePath(filename + ".rewrite")}};
    boost::filesystem::create_symlink(target, pathWallet);

    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_TRUE(boost::filesystem::is_symlink(pathWallet));
    EXPECT_FALSE(boost::filesystem::exists(target));
    EXPECT_FALSE(boost::filesystem::exists(bitdb->FilePath(filename + ".rewrite")));
}

// A copy an interrupted rewrite left beside a wallet file that links to a
// file that is not there may be the wallet; the start stops rather than
// create a new wallet at the link.
TEST_F(WalletEncryptionTests, LinkToAMissingWalletBesideARewriteCopyStopsTheStart)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_rewrite_dangling_copy.dat";
    const boost::filesystem::path pathWallet = bitdb->FilePath(filename);
    ASSERT_EQ((dir / filename).string(), pathWallet.string());
    const boost::filesystem::path pathCopy = bitdb->FilePath(filename + ".rewrite");
    const boost::filesystem::path target = dir / "wallet_rewrite_dangling_copy_target.dat";
    RemoveOnExit removeFiles{{pathWallet, pathCopy, target}};
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }
    bitdb->Flush(false);
    boost::filesystem::rename(pathWallet, pathCopy);
    boost::filesystem::create_symlink(target, pathWallet);

    std::string warning, error;
    CWallet::Verify(filename, warning, error);
    EXPECT_NE(std::string::npos, error.find(pathCopy.string()));
    EXPECT_TRUE(boost::filesystem::exists(pathCopy));
    EXPECT_TRUE(boost::filesystem::is_symlink(pathWallet));
    EXPECT_FALSE(boost::filesystem::exists(target));
}

// Whether the data folder holds an unencrypted copy encryption made.
static bool HasUnencryptedBackup(const boost::filesystem::path& folder)
{
    for (boost::filesystem::directory_iterator it(folder), end; it != end; ++it) {
        if (it->path().filename().string().find("unencrypted_walletbackup") == 0)
            return true;
    }
    return false;
}

// A rewrite that removed the file but could not rename its copy into place
// leaves the copy as the only wallet. Nothing reopens the file as a new, empty
// wallet, and the next start puts the copy back.
TEST_F(WalletEncryptionTests, RewriteThatCannotFinishDetachesTheFile)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_unfinished.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    HDSeed seed;
    {
        ScopedDbEnv environment(dir);
        ASSERT_TRUE(environment.ok);
        ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
        {
            CWallet wallet(filename);
            bool fFirstRun;
            ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
            wallet.GenerateNewSeed();
            ASSERT_TRUE(wallet.GetHDSeed(seed));
        }
        bitdb->Flush(false);

        bitdb->fFailNextRewriteRename = true;
        EXPECT_FALSE(CDB::Rewrite(filename));
        EXPECT_FALSE(bitdb->fFailNextRewriteRename);
        EXPECT_TRUE(bitdb->IsDetached(filename));
        EXPECT_FALSE(boost::filesystem::exists(pathWallet));
        EXPECT_TRUE(boost::filesystem::exists(pathCopy));
        {
            CWalletDB db(filename, "cr+");
            EXPECT_FALSE(db.WriteName("address", "name"));
        }
        EXPECT_FALSE(boost::filesystem::exists(pathWallet));
    }

    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    std::string warning, error;
    CWallet::Verify(filename, warning, error);
    EXPECT_TRUE(error.empty());
    EXPECT_TRUE(boost::filesystem::exists(pathWallet));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    HDSeed reloadedSeed;
    ASSERT_TRUE(reloaded.GetHDSeed(reloadedSeed));
    EXPECT_TRUE(seed == reloadedSeed);
}

// A copy whose log positions cannot be reset could not be opened if it were
// left in the file's place after the log is gone, so the rewrite removes it
// and leaves the file as it was.
TEST_F(WalletEncryptionTests, RewriteWhoseCopyCannotBeResetLeavesTheFile)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_unreset.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
    HDSeed seed;
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
        ASSERT_TRUE(wallet.GetHDSeed(seed));
    }
    bitdb->Flush(false);

    bitdb->strFailNextCheckpointLSN = filename + ".rewrite";
    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_TRUE(bitdb->strFailNextCheckpointLSN.empty());
    EXPECT_FALSE(bitdb->IsDetached(filename));
    EXPECT_TRUE(boost::filesystem::exists(pathWallet));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    EXPECT_TRUE(CopiesMovedAside(filename).empty());

    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    HDSeed reloadedSeed;
    ASSERT_TRUE(reloaded.GetHDSeed(reloadedSeed));
    EXPECT_TRUE(seed == reloadedSeed);
}

// A failed copy that cannot be removed through the environment may leave
// pages of it cached under its name, which a later copy there would be given.
// It is removed anyway, and the file is not rewritten again until a restart.
TEST_F(WalletEncryptionTests, RewriteWhoseCopyCannotBeRemovedIsNotTriedAgain)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_unremoved.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
    HDSeed seed;
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
        ASSERT_TRUE(wallet.GetHDSeed(seed));
    }
    bitdb->Flush(false);

    bitdb->strFailNextCheckpointLSN = filename + ".rewrite";
    bitdb->fFailNextRewriteCopyRemove = true;
    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_FALSE(bitdb->fFailNextRewriteCopyRemove);
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    EXPECT_FALSE(bitdb->IsDetached(filename));

    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    EXPECT_TRUE(boost::filesystem::exists(pathWallet));

    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    HDSeed reloadedSeed;
    ASSERT_TRUE(reloaded.GetHDSeed(reloadedSeed));
    EXPECT_TRUE(seed == reloadedSeed);
}

// Writes a record straight into a closed wallet file, as a crafted or damaged
// file may hold records the wallet never writes.
static int PutRawRecord(const std::string& filename, const std::string& strKey, const std::string& strValue)
{
    Db file(bitdb->dbenv, 0);
    int ret = file.open(NULL, filename.c_str(), "main", DB_BTREE, 0, 0);
    if (ret == 0) {
        Dbt datKey(const_cast<char*>(strKey.data()), strKey.size());
        Dbt datValue(const_cast<char*>(strValue.data()), strValue.size());
        ret = file.put(NULL, &datKey, &datValue, DB_NOOVERWRITE);
    }
    const int retClose = file.close(0);
    return ret != 0 ? ret : retClose;
}

// Reads a record straight from a closed wallet file into strValue.
static bool ReadRawRecord(const std::string& filename, const std::string& strKey, std::string& strValue)
{
    Db file(bitdb->dbenv, 0);
    bool fFound = false;
    if (file.open(NULL, filename.c_str(), "main", DB_BTREE, DB_RDONLY, 0) == 0) {
        Dbt datKey(const_cast<char*>(strKey.data()), strKey.size());
        Dbt datValue;
        datValue.set_flags(DB_DBT_MALLOC);
        fFound = file.get(NULL, &datKey, &datValue, 0) == 0;
        if (fFound)
            strValue.assign(static_cast<const char*>(datValue.get_data()), datValue.get_size());
        free(datValue.get_data());
    }
    file.close(0);
    return fFound;
}

static bool HasRawRecord(const std::string& filename, const std::string& strKey)
{
    std::string strValue;
    return ReadRawRecord(filename, strKey, strValue);
}

// A record with an empty key or an empty value is copied like any other.
TEST_F(WalletEncryptionTests, RewriteCopiesRecordsWithAnEmptyKeyOrValue)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_empty_key.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
    }
    bitdb->Flush(false);
    ASSERT_EQ(0, PutRawRecord(filename, "", "empty key"));
    ASSERT_EQ(0, PutRawRecord(filename, "\x05" "empty", ""));

    EXPECT_TRUE(CDB::Rewrite(filename));
    EXPECT_FALSE(bitdb->IsDetached(filename));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    std::string strValue;
    EXPECT_TRUE(ReadRawRecord(filename, "", strValue));
    EXPECT_EQ("empty key", strValue);
    strValue = "not read";
    EXPECT_TRUE(ReadRawRecord(filename, "\x05" "empty", strValue));
    EXPECT_EQ("", strValue);
}

// A key that starts with only part of the prefix being skipped is copied.
TEST_F(WalletEncryptionTests, RewriteSkipsOnlyKeysWithTheWholePrefix)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_short_key.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
    }
    bitdb->Flush(false);
    const std::string strShort("\x04");
    const std::string strPooled = std::string("\x04pool") + '\x01';
    ASSERT_EQ(0, PutRawRecord(filename, strShort, "short"));
    ASSERT_EQ(0, PutRawRecord(filename, strPooled, "pooled"));

    EXPECT_TRUE(CDB::Rewrite(filename, "\x04pool"));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    std::string strValue;
    EXPECT_TRUE(ReadRawRecord(filename, strShort, strValue));
    EXPECT_EQ("short", strValue);
    EXPECT_FALSE(HasRawRecord(filename, strPooled));
}

// A copy that fails once the records are copied into it is removed through
// the environment, and the file, left as it was, can be rewritten again.
TEST_F(WalletEncryptionTests, RewriteWhoseCopyFailsLeavesTheFile)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_partial.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
    HDSeed seed;
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
        ASSERT_TRUE(wallet.GetHDSeed(seed));
    }
    bitdb->Flush(false);

    bitdb->fFailNextRewriteCopy = true;
    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_FALSE(bitdb->fFailNextRewriteCopy);
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    EXPECT_FALSE(bitdb->IsDetached(filename));
    EXPECT_EQ(0u, bitdb->setRewriteRefused.count(filename));
    EXPECT_TRUE(CopiesMovedAside(filename).empty());

    EXPECT_TRUE(CDB::Rewrite(filename));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));

    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    HDSeed reloadedSeed;
    ASSERT_TRUE(reloaded.GetHDSeed(reloadedSeed));
    EXPECT_TRUE(seed == reloadedSeed);
}

// A failed copy removed only from the folder is not created again by the
// recovery that follows a crash.
TEST_F(WalletEncryptionTests, RemovedRewriteCopyStaysRemovedAfterACrash)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_crash.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    const boost::filesystem::path pathCopy = dir / (filename + ".rewrite");
    RemoveOnExit removeFiles{{pathWallet, pathCopy}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
    HDSeed seed;
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
        ASSERT_TRUE(wallet.GetHDSeed(seed));
    }
    bitdb->Flush(false);

    bitdb->fFailNextRewriteCopy = true;
    bitdb->fFailNextRewriteCopyRemove = true;
    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_FALSE(bitdb->fFailNextRewriteCopyRemove);
    ASSERT_FALSE(boost::filesystem::exists(pathCopy));

    // Deleting the environment takes no checkpoint, so the log is left as a
    // crash would leave it, and opening it again recovers from that log.
    bitdb->Reset();
    ASSERT_TRUE(bitdb->Open(dir));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));

    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    HDSeed reloadedSeed;
    ASSERT_TRUE(reloaded.GetHDSeed(reloadedSeed));
    EXPECT_TRUE(seed == reloadedSeed);
}

static std::string AsString(const std::vector<unsigned char>& vch)
{
    return std::string(vch.begin(), vch.end());
}

// Salvage returns the records of the file and nothing after its last one. An
// aggressive salvage also reads the unused space of each page, so it may return
// more, or fail on what it finds there.
TEST_F(WalletEncryptionTests, SalvageReturnsOnlyTheFilesRecords)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_salvage.dat";
    RemoveOnExit removeFiles{{dir / filename}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    {
        Db file(bitdb->dbenv, 0);
        ASSERT_EQ(0, file.open(NULL, filename.c_str(), "main", DB_BTREE, DB_CREATE | DB_EXCL, 0));
        EXPECT_EQ(0, file.close(0));
    }
    ASSERT_EQ(0, PutRawRecord(filename, "first", "one"));
    ASSERT_EQ(0, PutRawRecord(filename, "second", "two"));
    bitdb->Flush(false);

    std::vector<CDBEnv::KeyValPair> vResult;
    EXPECT_TRUE(bitdb->Salvage(filename, false, vResult));
    ASSERT_EQ(2u, vResult.size());
    EXPECT_EQ("first", AsString(vResult[0].first));
    EXPECT_EQ("one", AsString(vResult[0].second));
    EXPECT_EQ("second", AsString(vResult[1].first));
    EXPECT_EQ("two", AsString(vResult[1].second));

    std::vector<CDBEnv::KeyValPair> vAggressive;
    bitdb->Salvage(filename, true, vAggressive);
    std::map<std::string, std::string> mapAggressive;
    for (const CDBEnv::KeyValPair& row : vAggressive) {
        EXPECT_FALSE(row.first == std::vector<unsigned char>{0xDA} && row.second.empty());
        mapAggressive[AsString(row.first)] = AsString(row.second);
    }
    EXPECT_EQ("one", mapAggressive["first"]);
    EXPECT_EQ("two", mapAggressive["second"]);
}

// The cache clears each page it creates for a file before use, so none of what
// its buffer held for another file, such as a wallet read before encryption,
// is written into the new file's unused space.
TEST_F(WalletEncryptionTests, NewPagesHoldNothingFromOtherFiles)
{
    const boost::filesystem::path dir = MakeTempDataDir();
    const std::string strMarker = "PLAINTEXTMARKER";
    {
        // So small that the new file's pages reuse buffers the old file's held.
        DbEnv env(DB_CXX_NO_EXCEPTIONS);
        env.set_cachesize(0, 32 * 1024, 1);
        env.set_flags(DB_AUTO_COMMIT, 1);
        ASSERT_EQ(0, env.open(dir.string().c_str(),
                              DB_CREATE | DB_INIT_LOCK | DB_INIT_LOG | DB_INIT_MPOOL |
                                  DB_INIT_TXN | DB_THREAD | DB_PRIVATE,
                              S_IRUSR | S_IWUSR));
        {
            Db old(&env, 0);
            // A fixed page size, so every page fits the small cache whatever the
            // filesystem's block size.
            ASSERT_EQ(0, old.set_pagesize(4096));
            ASSERT_EQ(0, old.open(NULL, "old.dat", "main", DB_BTREE, DB_CREATE, 0));
            for (int i = 0; i < 2000; i++) {
                const std::string strKey = strprintf("key%06d", i);
                const std::string strValue = strprintf("%s-%06d-%s-%s", strMarker, i, strMarker, strMarker);
                Dbt datKey(const_cast<char*>(strKey.data()), strKey.size());
                Dbt datValue(const_cast<char*>(strValue.data()), strValue.size());
                ASSERT_EQ(0, old.put(NULL, &datKey, &datValue, 0));
            }
            EXPECT_EQ(0, old.close(0));
        }
        {
            // Read the old file while the new one is written, as a rewrite does.
            Db old(&env, 0);
            ASSERT_EQ(0, old.open(NULL, "old.dat", "main", DB_BTREE, DB_RDONLY, 0));
            Db copy(&env, 0);
            ASSERT_EQ(0, copy.set_pagesize(4096));
            ASSERT_EQ(0, copy.open(NULL, "new.dat", "main", DB_BTREE, DB_CREATE | DB_EXCL, 0));
            Dbc* pcursor = NULL;
            ASSERT_EQ(0, old.cursor(NULL, &pcursor, 0));
            Dbt datOldKey, datOldValue;
            int i = 0;
            while (pcursor->get(&datOldKey, &datOldValue, DB_NEXT) == 0) {
                const std::string strKey = strprintf("n%06d", i);
                const std::string strValue = strprintf("x%d", i++);
                Dbt datKey(const_cast<char*>(strKey.data()), strKey.size());
                Dbt datValue(const_cast<char*>(strValue.data()), strValue.size());
                ASSERT_EQ(0, copy.put(NULL, &datKey, &datValue, 0));
            }
            EXPECT_EQ(2000, i);
            pcursor->close();
            EXPECT_EQ(0, copy.close(0));
            EXPECT_EQ(0, old.close(0));
        }
        EXPECT_EQ(0, env.txn_checkpoint(0, 0, DB_FORCE));
        EXPECT_EQ(0, env.close(0));
    }

    auto readAll = [](const boost::filesystem::path& path) {
        std::ifstream file(path.string(), std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    };
    ASSERT_NE(std::string::npos, readAll(dir / "old.dat").find(strMarker));
    EXPECT_EQ(std::string::npos, readAll(dir / "new.dat").find(strMarker));
}

// The references btree writes for records too large for a page, and the items
// it writes on internal pages, have unused padding bytes. They are cleared
// before the item is built, so none of what the stack held, such as key
// material from the code that saved the record, reaches the file.
TEST_F(WalletEncryptionTests, LargeRecordsHoldNothingFromTheStack)
{
    const boost::filesystem::path dir = MakeTempDataDir();
    // Small pages, so modest records go to overflow pages and the internal
    // pages split often.
    const u_int32_t nPageSize = 512;
    const int nRecords = 3000;
    {
        DbEnv env(DB_CXX_NO_EXCEPTIONS);
        env.set_cachesize(0, 1 << 20, 1);
        env.set_flags(DB_AUTO_COMMIT, 1);
        // The thousands of commits needn't each wait for the disk.
        env.set_flags(DB_TXN_NOSYNC, 1);
        ASSERT_EQ(0, env.open(dir.string().c_str(),
                              DB_CREATE | DB_INIT_LOCK | DB_INIT_LOG | DB_INIT_MPOOL |
                                  DB_INIT_TXN | DB_THREAD | DB_PRIVATE,
                              S_IRUSR | S_IWUSR));
        Db file(&env, 0);
        ASSERT_EQ(0, file.set_pagesize(nPageSize));
        ASSERT_EQ(0, file.open(NULL, "large.dat", "main", DB_BTREE, DB_CREATE, 0));
        for (int i = 0; i < nRecords; i++) {
            // Out of order, so pages split in the middle as well as at the end.
            std::string strKey = strprintf("%08d", (i * 7919) % nRecords);
            std::string strValue = strprintf("%d", i);
            strKey.resize(200, 'k');
            strValue.resize(200, 'v');
            Dbt datKey(const_cast<char*>(strKey.data()), strKey.size());
            Dbt datValue(const_cast<char*>(strValue.data()), strValue.size());
            ASSERT_EQ(0, file.put(NULL, &datKey, &datValue, 0));
        }
        EXPECT_EQ(0, file.close(0));
        EXPECT_EQ(0, env.txn_checkpoint(0, 0, DB_FORCE));
        EXPECT_EQ(0, env.close(0));
    }

    // Page layout: the item count is at byte 20, the page type at byte 25 and
    // the item offsets start at byte 26. An item's type is its byte 2. An
    // overflow reference pads bytes 0, 1 and 3; an internal item pads byte 3
    // and, when it refers to an overflow key, holds an overflow reference from
    // byte 12.
    const uint8_t nInternalPage = 3, nLeafPage = 5, nOverflowItem = 3;
    std::ifstream stream((dir / "large.dat").string(), std::ios::binary);
    std::vector<unsigned char> vchPage(nPageSize);
    int nLeafOverflow = 0, nInternal = 0, nDirty = 0;
    auto overflowIsClean = [](const unsigned char* pItem) {
        return pItem[0] == 0 && pItem[1] == 0 && pItem[3] == 0;
    };
    while (stream.read(reinterpret_cast<char*>(vchPage.data()), nPageSize)) {
        const uint8_t nType = vchPage[25];
        if (nType != nInternalPage && nType != nLeafPage)
            continue;
        uint16_t nEntries;
        memcpy(&nEntries, &vchPage[20], sizeof(nEntries));
        for (uint16_t j = 0; j < nEntries; j++) {
            uint16_t nOffset;
            memcpy(&nOffset, &vchPage[26 + 2 * j], sizeof(nOffset));
            // Small items, such as the database's name in the first page,
            // may be shorter than the items checked.
            ASSERT_LE(nOffset + 4u, nPageSize);
            const unsigned char* pItem = &vchPage[nOffset];
            const bool fOverflow = (pItem[2] & 0x7f) == nOverflowItem;
            if (nType == nInternalPage || fOverflow)
                ASSERT_LE(nOffset + 12u, nPageSize);
            if (nType == nInternalPage && fOverflow)
                ASSERT_LE(nOffset + 24u, nPageSize);
            if (nType == nLeafPage) {
                if (!fOverflow)
                    continue;
                nLeafOverflow++;
                if (!overflowIsClean(pItem))
                    nDirty++;
            } else {
                nInternal++;
                if (pItem[3] != 0 || (fOverflow && !overflowIsClean(pItem + 12)))
                    nDirty++;
            }
        }
    }
    // Every key and value is a reference, and the tree has many internal items.
    EXPECT_EQ(2 * nRecords, nLeafOverflow);
    EXPECT_GT(nInternal, 100);
    EXPECT_EQ(0, nDirty);
}

// Once a clean shutdown has removed the log a file was written under, its log
// positions may not reset, and saying so is what keeps a rewrite from putting
// such a copy in the wallet file's place.
TEST_F(WalletEncryptionTests, ResettingLogPositionsPastTheLogFails)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_unreset_copy.dat";
    RemoveOnExit removeFiles{{dir / filename}};
    {
        ScopedDbEnv environment(dir);
        ASSERT_TRUE(environment.ok);
        ASSERT_EQ((dir / filename).string(), bitdb->FilePath(filename).string());
        Db file(bitdb->dbenv, 0);
        ASSERT_EQ(0, file.open(NULL, filename.c_str(), "main", DB_BTREE, DB_CREATE | DB_EXCL, 0));
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey << std::string("record");
        Dbt datKey(&ssKey[0], ssKey.size());
        Dbt datValue(&ssKey[0], ssKey.size());
        EXPECT_EQ(0, file.put(NULL, &datKey, &datValue, DB_NOOVERWRITE));
        EXPECT_EQ(0, file.close(0));
    }

    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    EXPECT_FALSE(bitdb->CheckpointLSN(filename));
}

// A backup whose log positions could not be reset may not open once the log
// is gone, so none is made, and encryption, which needs one, does not start.
TEST_F(WalletEncryptionTests, EncryptionWhoseBackupCannotBeResetDoesNotStart)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_backup_unreset.dat";
    const boost::filesystem::path pathBackup = dir / "backup_unreset.dat";
    RemoveOnExit removeFiles{{dir / filename, pathBackup}};
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    ASSERT_EQ((dir / filename).string(), bitdb->FilePath(filename).string());
    CWallet wallet(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    wallet.GenerateNewSeed();
    bitdb->Flush(false);

    bitdb->strFailNextCheckpointLSN = filename;
    EXPECT_FALSE(bitdb->BackupFile(filename, pathBackup));
    EXPECT_TRUE(bitdb->strFailNextCheckpointLSN.empty());
    EXPECT_FALSE(boost::filesystem::exists(pathBackup));

    bitdb->strFailNextCheckpointLSN = filename;
    EXPECT_FALSE(wallet.EncryptWallet(Passphrase("unreset backup")));
    EXPECT_TRUE(bitdb->strFailNextCheckpointLSN.empty());
    EXPECT_FALSE(wallet.IsCrypted());
    EXPECT_FALSE(wallet.HasFailedEncryption());
    EXPECT_FALSE(wallet.IsWalletFileDetached());
    EXPECT_FALSE(HasUnencryptedBackup(dir));
    EXPECT_TRUE(CWalletDB(filename).WriteName("address", "name"));
}

// When encryption's final rewrite stops after removing the file, encryption
// moves the encrypted copy into place itself. The file is complete, so no
// unencrypted copy is kept, but nothing more is saved to it until a restart.
TEST_F(WalletEncryptionTests, EncryptionWhoseRewriteCannotFinishNeedsARestart)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_encrypt_unfinished.dat";
    const boost::filesystem::path pathWallet = dir / filename;
    RemoveOnExit removeFiles{{pathWallet}};
    const SecureString passphrase = Passphrase("unfinished rewrite");
    HDSeed seed;
    {
        ScopedDbEnv environment(dir);
        ASSERT_TRUE(environment.ok);
        ASSERT_EQ(pathWallet.string(), bitdb->FilePath(filename).string());
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
        ASSERT_TRUE(wallet.GetHDSeed(seed));

        bitdb->fFailNextRewriteRename = true;
        EXPECT_TRUE(wallet.EncryptWallet(passphrase));
        EXPECT_FALSE(bitdb->fFailNextRewriteRename);
        EXPECT_TRUE(wallet.IsCrypted());
        EXPECT_FALSE(wallet.HasFailedEncryption());
        EXPECT_TRUE(wallet.IsWalletFileDetached());
        EXPECT_TRUE(wallet.GetKeptEncryptionBackup().empty());
        EXPECT_TRUE(boost::filesystem::exists(pathWallet));
        EXPECT_FALSE(boost::filesystem::exists(dir / (filename + ".rewrite")));
        EXPECT_FALSE(HasUnencryptedBackup(dir));
    }

    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    CWallet reloaded(filename);
    ASSERT_EQ(DB_LOAD_CRYPTED, reloaded.InitalizeCryptedLoad());
    reloaded.SetDBCrypted();
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadCryptedSeedFromDB());
    ASSERT_TRUE(reloaded.OpenWallet(passphrase));
    HDSeed reloadedSeed;
    ASSERT_TRUE(reloaded.GetHDSeed(reloadedSeed));
    EXPECT_TRUE(seed == reloadedSeed);
    reloaded.seedEncyptionFP = reloadedSeed.EncryptionFingerprint();
    bool fFirstRun;
    EXPECT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    EXPECT_TRUE(reloaded.IsCrypted());
}

// A copy an interrupted restore left beside the wallet file holds the
// unencrypted wallet; the next encryption removes it.
TEST_F(WalletEncryptionTests, EncryptionRemovesAnInterruptedRestoreCopy)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    // The copy goes in this test's folder.
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_encrypt_stale_restore.dat";
    const boost::filesystem::path copy = bitdb->FilePath(filename + ".restore");
    ASSERT_EQ((dir / (filename + ".restore")).string(), copy.string());
    std::ofstream(copy.string(), std::ios::binary) << "unencrypted";
    ASSERT_TRUE(boost::filesystem::exists(copy));

    CWallet wallet(filename);
    CreateEncryptedWallet(wallet, Passphrase("stale restore"));
    EXPECT_FALSE(boost::filesystem::exists(copy));
}

// Swaps in an in-memory database environment for one test.
struct ScopedMockDbEnv
{
    std::shared_ptr<CDBEnv> saved = bitdb;
    ScopedMockDbEnv()
    {
        bitdb = std::make_shared<CDBEnv>();
        bitdb->MakeMock();
    }
    ~ScopedMockDbEnv() { bitdb = saved; }
};

// A wallet with no file is refused before anything changes. Under an
// in-memory environment, where no backup is taken, nothing else would stop
// it.
TEST_F(WalletEncryptionTests, WalletWithoutAFileIsNotEncrypted)
{
    SelectParams(CBaseChainParams::TESTNET);
    ScopedMockDbEnv mockEnvironment;
    CWallet wallet;
    ASSERT_TRUE(wallet.LoadHDSeed(HDSeed::Random(HD_WALLET_SEED_LENGTH)));
    HDSeed seed;
    ASSERT_TRUE(wallet.GetHDSeed(seed));
    EXPECT_FALSE(wallet.EncryptWallet(Passphrase("no file")));
    EXPECT_FALSE(wallet.IsCrypted());
    EXPECT_FALSE(wallet.HasFailedEncryption());
}

// A rewrite stopped after removing the wallet file leaves its copy as the
// only wallet. A later rewrite leaves it alone, and the next start puts it
// back.
TEST_F(WalletEncryptionTests, InterruptedRewriteIsPutBackAtStartup)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_interrupted.dat";
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
        wallet.GenerateNewSeed();
    }
    bitdb->Flush(false);
    const boost::filesystem::path pathWallet = bitdb->FilePath(filename);
    const boost::filesystem::path pathCopy = bitdb->FilePath(filename + ".rewrite");
    boost::filesystem::rename(pathWallet, pathCopy);

    EXPECT_FALSE(CDB::Rewrite(filename));
    EXPECT_TRUE(boost::filesystem::exists(pathCopy));

    std::string warning, error;
    CWallet::Verify(filename, warning, error);
    EXPECT_TRUE(error.empty());
    EXPECT_NE(std::string::npos, warning.find(pathCopy.string()));
    EXPECT_TRUE(boost::filesystem::exists(pathWallet));
    EXPECT_FALSE(boost::filesystem::exists(pathCopy));
    CWallet reloaded(filename);
    bool fFirstRun;
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(fFirstRun));
    HDSeed seed;
    EXPECT_TRUE(reloaded.GetHDSeed(seed));
}

// A copy beside a wallet file that is there may be an earlier wallet; the
// next start names it and leaves it.
TEST_F(WalletEncryptionTests, RewriteCopyBesideTheWalletIsNamedAtStartup)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_rewrite_beside.dat";
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }
    bitdb->Flush(false);
    // Written as a rewrite writes its copy, and left before its log positions
    // are reset, so opening it at startup would change them.
    {
        Db stale(bitdb->dbenv, 0);
        ASSERT_EQ(0, stale.open(NULL, (filename + ".rewrite").c_str(), "main", DB_BTREE, DB_CREATE | DB_EXCL, 0));
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey << std::string("stale");
        Dbt datKey(&ssKey[0], ssKey.size());
        Dbt datValue(&ssKey[0], ssKey.size());
        EXPECT_EQ(0, stale.put(NULL, &datKey, &datValue, DB_NOOVERWRITE));
        EXPECT_EQ(0, stale.close(0));
    }
    const boost::filesystem::path pathCopy = bitdb->FilePath(filename + ".rewrite");
    ASSERT_TRUE(boost::filesystem::exists(pathCopy));
    const std::string copyBefore = FileContents(pathCopy);

    std::string warning, error;
    CWallet::Verify(filename, warning, error);
    EXPECT_TRUE(error.empty());
    EXPECT_NE(std::string::npos, warning.find(pathCopy.string()));
    // Left as it was: opening it would cache its pages under its file id,
    // which a wallet file it was copied from shares.
    EXPECT_EQ(copyBefore, FileContents(pathCopy));
    EXPECT_TRUE(boost::filesystem::exists(bitdb->FilePath(filename)));
    boost::filesystem::remove(pathCopy);
}

// When the copy an interrupted rewrite left cannot be moved into the missing
// wallet file's place, the start stops rather than create a new wallet.
TEST_F(WalletEncryptionTests, UnmovableRewriteCopyStopsTheStart)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    struct stat folderStat;
    ASSERT_EQ(0, stat(dir.string().c_str(), &folderStat));
    if (!ReadOnlyFolderStopsUs(dir)) {
        std::cout << "Not run: a read-only folder does not stop this process" << std::endl;
        chmod(dir.string().c_str(), folderStat.st_mode & 07777);
        return;
    }
    ScopedDbEnv environment(dir);
    ASSERT_TRUE(environment.ok);
    const std::string filename = "wallet_rewrite_unmovable.dat";
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }
    bitdb->Flush(false);
    const boost::filesystem::path pathWallet = bitdb->FilePath(filename);
    const boost::filesystem::path pathCopy = bitdb->FilePath(filename + ".rewrite");
    boost::filesystem::rename(pathWallet, pathCopy);

    // Puts the folder's mode back however the test ends.
    struct RestoreMode {
        const boost::filesystem::path& folder;
        mode_t mode;
        ~RestoreMode() { chmod(folder.string().c_str(), mode); }
    } restoreMode{dir, static_cast<mode_t>(folderStat.st_mode & 07777)};
    ASSERT_EQ(0, chmod(dir.string().c_str(), S_IRUSR | S_IXUSR));

    std::string warning, error;
    CWallet::Verify(filename, warning, error);
    chmod(dir.string().c_str(), S_IRWXU);
    EXPECT_NE(std::string::npos, error.find(pathCopy.string()));
    EXPECT_TRUE(boost::filesystem::exists(pathCopy));
    EXPECT_FALSE(boost::filesystem::exists(pathWallet));
}

// An unencrypted copy of the wallet left in the data folder is named at the
// next start.
TEST_F(WalletEncryptionTests, UnencryptedCopyIsNamedAtStartup)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    {
        // Creates the wallet file.
        CWalletDB opened("wallet_copy_warning.dat", "cr+");
    }
    // At startup no handle has the file open yet.
    bitdb->Flush(false);
    const boost::filesystem::path copy = bitdb->FilePath("unencrypted_walletbackup1.dat");
    std::ofstream(copy.string(), std::ios::binary) << "unencrypted";

    std::string warning, error;
    CWallet::Verify("wallet_copy_warning.dat", warning, error);
    // Other tests check this folder holds no such copy.
    boost::filesystem::remove(copy);
    EXPECT_NE(std::string::npos, warning.find(copy.string()));
}

// A transactional write refuses to run inside a transaction its caller has
// open, which leaves the caller's writes in place.
TEST_F(WalletEncryptionTests, TransactionalWriteLeavesTheCallersTransactionOpen)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_txn_nested.dat";
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }

    {
        EncryptionTestDB db(filename);
        ASSERT_TRUE(db.TxnBegin());
        ASSERT_TRUE(db.Write(std::string("callers"), 1));
        EXPECT_FALSE(db.WriteTxn(std::string("nested"), 2, "test"));
        EXPECT_TRUE(db.HasActiveTxn());
        ASSERT_TRUE(db.TxnCommit());
    }

    EncryptionTestDB db(filename);
    int value = 0;
    EXPECT_TRUE(db.Read(std::string("callers"), value));
    EXPECT_EQ(1, value);
    EXPECT_FALSE(db.Exists(std::string("nested")));
}

// A record whose serialization throws.
struct UnserializableRecord
{
    template <typename Stream>
    void Serialize(Stream&) const
    {
        throw std::runtime_error("record cannot be serialized");
    }
};

// A transactional write that throws aborts its transaction, so a later write
// on the same handle is not swept into it and lost.
TEST_F(WalletEncryptionTests, ThrownTransactionalWriteLeavesNoOpenTransaction)
{
    SelectParams(CBaseChainParams::TESTNET);
    const boost::filesystem::path dir = MakeTempDataDir();
    ScopedWorkingDirectory workingDirectory(dir);
    ASSERT_TRUE(workingDirectory.ok);
    const std::string filename = "wallet_txn_throws.dat";
    {
        CWallet wallet(filename);
        bool fFirstRun;
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(fFirstRun));
    }

    {
        EncryptionTestDB db(filename);
        EXPECT_THROW(db.WriteTxn(std::string("unserializable"), UnserializableRecord(), "test"),
                     std::runtime_error);
        ASSERT_TRUE(db.Write(std::string("kept"), 1));
    }

    EncryptionTestDB db(filename);
    int value = 0;
    EXPECT_TRUE(db.Read(std::string("kept"), value));
    EXPECT_EQ(1, value);
}
