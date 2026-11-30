// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <gtest/gtest.h>

#include "gtest/gtestutils.h"
#include "key.h"
#include "key_io.h"
#include "util.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "zcash/Address.hpp"

#include <boost/filesystem.hpp>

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

static boost::filesystem::path MakeTempDataDir()
{
    boost::filesystem::path pathTemp = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
    boost::filesystem::create_directories(pathTemp);
    mapArgs["-datadir"] = pathTemp.string();
    return pathTemp;
}

TEST(WalletEncryptionTests, DestDataRoundTripsThroughEncryption)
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

TEST(WalletEncryptionTests, HDChainRoundTripsThroughEncryption)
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

TEST(WalletEncryptionTests, WitnessTreeTamperIsDetected)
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

TEST(WalletEncryptionTests, ZkeymetaPurgeRoutingErasesRecord)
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
    explicit EncryptionTestDB(const std::string& file) : CWalletDB(file) {}
    using CWalletDB::Erase;
    using CWalletDB::Exists;
    using CWalletDB::Read;
    using CWalletDB::Write;
};

// The operational key exists only once the wallet has been opened with its
// passphrase. Until then no record can be written or read.
TEST(WalletEncryptionTests, OperationalKeyNeedsThePassphrase)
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
TEST(WalletEncryptionTests, LockedWalletWritesItsRecords)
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
TEST(WalletEncryptionTests, OperationalRecordIsBoundToItsHash)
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
TEST(WalletEncryptionTests, MasterKeyRecordsAreMovedToTheOperationalKey)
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
TEST(WalletEncryptionTests, EncryptWalletEncryptsTheShieldedAddressBook)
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
TEST(WalletEncryptionTests, EncryptWalletFillsTheKeyPool)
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
TEST(WalletEncryptionTests, ScriptRecordsMustMatchTheirHash)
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
TEST(WalletEncryptionTests, DeletedAddressBookEntryStaysDeleted)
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
TEST(WalletEncryptionTests, UnreadableAddressBookRecordIsSkipped)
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
TEST(WalletEncryptionTests, MoveCoversEveryRecordTypeButTheSpendingKeys)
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
TEST(WalletEncryptionTests, LockedWalletCreatesNoAddresses)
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
TEST(WalletEncryptionTests, PlaintextAddressBookIsEncryptedOnLoad)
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
TEST(WalletEncryptionTests, RecordsWrittenWhileLockedLoadAgain)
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
