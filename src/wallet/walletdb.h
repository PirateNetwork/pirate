// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2013 The Bitcoin Core developers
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

#ifndef BITCOIN_WALLET_WALLETDB_H
#define BITCOIN_WALLET_WALLETDB_H

#include "amount.h"
#include "wallet/db.h"
#include "wallet/sapling.h"
#include "key.h"
#include "keystore.h"
#include "zcash/Address.hpp"
#include "zcash/address/zip32.h"
#include "util.h"
#include "utiltime.h"

#include <list>
#include <set>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

class CAccount;
class CAccountingEntry;
struct CBlockLocator;
class CKeyPool;
class CMasterKey;
class CScript;
class CWallet;
class CWalletTx;
class uint160;
class uint256;
class JSOutPoint;

/** Error statuses for the wallet database */
enum DBErrors
{
    DB_LOAD_OK,
    DB_LOAD_CRYPTED,
    DB_CORRUPT,
    DB_NONCRITICAL_ERROR,
    DB_TOO_NEW,
    DB_LOAD_FAIL,
    DB_NEED_REWRITE,
    DB_CLEAR_TX,
    DB_VERSION_OK,
    DB_VERSION_NOT_FOUND,
};

/* simple hd chain data model */
class CHDChain
{
public:
    static const int VERSION_HD_BASE = 1;
    static const int VERSION_WITH_IRONWOOD = 2;
    static const int CURRENT_VERSION = VERSION_WITH_IRONWOOD;
    int nVersion;
    uint256 seedFp;
    int64_t nCreateTime; // 0 means unknown
    uint32_t saplingAccountCounter;
    uint32_t ironwoodAccountCounter;

    CHDChain() { SetNull(); }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(seedFp);
        READWRITE(nCreateTime);
        READWRITE(saplingAccountCounter);
        if (nVersion >= VERSION_WITH_IRONWOOD) {
            READWRITE(ironwoodAccountCounter);
        }
    }

    void SetNull()
    {
        nVersion = CHDChain::CURRENT_VERSION;
        seedFp.SetNull();
        nCreateTime = 0;
        saplingAccountCounter = 0;
        ironwoodAccountCounter = 0;
    }
};

class CKeyMetadata
{
public:
    static const int VERSION_BASIC=1;
    static const int VERSION_WITH_HDDATA=10;
    static const int CURRENT_VERSION=VERSION_WITH_HDDATA;
    int nVersion;
    int64_t nCreateTime; // 0 means unknown
    std::string hdKeypath; //optional HD/zip32 keypath
    uint256 seedFp;

    CKeyMetadata()
    {
        SetNull();
    }
    CKeyMetadata(int64_t nCreateTime_)
    {
        SetNull();
        nCreateTime = nCreateTime_;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(this->nVersion);
        READWRITE(nCreateTime);
        if (this->nVersion >= VERSION_WITH_HDDATA)
        {
            READWRITE(hdKeypath);
            READWRITE(seedFp);
        }
    }

    void SetNull()
    {
        nVersion = CKeyMetadata::CURRENT_VERSION;
        nCreateTime = 0;
        hdKeypath.clear();
        seedFp.SetNull();
    }
};

/** Access to the wallet database (wallet.dat) */
class CWalletDB : public CDB
{
public:
    CWalletDB(const std::string& strFilename, const char* pszMode = "r+", bool fFlushOnClose = true) : CDB(strFilename, pszMode, fFlushOnClose)
    {
    }


protected:
    // Keep transaction completion part of success; callers may erase the
    // previous record immediately after this helper returns true.
    template <typename DB, typename K, typename T>
    static bool WriteTxnINTERNAL(DB& database, const K& key, const T& value,
        const std::string& calling, bool fOverwrite = true)
    {
        LOCK(bitdb->cs_db);
        bool txnWrite = false;
        int retries = 0;

        // A detached file has no database to retry against.
        if (!database.IsOpen())
            return false;
        // The first failed begin below aborts whatever transaction is open on
        // the handle, which would discard a caller's uncommitted writes.
        if (database.HasActiveTxn()) {
            LogPrintf("%s: a transaction is already open on this handle\n", calling);
            return false;
        }

        // A throw from the write leaves its transaction open on the handle,
        // where later writes would join it and be lost when it is aborted.
        // Abort it on the way out; once committed there is nothing to abort.
        struct TransactionGuard {
            DB& db;
            ~TransactionGuard() noexcept {
                try { db.TxnAbort(); } catch (...) {}
            }
        } transaction{database};

        while(!txnWrite) {
            //Writing transaction to the database
            if(!database.TxnBegin()) {
                LogPrintf("%s: Failed to begin txn, will retry.\n", calling);
                database.TxnAbort();
            } else {
                database.TxnSetTimeout();
                txnWrite = database.Write(key, value, fOverwrite);
                if (!txnWrite) {
                    LogPrintf("%s: Failed to write txn, will retry.\n", calling);
                    database.TxnAbort();
                } else {
                    txnWrite = database.TxnCommit();
                    if (!txnWrite) {
                        LogPrintf("%s: Failed to commit txn, will retry.\n", calling);
                    }
                }
            }

            if (!txnWrite) {
              database.TxnAbort();
              MilliSleep(500);
              retries++;
            }

            if (retries > 3) {
              LogPrintf("%s Failed!!! Retry, attempts #%d.\n", calling, retries - 1);
              return false;
            }
        }
        return true;
    }

public:
    template <typename K, typename T>
    bool WriteTxn(const K& key, const T& value, std::string calling, bool fOverwrite = true)
    {
        return WriteTxnINTERNAL(*this, key, value, calling, fOverwrite);
    }

    bool WriteName(const std::string& strAddress, const std::string& strName);
    bool WriteCryptedName(const std::string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    bool EraseName(const std::string& strAddress);
    bool EraseCryptedName(const uint256& chash);

    bool WritePurpose(const std::string& strAddress, const std::string& purpose);
    bool WriteCryptedPurpose(const std::string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    bool ErasePurpose(const std::string& strAddress);
    bool EraseCryptedPurpose(const uint256& chash);

    bool WriteShieldedName(const std::string& strAddress, const std::string& strName);
    bool WriteCryptedShieldedName(const std::string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    bool EraseShieldedName(const std::string& strAddress);
    bool EraseCryptedShieldedName(const uint256& chash);

    bool WriteShieldedPurpose(const std::string& strAddress, const std::string& purpose);
    bool WriteCryptedShieldedPurpose(const std::string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    bool EraseShieldedPurpose(const std::string& strAddress);
    bool EraseCryptedShieldedPurpose(const uint256& chash);

    //Begin Historical Wallet Tx
    bool WriteArcTx(uint256 hash, ArchiveTxPoint arcTxPoint, bool txnProtected);
    bool EraseArcTx(uint256 hash);
    bool WriteCryptedArcTx(uint256 txid, uint256 chash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected);
    bool EraseCryptedArcTx(uint256 hash);
    
    bool WriteArcSaplingOp(uint256 nullifier, SaplingOutPoint op, bool txnProtected);
    bool WriteCryptedArcSaplingOp(uint256 nullifier, uint256 chash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected);
    bool EraseArcSaplingOp(uint256 nullifier);
    bool EraseCryptedArcSaplingOp(uint256 chash);

    bool WriteArcIronwoodOp(uint256 nullifier, IronwoodOutPoint op, bool txnProtected);
    bool WriteCryptedArcIronwoodOp(uint256 nullifier, uint256 chash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected);
    bool EraseArcIronwoodOp(uint256 nullifier);
    bool EraseCryptedArcIronwoodOp(uint256 chash);
    //End Historical Wallet Tx

    bool WriteTx(uint256 hash, const CWalletTx& wtx, bool txnProtected);
    bool EraseTx(uint256 hash);

    bool WriteCryptedTx(uint256 txid, uint256 hash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected);
    bool EraseCryptedTx(uint256 hash);

    bool WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata &keyMeta);
    bool WriteCryptedKey(const CPubKey& vchPubKey,const std::vector<unsigned char>& vchCryptedSecret,const uint256 chash,const std::vector<unsigned char> &vchCryptedMetaDataSecret);
    bool WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey);

    bool WriteCScript(const uint160& hash, const CScript& redeemScript);
    bool WriteCryptedCScript(const uint256 chash, const uint160& hash, const std::vector<unsigned char> &vchCryptedSecret);

    bool WriteWatchOnly(const CScript &script);
    bool WriteCryptedWatchOnly(const uint256 chash, const CScript &dest, const std::vector<unsigned char> &vchCryptedSecret);
    bool EraseWatchOnly(const CScript &script);
    bool EraseCryptedWatchOnly(const uint256 chash);

    //Write crypted status of the wallet
    bool WriteIsCrypted(const bool &crypted);

    //Height of first known transaction
    bool WriteWalletBirthday(const int& nHeight);
    bool ReadWalletBirthday(int& nHeight);

    bool WriteWalletBip39Enabled(const bool& enabled);
    bool ReadWalletBip39Enabled(bool& enabled);

    bool WriteBestBlock(const CBlockLocator& locator);
    bool ReadBestBlock(CBlockLocator& locator);

    bool WriteOrderPosNext(int64_t nOrderPosNext);

    bool WriteDefaultKey(const CPubKey& vchPubKey);
    bool WriteCryptedDefaultKey(const uint256 chash, const std::vector<unsigned char> &vchCryptedSecret);

    bool ReadPool(int64_t nPool, CKeyPool& keypool);
    bool ReadCryptedPool(int64_t nPool, std::pair<uint256, std::vector<unsigned char>> &vchCryptedSecretPair);
    bool WritePool(int64_t nPool, const CKeyPool& keypool);
    bool WriteCryptedPool(int64_t nPool, const uint256 chash, const std::vector<unsigned char> &vchCryptedSecret);
    bool ErasePool(int64_t nPool);

    bool WriteMinVersion(int nVersion);

    //! Marks an encrypted wallet whose records, other than the spending keys
    //! and the HD seed, are all under the operational key.
    bool ReadOperationalKeyMigrated();
    bool WriteOperationalKeyMigrated();
    //! The keys of every record of the given types: (type, hash) for records
    //! keyed by a hash, the type for single records, and the index of each
    //! encrypted key pool entry.
    bool ListEncryptedRecords(
        const std::set<std::string>& setHashKeyedTypes,
        const std::set<std::string>& setSingleTypes,
        std::vector<std::pair<std::string, uint256>>& vHashKeyed,
        std::vector<std::string>& vSingle,
        std::vector<int64_t>& vPool);
    //! An encrypted record keyed by (type, hash), holding the ciphertext.
    bool ReadEncryptedRecord(const std::string& strType, const uint256& chash, std::vector<unsigned char>& vchCryptedSecret);
    bool WriteEncryptedRecord(const std::string& strType, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    //! An encrypted record keyed by its type, holding (hash, ciphertext).
    bool ReadEncryptedRecord(const std::string& strType, std::pair<uint256, std::vector<unsigned char>>& value);
    bool WriteEncryptedRecord(const std::string& strType, const std::pair<uint256, std::vector<unsigned char>>& value);

    bool ReadAccount(const std::string& strAccount, CAccount& account);
    bool WriteAccount(const std::string& strAccount, const CAccount& account);

    /// Write destination data key,value tuple to database
    bool WriteDestData(const std::string &address, const std::string &key, const std::string &value);
    /// Write encrypted destination data (keyed by secret-salted hash), erasing the plaintext form
    bool WriteCryptedDestData(const std::string &address, const std::string &key, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    /// Erase destination data tuple from wallet database
    bool EraseDestData(const std::string &address, const std::string &key);
    /// Erase encrypted destination data record by its secret-salted hash
    bool EraseCryptedDestData(const uint256& chash);

    bool WriteAccountingEntry(const CAccountingEntry& acentry);
    CAmount GetAccountCreditDebit(const std::string& strAccount);
    void ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& acentries);

    DBErrors InitalizeCryptedLoad(CWallet* pwallet);
    DBErrors LoadCryptedSeedFromDB(CWallet* pwallet);
    DBErrors ReadClientVersion() ;
    DBErrors LoadWallet(CWallet* pwallet);
    DBErrors FindWalletTxToZap(
      CWallet* pwallet, std::vector<uint256>& vTxHash,
      std::vector<CWalletTx>& vWtx, std::vector<uint256>& vCTxHash,
      std::vector<uint256>& vArcHash, std::vector<uint256>& vCArcHash,
      std::vector<uint256>& vArcSaplingNullifier, std::vector<uint256>& vCArcSaplingNullifier,
      std::vector<uint256>& vArcIronwoodNullifier, std::vector<uint256>& vCArcIronwoodNullifier);
    DBErrors ZapWalletTx(CWallet* pwallet, std::vector<CWalletTx>& vWtx);

    //Find and Erase records that are no longer used in the wallet.
    DBErrors FindOldRecordsToZap(
      CWallet* pwallet,
      std::vector<uint256>& vArcSproutNullifier,
      std::vector<libzcash::SproutViewingKey>& vSproutViewingKeys,
      std::vector<libzcash::SproutPaymentAddress>& vSproutPaymentAddresses,
      std::vector<libzcash::SproutPaymentAddress>& vCSproutPaymentAddresses,
      std::vector<libzcash::SproutPaymentAddress>& vSproutMetaData);
    DBErrors ZapOldRecords(CWallet* pwallet);

    static bool Compact(CDBEnv& dbenv, const std::string& strFile);
    static bool Recover(CDBEnv& dbenv, const std::string& filename, bool fOnlyKeys);
    static bool Recover(CDBEnv& dbenv, const std::string& filename);

    bool WriteHDSeed(const HDSeed& seed);
    bool WriteCryptedHDSeed(const uint256& seedFp, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret);
    //! write the hdchain model (external chain child index counter)
    bool WriteHDChain(const CHDChain& chain);
    //! write the hdchain encrypted on disk (in-memory copy stays plaintext)
    bool WriteCryptedHDChain(const uint256 chash, const std::vector<unsigned char>& vchCryptedSecret);

    /// Write spending key to wallet database, where key is payment address and value is spending key.
    bool WriteZKey(const libzcash::SproutPaymentAddress& addr, const libzcash::SproutSpendingKey& key, const CKeyMetadata &keyMeta);
    bool WriteSaplingZKey(const libzcash::SaplingIncomingViewingKey &ivk,
                          const libzcash::SaplingExtendedSpendingKey &key,
                          const CKeyMetadata  &keyMeta);

    bool WriteSaplingPaymentAddress(
      const libzcash::SaplingIncomingViewingKey &ivk,
      const libzcash::SaplingPaymentAddress &addr);
    bool WriteCryptedSaplingPaymentAddress(
        const libzcash::SaplingPaymentAddress &addr,
        const uint256 chash,
        const std::vector<unsigned char> &vchCryptedSecret);

    //Wrtie the address, ivk and path of diversified address to the wallet
    bool WriteSaplingDiversifiedAddress(
        const libzcash::SaplingPaymentAddress &addr,
        const libzcash::SaplingIncomingViewingKey &ivk,
        const blob88 &path);
    bool WriteCryptedSaplingDiversifiedAddress(
        const libzcash::SaplingPaymentAddress &addr,
        const uint256 chash,
        const std::vector<unsigned char> &vchCryptedSecret);

    //Write the last used diversifier and ivk used
    bool WriteLastSaplingDiversifierUsed(
        const libzcash::SaplingIncomingViewingKey &ivk,
        const blob88 &path);
    bool WriteLastCryptedSaplingDiversifierUsed(
        const uint256 chash,
        const libzcash::SaplingIncomingViewingKey &ivk,
        const std::vector<unsigned char> &vchCryptedSecret);

    //Write the current spending key used to create diversified addresses to the wallet
    bool WritePrimarySaplingSpendingKey(
        const libzcash::SaplingExtendedSpendingKey &key);

    bool WriteCryptedZKey(const libzcash::SproutPaymentAddress & addr,
                          const libzcash::ReceivingKey & rk,
                          const std::vector<unsigned char>& vchCryptedSecret,
                          const CKeyMetadata &keyMeta);
    bool WriteCryptedSaplingZKey(const libzcash::SaplingExtendedFullViewingKey &extfvk,
                          const std::vector<unsigned char>& vchCryptedSecret,
                          const std::vector<unsigned char>& vchCryptedMetaDataSecret);
    bool WriteCryptedSaplingExtendedFullViewingKey(
                          const libzcash::SaplingExtendedFullViewingKey &extfvk,
                          const std::vector<unsigned char>& vchCryptedSecret);
    bool WriteCryptedPrimarySaplingSpendingKey(
                          const libzcash::SaplingExtendedSpendingKey &extsk,
                          const std::vector<unsigned char>& vchCryptedSecret);

    bool WriteSproutViewingKey(const libzcash::SproutViewingKey &vk);
    bool EraseSproutViewingKey(const libzcash::SproutViewingKey &vk);
    bool WriteSaplingExtendedFullViewingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk);
    bool EraseSaplingExtendedFullViewingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk);

    bool WriteSaplingWitnesses(const SaplingWallet& wallet);
    bool WriteCryptedSaplingWitnesses(const uint256 chash, const std::vector<unsigned char>& vchCryptedSecret,
                                      const uint256 legacyChash);

    //Ironwood
    bool WriteIronwoodZKey(const libzcash::IronwoodIncomingViewingKey &ivk,
                                 const libzcash::IronwoodExtendedSpendingKeyPirate &extsk,
                                 const CKeyMetadata &keyMeta);
    bool WriteCryptedIronwoodZKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk,
                                        const std::vector<unsigned char>& vchCryptedSecret,
                                        const std::vector<unsigned char>& vchCryptedMetaDataSecret);
    bool WriteIronwoodFullViewingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);
    bool EraseIronwoodFullViewingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);
    bool WriteCryptedIronwoodFullViewingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk,
                                           const std::vector<unsigned char>& vchCryptedSecret);
    bool WriteIronwoodPaymentAddress(const libzcash::IronwoodIncomingViewingKey &ivk,
                                    const libzcash::IronwoodPaymentAddress &addr,
                                    KeyScope scope);
    bool WriteCryptedIronwoodPaymentAddress(const libzcash::IronwoodPaymentAddress &addr,
                                           const uint256 chash,
                                           const std::vector<unsigned char> &vchCryptedSecret);

     //Wrtie the address, ivk and path of diversified address to the wallet
     bool WriteIronwoodDiversifiedAddress(
         const libzcash::IronwoodPaymentAddress &addr,
         const libzcash::IronwoodIncomingViewingKey &ivk,
         const blob88 &path);
     bool WriteCryptedIronwoodDiversifiedAddress(
         const libzcash::IronwoodPaymentAddress &addr,
         const uint256 chash,
         const std::vector<unsigned char> &vchCryptedSecret);

     //Write the last used diversifier and ivk used
     bool WriteLastIronwoodDiversifierUsed(
         const libzcash::IronwoodIncomingViewingKey &ivk,
         const blob88 &path);
     bool WriteLastCryptedIronwoodDiversifierUsed(
         const uint256 chash,
         const libzcash::IronwoodIncomingViewingKey &ivk,
         const std::vector<unsigned char> &vchCryptedSecret);

     //Write the current spending key used to create diversified addresses to the wallet
     bool WritePrimaryIronwoodSpendingKey(
         const libzcash::IronwoodExtendedSpendingKeyPirate &key);
     bool WriteCryptedPrimaryIronwoodSpendingKey(
                           const libzcash::IronwoodExtendedSpendingKeyPirate &extsk,
                           const std::vector<unsigned char>& vchCryptedSecret);

      bool WriteIronwoodWitnesses(const IronwoodWallet& wallet);
      bool WriteCryptedIronwoodWitnesses(const uint256 chash, const std::vector<unsigned char>& vchCryptedSecret,
                                        const uint256 legacyChash);

private:
    CWalletDB(const CWalletDB&);
    void operator=(const CWalletDB&);

    bool WriteAccountingEntry(const uint64_t nAccEntryNum, const CAccountingEntry& acentry);
};

bool BackupWallet(const CWallet& wallet, const std::string& strDest);
void ThreadFlushWalletDB(const std::string& strFile);

class CWalletScanState {
public:
    unsigned int nKeys;
    unsigned int nCKeys;
    unsigned int nKeyMeta;
    unsigned int nSaplingKeys;
    unsigned int nCSaplingKeys;
    unsigned int nSaplingKeyMeta;
    unsigned int nCSaplingKeyMeta;
    unsigned int nSaplingAddrs;
    unsigned int nCSaplingAddrs;
    unsigned int nIronwoodKeys;
    unsigned int nCIronwoodKeys;
    unsigned int nIronwoodKeyMeta;
    unsigned int nCIronwoodKeyMeta;
    unsigned int nIronwoodAddrs;
    unsigned int nCIronwoodAddrs;
    unsigned int nArcTx;
    unsigned int nWalletTx;
    bool fIsEncrypted;
    bool fAnyUnordered;
    bool fNeedIronwoodScopeRederivation;
    bool fNeedZapAndRescan;
    int nFileVersion;
    std::vector<uint256> vWalletUpgrade;
    // Records loaded from plaintext form into an encrypted wallet, by
    // transaction id or nullifier, to be rewritten encrypted. An encrypted
    // wallet is unlocked before its records are read, so its state is known.
    std::vector<uint256> vPlaintextTxs;
    std::vector<uint256> vPlaintextArcTxs;
    std::vector<uint256> vPlaintextArcSaplingOps;
    std::vector<uint256> vPlaintextArcIronwoodOps;

    CWalletScanState() {
        nKeys = nCKeys = nKeyMeta = 0;
        nSaplingKeys = nCSaplingKeys = nSaplingKeyMeta = nCSaplingKeyMeta = nSaplingAddrs = nCSaplingAddrs = 0;
        nIronwoodKeys = nCIronwoodKeys = nIronwoodKeyMeta = nCIronwoodKeyMeta = nIronwoodAddrs = nCIronwoodAddrs = 0;
        nArcTx = nWalletTx = 0;
        fIsEncrypted = false;
        fAnyUnordered = false;
        fNeedIronwoodScopeRederivation = false;
        fNeedZapAndRescan = false;
        nFileVersion = 0;
    }
};

bool ReadKeyValue(CWallet* pwallet, CDataStream& ssKey, CDataStream& ssValue,
                   CWalletScanState& wss, std::string& strType, std::string& strErr);

#endif // BITCOIN_WALLET_WALLETDB_H
