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

#ifndef BITCOIN_WALLET_WALLET_H
#define BITCOIN_WALLET_WALLET_H

#include "amount.h"
#include "asyncrpcoperation.h"
#include "coins.h"
#include "hash.h"
#include "key.h"
#include "keystore.h"
#include "main.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "streams.h"
#include "streams_rust.h"
#include "tinyformat.h"
#include "ui_interface.h"
#include "util.h"
#include "util/strencodings.h"
#include "validationinterface.h"
#include "version.h"
#include "wallet/crypter.h"
#include "wallet/ironwood.h"
#include "wallet/sapling.h"
#include "wallet/wallet_ismine.h"
#include "wallet/walletdb.h"
#include "wallet/rpcwallet.h"
#include "zcash/Address.hpp"
#include "zcash/address/zip32.h"
#include "base58.h"

#include <algorithm>
#include <atomic>
#include <map>
#include <set>
#include <stdexcept>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

typedef CWallet* CWalletRef;
extern std::vector<CWalletRef> vpwallets;

/**
 * Settings
 */
extern CFeeRate payTxFee;
extern CAmount maxTxFee;
extern CAmount minTxValue;
extern unsigned int nTxConfirmTarget;
extern bool bSpendZeroConfChange;
extern bool fSendFreeTransactions;
extern bool fPayAtLeastCustomFee;
extern bool fWalletRbf;
extern bool fTxDeleteEnabled;
extern bool fTxConflictDeleteEnabled;
extern int fDeleteInterval;
extern unsigned int fDeleteTransactionsAfterNBlocks;
extern unsigned int fKeepLastNTransactions;
extern std::string recoverySeedPhrase;
extern uint32_t recoverySeedLangCode;
extern bool usingGUI;
extern int recoveryHeight;
extern int maxProcessingThreads;

extern SecureString *strOpeningWalletPassphrase;

//! -paytxfee default
static const CAmount DEFAULT_TRANSACTION_FEE = 0;
//! -fallbackfee default
static const CAmount DEFAULT_FALLBACK_FEE = 20000;
//! -paytxfee will warn if called with a higher fee than this amount (in satoshis) per KB
static const CAmount nHighTransactionFeeWarning = 0.01 * COIN;
//! -maxtxfee default
static const CAmount DEFAULT_TRANSACTION_MAXFEE = 0.1 * COIN;
//! Note must be at least this value to be added to the wallet, default is 1 Arrtoshis which will add all notes.
static const CAmount DEFAULT_MIN_TX_VALUE = 1;
//! -txconfirmtarget default
static const unsigned int DEFAULT_TX_CONFIRM_TARGET = 2;
//! -maxtxfee will warn if called with a higher fee than this amount (in satoshis)
static const CAmount nHighTransactionMaxFeeWarning = 100 * nHighTransactionFeeWarning;
//! Largest (in bytes) free transaction we're willing to create
static const unsigned int MAX_FREE_TRANSACTION_CREATE_SIZE = 1000;
//! target minimum change amount
static const CAmount MIN_CHANGE = CENT;

static const bool DEFAULT_DISABLE_WALLET = false;
static const bool DEFAULT_WALLET_RBF = false;

//! Size of witness cache
//  Should be large enough that we can expect not to reorg beyond our cache
//  unless there is some exceptional network disruption.
extern unsigned int WITNESS_CACHE_SIZE;

//! Size of HD seed in bytes
static const size_t HD_WALLET_SEED_LENGTH = 32;

//Default Transaction Retention N-BLOCKS
static const int DEFAULT_TX_DELETE_INTERVAL = 10000;

//Default Transaction Retention N-BLOCKS
static const unsigned int DEFAULT_TX_RETENTION_BLOCKS = 10000;

//Default Retention Last N-Transactions
static const unsigned int DEFAULT_TX_RETENTION_LASTTX = 200;

//! Wallet changes waiting to be saved before a save is started early. One save
//! is one database transaction, and the lock table caps how many records it can
//! write, so saves start well below that cap.
static const int64_t WALLET_PENDING_WRITES_SAVE = 2500;

//Amount of transactions to delete per run while syncing
static const int MAX_DELETE_TX_SIZE = 50000;

class CBlockIndex;
class CCoinControl;
class COutput;
class CReserveKey;
class CScript;
class CTxMemPool;
class CWalletTx;

/** (client) version numbers for particular wallet features */
enum WalletFeature
{
    FEATURE_BASE = 10500, // the earliest version new wallets supports (only useful for getinfo's clientversion output)

    FEATURE_WALLETCRYPT = 40000, // wallet encryption
    FEATURE_COMPRPUBKEY = 60000, // compressed public keys

    FEATURE_LATEST = 60000,

    // Encrypted wallets: every record except the spending keys and the HD seed
    // is under the operational key. Only set on encrypted wallets.
    FEATURE_WALLETDATAKEY = 6001500
};

 enum WalletCreateType {
      UNSET,
      RANDOM,
      RECOVERY,
      COMPLETE
 };

/** A key pool entry */
class CKeyPool
{
public:
    int64_t nTime;
    CPubKey vchPubKey;

    CKeyPool();
    CKeyPool(const CPubKey& vchPubKeyIn);

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(nTime);
        READWRITE(vchPubKey);
    }
};

/** Address book data */
class CAddressBookData
{
public:
    std::string name;
    std::string purpose;

    CAddressBookData()
    {
        purpose = "unknown";
    }

    typedef std::map<std::string, std::string> StringMap;
    StringMap destdata;
};

struct CRecipient
{
    CScript scriptPubKey;
    CAmount nAmount;
    bool fSubtractFeeFromAmount;
};

typedef std::map<std::string, std::string> mapValue_t;


/**
 * @brief Read transaction order position from key-value map
 * 
 * Reads the order position value from a transaction's metadata map.
 * Order positions are used to maintain consistent ordering of transactions
 * in the wallet across different application runs.
 * 
 * @param nOrderPos Reference to store the read order position (-1 if not found)
 * @param mapValue Key-value map containing transaction metadata
 */
static void ReadOrderPos(int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (!mapValue.count("n"))
    {
        nOrderPos = -1; // TODO: calculate elsewhere
        return;
    }
    nOrderPos = atoi64(mapValue["n"].c_str());
}

/**
 * @brief Write transaction order position to key-value map
 * 
 * Stores the order position value in a transaction's metadata map for persistence.
 * Only writes non-null order positions (not -1).
 * 
 * @param nOrderPos Order position to write
 * @param mapValue Key-value map to store transaction metadata
 */
static void WriteOrderPos(const int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (nOrderPos == -1)
        return;
    mapValue["n"] = i64tostr(nOrderPos);
}

/**
 * @brief Output entry containing destination, amount, and output index
 * 
 * Represents an output from a transaction with its destination address,
 * amount, and position within the transaction.
 */
struct COutputEntry
{
    CTxDestination destination; //!< Destination address for the output
    CAmount amount;            //!< Amount of the output in satoshis
    int vout;                  //!< Output index within the transaction
};

/**
 * @brief A Zcash Sprout note outpoint
 * 
 * Identifies a specific Sprout note within a transaction by combining
 * the transaction hash, JoinSplit index, and output index within that JoinSplit.
 */
class JSOutPoint
{
public:
    // Transaction hash
    uint256 hash;
    // Index into CTransaction.vjoinsplit
    uint64_t js;
    // Index into JSDescription fields of length ZC_NUM_JS_OUTPUTS
    uint8_t n;

    /**
     * @brief Default constructor - creates null outpoint
     */
    JSOutPoint() { SetNull(); }
    
    /**
     * @brief Constructor with hash, JoinSplit index, and output index
     * @param h Transaction hash
     * @param js JoinSplit index 
     * @param n Output index within the JoinSplit
     */
    JSOutPoint(uint256 h, uint64_t js, uint8_t n) : hash {h}, js {js}, n {n} { }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(hash);
        READWRITE(js);
        READWRITE(n);
    }

    /**
     * @brief Set outpoint to null state
     */
    void SetNull() { hash.SetNull(); }
    
    /**
     * @brief Check if outpoint is null
     * @return True if hash is null
     */
    bool IsNull() const { return hash.IsNull(); }

    /**
     * @brief Less-than comparison operator for ordering
     * @param a First outpoint
     * @param b Second outpoint
     * @return True if a < b using hash, then js, then n for ordering
     */
    friend bool operator<(const JSOutPoint& a, const JSOutPoint& b) {
        return (a.hash < b.hash ||
                (a.hash == b.hash && a.js < b.js) ||
                (a.hash == b.hash && a.js == b.js && a.n < b.n));
    }

    /**
     * @brief Equality comparison operator
     * @param a First outpoint
     * @param b Second outpoint
     * @return True if all components are equal
     */
    friend bool operator==(const JSOutPoint& a, const JSOutPoint& b) {
        return (a.hash == b.hash && a.js == b.js && a.n == b.n);
    }

    /**
     * @brief Inequality comparison operator
     * @param a First outpoint
     * @param b Second outpoint
     * @return True if any components are different
     */
    friend bool operator!=(const JSOutPoint& a, const JSOutPoint& b) {
        return !(a == b);
    }

    /**
     * @brief Get string representation of the outpoint
     * @return String containing hash, JoinSplit index, and output index
     */
    std::string ToString() const;
};

/**
 * @brief Data associated with a Sprout note in the wallet
 * 
 * Contains all information needed to track and spend a Sprout note,
 * including the payment address, cached nullifier, and witness data.
 */
class SproutNoteData
{
public:
    libzcash::SproutPaymentAddress address; //!< Payment address that can spend this note

    /**
     * Cached note nullifier. May not be set if the wallet was not unlocked when
     * this was SproutNoteData was created. If not set, we always assume that the
     * note has not been spent.
     *
     * It's okay to cache the nullifier in the wallet, because we are storing
     * the spending key there too, which could be used to derive this.
     * If the wallet is encrypted, this means that someone with access to the
     * locked wallet cannot spend notes, but can connect received notes to the
     * transactions they are spent in. This is the same security semantics as
     * for transparent addresses.
     */
    std::optional<uint256> nullifier;

    /**
     * Cached incremental witnesses for spendable Notes.
     * Beginning of the list is the most recent witness.
     */
    std::list<SproutWitness> witnesses;

    /**
     * Block height corresponding to the most current witness.
     *
     * When we first create a SproutNoteData in CWallet::FindMySproutNotes, this is set to
     * -1 as a placeholder. The next time CWallet::ChainTip is called, we can
     * determine what height the witness cache for this note is valid for (even
     * if no witnesses were cached), and so can set the correct value in
     * CWallet::BuildWitnessCache and CWallet::DecrementNoteWitnesses.
     */
    int witnessHeight;

    //In Memory Only
    bool witnessRootValidated; //!< Whether witness root has been validated (memory only)

    /**
     * @brief Default constructor
     */
    SproutNoteData() : address(), nullifier(), witnessHeight {-1}, witnessRootValidated {false} { }
    
    /**
     * @brief Constructor with payment address
     * @param a Payment address for the note
     */
    SproutNoteData(libzcash::SproutPaymentAddress a) :
            address {a}, nullifier(), witnessHeight {-1}, witnessRootValidated {false} { }
    
    /**
     * @brief Constructor with payment address and nullifier
     * @param a Payment address for the note
     * @param n Nullifier for the note
     */
    SproutNoteData(libzcash::SproutPaymentAddress a, uint256 n) :
            address {a}, nullifier {n}, witnessHeight {-1}, witnessRootValidated {false} { }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(address);
        READWRITE(nullifier);
        READWRITE(witnesses);
        READWRITE(witnessHeight);
    }

    /**
     * @brief Less-than comparison operator for ordering
     * @param a First SproutNoteData
     * @param b Second SproutNoteData
     * @return True if a < b using address and nullifier for ordering
     */
    friend bool operator<(const SproutNoteData& a, const SproutNoteData& b) {
        return (a.address < b.address ||
                (a.address == b.address && a.nullifier < b.nullifier));
    }

    /**
     * @brief Equality comparison operator
     * @param a First SproutNoteData
     * @param b Second SproutNoteData
     * @return True if address and nullifier are equal
     */
    friend bool operator==(const SproutNoteData& a, const SproutNoteData& b) {
        return (a.address == b.address && a.nullifier == b.nullifier);
    }

    /**
     * @brief Inequality comparison operator
     * @param a First SproutNoteData
     * @param b Second SproutNoteData
     * @return True if address or nullifier are different
     */
    friend bool operator!=(const SproutNoteData& a, const SproutNoteData& b) {
        return !(a == b);
    }
};

class SaplingNoteData
{
private:
    uint64_t position;
public:
    /**
     * We initialize the height to -1 for the same reason as we do in SproutNoteData.
     * See the comment in that class for a full description.
     */
    SaplingNoteData() : nullifier(), value {0}, zip212Enabled {libzcash::Zip212Enabled::AfterZip212}, fNoteDataInitialized {false} {
        setPosition(UINT64_MAX); // Use UINT64_MAX as sentinel for unset position
    }
    SaplingNoteData(libzcash::SaplingIncomingViewingKey ivk) : ivk {ivk}, nullifier(), value {0}, zip212Enabled {libzcash::Zip212Enabled::AfterZip212}, fNoteDataInitialized {false} {
        setPosition(UINT64_MAX); // Use UINT64_MAX as sentinel for unset position
    }
    SaplingNoteData(libzcash::SaplingIncomingViewingKey ivk, uint256 n) : ivk {ivk}, nullifier(n), value {0}, zip212Enabled {libzcash::Zip212Enabled::AfterZip212}, fNoteDataInitialized {false} {
        setPosition(UINT64_MAX); // Use UINT64_MAX as sentinel for unset position
    }

    libzcash::SaplingIncomingViewingKey ivk;
    std::optional<uint256> nullifier;

    //In Memory Only
    CAmount value;
    libzcash::SaplingPaymentAddress address;
    // Everything else needed to reconstruct this note's libzcash::SaplingNote without
    // decrypting it again (see SaplingNote's constructor) - cached alongside
    // value/address, at the same population sites, under the same fNoteDataInitialized
    // guard. The memo is deliberately NOT cached here: at 512 bytes it would dwarf
    // these fields for every note the wallet ever holds, while only a couple of RPCs
    // (z_listunspent, z_listreceivedbyaddress) ever read it - GetFilteredNotes decrypts
    // it on demand instead, only for notes that already survived every filter.
    uint256 rseed;
    libzcash::Zip212Enabled zip212Enabled;
    // SaplingNote::rcm()/cmu() do NOT recompute from rseed - they only ever return
    // whatever was cached on the note object during Rust decryption (see
    // SaplingNote::cmu()/rcm() and SaplingNotePlaintext::note()'s doc comments, and the
    // note on SaplingNote.Random in test_sapling_note.cpp). A note built from the
    // constructor alone has rcm()==0 and cmu()==nullopt, which breaks spending (the
    // builder needs the real commitment) even though value/address/rseed are all
    // correct. These are cached here so GetFilteredNotes can restore them via
    // set_cached_rcm()/set_cached_cmu() on the reconstructed note.
    uint256 rcm;
    uint256 cmu;
    bool fNoteDataInitialized;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH)) {
            READWRITE(nVersion);
        }
        READWRITE(ivk);
        READWRITE(nullifier);
        READWRITE(position);
    }

    friend bool operator==(const SaplingNoteData& a, const SaplingNoteData& b) {
        return (a.ivk == b.ivk && a.nullifier == b.nullifier && a.position == b.position);
    }

    friend bool operator!=(const SaplingNoteData& a, const SaplingNoteData& b) {
        return !(a == b);
    }

    std::optional<uint64_t> getPosition() {
        if (position != UINT64_MAX) {
            return position;
        }
        return std::nullopt;
    }

    bool setPosition(uint64_t positionIn) {
        position = positionIn;
        return true;
    }

};

class IronwoodNoteData
{
private:
    uint64_t position;
public:
    /**
     * We initialize the height to -1 for the same reason as we do in SproutNoteData.
     * See the comment in that class for a full description.
     */
    IronwoodNoteData() : nullifier(), value {0}, fNoteDataInitialized {false} {
        setPosition(UINT64_MAX); // Use UINT64_MAX as sentinel for unset position
    }
    IronwoodNoteData(libzcash::IronwoodIncomingViewingKey ivk) : ivk {ivk}, nullifier(), value {0}, fNoteDataInitialized {false} {
        setPosition(UINT64_MAX); // Use UINT64_MAX as sentinel for unset position
    }
    IronwoodNoteData(libzcash::IronwoodIncomingViewingKey ivk, uint256 n) : ivk {ivk}, nullifier(n), value {0}, fNoteDataInitialized {false} {
        setPosition(UINT64_MAX); // Use UINT64_MAX as sentinel for unset position
    }

    libzcash::IronwoodIncomingViewingKey ivk;
    std::optional<uint256> nullifier;

    //In Memory Only
    CAmount value;
    libzcash::IronwoodPaymentAddress address;
    // Everything else needed to reconstruct this note's libzcash::IronwoodNote without
    // decrypting it again (see IronwoodNote's constructor) - cached alongside
    // value/address, at the same population sites, under the same fNoteDataInitialized
    // guard. The memo is deliberately NOT cached here - see the matching comment on
    // SaplingNoteData.
    uint256 rho;
    uint256 rseed;
    uint256 cmx;
    bool fNoteDataInitialized;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH)) {
            READWRITE(nVersion);
        }
        READWRITE(ivk);
        READWRITE(nullifier);
        READWRITE(position);
    }

    friend bool operator==(const IronwoodNoteData& a, const IronwoodNoteData& b) {
        return (a.ivk == b.ivk && a.nullifier == b.nullifier && a.position == b.position);
    }

    friend bool operator!=(const IronwoodNoteData& a, const IronwoodNoteData& b) {
        return !(a == b);
    }

    std::optional<uint64_t> getPosition() {
        if (position != UINT64_MAX) {
            return position;
        }
        return std::nullopt;
    }

    bool setPosition(uint64_t positionIn) {
        position = positionIn;
        return true;
    }

};

typedef std::map<JSOutPoint, SproutNoteData> mapSproutNoteData_t;
typedef std::map<SaplingOutPoint, SaplingNoteData> mapSaplingNoteData_t;
typedef std::map<IronwoodOutPoint, IronwoodNoteData> mapIronwoodNoteData_t;

/** Decrypted note, its location in a transaction, and number of confirmations. */
struct CSproutNotePlaintextEntry
{
    JSOutPoint jsop;
    libzcash::SproutPaymentAddress address;
    libzcash::SproutNotePlaintext plaintext;
    int confirmations;
};

/** Sapling note, its location in a transaction, and number of confirmations. */
struct SaplingNoteEntry
{
    SaplingOutPoint op;
    libzcash::SaplingPaymentAddress address;
    libzcash::SaplingNote note;
    std::array<unsigned char, ZC_MEMO_SIZE> memo;
    int confirmations;
};

/** Ironwood note, its location in a transaction, and number of confirmations. */
struct IronwoodNoteEntry
{
    IronwoodOutPoint op;
    libzcash::IronwoodPaymentAddress address;
    libzcash::IronwoodNote note;
    std::array<unsigned char, ZC_MEMO_SIZE> memo;
    int confirmations;
};

/** A transaction with a merkle branch linking it to the block chain. */
class CMerkleTx : public CTransaction
{
private:
    /** Constant used in hashBlock to indicate tx has been abandoned */
    static const uint256 ABANDON_HASH;

    int GetDepthInMainChainINTERNAL(const CBlockIndex* &pindexRet) const;

public:
    uint256 hashBlock;
    std::vector<uint256> vMerkleBranch;
    int nIndex;

    // memory only
    mutable bool fMerkleVerified;


    CMerkleTx()
    {
        Init();
    }

    CMerkleTx(const CTransaction& txIn) : CTransaction(txIn)
    {
        Init();
    }

    void Init()
    {
        hashBlock = uint256();
        nIndex = -1;
        fMerkleVerified = false;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(*(CTransaction*)this);
        READWRITE(hashBlock);
        READWRITE(vMerkleBranch);
        READWRITE(nIndex);
    }

    void SetMerkleBranch(const CBlock& block);


    /**
     * Return depth of transaction in blockchain:
     * -1  : not in blockchain, and not in memory pool (conflicted transaction)
     *  0  : in memory pool, waiting to be included in a block
     * >=1 : this many blocks deep in the main chain
     */
    int GetDepthInMainChain(const CBlockIndex* &pindexRet) const;
    int GetDepthInMainChain() const { const CBlockIndex *pindexRet; return GetDepthInMainChain(pindexRet); }
    bool IsInMainChain() const { const CBlockIndex *pindexRet; return GetDepthInMainChainINTERNAL(pindexRet) > 0; }
    int GetBlocksToMaturity() const;
    bool AcceptToMemoryPool(bool fLimitFree=true, bool fRejectAbsurdFee=true);

    bool isAbandoned() const { return (hashBlock == ABANDON_HASH); }
};

/**
 * A transaction with a bunch of additional info that only the owner cares about.
 * It includes any unrecorded transactions needed to link it back to the block chain.
 */
class CWalletTx : public CMerkleTx
{
private:
    const CWallet* pwallet;

public:
    mapValue_t mapValue;
    mapSproutNoteData_t mapSproutNoteData;
    mapSaplingNoteData_t mapSaplingNoteData;
    mapIronwoodNoteData_t mapIronwoodNoteData;
    std::vector<std::pair<std::string, std::string> > vOrderForm;
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived; //! time received by this node
    unsigned int nTimeSmart;
    char fFromMe;
    std::string strFromAccount;
    int64_t nOrderPos; //! position in ordered transaction list

    // memory only
    //! Hash of this transaction's record as last saved, in the form it is stored
    //! in (see CWallet::SavedRecordHash). Null when the saved record is unknown.
    uint256 hashSavedRecord;
    mutable bool fDebitCached;
    mutable bool fCreditCached;
    mutable bool fImmatureCreditCached;
    mutable bool fAvailableCreditCached;
    mutable bool fWatchDebitCached;
    mutable bool fWatchCreditCached;
    mutable bool fImmatureWatchCreditCached;
    mutable bool fAvailableWatchCreditCached;
    mutable bool fChangeCached;
    mutable CAmount nDebitCached;
    mutable CAmount nCreditCached;
    mutable CAmount nImmatureCreditCached;
    mutable CAmount nAvailableCreditCached;
    mutable CAmount nWatchDebitCached;
    mutable CAmount nWatchCreditCached;
    mutable CAmount nImmatureWatchCreditCached;
    mutable CAmount nAvailableWatchCreditCached;
    mutable CAmount nChangeCached;

    CWalletTx()
    {
        Init(NULL);
    }

    CWalletTx(const CWallet* pwalletIn)
    {
        Init(pwalletIn);
    }

    CWalletTx(const CWallet* pwalletIn, const CMerkleTx& txIn) : CMerkleTx(txIn)
    {
        Init(pwalletIn);
    }

    CWalletTx(const CWallet* pwalletIn, const CTransaction& txIn) : CMerkleTx(txIn)
    {
        Init(pwalletIn);
    }

    void Init(const CWallet* pwalletIn)
    {
        pwallet = pwalletIn;
        mapValue.clear();
        mapSproutNoteData.clear();
        mapSaplingNoteData.clear();
        mapIronwoodNoteData.clear();
        vOrderForm.clear();
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nTimeSmart = 0;
        fFromMe = false;
        strFromAccount.clear();
        fDebitCached = false;
        fCreditCached = false;
        fImmatureCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fChangeCached = false;
        nDebitCached = 0;
        nCreditCached = 0;
        nImmatureCreditCached = 0;
        nAvailableCreditCached = 0;
        nWatchDebitCached = 0;
        nWatchCreditCached = 0;
        nAvailableWatchCreditCached = 0;
        nImmatureWatchCreditCached = 0;
        nChangeCached = 0;
        nOrderPos = -1;
        hashSavedRecord.SetNull();
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        if (ser_action.ForRead())
            Init(NULL);
        char fSpent = false;

        if (!ser_action.ForRead())
        {
            mapValue["fromaccount"] = strFromAccount;

            WriteOrderPos(nOrderPos, mapValue);

            if (nTimeSmart)
                mapValue["timesmart"] = strprintf("%u", nTimeSmart);
        }

        READWRITE(*static_cast<CMerkleTx*>(this));
        std::vector<CMerkleTx> vUnused; //!< Used to be vtxPrev
        READWRITE(vUnused);
        READWRITE(mapValue);
        READWRITE(mapSproutNoteData);
        READWRITE(vOrderForm);
        READWRITE(fTimeReceivedIsTxTime);
        READWRITE(nTimeReceived);
        READWRITE(fFromMe);
        READWRITE(fSpent);

        if (fOverwintered && nVersion >= SAPLING_TX_VERSION) {
            READWRITE(mapSaplingNoteData);
        }

        if (nVersion >= IRONWOOD_TX_VERSION) {
            READWRITE(mapIronwoodNoteData);
        }

        if (ser_action.ForRead())
        {
            strFromAccount = mapValue["fromaccount"];

            ReadOrderPos(nOrderPos, mapValue);

            nTimeSmart = mapValue.count("timesmart") ? (unsigned int)atoi64(mapValue["timesmart"]) : 0;
        }

        mapValue.erase("fromaccount");
        mapValue.erase("version");
        mapValue.erase("spent");
        mapValue.erase("n");
        mapValue.erase("timesmart");
    }

    //! make sure balances are recalculated
    void MarkDirty()
    {
        fCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fDebitCached = false;
        fChangeCached = false;
    }

    void BindWallet(CWallet *pwalletIn)
    {
        pwallet = pwalletIn;
        MarkDirty();
    }

    void SetSproutNoteData(mapSproutNoteData_t &noteData);
    void SetSaplingNoteData(mapSaplingNoteData_t &noteData);
    void SetIronwoodNoteData(mapIronwoodNoteData_t &noteData);

    std::pair<libzcash::SproutNotePlaintext, libzcash::SproutPaymentAddress> DecryptSproutNote(JSOutPoint jsop) const;


    std::optional<std::pair<
        libzcash::SaplingNotePlaintext,
        libzcash::SaplingPaymentAddress>> DecryptSaplingNote(const Consensus::Params& params, int height, SaplingOutPoint op) const;
    std::optional<std::pair<
        libzcash::SaplingNotePlaintext,
        libzcash::SaplingPaymentAddress>> DecryptSaplingNoteWithoutLeadByteCheck(SaplingOutPoint op) const;
    std::optional<std::pair<
        libzcash::SaplingNotePlaintext,
        libzcash::SaplingPaymentAddress>> RecoverSaplingNote(const Consensus::Params& params, int height,
            SaplingOutPoint op, std::set<uint256>& ovks) const;
    std::optional<std::pair<
        libzcash::SaplingNotePlaintext,
        libzcash::SaplingPaymentAddress>> RecoverSaplingNoteWithoutLeadByteCheck(SaplingOutPoint op, std::set<uint256>& ovks) const;


    std::optional<std::pair<
        libzcash::IronwoodNotePlaintext,
        libzcash::IronwoodPaymentAddress>> DecryptIronwoodNote(IronwoodOutPoint op) const;

    //! filter decides which addresses will count towards the debit
    CAmount GetDebit(const isminefilter& filter) const;
    CAmount GetCredit(const isminefilter& filter) const;
    CAmount GetImmatureCredit(bool fUseCache=true) const;
    CAmount GetAvailableCredit(bool fUseCache=true) const;
    CAmount GetImmatureWatchOnlyCredit(const bool& fUseCache=true) const;
    CAmount GetAvailableWatchOnlyCredit(const bool& fUseCache=true) const;
    CAmount GetChange() const;

    void GetAmounts(std::list<COutputEntry>& listReceived,
                    std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter) const;

    void GetAccountAmounts(const std::string& strAccount, CAmount& nReceived,
                           CAmount& nSent, CAmount& nFee, const isminefilter& filter) const;

    bool IsFromMe(const isminefilter& filter) const
    {
        return (GetDebit(filter) > 0);
    }

    bool InMempool() const;
    bool IsTrusted() const;

    int64_t GetTxTime() const;

    bool RelayWalletTransaction();

    std::set<uint256> GetConflicts() const;
};




class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;
    bool fSpendable;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn, bool fSpendableIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn; fSpendable = fSpendableIn;
    }

    std::string ToString() const;
};




/** Private key that includes an expiration date in case it never gets used. */
class CWalletKey
{
public:
    CPrivKey vchPrivKey;
    int64_t nTimeCreated;
    int64_t nTimeExpires;
    std::string strComment;
    //! todo: add something to note what created it (user, getnewaddress, change)
    //!   maybe should have a map<string, string> property map

    CWalletKey(int64_t nExpires=0);

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPrivKey);
        READWRITE(nTimeCreated);
        READWRITE(nTimeExpires);
        READWRITE(LIMITED_STRING(strComment, 65536));
    }
};

/**
 * Internal transfers.
 * Database key is acentry<account><counter>.
 */
class CAccountingEntry
{
public:
    std::string strAccount;
    CAmount nCreditDebit;
    int64_t nTime;
    std::string strOtherAccount;
    std::string strComment;
    mapValue_t mapValue;
    int64_t nOrderPos;  //! position in ordered transaction list
    uint64_t nEntryNo;

    CAccountingEntry()
    {
        SetNull();
    }

    void SetNull()
    {
        nCreditDebit = 0;
        nTime = 0;
        strAccount.clear();
        strOtherAccount.clear();
        strComment.clear();
        nOrderPos = -1;
        nEntryNo = 0;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        //! Note: strAccount is serialized as part of the key, not here.
        READWRITE(nCreditDebit);
        READWRITE(nTime);
        READWRITE(LIMITED_STRING(strOtherAccount, 65536));

        if (!ser_action.ForRead())
        {
            WriteOrderPos(nOrderPos, mapValue);

            if (!(mapValue.empty() && _ssExtra.empty()))
            {
                CDataStream ss(s.GetType(), s.GetVersion());
                ss.insert(ss.begin(), '\0');
                ss << mapValue;
                ss.insert(ss.end(), _ssExtra.begin(), _ssExtra.end());
                strComment.append(ss.str());
            }
        }

        READWRITE(LIMITED_STRING(strComment, 65536));

        size_t nSepPos = strComment.find("\0", 0, 1);
        if (ser_action.ForRead())
        {
            mapValue.clear();
            if (std::string::npos != nSepPos)
            {
                CDataStream ss(std::vector<char>(strComment.begin() + nSepPos + 1, strComment.end()), s.GetType(), s.GetVersion());
                ss >> mapValue;
                _ssExtra = std::vector<char>(ss.begin(), ss.end());
            }
            ReadOrderPos(nOrderPos, mapValue);
        }
        if (std::string::npos != nSepPos)
            strComment.erase(nSepPos);

        mapValue.erase("n");
    }

private:
    std::vector<char> _ssExtra;
};


/**
 * A CWallet is an extension of a keystore, which also maintains a set of transactions and balances,
 * and provides the ability to create new transactions.
 */
class CWallet : public CCryptoKeyStore, public CValidationInterface
{
    friend class WalletSpendTrackingTest;

protected:
    bool fBroadcastTransactions;
private:
    bool SelectCoins(const CAmount& nTargetValue, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, CAmount& nValueRet, bool& fOnlyCoinbaseCoinsRet, bool& fNeedCoinbaseCoinsRet, const CCoinControl *coinControl = NULL) const;

    CWalletDB *pwalletdbEncryption;

    // Set when encryption failed partway. The wallet in memory is then part
    // encrypted, and its file, holding the restored unencrypted wallet, is
    // detached so nothing in this run writes to it.
    std::atomic<bool> fEncryptionFailed{false};
    // Set when encryption detached the wallet file: after a failure, or after
    // an encryption whose last rewrite stopped short or whose file could not
    // be put back in place. Nothing is saved to it this run.
    std::atomic<bool> fWalletFileDetached{false};
    // Where an unencrypted copy of the wallet file was kept because no other
    // usable wallet file is left: the restore after a failed encryption
    // failed, or a successful encryption could not save the file safely in
    // its final rewrite.
    std::string strEncryptionBackupKept;

    // Encrypts the wallet's records and keys under the prepared master key.
    // Records are replaced one at a time, so a failure leaves them part done.
    bool EncryptWalletINTERNAL(const SecureString& strWalletPassphrase, const HDSeed& seed,
                               const CKeyingMaterial& vMasterKey, const CMasterKey& kMasterKey);

    // Processed wallet position, or the conservative restart point during rescan.
    CBlockLocator currentBlock;

    //! the current wallet version: clients below this version are not able to load the wallet
    int nWalletVersion;

    //! the maximum wallet format version: memory-only variable that specifies to what version this wallet may be upgraded
    int nWalletMaxVersion;

    int64_t nNextResend;
    int64_t nLastResend;
    int64_t nLastSetChain;
    int nSetChainUpdates;

    template <class T>
    using TxSpendMap = std::multimap<T, uint256>;
    /**
     * Used to keep track of spent outpoints, and
     * detect and report conflicts (double-spends or
     * mutated transactions where the mutant gets mined).
     */
    typedef TxSpendMap<COutPoint> TxSpends;
    TxSpends mapTxSpends;
    /**
     * Used to keep track of spent Notes, and
     * detect and report conflicts (double-spends).
     */
    typedef TxSpendMap<uint256> TxNullifiers;
    TxNullifiers mapTxSproutNullifiers;
    TxNullifiers mapTxSaplingNullifiers;
    TxNullifiers mapTxIronwoodNullifiers;

    std::vector<CTransaction> pendingSaplingSweepTxs;
    AsyncRPCOperationId saplingSweepOperationId;

    std::vector<CTransaction> pendingSaplingConsolidationTxs;
    AsyncRPCOperationId saplingConsolidationOperationId;

    std::vector<CTransaction> pendingIronwoodConsolidationTxs;
    AsyncRPCOperationId ironwoodConsolidationOperationId;

    void AddToTransparentSpends(const COutPoint& outpoint, const uint256& wtxid);
    void AddToSproutSpends(const uint256& nullifier, const uint256& wtxid);
    void AddToSaplingSpends(const uint256& nullifier, const uint256& wtxid);
    void AddToIronwoodSpends(const uint256& nullifier, const uint256& wtxid);
    void AddToSpends(const uint256& wtxid);
    void RemoveFromTransparentSpends(const uint256& wtxid);
    void RemoveFromSproutSpends(const uint256& wtxid);
    void RemoveFromSaplingSpends(const uint256& wtxid);
    void RemoveFromIronwoodSpends(const uint256& wtxid);
    void RemoveFromSpends(const uint256& wtxid);

public:
    //Height for Lockmessage in GUI
    int chainHeight = 0;
    int walletHeight = 0;

    bool needsRescan = false;
    
    // Sapling consolidation settings
    bool fSaplingConsolidationEnabled = false;
    bool fSaplingConsolidationRunning = false;
    int saplingConsolidationInterval = (Params().GetConsensus().nPowTargetSpacing/60) * 60 * 24 * 7; // Initialize 1 per week
    int nextSaplingConsolidation = 0;
    int targetSaplingConsolidationQty = 100;
    
    // Ironwood consolidation settings
    bool fIronwoodConsolidationEnabled = false;
    bool fIronwoodConsolidationRunning = false;
    int ironwoodConsolidationInterval = (Params().GetConsensus().nPowTargetSpacing/60) * 60 * 24 * 7; // Initialize 1 per week
    int nextIronwoodConsolidation = 0;
    int targetIronwoodConsolidationQty = 100;

    // Configured shielded change address override (-changeaddress). When set,
    // z_sendmany routes change here regardless of which pool (Sapling or
    // Ironwood) the send spent from — there is no consensus rule tying a
    // change output's pool to the spend's pool, so one address covers both.
    // Validated at startup (init.cpp) to be a Sapling or Ironwood address
    // this wallet holds the spending key for, before being set here.
    std::optional<libzcash::PaymentAddress> configuredChangeAddress;

    // Use dPoW confirmation count for note depth filtering
    // Use dPoW (delayed Proof-of-Work) notarisation confirmation count instead of
    // raw GetDepthInMainChain() when filtering notes in GetFilteredNotes.  When true,
    // komodo_dpowconfs() is applied to the raw confirmation count, which makes depth
    // effectively infinite for transactions already buried beneath a notarisation and
    // prevents spending notes that will be reorganised away before a notarisation.
    // Enable with -usedpowconfs on the command line.
    bool fUseDpowConfs = false;

    // Protocol-agnostic sweep configuration
    bool fSweepEnabled = false;          // Unified sweep flag supporting all protocols
    bool fSweepRunning = false;
    int sweepInterval = (Params().GetConsensus().nPowTargetSpacing/60) * 15; //Initialize every 15 minutes
    int nextSweep = 0;
    int targetSweepQty = 0;

    //Wallet Birthday;
    int nBirthday;
    bool bip39Enabled = false;
    uint256 seedEncyptionFP;

    WalletCreateType createType = UNSET;

    //Tracks if ValidateSaplingWalletTrackedPositions has been run
    bool saplingWalletPositionsValidated = false;
    bool ironwoodWalletPositionsValidated = false;

    int64_t NullifierCount();
    std::set<uint256> GetNullifiers();

    std::map<std::string, std::set<uint256>> mapAddressTxids;
    std::map<uint256, ArchiveTxPoint> mapArcTxs;
    void LoadArcTxs(const uint256& wtxid, const ArchiveTxPoint& arcTxPt);
    void AddToArcTxs(const CWalletTx& wtx, int txHeight, ArchiveTxPoint& arcTxPt);

    std::map<uint256, JSOutPoint> mapArcJSOutPoints;
    void AddToArcJSOutPoints(const uint256& nullifier, const JSOutPoint& op);

    std::map<uint256, SaplingOutPoint> mapArcSaplingOutPoints;
    // Saved-record hash (see SavedRecordHash) of each archive outpoint record as
    // last saved, by nullifier. Absent when the saved record is unknown.
    std::map<uint256, uint256> mapArcSaplingOutPointsSaved;
    void AddToArcSaplingOutPoints(const uint256& nullifier, const SaplingOutPoint& op);
    // Map a nullifier to its note, counting a new or changed mapping as a
    // pending change.
    void UpdateArcSaplingOutPoint(const uint256& nullifier, SaplingOutPoint op);

    std::map<uint256, IronwoodOutPoint> mapArcIronwoodOutPoints;
    std::map<uint256, uint256> mapArcIronwoodOutPointsSaved;
    void AddToArcIronwoodOutPoints(const uint256& nullifier, const IronwoodOutPoint& op);
    void UpdateArcIronwoodOutPoint(const uint256& nullifier, IronwoodOutPoint op);

    /**
     * pindex is the new tip being connected.  Public so these can be called from init.cpp.
     */

    void ProcessSaplingBlockTransactions(const CBlockIndex* pblockindex, const CBlock* pblock);
    // Validate only notes mined at or before pindex (the tree's current height).
    // suppressProgress reuses an existing progress display without opening or closing it.
    bool ValidateSaplingWalletTrackedPositions(const CBlockIndex* pindex, bool suppressProgress = false);
    void IncrementSaplingWallet(const CBlockIndex* pindex, const CBlock* pblock = nullptr, bool suppressProgress = false);
    void DecrementSaplingWallet(const CBlockIndex* pindex);

    void ProcessIronwoodBlockTransactions(const CBlockIndex* pblockindex, const CBlock* pblock);
    bool ValidateIronwoodWalletTrackedPositions(const CBlockIndex* pindex, bool suppressProgress = false);
    void IncrementIronwoodWallet(const CBlockIndex* pindex, const CBlock* pblock = nullptr, bool suppressProgress = false);
    void DecrementIronwoodWallet(const CBlockIndex* pindex);

    // Check both witness trees against pindex when the wallet is loaded, and
    // rebuild any that do not match. On failure, strError names the pool and the
    // cause, and the saved trees are left as they were.
    bool ValidateWitnessTreesOnLoad(const CBlockIndex* pindex, std::string& strError);


protected:

    template <typename WalletDB>
    bool SetBestChainINTERNAL(WalletDB& walletdb, const CBlockLocator& loc, const int& height) {
        AssertLockHeld(cs_wallet);
        // Keep encryption state and key material stable for the complete snapshot.
        LOCK(cs_KeyStore);
        // Retain the retry request and dirty records until the complete save commits.
        fRunSetBestChain = true;

        int txCount = 0;
        int txSkippedCount = 0;
        int arcTxPointCount = 0;
        int arcTxPointSkipCount = 0;
        int arcSaplingOutPointCount = 0;
        int arcSaplingOutPointSkipCount = 0;
        int arcIronwoodOutPointCount = 0;
        int arcIronwoodOutPointSkipCount = 0;
        int paymentAddressCount = 0;
        // Records written by this save, and the saved-record hashes they take
        // once it commits.
        std::vector<std::pair<CWalletTx*, uint256>> savedTxs;
        std::vector<std::pair<ArchiveTxPoint*, uint256>> savedArcTxs;
        std::vector<std::pair<uint256, uint256>> savedArcSaplingOutPoints;
        std::vector<std::pair<uint256, uint256>> savedArcIronwoodOutPoints;

        try {
            // Abort any uncommitted writes, including failures while serializing
            // or encrypting the witness trees. Commit consumes the DB handle.
            struct TransactionGuard {
                WalletDB& db;
                bool active = false;
                ~TransactionGuard() noexcept {
                    if (active) {
                        try { db.TxnAbort(); } catch (...) {}
                    }
                }
            } transaction{walletdb};
            if (!walletdb.TxnBegin()) {
                LogPrintf("SetBestChain(): Couldn't start atomic write\n");
                return false;
            }
            transaction.active = true;

            if (!IsCrypted()) {
                for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
                    // Write only transactions whose saved record differs, so the
                    // size of a save follows the changes rather than the wallet.
                    const uint256 recordHash = SavedRecordHash(wtxItem.second, false);
                    if (recordHash == wtxItem.second.hashSavedRecord) {
                        txSkippedCount++;
                        continue;
                    }
                    if (!walletdb.WriteTx(wtxItem.first, wtxItem.second, false)) {
                        LogPrintf("SetBestChain(): Failed to write CWalletTx, aborting atomic write\n");
                        return false;
                    }
                    savedTxs.emplace_back(&wtxItem.second, recordHash);
                    txCount++;
                }

                for (map<uint256, ArchiveTxPoint>::iterator it = mapArcTxs.begin(); it != mapArcTxs.end(); ++it)
                {

                    uint256 txid = (*it).first;
                    ArchiveTxPoint* pArcTxPt = &(*it).second;

                    const uint256 recordHash = SavedRecordHash(*pArcTxPt, false);
                    if (recordHash == pArcTxPt->hashSavedRecord) {
                        arcTxPointSkipCount++;
                        continue;
                    }
                    if (!walletdb.WriteArcTx(txid, *pArcTxPt, false)) {
                        LogPrintf("SetBestChain(): Failed to write ArchiveTxPoint, aborting atomic write\n");
                        return false;
                    }
                    savedArcTxs.emplace_back(pArcTxPt, recordHash);
                    arcTxPointCount++;
                }

                for (map<uint256, SaplingOutPoint>::iterator it = mapArcSaplingOutPoints.begin(); it != mapArcSaplingOutPoints.end(); ++it)
                {
                    uint256 nullifier = (*it).first;
                    const SaplingOutPoint& op = (*it).second;
                    const uint256 recordHash = SavedRecordHash(op, false);
                    if (IsSavedRecord(mapArcSaplingOutPointsSaved, nullifier, recordHash)) {
                        arcSaplingOutPointSkipCount++;
                        continue;
                    }
                    if (!walletdb.WriteArcSaplingOp(nullifier, op, false)) {
                        LogPrintf("SetBestChain(): Failed to write Archive Sapling Outpoint, aborting atomic write\n");
                        return false;
                    }
                    savedArcSaplingOutPoints.emplace_back(nullifier, recordHash);
                    arcSaplingOutPointCount++;
                }

                for (map<uint256, IronwoodOutPoint>::iterator it = mapArcIronwoodOutPoints.begin(); it != mapArcIronwoodOutPoints.end(); ++it)
                {
                    uint256 nullifier = (*it).first;
                    const IronwoodOutPoint& op = (*it).second;
                    const uint256 recordHash = SavedRecordHash(op, false);
                    if (IsSavedRecord(mapArcIronwoodOutPointsSaved, nullifier, recordHash)) {
                        arcIronwoodOutPointSkipCount++;
                        continue;
                    }
                    if (!walletdb.WriteArcIronwoodOp(nullifier, op, false)) {
                        LogPrintf("SetBestChain(): Failed to write Archive Ironwood Outpoint, aborting atomic write\n");
                        return false;
                    }
                    savedArcIronwoodOutPoints.emplace_back(nullifier, recordHash);
                    arcIronwoodOutPointCount++;
                }

                for (auto& ivkItem : mapUnsavedSaplingIncomingViewingKeys) {
                    auto addr  = ivkItem.first;
                    auto ivk   = ivkItem.second.first;
                    auto scope = ivkItem.second.second;
                    // Internal addresses are re-derived from the FVK on load; skip persisting.
                    if (scope == KeyScope::Internal) continue;

                    // Write all unsaved Sapling Payment Addresses
                    if (!walletdb.WriteSaplingPaymentAddress(ivk, addr)) {
                        LogPrintf("SetBestChain(): Failed to write unsaved Sapling Payment address, aborting atomic write\n");
                        return false;
                    }
                    paymentAddressCount++;
                }

                for (auto& ivkItem : mapUnsavedIronwoodIncomingViewingKeys) {
                    const auto& addr = ivkItem.first;
                    const auto& ivk = ivkItem.second.first;
                    const auto& scope = ivkItem.second.second;

                    // Write all unsaved Ironwood Payment Addresses
                    if (!walletdb.WriteIronwoodPaymentAddress(ivk, addr, scope)) {
                        LogPrintf("SetBestChain(): Failed to write unsaved Ironwood Payment address, aborting atomic write\n");
                        return false;
                    }
                    paymentAddressCount++;
                }

                if (!walletdb.WriteBestBlock(loc)) {
                    LogPrintf("SetBestChain(): Failed to write best block, aborting atomic write\n");
                    return false;
                }
            } else {
                LogPrintf("SetBestChain(): Attempting to SetBestChain while crypted.\n");
                if (!IsWalletDataLocked()) {
                    for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
                        const uint256 recordHash = SavedRecordHash(wtxItem.second, true);
                        if (recordHash == wtxItem.second.hashSavedRecord) {
                            txSkippedCount++;
                            continue;
                        }
                        CWalletTx wtx = wtxItem.second;
                        uint256 txid = wtx.GetHash();

                        std::vector<unsigned char> vchCryptedSecret;
                        uint256 chash = HashWithFP(txid);
                        CKeyingMaterial vchSecret = SerializeForEncryptionInput(txid, wtx);

                        //Encrypt all wallet transactions in memory inorder to write to disk
                        if (!EncryptWalletDataSecret("ctx", vchSecret, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to encrypt ArchiveTxPoint, aborting atomic write\n");
                            return false;
                        }

                        if (!walletdb.WriteCryptedTx(wtxItem.first, chash, vchCryptedSecret, false)) {
                            LogPrintf("SetBestChain(): Failed to write crypted CWalletTx, aborting atomic write\n");
                            return false;
                        }
                        savedTxs.emplace_back(&wtxItem.second, recordHash);
                        txCount++;
                    }

                    for (map<uint256, ArchiveTxPoint>::iterator it = mapArcTxs.begin(); it != mapArcTxs.end(); ++it)
                    {

                        uint256 txid = (*it).first;
                        ArchiveTxPoint* pArcTxPt = &(*it).second;

                        {
                            const uint256 recordHash = SavedRecordHash(*pArcTxPt, true);
                            if (recordHash == pArcTxPt->hashSavedRecord) {
                                arcTxPointSkipCount++;
                                continue;
                            }
                            std::vector<unsigned char> vchCryptedSecret;
                            uint256 chash = HashWithFP(txid);
                            CKeyingMaterial vchSecret = SerializeForEncryptionInput(txid, *pArcTxPt);

                            //Encrypt all archived transactions in memory inorder to write to disk
                            if (!EncryptWalletDataSecret("carctx", vchSecret, chash, vchCryptedSecret)) {
                                LogPrintf("SetBestChain(): Failed to encrypt ArchiveTxPoint, aborting atomic write\n");
                                return false;
                            }

                            // Write all archived transactions to disk
                            if (!walletdb.WriteCryptedArcTx(txid, chash, vchCryptedSecret, false)) {
                                LogPrintf("SetBestChain(): Failed to write ArchiveTxPoint, aborting atomic write\n");
                                return false;
                            }

                            savedArcTxs.emplace_back(pArcTxPt, recordHash);
                            arcTxPointCount++;
                        }
                    }

                    for (map<uint256, SaplingOutPoint>::iterator it = mapArcSaplingOutPoints.begin(); it != mapArcSaplingOutPoints.end(); ++it)
                    {
                        uint256 nullifier = (*it).first;
                        const SaplingOutPoint& op = (*it).second;
                        const uint256 recordHash = SavedRecordHash(op, true);
                        if (IsSavedRecord(mapArcSaplingOutPointsSaved, nullifier, recordHash)) {
                            arcSaplingOutPointSkipCount++;
                            continue;
                        }

                        std::vector<unsigned char> vchCryptedSecret;
                        uint256 chash = HashWithFP(nullifier);
                        CKeyingMaterial vchSecret = SerializeForEncryptionInput(nullifier, op);
                        if (!EncryptWalletDataSecret("carczsop", vchSecret, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to encrypt Archive Sapling Outpoint, aborting atomic write\n");
                            return false;
                        }
                        if (!walletdb.WriteCryptedArcSaplingOp(nullifier, chash, vchCryptedSecret, false)) {
                            LogPrintf("SetBestChain(): Failed to write Archive Sapling Outpoint, aborting atomic write\n");
                            return false;
                        }
                        savedArcSaplingOutPoints.emplace_back(nullifier, recordHash);
                        arcSaplingOutPointCount++;
                    }

                    for (map<uint256, IronwoodOutPoint>::iterator it = mapArcIronwoodOutPoints.begin(); it != mapArcIronwoodOutPoints.end(); ++it)
                    {
                        uint256 nullifier = (*it).first;
                        const IronwoodOutPoint& op = (*it).second;
                        const uint256 recordHash = SavedRecordHash(op, true);
                        if (IsSavedRecord(mapArcIronwoodOutPointsSaved, nullifier, recordHash)) {
                            arcIronwoodOutPointSkipCount++;
                            continue;
                        }

                        std::vector<unsigned char> vchCryptedSecret;
                        uint256 chash = HashWithFP(nullifier);
                        CKeyingMaterial vchSecret = SerializeForEncryptionInput(nullifier, op);
                        if (!EncryptWalletDataSecret("carcironop", vchSecret, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to encrypt Archive Ironwood Outpoint, aborting atomic write\n");
                            return false;
                        }
                        if (!walletdb.WriteCryptedArcIronwoodOp(nullifier, chash, vchCryptedSecret, false)) {
                            LogPrintf("SetBestChain(): Failed to write Archive Ironwood Outpoint, aborting atomic write\n");
                            return false;
                        }
                        savedArcIronwoodOutPoints.emplace_back(nullifier, recordHash);
                        arcIronwoodOutPointCount++;
                    }

                    for (auto& ivkItem : mapUnsavedSaplingIncomingViewingKeys) {
                        auto addr  = ivkItem.first;
                        auto ivk   = ivkItem.second.first;
                        auto scope = ivkItem.second.second;
                        // Internal addresses are re-derived from the FVK on load; skip persisting.
                        if (scope == KeyScope::Internal) continue;

                        std::vector<unsigned char> vchCryptedSecret;
                        uint256 chash = HashWithFP(addr);
                        CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, ivk);

                        if (!EncryptWalletDataSecret("csapzaddr", vchSecret, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to encrypt unsaved Sapling Payment address, aborting atomic write\n");
                            return false;
                        }

                        // Write all unsaved Sapling Payment Addresses
                        if (!walletdb.WriteCryptedSaplingPaymentAddress(addr, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to write unsaved Sapling Payment address, aborting atomic write\n");
                            return false;
                        }
                        paymentAddressCount++;
                    }

                    for (auto& ivkItem : mapUnsavedIronwoodIncomingViewingKeys) {
                        const auto& addr = ivkItem.first;
                        const auto& ivk = ivkItem.second.first;
                        const auto& scope = ivkItem.second.second;

                        std::vector<unsigned char> vchCryptedSecret;
                        uint256 chash = HashWithFP(addr);
                        uint8_t scopeValue = static_cast<uint8_t>(scope);
                        CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, ivk, scopeValue);

                        if (!EncryptWalletDataSecret("cironzaddr", vchSecret, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to encrypt unsaved Ironwood Payment address, aborting atomic write\n");
                            return false;
                        }

                        // Write all unsaved Ironwood Payment Addresses
                        if (!walletdb.WriteCryptedIronwoodPaymentAddress(addr, chash, vchCryptedSecret)) {
                            LogPrintf("SetBestChain(): Failed to write unsaved Ironwood Payment address, aborting atomic write\n");
                            return false;
                        }
                        paymentAddressCount++;
                    }

                    if (!walletdb.WriteBestBlock(loc)) {
                        LogPrintf("SetBestChain(): Failed to write best block, aborting atomic write\n");
                        return false;
                    }

                } else {
                    LogPrintf("SetBestChain(): Wallet is locked\n");
                    return false;
                }
            }
            // Keep the ordering counter paired with the transaction positions.
            if (!walletdb.WriteOrderPosNext(nOrderPosNext)) {
                LogPrintf("SetBestChain(): Failed to write next transaction order, aborting atomic write\n");
                return false;
            }

            // Add persistence of Sapling incremental witness tree
            saplingWallet.GarbageCollect();
            if (IsCrypted() && !IsWalletDataLocked()) {
                // Wallet is encrypted - write encrypted witness trees
                CDataStream ss(SER_DISK, CLIENT_VERSION);
                ss << SaplingWalletNoteCommitmentTreeWriter(saplingWallet);
            
                std::vector<unsigned char> vchCryptedSecret;
                CKeyingMaterial vchSecret(ss.begin(), ss.end());
                // Content-bound, secret-salted hash: serves as the AES IV and as an integrity
                // tag verified on load. Stored in the record value under a stable key.
                uint256 chash = HashWithFP(vchSecret);
                std::string saplingTreeKey = "sapling_note_commitment_tree";
                uint256 legacyChash = HashWithFP(saplingTreeKey);

                if (!EncryptWalletDataSecret("csaplingwitnessenc", vchSecret, chash, vchCryptedSecret)) {
                    LogPrintf("SetBestChain(): Failed to encrypt Sapling witnesses, aborting atomic write\n");
                    return false;
                }

                if (!walletdb.WriteCryptedSaplingWitnesses(chash, vchCryptedSecret, legacyChash)) {
                    LogPrintf("SetBestChain(): Failed to write encrypted Sapling witnesses, aborting atomic write\n");
                    return false;
                }
            } else if (!IsCrypted()) {
                // Wallet is not encrypted - write unencrypted witness trees
                if (!walletdb.WriteSaplingWitnesses(saplingWallet)) {
                    LogPrintf("SetBestChain(): Failed to write Sapling witnesses, aborting atomic write\n");
                    return false;
                }
            }

            ironwoodWallet.GarbageCollect();
            if (IsCrypted() && !IsWalletDataLocked()) {
                // Wallet is encrypted - write encrypted witness trees
                CDataStream ss(SER_DISK, CLIENT_VERSION);
                ss << IronwoodWalletNoteCommitmentTreeWriter(ironwoodWallet);
            
                std::vector<unsigned char> vchCryptedSecret;
                CKeyingMaterial vchSecret(ss.begin(), ss.end());
                // Content-bound, secret-salted hash: serves as the AES IV and as an integrity
                // tag verified on load. Stored in the record value under a stable key.
                uint256 chash = HashWithFP(vchSecret);
                std::string ironwoodTreeKey = "ironwood_note_commitment_tree";
                uint256 legacyChash = HashWithFP(ironwoodTreeKey);

                if (!EncryptWalletDataSecret("cironwoodwitnessenc", vchSecret, chash, vchCryptedSecret)) {
                    LogPrintf("SetBestChain(): Failed to encrypt Ironwood witnesses, aborting atomic write\n");
                    return false;
                }

                if (!walletdb.WriteCryptedIronwoodWitnesses(chash, vchCryptedSecret, legacyChash)) {
                    LogPrintf("SetBestChain(): Failed to write encrypted Ironwood witnesses, aborting atomic write\n");
                    return false;
                }
            } else if (!IsCrypted()) {
                // Wallet is not encrypted - write unencrypted witness trees
                if (!walletdb.WriteIronwoodWitnesses(ironwoodWallet)) {
                    LogPrintf("SetBestChain(): Failed to write Ironwood witnesses, aborting atomic write\n");
                    return false;
                }
            }

            transaction.active = false;
            if (!walletdb.TxnCommit()) {
                // Couldn't commit all to db, but in-memory state is fine
                LogPrintf("SetBestChain(): Couldn't commit atomic write\n");
                return false;
            }

            // The saved-record hashes describe durable records, not writes merely
            // queued in a transaction.
            for (const auto& saved : savedTxs) saved.first->hashSavedRecord = saved.second;
            for (const auto& saved : savedArcTxs) saved.first->hashSavedRecord = saved.second;
            for (const auto& saved : savedArcSaplingOutPoints) mapArcSaplingOutPointsSaved[saved.first] = saved.second;
            for (const auto& saved : savedArcIronwoodOutPoints) mapArcIronwoodOutPointsSaved[saved.first] = saved.second;
            nPendingWalletWrites = 0;

            //Clear Unsaved Sapling Addresses after successful TxnCommit
            mapUnsavedSaplingIncomingViewingKeys.clear();
            mapUnsavedIronwoodIncomingViewingKeys.clear();
            fRunSetBestChain = false;
            walletHeight = height; //Set Wallet height to chain height.

            // How many records each save writes follows the wallet's activity.
            LogPrintf("SetBestChain(): SetBestChain was successful\n");
            LogPrint("sensitive", "SetBestChain():  %i - Transactions written\n", txCount);
            LogPrint("sensitive", "SetBestChain():  %i - Transactions unchanged\n", txSkippedCount);
            LogPrint("sensitive", "SetBestChain():  %i - Archived Tx Points written\n",arcTxPointCount);
            LogPrint("sensitive", "SetBestChain():  %i - Archived Points skipped\n", arcTxPointSkipCount);
            LogPrint("sensitive", "SetBestChain():  %i - Archived Sapling Outpoints written\n", arcSaplingOutPointCount);
            LogPrint("sensitive", "SetBestChain():  %i - Archived Sapling Outpoints skipped\n", arcSaplingOutPointSkipCount);
            LogPrint("sensitive", "SetBestChain():  %i - Archived Ironwood Outpoints written\n", arcIronwoodOutPointCount);
            LogPrint("sensitive", "SetBestChain():  %i - Archived Ironwood Outpoints skipped\n", arcIronwoodOutPointSkipCount);
            LogPrint("sensitive", "SetBestChain():  %i - Payment Address written\n", paymentAddressCount);
            return true;
        } catch (const std::exception &exc) {
            LogPrintf("SetBestChain(): Unexpected error during atomic write: %s\n", exc.what());
            return false;
        } catch (...) {
            LogPrintf("SetBestChain(): Unexpected error during atomic write\n");
            return false;
        }
    }

private:
    template <class T>
    void SyncMetaData(std::pair<typename TxSpendMap<T>::iterator, typename TxSpendMap<T>::iterator>);

protected:
    // bool UpdatedNoteData(const CWalletTx& wtxIn, CWalletTx& wtx);
    void MarkAffectedTransactionsDirty(const CTransaction& tx);

    /* The Sapling subset of wallet data. As many operations as possible are
     * delegated to the Sapling wallet.
     */
    SaplingWallet saplingWallet;
    bool saplingWalletValidated = false;

    IronwoodWallet ironwoodWallet;
    bool ironwoodWalletValidated = false;

    /* the hd chain data model (chain counters) */
    CHDChain hdChain;

public:
    /*
     * Main wallet lock.
     * This lock protects all the fields added by CWallet
     *   except for:
     *      fFileBacked (immutable after instantiation)
     *      strWalletFile (immutable after instantiation)
     */
    mutable CCriticalSection cs_wallet;
    mutable CCriticalSection cs_wallet_threadedfunction;

    bool fFileBacked;
    std::string strWalletFile;

    std::set<int64_t> setKeyPool;
    std::map<CKeyID, CKeyMetadata> mapKeyMetadata;
    std::map<libzcash::SproutPaymentAddress, CKeyMetadata> mapSproutZKeyMetadata;
    std::map<libzcash::SaplingIncomingViewingKey, CKeyMetadata> mapSaplingSpendingKeyMetadata;
    std::map<libzcash::IronwoodIncomingViewingKey, CKeyMetadata> mapIronwoodSpendingKeyMetadata;

    //Temporary Holfing maps for crypted data to be loaded after all keys are loaded
    std::map<uint256, std::vector<unsigned char>> mapTempHoldCryptedSaplingMetadata;
    std::map<uint256, std::vector<unsigned char>> mapTempHoldCryptedIronwoodMetadata;

    //Key used to create diversified address
    std::optional<libzcash::SaplingExtendedSpendingKey> primarySaplingSpendingKey;
    std::optional<libzcash::IronwoodExtendedSpendingKeyPirate> primaryIronwoodSpendingKey;
    typedef std::map<unsigned int, CMasterKey> MasterKeyMap;
    MasterKeyMap mapMasterKeys;
    unsigned int nMasterKeyMaxID;

    std::string GetName() const
    {
        return "dummy";
    }

    CWallet()
    {
        SetNull();
    }

    CWallet(const std::string& strWalletFileIn)
    {
        SetNull();

        strWalletFile = strWalletFileIn;
        fFileBacked = true;
    }

    ~CWallet()
    {
        delete pwalletdbEncryption;
        pwalletdbEncryption = NULL;
    }

    void SetNull()
    {
        nWalletVersion = FEATURE_BASE;
        nWalletMaxVersion = FEATURE_BASE;
        fFileBacked = false;
        nMasterKeyMaxID = 0;
        pwalletdbEncryption = NULL;
        nOrderPosNext = 0;
        nNextResend = 0;
        nLastResend = 0;
        nLastSetChain = 0;
        nSetChainUpdates = 0;
        nTimeFirstKey = 0;
        fBroadcastTransactions = false;
    }

    /**
     * The reverse mapping of nullifiers to notes.
     *
     * The mapping cannot be updated while an encrypted wallet is locked,
     * because we need the SpendingKey to create the nullifier (#1502). This has
     * several implications for transactions added to the wallet while locked:
     *
     * - Parent transactions can't be marked dirty when a child transaction that
     *   spends their output notes is updated.
     *
     *   - We currently don't cache any note values, so this is not a problem,
     *     yet.
     *
     * - GetFilteredNotes can't filter out spent notes.
     *
     *   - Per the comment in SproutNoteData, we assume that if we don't have a
     *     cached nullifier, the note is not spent.
     *
     * Another more problematic implication is that the wallet can fail to
     * detect transactions on the blockchain that spend our notes. There are two
     * possible cases in which this could happen:
     *
     * - We receive a note when the wallet is locked, and then spend it using a
     *   different wallet client.
     *
     * - We spend from a PaymentAddress we control, then we export the
     *   SpendingKey and import it into a new wallet, and reindex/rescan to find
     *   the old transactions.
     *
     * The wallet will only miss "pure" spends - transactions that are only
     * linked to us by the fact that they contain notes we spent. If it also
     * sends notes to us, or interacts with our transparent addresses, we will
     * detect the transaction and add it to the wallet (again without caching
     * nullifiers for new notes). As by default JoinSplits send change back to
     * the origin PaymentAddress, the wallet should rarely miss transactions.
     *
     * To work around these issues, whenever the wallet is unlocked, we scan all
     * cached notes, and cache any missing nullifiers. Since the wallet must be
     * unlocked in order to spend notes, this means that GetFilteredNotes will
     * always behave correctly within that context (and any other uses will give
     * correct responses afterwards), for the transactions that the wallet was
     * able to detect. Any missing transactions can be rediscovered by:
     *
     * - Unlocking the wallet (to fill all nullifier caches).
     *
     * - Restarting the node with -reindex (which operates on a locked wallet
     *   but with the now-cached nullifiers).
     */
    std::map<uint256, JSOutPoint> mapSproutNullifiersToNotes;
    std::map<uint256, SaplingOutPoint> mapSaplingNullifiersToNotes;
    std::map<uint256, IronwoodOutPoint> mapIronwoodNullifiersToNotes;

    std::map<uint256, CWalletTx> mapWallet;
    bool fRunSetBestChain = false;
    //! Changes made since the last save: transactions added or updated, archive
    //! records changed and notes repositioned. It only decides when to save; a
    //! save writes exactly the records whose content differs from what is saved.
    int64_t nPendingWalletWrites = 0;
    int64_t nPendingWritesSaveThreshold = WALLET_PENDING_WRITES_SAVE;

    //! Whether enough changes are waiting that the wallet should be saved now.
    bool SaveDueToPendingWrites() const;
    //! Whether the record saved under key has the given saved-record hash.
    static bool IsSavedRecord(const std::map<uint256, uint256>& saved, const uint256& key, const uint256& recordHash)
    {
        std::map<uint256, uint256>::const_iterator it = saved.find(key);
        return it != saved.end() && it->second == recordHash;
    }
    //! Drop every wallet transaction, archive transaction and archive outpoint
    //! held in memory, with the nullifier, spend and address maps built from
    //! them, for a rescan to rebuild. Used once the stored records are erased.
    void ClearWalletTransactions();

    //! Identifies a record's saved content. Every saved transaction, archive
    //! transaction and archive outpoint is written only when this differs from
    //! the hash of its record as last saved. The form it is stored in is part of
    //! it, so a plaintext record in an encrypted wallet is written again, and
    //! encrypted (which also erases the plaintext record).
    template <typename T>
    static uint256 SavedRecordHash(const T& record, bool fCrypted)
    {
        CHashWriter ss(SER_DISK, CLIENT_VERSION);
        ss << static_cast<uint8_t>(fCrypted ? 1 : 0) << record;
        return ss.GetHash();
    }

    int64_t nOrderPosNext;

    std::map<CTxDestination, CAddressBookData> mapAddressBook;
    std::map<libzcash::PaymentAddress, CAddressBookData> mapZAddressBook;
    //! Address book entries of an encrypted wallet that loaded from plaintext
    //! records, still to be written again encrypted.
    std::set<CTxDestination> setPlaintextAddressBook;
    std::set<libzcash::PaymentAddress> setPlaintextZAddressBook;

    CPubKey vchDefaultKey;

    std::set<COutPoint> setLockedCoins;
    std::set<JSOutPoint> setLockedSproutNotes;
    std::set<SaplingOutPoint> setLockedSaplingNotes;
    std::set<IronwoodOutPoint> setLockedIronwoodNotes;

    int64_t nTimeFirstKey;

    const CWalletTx* GetWalletTx(const uint256& hash) const;

    //! check whether we are allowed to upgrade (or already support) to the named feature
    bool CanSupportFeature(enum WalletFeature wf) { AssertLockHeld(cs_wallet); return nWalletMaxVersion >= wf; }

    void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, const CCoinControl *coinControl = NULL, bool fIncludeZeroValue=false, bool fIncludeCoinBase=true) const;
    /**
     * Return list of available coins and locked coins grouped by non-change output address.
     */
    std::map<CTxDestination, std::vector<COutput>> ListCoins() const;

    /**
     * Find non-change parent output.
     */
    const CTxOut& FindNonChangeParentOutput(const CWalletTx& tx, int output) const;

    bool SelectCoinsMinConf(const CAmount& nTargetValue, int nConfMine, int nConfTheirs, std::vector<COutput> vCoins, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, CAmount& nValueRet) const;

    bool IsSpent(const uint256& hash, unsigned int n) const;
    int GetSpendDepth(const uint256& hash, unsigned int n) const;
    bool IsSproutSpent(const uint256& nullifier) const;
    int GetSproutSpendDepth(const uint256& nullifier) const;
    bool IsSaplingSpent(const uint256& nullifier) const;
    int GetSaplingSpendDepth(const uint256& nullifier) const;
    bool IsIronwoodSpent(const uint256& nullifier) const;
    int GetIronwoodSpendDepth(const uint256& nullifier) const;

    bool IsLockedCoin(uint256 hash, unsigned int n) const;
    void LockCoin(COutPoint& output);
    void UnlockCoin(COutPoint& output);
    void UnlockAllCoins();
    void ListLockedCoins(std::vector<COutPoint>& vOutpts) const;

    bool IsLockedNote(const JSOutPoint& outpt) const;
    void LockNote(const JSOutPoint& output);
    void UnlockNote(const JSOutPoint& output);
    void UnlockAllSproutNotes();
    std::vector<JSOutPoint> ListLockedSproutNotes();

    bool IsLockedNote(const SaplingOutPoint& output) const;
    void LockNote(const SaplingOutPoint& output);
    void UnlockNote(const SaplingOutPoint& output);
    void UnlockAllSaplingNotes();
    std::vector<SaplingOutPoint> ListLockedSaplingNotes();

    bool IsLockedNote(const IronwoodOutPoint& output) const;
    void LockNote(const IronwoodOutPoint& output);
    void UnlockNote(const IronwoodOutPoint& output);
    void UnlockAllIronwoodNotes();
    std::vector<IronwoodOutPoint> ListLockedIronwoodNotes();

    /**
     * keystore implementation
     * Generate a new key
     */
    CPubKey GenerateNewKey();
    //! Adds a key to the store, and saves it to disk.
    bool AddKeyPubKey(const CKey& key, const CPubKey &pubkey);
    //! Adds a key to the store, without saving it to disk (used by LoadWallet)
    bool LoadKey(const CKey& key, const CPubKey &pubkey);
    bool LoadCryptedKey(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret);
    //! Load metadata (used by LoadWallet)
    bool LoadKeyMetadata(const CPubKey &pubkey, const CKeyMetadata &metadata);
    bool LoadCryptedKeyMetadata(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, CKeyMetadata &metadata);

    bool LoadMinVersion(int nVersion) { AssertLockHeld(cs_wallet); nWalletVersion = nVersion; nWalletMaxVersion = std::max(nWalletMaxVersion, nVersion); return true; }

    //! Adds an encrypted key to the store, without saving it to disk (used by LoadWallet)
    bool AddCScript(const CScript& redeemScript);
    bool LoadCScript(const CScript& redeemScript);
    bool LoadCryptedCScript(const uint256 &chash, std::vector<unsigned char> &vchCryptedSecret);

    //! Adds a destination data tuple to the store, and saves it to disk
    bool AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Erases a destination data tuple in the store and on disk
    bool EraseDestData(const CTxDestination &dest, const std::string &key);
    //! Persist a destination-data tuple, encrypting it on disk when the wallet is encrypted+unlocked
    bool WriteDestDataToDisk(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Decrypt an on-disk encrypted destination-data record (used by LoadWallet)
    bool DecryptDestData(const uint256& chash, std::vector<unsigned char>& vchCryptedSecret,
                         std::string& address, std::string& key, std::string& value);
    //! Re-persist all in-memory destination data in encrypted form (startup migration)
    bool MigrateDestDataToEncrypted();
    bool MigrateAddressBookToEncrypted();
    //! Adds a destination data tuple to the store, without saving it to disk
    bool LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Look up a destination data tuple in the store, return true if found false otherwise
    bool GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const;
    //! Get all destination values matching a prefix.
    std::vector<std::string> GetDestValues(const std::string& prefix) const;

    //! Adds a watch-only address to the store, and saves it to disk.
    bool AddWatchOnly(const CScript &dest);
    bool RemoveWatchOnly(const CScript &dest);
    //! Adds a watch-only address to the store, without saving it to disk (used by LoadWallet)
    bool LoadWatchOnly(const CScript &dest);
    bool LoadCryptedWatchOnly(const uint256 &chash, std::vector<unsigned char> &vchCryptedSecret);

    bool LoadSaplingWatchOnly(const libzcash::SaplingExtendedFullViewingKey &extfvk);
    bool LoadIronwoodWatchOnly(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);

    /**
     * OpenWallet, Unlock and ChangeWalletPassphrase return false both for a
     * wrong passphrase and for a failure unrelated to it, such as the key
     * derivation running out of memory, the new passphrase not being saved,
     * or a correct passphrase whose seed or keys are damaged.
     * strFailReason is left empty for a wrong passphrase and describes the
     * failure otherwise, so callers can tell the user which one happened.
     */
    bool OpenWallet(const SecureString& strWalletPassphrase, std::string& strFailReason);
    bool OpenWallet(const SecureString& strWalletPassphrase);
    /**
     * Lock the wallet, taking cs_wallet first.
     *
     * CCryptoKeyStore::Lock() takes only cs_KeyStore. Every wallet operation that
     * needs the master key part way through - adding or importing keys, dumping
     * the wallet - runs with cs_wallet held, so taking it here means the wallet
     * can only be locked between such operations, never in the middle of one.
     * Without it, a lock landing mid operation could leave a key in memory but
     * not on disk, or an import or a backup incomplete. Saving and rescanning
     * use the operational key, which Lock() leaves in place.
     *
     * This waits for cs_wallet, so the GUI thread must not call it while the
     * core may hold cs_wallet; see WalletModel::lockWallet().
     */
    bool Lock();
    bool Unlock(const SecureString& strWalletPassphrase, std::string& strFailReason);
    bool Unlock(const SecureString& strWalletPassphrase);
    bool ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase, std::string& strFailReason);
    bool ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase);

protected:
    //! Saves a master key record. Virtual so a test can make the save fail.
    virtual bool WriteMasterKeyRecord(unsigned int nID, const CMasterKey& kMasterKey);

public:

    //! True if any stored master key still uses the weak legacy (SHA-512) KDF and
    //! should be re-encrypted with the current memory-hard KDF.
    bool NeedsKDFUpgrade() const;

    bool DecryptWalletTransaction(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& hash, CWalletTx& wtx);
    bool DecryptWalletArchiveTransaction(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& txid, ArchiveTxPoint& arcTxPt);
    bool DecryptArchivedSaplingOutpoint(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& nullifier, SaplingOutPoint& op);
    bool DecryptArchivedIronwoodOutpoint(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& nullifier, IronwoodOutPoint& op);
    bool EncryptWallet(const SecureString& strWalletPassphrase);
    //! True once encryption has failed partway: the unencrypted wallet file
    //! has been put back and only a restart loads it again.
    bool HasFailedEncryption() const { return fEncryptionFailed; }
    //! The unencrypted copy of the wallet file that must be moved into the
    //! wallet file's place before the next start, when encryption left no
    //! other usable wallet file; otherwise empty.
    std::string GetKeptEncryptionBackup() const
    {
        LOCK(cs_wallet);
        return strEncryptionBackupKept;
    }
    //! True once nothing more of this wallet is saved to its file this run:
    //! after a failed encryption, or one whose wallet file could not be
    //! rewritten in a single step. Only a restart saves to it again.
    bool IsWalletFileDetached() const { return fWalletFileDetached; }
    //! Move an encrypted wallet's records from the master key to the
    //! operational key, once.
    bool MigrateToOperationalKey();

    //! Spending keys and the HD seed, under the master key. Every other
    //! record uses EncryptWalletDataSecret/DecryptWalletDataSecret.
    bool EncryptSerializedWalletObjects(
        const CKeyingMaterial &vchSecret,
        const uint256 chash,
        std::vector<unsigned char> &vchCryptedSecret);
    bool DecryptSerializedWalletObjects(
         const std::vector<unsigned char>& vchCryptedSecret,
         const uint256 chash,
         CKeyingMaterial &vchSecret);

    //Templates for encrypting various wallet objects to be written to disk
    template<typename WalletObject>
    uint256 HashWithFP(WalletObject &wObj);

    template<typename WalletObject1>
    CKeyingMaterial SerializeForEncryptionInput(WalletObject1 &wObj1) {
        CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << wObj1;
        return CKeyingMaterial(ss.begin(), ss.end());
    }

    template<typename WalletObject1, typename WalletObject2>
    CKeyingMaterial SerializeForEncryptionInput(WalletObject1 &wObj1, WalletObject2 &wObj2) {
        auto wObjs = std::make_pair(wObj1, wObj2);
        CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << wObjs;
        return CKeyingMaterial(ss.begin(), ss.end());
    }

    template<typename WalletObject1, typename WalletObject2, typename WalletObject3>
    CKeyingMaterial SerializeForEncryptionInput(WalletObject1 &wObj1, WalletObject2 &wObj2, WalletObject3 &wObj3) {
        auto wObjs = std::make_pair(std::make_pair(wObj1, wObj2), wObj3);
        CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << wObjs;
        return CKeyingMaterial(ss.begin(), ss.end());
    }

    template<typename WalletObject1>
    void DeserializeFromDecryptionOutput(CKeyingMaterial &vchSecret, WalletObject1 &wObj1);

    template<typename WalletObject1, typename WalletObject2>
    void DeserializeFromDecryptionOutput(CKeyingMaterial &vchSecret, WalletObject1 &wObj1, WalletObject2 &wObj2);

    template<typename WalletObject1, typename WalletObject2, typename WalletObject3>
    void DeserializeFromDecryptionOutput(CKeyingMaterial &vchSecret, WalletObject1 &wObj1, WalletObject2 &wObj2, WalletObject3 &wObj3);

    void GetKeyBirthTimes(std::map<CKeyID, int64_t> &mapKeyBirth) const;

    /**
      * Sprout ZKeys
      */
    //! Generates a new Sprout zaddr
    libzcash::SproutPaymentAddress GenerateNewSproutZKey();
    //! Adds spending key to the store, and saves it to disk
    bool AddSproutZKey(const libzcash::SproutSpendingKey &key);
    //! Adds spending key to the store, without saving it to disk (used by LoadWallet)
    bool LoadZKey(const libzcash::SproutSpendingKey &key);
    //! Load spending key metadata (used by LoadWallet)
    bool LoadZKeyMetadata(const libzcash::SproutPaymentAddress &addr, const CKeyMetadata &meta);
    //! Adds an encrypted spending key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedZKey(const libzcash::SproutPaymentAddress &addr, const libzcash::ReceivingKey &rk, const std::vector<unsigned char> &vchCryptedSecret);
    //! Adds an encrypted spending key to the store, and saves it to disk (virtual method, declared in crypter.h)
    bool AddCryptedSproutSpendingKey(
        const libzcash::SproutPaymentAddress &address,
        const libzcash::ReceivingKey &rk,
        const std::vector<unsigned char> &vchCryptedSecret);

    //! Adds a Sprout viewing key to the store, and saves it to disk.
    bool AddSproutViewingKey(const libzcash::SproutViewingKey &vk);
    bool RemoveSproutViewingKey(const libzcash::SproutViewingKey &vk);
    //! Adds a Sprout viewing key to the store, without saving it to disk (used by LoadWallet)
    bool LoadSproutViewingKey(const libzcash::SproutViewingKey &dest);

    /**
      * Sapling ZKeys
      */
    //! Generates new Sapling key
    libzcash::SaplingPaymentAddress GenerateNewSaplingZKey();
    //! Generates new Sapling diversified payment address
    libzcash::SaplingPaymentAddress GenerateNewSaplingDiversifiedAddress();
    //Set Primary key for address diversification
    bool SetPrimarySaplingSpendingKey(
        const libzcash::SaplingExtendedSpendingKey &extsk);
    bool LoadCryptedPrimarySaplingSpendingKey(
        const uint256 &extfvkFinger,
        const std::vector<unsigned char> &vchCryptedSecret);
    //! Adds Sapling spending key to the store, and saves it to disk
    bool AddSaplingZKey(
        const libzcash::SaplingExtendedSpendingKey &key);
    bool AddSaplingExtendedFullViewingKey(
        const libzcash::SaplingExtendedFullViewingKey &extfvk);
    bool AddSaplingIncomingViewingKey(
        const libzcash::SaplingIncomingViewingKey &ivk,
        const libzcash::SaplingPaymentAddress &addr,
        KeyScope scope = KeyScope::External);
    bool AddSaplingDiversifiedAddress(
        const libzcash::SaplingPaymentAddress &addr,
        const libzcash::SaplingIncomingViewingKey &ivk,
        const blob88 &path);
    bool AddLastSaplingDiversifierUsed(
        const libzcash::SaplingIncomingViewingKey &ivk,
        const blob88 &path);

    //! Adds spending key to the store, without saving it to disk (used by LoadWallet)
    bool LoadSaplingZKey(const libzcash::SaplingExtendedSpendingKey &key);
    //! Load spending key metadata (used by LoadWallet)
    bool LoadSaplingZKeyMetadata(const libzcash::SaplingIncomingViewingKey &ivk, const CKeyMetadata &meta);
    //! Add Sapling full viewing key to the store, without saving it to disk (used by LoadWallet)
    bool LoadSaplingFullViewingKey(
        const libzcash::SaplingExtendedFullViewingKey &extfvk);
    bool LoadCryptedSaplingExtendedFullViewingKey(
        const uint256 &extfvkFinger,
        const std::vector<unsigned char> &vchCryptedSecret,
        libzcash::SaplingExtendedFullViewingKey &extfvk);
    //! Adds a Sapling payment address -> incoming viewing key map entry,
    //! without saving it to disk (used by LoadWallet)
    bool LoadSaplingPaymentAddress(
        const libzcash::SaplingPaymentAddress &addr,
        const libzcash::SaplingIncomingViewingKey &ivk);
    bool LoadCryptedSaplingPaymentAddress(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret,
        libzcash::SaplingPaymentAddress& addr);

    bool LoadSaplingDiversifiedAddress(
        const libzcash::SaplingPaymentAddress &addr,
        const libzcash::SaplingIncomingViewingKey &ivk,
        const blob88 &path);
    bool LoadCryptedSaplingDiversifiedAddress(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret);

    bool LoadLastSaplingDiversifierUsed(
        const libzcash::SaplingIncomingViewingKey &ivk,
        const blob88 &path);
    bool LoadLastCryptedSaplingDiversifierUsed(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret);
    //! Adds an encrypted spending key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedSaplingZKey(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret,
        libzcash::SaplingExtendedFullViewingKey &extfvk);

    /**
      * Ironwood ZKeys
      */
    //! Generates new Ironwood key
    //! With fLegacy, derives with the non-ZIP-32 derivation of releases 6.0.0-6.0.6 (see
    //! IronwoodExtendedSpendingKeyPirate::Derive) - only to reach keys those releases created.
    libzcash::IronwoodPaymentAddress GenerateNewIronwoodZKey(bool fLegacy = false);
    //! Generates new Sapling diversified payment address
    libzcash::IronwoodPaymentAddress GenerateNewIronwoodDiversifiedAddress(bool fLegacy = false);
    //Set Primary key for address diversification
    bool SetPrimaryIronwoodSpendingKey(
        const libzcash::IronwoodExtendedSpendingKeyPirate &extsk);
    bool LoadCryptedPrimaryIronwoodSpendingKey(
        const uint256 &extfvkFinger,
        const std::vector<unsigned char> &vchCryptedSecret);
    //! Adds Sapling spending key to the store, and saves it to disk
    bool AddIronwoodZKey(
        const libzcash::IronwoodExtendedSpendingKeyPirate &key);
    bool AddIronwoodExtendedFullViewingKey(
        const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);
    bool AddIronwoodIncomingViewingKey(
        const libzcash::IronwoodIncomingViewingKey &ivk,
        const libzcash::IronwoodPaymentAddress &addr,
        KeyScope scope);
    bool RederiveIronwoodAddressScopes();
    bool AddIronwoodDiversifiedAddress(
        const libzcash::IronwoodPaymentAddress &addr,
        const libzcash::IronwoodIncomingViewingKey &ivk,
        const blob88 &path);
    bool AddLastIronwoodDiversifierUsed(
        const libzcash::IronwoodIncomingViewingKey &ivk,
        const blob88 &path);

    //! Adds spending key to the store, without saving it to disk (used by LoadWallet)
    bool LoadIronwoodZKey(const libzcash::IronwoodExtendedSpendingKeyPirate &key);
    //! Load spending key metadata (used by LoadWallet)
    bool LoadIronwoodZKeyMetadata(const libzcash::IronwoodIncomingViewingKey &ivk, const CKeyMetadata &meta);
    //! Add Sapling full viewing key to the store, without saving it to disk (used by LoadWallet)
    bool LoadIronwoodFullViewingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);
    bool LoadCryptedIronwoodExtendedFullViewingKey(
        const uint256 &extfvkFinger,
        const std::vector<unsigned char> &vchCryptedSecret,
        libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);

    //! Adds a Sapling payment address -> incoming viewing key map entry,
    //! without saving it to disk (used by LoadWallet)
    bool LoadIronwoodPaymentAddress(
        const libzcash::IronwoodPaymentAddress &addr,
        const libzcash::IronwoodIncomingViewingKey &ivk,
        KeyScope scope);
    bool LoadCryptedIronwoodPaymentAddress(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret,
        libzcash::IronwoodPaymentAddress& addr);

    bool LoadIronwoodDiversifiedAddress(
        const libzcash::IronwoodPaymentAddress &addr,
        const libzcash::IronwoodIncomingViewingKey &ivk,
        const blob88 &path);
    bool LoadCryptedIronwoodDiversifiedAddress(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret);

    bool LoadLastIronwoodDiversifierUsed(
        const libzcash::IronwoodIncomingViewingKey &ivk,
        const blob88 &path);
    bool LoadLastCryptedIronwoodDiversifierUsed(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret);
    //! Adds an encrypted spending key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedIronwoodZKey(
        const uint256 &chash,
        const std::vector<unsigned char> &vchCryptedSecret,
        libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk);

    /**
     * Returns a loader that can be used to read an Ironwood note commitment
     * tree from a stream into the Ironwood wallet.
     */
    SaplingWalletNoteCommitmentTreeLoader GetSaplingNoteCommitmentTreeLoader();
    IronwoodWalletNoteCommitmentTreeLoader GetIronwoodNoteCommitmentTreeLoader();



    bool LoadTempHeldCryptedData();
    /**
     * Increment the next transaction order id
     * @return next transaction order id
     */
    int64_t IncOrderPosNext(CWalletDB *pwalletdb = NULL);

    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;

    /**
     * Get the wallet's activity log
     * @return multimap of ordered transactions and accounting entries
     * @warning Returned pointers are *only* valid within the scope of passed acentries
     */
    TxItems OrderedTxItems(std::list<CAccountingEntry>& acentries, std::string strAccount = "", CWalletDB *pwalletdbIn = nullptr);

    void MarkDirty();
    bool UpdateNullifierNoteMap();
    void UpdateNullifierNoteMapWithTx(const CWalletTx& wtx);
    void UpdateSproutNullifierNoteMapWithTx(CWalletTx& wtx);
    void UpdateSaplingNullifierNoteMapWithTx(CWalletTx* wtx);
    void UpdateIronwoodNullifierNoteMapWithTx(CWalletTx* wtx);
    void UpdateNullifierNoteMapForBlock(const CBlock* pblock);
    bool AddToWallet(const CWalletTx& wtxIn, bool fFromLoadWallet, CWalletDB* pwalletdb, int nHeight, bool fRescan = false);
    bool EraseFromWallet(const uint256 &hash);
    void SyncTransactions(const std::vector<CTransaction> &vtx, const CBlock* pblock, const int nHeight);
    void ForceRescanWallet();
    void RescanWallet();
    void AddToWalletIfInvolvingMe(
        const std::vector<CTransaction> &vtx,
        std::vector<CTransaction> &vAddedTxes,
        const CBlock* pblock,
        const int nHeight,
        bool fUpdate,
        std::set<libzcash::SaplingPaymentAddress>& addressesFound,
        std::set<libzcash::IronwoodPaymentAddress>& ironwoodAddressesFound,
        bool fRescan = false);
    void WitnessNoteCommitment(
         std::vector<uint256> commitments,
         std::vector<std::optional<SproutWitness>>& witnesses,
         uint256 &final_anchor);
    void ReorderWalletTransactions(std::map<std::pair<int,int>, CWalletTx*> &mapSorted, int64_t &maxOrderPos);
    // Number the transactions densely in block order, saving changed positions
    // at once. Throws std::runtime_error if they cannot be saved.
    void UpdateWalletTransactionOrder(std::map<std::pair<int,int>, CWalletTx*> &mapSorted);

protected:
    // The work of UpdateWalletTransactionOrder. getWalletDB() returns the
    // database to write to, and is called only when there is something to write.
    template <typename GetWalletDB>
    void UpdateWalletTransactionOrderINTERNAL(std::map<std::pair<int,int>, CWalletTx*>& mapSorted, GetWalletDB getWalletDB)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(cs_wallet);
        // Keep the encryption state stable while the records are written.
        LOCK(cs_KeyStore);
        const bool fCrypted = IsCrypted();
        const bool fWritable = fFileBacked && !(fCrypted && IsWalletDataLocked());

        int64_t nOrderPos = 0;
        int nWaiting = 0;
        std::vector<CWalletTx*> vMoved;
        for (const auto& [key, pwtx] : mapSorted) {
            const int64_t position = ++nOrderPos;
            if (pwtx->nOrderPos == position) {
                continue;
            }
            // Hashed before the position changes: a match means the record
            // differs from what is saved in nothing else.
            if (fWritable && SavedRecordHash(*pwtx, fCrypted) == pwtx->hashSavedRecord) {
                vMoved.push_back(pwtx);
            } else {
                ++nWaiting;
                ++nPendingWalletWrites;
            }
            pwtx->nOrderPos = position;
        }

        const bool fCounterChanged = nOrderPosNext != nOrderPos + 1;
        nOrderPosNext = nOrderPos + 1;
        LogPrintPrivate("deletetx", "Reorder Tx - %i transactions, %i positions saved now, %i waiting for the next save, next position %i\n",
            (int)mapSorted.size(), (int)vMoved.size(), nWaiting, nOrderPosNext);

        // Positions written with other changes go with the next wallet save,
        // and so does the counter: saved now, it could run ahead of positions
        // still waiting to be saved.
        if (!fWritable || nWaiting > 0) {
            fRunSetBestChain = fRunSetBestChain || nWaiting > 0 || fCounterChanged;
        }
        if (!fWritable || (vMoved.empty() && (!fCounterChanged || nWaiting > 0))) {
            return;
        }

        auto& walletdb = getWalletDB();
        for (CWalletTx* pwtx : vMoved) {
            const uint256 txid = pwtx->GetHash();
            const uint256 recordHash = SavedRecordHash(*pwtx, fCrypted);
            if (fCrypted) {
                std::vector<unsigned char> vchCryptedSecret;
                const uint256 chash = HashWithFP(txid);
                CKeyingMaterial vchSecret = SerializeForEncryptionInput(txid, *pwtx);
                if (!EncryptWalletDataSecret("ctx", vchSecret, chash, vchCryptedSecret) ||
                    !walletdb.WriteCryptedTx(txid, chash, vchCryptedSecret, true)) {
                    throw std::runtime_error("Unable to save the wallet's transaction order");
                }
            } else if (!walletdb.WriteTx(txid, *pwtx, true)) {
                throw std::runtime_error("Unable to save the wallet's transaction order");
            }
            pwtx->hashSavedRecord = recordHash;
        }
        // Saved after every position it follows.
        if (fCounterChanged && nWaiting == 0 && !walletdb.WriteOrderPosNext(nOrderPosNext)) {
            throw std::runtime_error("Unable to save the wallet's next transaction position");
        }
    }

public:
    bool DeleteTransactions(std::vector<uint256> &removeTxs, std::vector<uint256> &removeArcTxs, bool fRescan = false);
    bool DeleteWalletTransactions(const CBlockIndex* pindex, bool fRescan = false);
    bool initalizeArcTx();
    int ScanForWalletTransactions(CBlockIndex* pindexStart, bool fUpdate = false, bool fIgnoreBirthday = false, bool LockOnFinish = false, bool resetWallets = false);
    void ReacceptWalletTransactions();
    void ResendWalletTransactions(int64_t nBestBlockTime);
    std::vector<uint256> ResendWalletTransactionsBefore(int64_t nTime);
    CAmount GetBalance() const;
    CAmount GetUnconfirmedBalance() const;
    CAmount GetImmatureBalance() const;
    CAmount GetWatchOnlyBalance() const;
    CAmount GetUnconfirmedWatchOnlyBalance() const;
    CAmount GetImmatureWatchOnlyBalance() const;
    CAmount GetAvailableBalance(const CCoinControl* coinControl = nullptr) const;

    bool FundTransaction(CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosRet, std::string& strFailReason);
    bool CreateTransaction(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosRet,
                           std::string& strFailReason, CAmount& nMinFeeOverride, const CCoinControl *coinControl = NULL, bool sign = true);
    bool CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey);

    static CFeeRate minTxFee;
    static CFeeRate fallbackFee;

    bool NewKeyPool();
    bool TopUpKeyPool(unsigned int kpSize = 0);
    void ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool);
    void KeepKey(int64_t nIndex);
    void ReturnKey(int64_t nIndex);
    bool GetKeyFromPool(CPubKey &key);
    int64_t GetOldestKeyPoolTime();
    void GetAllReserveKeys(std::set<CKeyID>& setAddress);

    std::set< std::set<CTxDestination> > GetAddressGroupings();
    std::map<CTxDestination, CAmount> GetAddressBalances();

    std::set<CTxDestination> GetAccountAddresses(const std::string& strAccount) const;

    std::optional<uint256> GetSproutNoteNullifier(
        const JSDescription& jsdesc,
        const libzcash::SproutPaymentAddress& address,
        const ZCNoteDecryption& dec,
        const uint256& hSig,
        uint8_t n) const;
    mapSproutNoteData_t FindMySproutNotes(const CTransaction& tx) const;
    std::pair<mapSaplingNoteData_t, SaplingIncomingViewingKeyMap> FindMySaplingNotes(const std::vector<CTransaction> &vtx, int height) const;
    std::pair<mapIronwoodNoteData_t, IronwoodIncomingViewingKeyMap> FindMyIronwoodNotes(const std::vector<CTransaction> &vtx, int height) const;
    bool IsSproutNullifierFromMe(const uint256& nullifier) const;
    bool IsSaplingNullifierFromMe(const uint256& nullifier) const;
    bool IsIronwoodNullifierFromMe(const uint256& nullifier) const;

    bool SaplingWalletGetMerklePathOfNote(const uint256 txid, int outidx, libzcash::MerklePath &merklePath);
    bool SaplingWalletGetPathRootWithCMU(libzcash::MerklePath &merklePath, uint256 cmu, uint256 &anchor);
    bool SaplingWalletReset();
    bool LoadCryptedSaplingWallet(const CKeyingMaterial& vchSecret);

    bool IronwoodWalletGetMerklePathOfNote(const uint256 txid, int outidx, libzcash::MerklePath &merklePath);
    bool IronwoodWalletGetPathRootWithCMU(libzcash::MerklePath &merklePath, uint256 cmu, uint256 &anchor);
    bool IronwoodWalletReset();
    bool LoadCryptedIronwoodWallet(const CKeyingMaterial& vchSecret);

    void GetSproutNoteWitnesses(
         std::vector<JSOutPoint> notes,
         std::vector<std::optional<SproutWitness>>& witnesses,
         uint256 &final_anchor);
    bool GetSaplingNoteMerklePaths(
         std::vector<SaplingOutPoint> notes,
         std::vector<libzcash::MerklePath>& saplingMerklePaths,
         uint256 &final_anchor);
    bool GetIronwoodNoteMerklePaths(
        std::vector<IronwoodOutPoint> notes,
        std::vector<libzcash::MerklePath>& ironwoodMerklePaths,
        uint256 &final_anchor);

    isminetype IsMine(const CTxIn& txin) const;
    CAmount GetDebit(const CTxIn& txin, const isminefilter& filter) const;
    isminetype IsMine(const CTxOut& txout) const;
    isminetype IsMine(const CTransaction& tx, uint32_t voutNum);
    CAmount GetCredit(const CTxOut& txout, const isminefilter& filter) const;
    bool IsChange(const CTxOut& txout) const;
    CAmount GetChange(const CTxOut& txout) const;
    bool IsMine(const CTransaction& tx);
    /** should probably be renamed to IsRelevantToMe */
    bool IsFromMe(const CTransaction& tx) const;
    CAmount GetDebit(const CTransaction& tx, const isminefilter& filter) const;
    CAmount GetCredit(const CTransaction& tx, int32_t voutNum, const isminefilter& filter) const;
    CAmount GetCredit(const CTransaction& tx, const isminefilter& filter) const;
    CAmount GetChange(const CTransaction& tx) const;
    void ChainTip(const CBlockIndex *pindex, const CBlock *pblock, bool added);
    void RunSaplingSweep(int blockHeight);
    void RunSaplingConsolidation(int blockHeight);
    void RunIronwoodConsolidation(int blockHeight);
    bool CommitAutomatedTx(const CTransaction& tx);
    /** Saves witness caches and locator atomically; false leaves pending data for retry. */
    bool SetBestChain(const CBlockLocator& loc, const int& height);
    /** Persist the wallet's position at shutdown; locked wallets defer until unlock. */
    bool FlushBestChain();
    void SetWalletBirthday(int nHeight);
    std::set<std::pair<libzcash::PaymentAddress, uint256>> GetNullifiersForAddresses(const std::set<libzcash::PaymentAddress> & addresses);
    bool IsNoteSproutChange(const std::set<std::pair<libzcash::PaymentAddress, uint256>> & nullifierSet, const libzcash::PaymentAddress & address, const JSOutPoint & entry);
    bool IsNoteSaplingChange(const std::set<std::pair<libzcash::PaymentAddress, uint256>> & nullifierSet, const libzcash::PaymentAddress & address, const SaplingOutPoint & entry);
    bool IsNoteIronwoodChange(const std::set<std::pair<libzcash::PaymentAddress, uint256>> & nullifierSet, const libzcash::PaymentAddress & address, const IronwoodOutPoint & entry);

    DBErrors InitalizeCryptedLoad();
    DBErrors LoadCryptedSeedFromDB();
    DBErrors LoadWallet(bool& fFirstRunRet);
    DBErrors ZapWalletTx(std::vector<CWalletTx>& vWtx);
    DBErrors ReadClientVersion();
    DBErrors ZapOldRecords();

    bool SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& purpose);
    bool DecryptAddressBookEntry(const std::string& strRecordType, const uint256 chash, std::vector<unsigned char> vchCryptedSecret, string& address, string& entry);

    bool SetZAddressBook(const libzcash::PaymentAddress& address, const std::string& strName, const std::string& purpose, bool fInTransaction = false);

    bool DelAddressBook(const CTxDestination& address);
    bool DelZAddressBook(const libzcash::PaymentAddress& address);

    void UpdatedTransaction(const uint256 &hashTx);

    unsigned int GetKeyPoolSize()
    {
        AssertLockHeld(cs_wallet); // setKeyPool
        return setKeyPool.size();
    }

    bool SetDefaultKey(const CPubKey &vchPubKey);
    bool DecryptDefaultKey(const uint256 &chash, std::vector<unsigned char> &vchCryptedSecret, CPubKey &vchPubKey);

    //Write crypted status to the wallet
    bool SetWalletCrypted(CWalletDB* pwalletdb);

    //! signify that a particular wallet feature is now used. this may change nWalletVersion and nWalletMaxVersion if those are lower
    bool SetMinVersion(enum WalletFeature, CWalletDB* pwalletdbIn = NULL, bool fExplicit = false);

    //! change which version we're allowed to upgrade to (note that this does not immediately imply upgrading to that format)
    bool SetMaxVersion(int nVersion);

    //! get the current wallet format (the oldest client version guaranteed to understand this wallet)
    int GetVersion() { LOCK(cs_wallet); return nWalletVersion; }

    //! Get wallet transactions that conflict with given transaction (spend same outputs)
    std::set<uint256> GetConflicts(const uint256& txid) const;

    //! Flush wallet (bitdb flush)
    void Flush(bool shutdown=false);

    //! Verify the wallet database and perform salvage if required
    static bool Verify(const std::string& walletFile, std::string& warningString, std::string& errorString);

    /**
     * Address book entry changed.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const CTxDestination
            &address, const std::string &label, bool isMine,
            const std::string &purpose,
            ChangeType status)> NotifyAddressBookChanged;

    boost::signals2::signal<void (CWallet *wallet, const libzcash::PaymentAddress
            &address, const std::string &label, bool isMine,
            const std::string &purpose,
            ChangeType status)> NotifyZAddressBookChanged;

    /**
     * Wallet transaction added, removed or updated.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const uint256 &hashTx,
            ChangeType status)> NotifyTransactionChanged;

    boost::signals2::signal<void ()> NotifyBalanceChanged;
    /** Show progress e.g. for rescan */
    boost::signals2::signal<void (const std::string &title, int nProgress)> ShowProgress;
    boost::signals2::signal<void ()> NotifyRescanStarted;
    boost::signals2::signal<void ()> NotifyRescanComplete;

    /** Watch-only address added */
    boost::signals2::signal<void (bool fHaveWatchOnly)> NotifyWatchonlyChanged;

    /** Inquire whether this wallet broadcasts transactions. */
    bool GetBroadcastTransactions() const { return fBroadcastTransactions; }
    /** Set whether this wallet broadcasts transactions. */
    void SetBroadcastTransactions(bool broadcast) { fBroadcastTransactions = broadcast; }

    /* Returns true if HD is enabled for all address types, false if only for Sapling */
    bool IsHDFullyEnabled() const;

    /* Generates a new HD seed (will reset the chain child index counters)
       Sets the seed's version based on the current wallet version (so the
       caller must ensure the current wallet version is correct before calling
       this function). */
    void GenerateNewSeed();
    bool IsValidPhrase(std::string &phrase);
    bool IsValidPhrase(std::string &phrase, uint32_t langCode);
    bool RestoreSeedFromPhrase(std::string &phrase);
    bool RestoreSeedFromPhrase(std::string &phrase, uint32_t langCode);

    bool SetHDSeed(const HDSeed& seed);

    /* Set the HD chain model (chain child index counters) */
    void SetHDChain(const CHDChain& chain, bool memonly);
    const CHDChain& GetHDChain() const { return hdChain; }

    /* Persist the HD chain, encrypting it on disk when the wallet is encrypted+unlocked */
    bool WriteHDChainToDisk(const CHDChain& chain);
    /* Decrypt an on-disk encrypted HD chain record (used by LoadWallet) */
    bool DecryptHDChain(const uint256& chash, std::vector<unsigned char>& vchCryptedSecret, CHDChain& chain);

    /* Decrypt + integrity-verify an encrypted Sapling note-commitment-tree blob (used by LoadWallet) */
    bool DecryptSaplingWitnessTree(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, CKeyingMaterial& vchSecret);
    /* Decrypt + integrity-verify an encrypted Ironwood note-commitment-tree blob (used by LoadWallet) */
    bool DecryptIronwoodWitnessTree(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, CKeyingMaterial& vchSecret);

    /* Set the current HD seed, without saving it to disk (used by LoadWallet) */
    bool LoadHDSeed(const HDSeed& key);

    /* Set the current encrypted HD seed, without saving it to disk (used by LoadWallet) */
    bool LoadCryptedHDSeed(const uint256& seedFp, const std::vector<unsigned char>& seed);

    //Get Address balance for the GUI
    void getZAddressBalances(std::map<libzcash::PaymentAddress, CAmount> &balances, int minDepth, bool requireSpendingKey);

    //! Height of a wallet transaction's confirming block by txid, or 0 if it isn't one of this
    //! wallet's transactions or isn't confirmed on the active chain. Resolves via the same
    //! GetDepthInMainChain(pindexRet) overload used everywhere else in this file (in memory) -
    //! for callers that only have a txid (e.g. a note's outpoint) rather than the CWalletTx
    //! itself, so a second, separately-named accessor isn't needed on CMerkleTx.
    int GetTxHeightInMainChain(const uint256& hash) const;

    /* Find notes filtered by payment address, min depth, ability to spend.
       includeMemo defaults to false: the memo is not cached on the note (it would cost
       512 bytes per note, dwarfing everything else the wallet keeps in memory for it,
       for a field almost nothing reads), so getting it costs a trial decryption -
       paid only for notes that already survived every other filter, not the whole
       wallet. Pass true only when the caller actually reads the returned memo. */
    void GetFilteredNotes(std::vector<SaplingNoteEntry>& saplingEntries,
                          std::vector<IronwoodNoteEntry>& ironwoodEntries,
                          std::string address,
                          int minDepth=1,
                          bool ignoreSpent=true,
                          bool requireSpendingKey=true,
                          bool includeMemo=false);

    /* Find notes filtered by payment addresses, min depth, if they are spent,
       if a spending key is required, and if they are locked.
       When maxNotes > 0 a streaming dual-heap selection (half-smallest / half-largest)
       is used.  The scan exits early once both heaps are full AND the combined
       aggregate value of the working set >= minAggregateValue, so the lock is held
       for the minimum time necessary to satisfy the caller's value requirement.
       Pass minAggregateValue=0 to disable early exit (both heaps filled from the full
       wallet scan before returning).
       includeMemo: see the note on the address-filtered overload above - same
       default, same reasoning. */
    void GetFilteredNotes(std::vector<SaplingNoteEntry>& saplingEntries,
                          std::vector<IronwoodNoteEntry>& ironwoodEntries,
                          std::set<libzcash::PaymentAddress>& filterAddresses,
                          int minDepth=1,
                          int maxDepth=INT_MAX,
                          bool ignoreSpent=true,
                          bool requireSpendingKey=true,
                          bool ignoreLocked=true,
                          int maxNotes=0,
                          CAmount minAggregateValue=0,
                          bool includeMemo=false);
};

/**
 * Note locks held by one transaction-building operation. Notes must be locked
 * in the same cs_wallet critical section that selected them, so no other
 * operation can select them in between. Every lock taken here is released by
 * Release() or, at the latest, by the destructor, so an early return or an
 * exception during building or proving can't leave notes locked.
 */
class CNoteLockGuard
{
public:
    explicit CNoteLockGuard(CWallet* walletIn) : pwallet(walletIn) {}
    ~CNoteLockGuard() { Release(); }
    CNoteLockGuard(const CNoteLockGuard&) = delete;
    CNoteLockGuard& operator=(const CNoteLockGuard&) = delete;

    void Lock(const SaplingOutPoint& op);
    void Lock(const IronwoodOutPoint& op);
    void Release();

private:
    CWallet* pwallet;
    std::vector<SaplingOutPoint> saplingLocked;
    std::vector<IronwoodOutPoint> ironwoodLocked;
};

/** A key allocated from the key pool. */
class CReserveKey
{
protected:
    CWallet* pwallet;
    int64_t nIndex;
    CPubKey vchPubKey;
public:
    CReserveKey(CWallet* pwalletIn)
    {
        nIndex = -1;
        pwallet = pwalletIn;
    }

    ~CReserveKey()
    {
        ReturnKey();
    }

    void ReturnKey();
    virtual bool GetReservedKey(CPubKey &pubkey);
    void KeepKey();
};


/**
 * Account information.
 * Stored in wallet with key "acc"+string account name.
 */
class CAccount
{
public:
    CPubKey vchPubKey;

    CAccount()
    {
        SetNull();
    }

    void SetNull()
    {
        vchPubKey = CPubKey();
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPubKey);
    }
};

/** Error status printout */
#define ERR_RESULT(x) result.push_back(Pair("result", "error")) , result.push_back(Pair("error", x));

//
// Shielded key and address generalizations
//

class PaymentAddressBelongsToWallet : public boost::static_visitor<bool>
{
private:
    CWallet *m_wallet;
public:
    PaymentAddressBelongsToWallet(CWallet *wallet) : m_wallet(wallet) {}

    bool operator()(const libzcash::SproutPaymentAddress &zaddr) const;
    bool operator()(const libzcash::SaplingPaymentAddress &zaddr) const;
    bool operator()(const libzcash::IronwoodPaymentAddress &zaddr) const;
    bool operator()(const libzcash::InvalidEncoding& no) const;
};

class GetViewingKeyForPaymentAddress : public boost::static_visitor<boost::optional<libzcash::ViewingKey>>
{
private:
    CWallet *m_wallet;
public:
    GetViewingKeyForPaymentAddress(CWallet *wallet) : m_wallet(wallet) {}

    std::optional<libzcash::ViewingKey> operator()(const libzcash::SproutPaymentAddress &zaddr) const;
    std::optional<libzcash::ViewingKey> operator()(const libzcash::SaplingPaymentAddress &zaddr) const;
    std::optional<libzcash::ViewingKey> operator()(const libzcash::IronwoodPaymentAddress &zaddr) const;
    std::optional<libzcash::ViewingKey> operator()(const libzcash::InvalidEncoding& no) const;
};

class IncomingViewingKeyBelongsToWallet : public boost::static_visitor<bool>
{
private:
    CWallet *m_wallet;
public:
    IncomingViewingKeyBelongsToWallet(CWallet *wallet) : m_wallet(wallet) {}

    bool operator()(const libzcash::SproutPaymentAddress &zaddr) const;
    bool operator()(const libzcash::SaplingPaymentAddress &zaddr) const;
    bool operator()(const libzcash::IronwoodPaymentAddress &zaddr) const;
    bool operator()(const libzcash::InvalidEncoding& no) const;
};

class HaveSpendingKeyForPaymentAddress : public boost::static_visitor<bool>
{
private:
    CWallet *m_wallet;
public:
    HaveSpendingKeyForPaymentAddress(CWallet *wallet) : m_wallet(wallet) {}

    bool operator()(const libzcash::SproutPaymentAddress &zaddr) const;
    bool operator()(const libzcash::SaplingPaymentAddress &zaddr) const;
    bool operator()(const libzcash::IronwoodPaymentAddress &zaddr) const;
    bool operator()(const libzcash::InvalidEncoding& no) const;
};

class GetSpendingKeyForPaymentAddress : public boost::static_visitor<boost::optional<libzcash::SpendingKey>>
{
private:
    CWallet *m_wallet;
public:
    GetSpendingKeyForPaymentAddress(CWallet *wallet) : m_wallet(wallet) {}

    std::optional<libzcash::SpendingKey> operator()(const libzcash::SproutPaymentAddress &zaddr) const;
    std::optional<libzcash::SpendingKey> operator()(const libzcash::SaplingPaymentAddress &zaddr) const;
    std::optional<libzcash::SpendingKey> operator()(const libzcash::IronwoodPaymentAddress &zaddr) const;
    std::optional<libzcash::SpendingKey> operator()(const libzcash::InvalidEncoding& no) const;
};

class GetPubKeyForPubKey : public boost::static_visitor<CPubKey> {
public:
    GetPubKeyForPubKey() {}

    CPubKey operator()(const CKeyID &id) const {
        return CPubKey();
    }

    CPubKey operator()(const CPubKey &key) const {
        return key;
    }

    CPubKey operator()(const CScriptID &sid) const {
        return CPubKey();
    }

    CPubKey operator()(const CNoDestination &no) const {
        return CPubKey();
    }
};

class AddressVisitorString : public boost::static_visitor<std::string>
{
public:
    std::string operator()(const CNoDestination &dest) const { return ""; }

    std::string operator()(const CKeyID &keyID) const {
        return "key hash: " + keyID.ToString();
    }

    std::string operator()(const CPubKey &key) const {
        return "public key: " + HexStr(key);
    }

    std::string operator()(const CScriptID &scriptID) const {
        return "script hash: " + scriptID.ToString();
    }
};

enum KeyAddResult {
    SpendingKeyExists,
    KeyAlreadyExists,
    KeyAdded,
    KeyNotAdded,
    KeyAddedAddressAdded,
    KeyAddedAddressNotAdded,
    KeyExistsAddressAdded,
    KeyExistsAddressNotAdded,
};

class AddViewingKeyToWallet : public boost::static_visitor<KeyAddResult>
{
private:
    CWallet *m_wallet;
public:
    AddViewingKeyToWallet(CWallet *wallet) : m_wallet(wallet) {}

    KeyAddResult operator()(const libzcash::SproutViewingKey &sk) const;
    KeyAddResult operator()(const libzcash::SaplingExtendedFullViewingKey &sk) const;
    KeyAddResult operator()(const libzcash::IronwoodExtendedFullViewingKeyPirate &sk) const;
    KeyAddResult operator()(const libzcash::InvalidEncoding& no) const;
};

class AddDiversifiedViewingKeyToWallet : public boost::static_visitor<KeyAddResult>
{
private:
    CWallet *m_wallet;
public:
    AddDiversifiedViewingKeyToWallet(CWallet *wallet) : m_wallet(wallet) {}

    KeyAddResult operator()(const libzcash::SaplingDiversifiedExtendedFullViewingKey &sk) const;
    KeyAddResult operator()(const libzcash::IronwoodDiversifiedExtendedFullViewingKeyPirate &sk) const;
    KeyAddResult operator()(const libzcash::InvalidEncoding& no) const;
};

class AddSpendingKeyToWallet : public boost::static_visitor<KeyAddResult>
{
private:
    CWallet *m_wallet;
    const Consensus::Params &params;
    int64_t nTime;
    std::optional<std::string> hdKeypath; // currently sapling only
    std::optional<std::string> seedFpStr; // currently sapling only
    bool log;
public:
    AddSpendingKeyToWallet(CWallet *wallet, const Consensus::Params &params) :
        m_wallet(wallet), params(params), nTime(1), hdKeypath(std::nullopt), seedFpStr(std::nullopt), log(false) {}
    AddSpendingKeyToWallet(
        CWallet *wallet,
        const Consensus::Params &params,
        int64_t _nTime,
        std::optional<std::string> _hdKeypath,
        std::optional<std::string> _seedFp,
        bool _log
    ) : m_wallet(wallet), params(params), nTime(_nTime), hdKeypath(_hdKeypath), seedFpStr(_seedFp), log(_log) {}


    KeyAddResult operator()(const libzcash::SproutSpendingKey &sk) const;
    KeyAddResult operator()(const libzcash::SaplingExtendedSpendingKey &sk) const;
    KeyAddResult operator()(const libzcash::IronwoodExtendedSpendingKeyPirate &sk) const;
    KeyAddResult operator()(const libzcash::InvalidEncoding& no) const;
};

class AddDiversifiedSpendingKeyToWallet : public boost::static_visitor<KeyAddResult>
{
private:
    CWallet *m_wallet;
public:
    AddDiversifiedSpendingKeyToWallet(CWallet *wallet) : m_wallet(wallet) {}

    KeyAddResult operator()(const libzcash::SaplingDiversifiedExtendedSpendingKey &sk) const;
    KeyAddResult operator()(const libzcash::IronwoodDiversifiedExtendedSpendingKeyPirate &sk) const;
    KeyAddResult operator()(const libzcash::InvalidEncoding& no) const;
};

#define RETURN_IF_ERROR(CCerror) if ( CCerror != "" ) { ERR_RESULT(CCerror); return(result); }

#endif // BITCOIN_WALLET_WALLET_H
