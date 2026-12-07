// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2022-2025 Pirate developers
// Copyright (c) 2026 Pirate Chain developers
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

/**
 * @file wallet.cpp
 * @brief Core wallet functionality for the Pirate cryptocurrency
 * 
 * This file implements the primary wallet functionality for Pirate, including:
 * - Multi-protocol shielded address support (Sprout, Sapling, Ironwood)
 * - Hierarchical deterministic key derivation (HD wallets)
 * - Transaction creation, signing, and broadcasting
 * - Note detection and management for shielded protocols
 * - Wallet encryption and key management
 * - Balance calculation and UTXO management
 * 
 * The wallet supports both transparent and shielded transactions, with extensive
 * support for privacy-preserving operations using zero-knowledge protocols.
 */

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include "wallet/wallet.h"

#include "asyncrpcqueue.h"
#include "checkpoints.h"
#include "coincontrol.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "consensus/consensus.h"
#include "init.h"
#include "key_io.h"
#include "main.h"
#include "net.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "script/script.h"
#include "script/sign.h"
#include "timedata.h"
#include "utilmoneystr.h"
#include "zcash/Note.hpp"
#include "crypter.h"
#include "coins.h"
#include "wallet/asyncrpcoperation_saplingconsolidation.h"
#include "wallet/asyncrpcoperation_ironwoodconsolidation.h"
#include "wallet/asyncrpcoperation_sweeptoaddress.h"
#include "zcash/address/zip32.h"
#include "cc/CCinclude.h"
#include "rpcpiratewallet.h"
#include "komodo_utils.h"
#include "komodo_bitcoind.h"
#include "komodo_notary.h"
#include "komodo_interest.h"
#include "komodo_globals.h"
#include "komodo_defs.h"

#include <algorithm>
#include <assert.h>
#include <random>

#include <boost/algorithm/string/replace.hpp>
#include <boost/filesystem.hpp>
#include <boost/ref.hpp>
#include <boost/thread.hpp>

#ifdef __linux__ //linux only
#include <malloc.h>
#endif

using namespace std;
using namespace libzcash;

/** Global vector containing references to all wallet instances */
std::vector<CWalletRef> vpwallets;

/**
 * @section Wallet Configuration Settings
 * 
 * Global configuration variables that control wallet behavior and transaction
 * processing. These can be modified through command-line arguments and RPC calls.
 */

/** Fee rate for transactions (can be overridden with -paytxfee) */
CFeeRate payTxFee(DEFAULT_TRANSACTION_FEE);

/** Maximum fee allowed for any transaction (can be overridden with -maxtxfee) */
CAmount maxTxFee = DEFAULT_TRANSACTION_MAXFEE;

/** Target number of blocks for fee estimation (can be overridden with -txconfirmtarget) */
unsigned int nTxConfirmTarget = DEFAULT_TX_CONFIRM_TARGET;

/** Whether to spend unconfirmed change outputs (can be overridden with -spendzeroconfchange) */
bool bSpendZeroConfChange = true;

/** Whether to send transactions with minimal fees (legacy setting) */
bool fSendFreeTransactions = false;

/** Whether to pay at least the custom fee specified (can be overridden with -payatleastcustomfee) */
bool fPayAtLeastCustomFee = true;

/** Minimum value for transaction outputs (can be overridden with -mintxvalue) */
CAmount minTxValue = DEFAULT_MIN_TX_VALUE;

/** Whether to use replace-by-fee (RBF) for transactions */
bool fWalletRbf = DEFAULT_WALLET_RBF;

/**
 * @section Wallet State Variables
 * 
 * Variables that track wallet scanning progress and transaction management settings.
 */

/** Whether transaction deletion is enabled for wallet cleanup */
bool fTxDeleteEnabled = false;

/**
 * @brief Report a fatal wallet persistence failure and begin shutdown
 * @param message Operator-facing description of what could not be saved
 *
 * The dialog is raised before shutdown is requested. Callers hold cs_main,
 * cs_wallet or both, so the modal freezes the node until the operator has read
 * it. Requesting shutdown first would let the GUI's shutdown poll quit the
 * application, which closes every event loop on that thread - the dialog's
 * included - before anyone could read it.
 */
static void ReportWalletSaveFailure(const std::string& message)
{
    LogPrintf("Wallet persistence failure: %s\n", message);
    uiInterface.ThreadSafeMessageBox(message, _("Wallet error"), CClientUIInterface::MSG_ERROR);
    StartShutdown();
}

/** Whether conflicted transaction deletion is enabled */
bool fTxConflictDeleteEnabled = false;

/** Interval for transaction deletion operations */
int fDeleteInterval = DEFAULT_TX_DELETE_INTERVAL;

/** Number of blocks to retain transactions before deletion */
unsigned int fDeleteTransactionsAfterNBlocks = DEFAULT_TX_RETENTION_BLOCKS;

/** Number of recent transactions to always keep */
unsigned int fKeepLastNTransactions = DEFAULT_TX_RETENTION_LASTTX;

/** Recovery seed phrase for wallet restoration */
std::string recoverySeedPhrase = "";

/** BIP-39 language index (hd_seed::MnemonicLanguage) chosen by the user during restore */
uint32_t recoverySeedLangCode = 0;

/** Flag indicating if GUI is being used */
bool usingGUI = false;

/** Block height from which to start recovery scanning */
int recoveryHeight = 0;

/** Secure string for storing wallet passphrase during operations */
SecureString *strOpeningWalletPassphrase;

/**
 * Fees smaller than this (in satoshi) are considered zero fee (for transaction creation)
 * Override with -mintxfee
 */
CFeeRate CWallet::minTxFee = CFeeRate(1000);

/**
 * If fee estimation does not have enough data to provide estimates, use this fee instead.
 * Has no effect if not using fee estimation
 * Override with -fallbackfee
 */
CFeeRate CWallet::fallbackFee = CFeeRate(DEFAULT_FALLBACK_FEE);

/** Special hash value used to mark abandoned transactions */
const uint256 CMerkleTx::ABANDON_HASH(uint256S("0000000000000000000000000000000000000000000000000000000000000001"));

/** @defgroup mapWallet
 *
 * @{
 */

/**
 * @brief Comparator for sorting wallet transaction outputs by value
 * 
 * Used to sort transaction outputs based on their monetary value in ascending order.
 * This is useful for coin selection algorithms that prefer smaller or larger UTXOs.
 */
struct CompareValueOnly
{
    /**
     * @brief Compare two transaction output pairs by their value
     * @param t1 First pair containing (value, (transaction pointer, output index))
     * @param t2 Second pair containing (value, (transaction pointer, output index))
     * @return true if t1's value is less than t2's value
     */
    bool operator()(const pair<CAmount, pair<const CWalletTx*, unsigned int> >& t1,
                    const pair<CAmount, pair<const CWalletTx*, unsigned int> >& t2) const
    {
        return t1.first < t2.first;
    }
};

/**
 * @brief Convert JSOutPoint to string representation
 * @return String representation of the JSOutPoint including hash, js index, and n index
 */
std::string JSOutPoint::ToString() const
{
    return strprintf("JSOutPoint(%s, %d, %d)", hash.ToString().substr(0,10), js, n);
}

/**
 * @brief Convert COutput to string representation
 * @return String representation including transaction hash, output index, depth, and value
 */
std::string COutput::ToString() const
{
    return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString(), i, nDepth, FormatMoney(tx->vout[i].nValue));
}

/**
 * @brief Retrieve a wallet transaction by its hash
 * @param hash The transaction hash to look up
 * @return Pointer to the wallet transaction if found, nullptr otherwise
 * 
 * Thread-safe method that searches the wallet's transaction map for a specific transaction.
 * The wallet lock is acquired during the search operation.
 */
const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    LOCK(cs_wallet);
    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return NULL;
    return &(it->second);
}

/**
 * @section Shielded Address Generation
 * 
 * Functions for generating new shielded addresses using hierarchical deterministic
 * key derivation. These functions support Sprout, Sapling, and Ironwood protocols.
 */

/**
 * @brief Generate a new Sprout shielded payment address
 * @return A new Sprout payment address
 * @throws std::runtime_error if collision detected or key addition fails
 * 
 * Generates a random Sprout spending key and derives its payment address.
 * The key is stored in the wallet with metadata including creation time.
 * This method requires the wallet lock to be held.
 */

libzcash::SproutPaymentAddress CWallet::GenerateNewSproutZKey()
{
    AssertLockHeld(cs_wallet); // mapSproutZKeyMetadata

    // Only the wallet's owner creates addresses: an encrypted wallet must
    // be unlocked, even where the key could be derived without it.
    if (IsCrypted() && IsLocked())
        throw std::runtime_error("CWallet::GenerateNewSproutZKey(): the wallet is locked");

    auto k = SproutSpendingKey::random();
    auto addr = k.address();

    // Check for collision, even though it is unlikely to ever occur
    if (CCryptoKeyStore::HaveSproutSpendingKey(addr))
        throw std::runtime_error("CWallet::GenerateNewSproutZKey(): Collision detected");

    // Create new metadata
    int64_t nCreationTime = GetTime();
    mapSproutZKeyMetadata[addr] = CKeyMetadata(nCreationTime);

    if (!AddSproutZKey(k))
        throw std::runtime_error("CWallet::GenerateNewSproutZKey(): AddSproutZKey failed");
    return addr;
}

/**
 * @brief Generate a new Sapling shielded payment address
 * @return A new Sapling payment address
 * @throws std::runtime_error if HD seed not found, keypath derivation fails, or key addition fails
 * 
 * Generates a new Sapling spending key using hierarchical deterministic key derivation.
 * The key follows BIP44 derivation path: m/32'/coin_type'/account'
 * The first generated key (account 0) is set as the primary key for diversification.
 * Metadata including keypath and seed fingerprint is stored with the key.
 */

SaplingPaymentAddress CWallet::GenerateNewSaplingZKey()
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    // Only the wallet's owner creates addresses: an encrypted wallet must
    // be unlocked, even where the key could be derived without it.
    if (IsCrypted() && IsLocked())
        throw std::runtime_error("CWallet::GenerateNewSaplingZKey(): the wallet is locked");

    // Create new metadata
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // Try to get the seed
    HDSeed seed;
    if (!GetHDSeed(seed))
        throw std::runtime_error("CWallet::GenerateNewSaplingZKey(): HD seed not found");

    auto m = libzcash::SaplingExtendedSpendingKey::Master(seed, bip39Enabled);
    uint32_t bip44CoinType = Params().BIP44CoinType();

    // We use a fixed keypath scheme of m/32'/coin_type'/account'
    // Derive m/32'
    auto m_32h = m.Derive(32 | HARDENED_KEY_LIMIT);
    // Derive m/32'/coin_type'
    auto m_32h_cth = m_32h.Derive(bip44CoinType | HARDENED_KEY_LIMIT);

    // Derive account key at next index, skip keys already known to the wallet
    libzcash::SaplingExtendedSpendingKey xsk;
    do
    {
        xsk = m_32h_cth.Derive(hdChain.saplingAccountCounter | HARDENED_KEY_LIMIT);
        metadata.hdKeypath = "m/32'/" + std::to_string(bip44CoinType) + "'/" + std::to_string(hdChain.saplingAccountCounter) + "'";
        metadata.seedFp = hdChain.seedFp;

        //Set Primary key for diversification
        if (hdChain.saplingAccountCounter == 0) {
            SetPrimarySaplingSpendingKey(xsk);
        }

        // Increment childkey index
        hdChain.saplingAccountCounter++;
    } while (HaveSaplingSpendingKey(xsk.ToXFVK()));

    // Update the chain model in the database
    if (!WriteHDChainToDisk(hdChain))
        throw std::runtime_error("CWallet::GenerateNewSaplingZKey(): Writing HD chain model failed");

    SaplingIncomingViewingKey ivk;
    SaplingFullViewingKey fvk;
    xsk.expsk.DeriveFVK(&fvk);
    fvk.DeriveIVK(&ivk);
    mapSaplingSpendingKeyMetadata[ivk] = metadata;

    auto addr = xsk.DefaultAddress();
    if (!AddSaplingZKey(xsk)) {
        throw std::runtime_error("CWallet::GenerateNewSaplingZKey(): AddSaplingZKey failed");
    }

    // Register the internal change address in the address book immediately so
    // the Qt model shows it without needing a rescan or restart.
    libzcash::SaplingPaymentAddress changeAddr;
    if (xsk.ToXFVK().DefaultAddressInternal(&changeAddr)) {
        SetZAddressBook(changeAddr, "Sapling", "receive");
    }

    nTimeFirstKey = 1;
    // return default sapling payment address.
    return addr;
}

/**
 * @brief Generate a new Ironwood shielded payment address
 * @return A new Ironwood payment address
 * @throws std::runtime_error if HD seed not found, key derivation fails, or key addition fails
 * 
 * Generates a new Ironwood spending key using hierarchical deterministic key derivation.
 * The key follows a similar derivation path to Sapling: m/32'/coin_type'/account'
 * The first generated key (account 0) is set as the primary key for diversification.
 * Metadata including keypath and seed fingerprint is stored with the key.
 */
IronwoodPaymentAddress CWallet::GenerateNewIronwoodZKey(bool fLegacy)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    // Only the wallet's owner creates addresses: an encrypted wallet must
    // be unlocked, even where the key could be derived without it.
    if (IsCrypted() && IsLocked())
        throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): the wallet is locked");

    // Create new metadata
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // Try to get the seed
    HDSeed seed;
    if (!GetHDSeed(seed))
        throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): HD seed not found");

    auto master = libzcash::IronwoodExtendedSpendingKeyPirate::Master(seed, bip39Enabled);
    uint32_t bip44CoinType = Params().BIP44CoinType();

    // We use a fixed keypath scheme of m/32'/coin_type'/account'
    // Derive m/32'/coin_type'
    auto coinType = bip44CoinType;

    // Derive account key at next index, skip keys already known to the wallet
    libzcash::IronwoodExtendedSpendingKeyPirate xsk;
    libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;

    if (fLegacy) {
        // Legacy (pre-6.0.7, non-ZIP-32) accounts have no counter of their own - nothing new is
        // persisted for them: walk the accounts from 0 and take the first the wallet doesn't hold
        // yet. The ZIP-32 account counter and the primary key belong to the ZIP-32 accounts and
        // are left alone.
        uint32_t legacyAccount = 0;
        while (true) {
            if (legacyAccount >= (1u << 31)) {
                throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): no unused legacy account found");
            }
            auto account = legacyAccount++;
            auto xskOpt = master.Derive(coinType, account, /* fLegacy */ true);

            metadata.hdKeypath = "m/32'/" + std::to_string(coinType) + "'/" + std::to_string(account) + "'";
            metadata.seedFp = hdChain.seedFp;

            if (xskOpt == std::nullopt) {
                continue;
            }
            auto extfvkOpt = xskOpt.value().GetXFVK();
            if (extfvkOpt == std::nullopt) {
                continue;
            }
            if (HaveIronwoodSpendingKey(extfvkOpt.value())) {
                continue;
            }
            xsk = xskOpt.value();
            extfvk = extfvkOpt.value();
            break;
        }
    } else do
    {
        auto account = hdChain.ironwoodAccountCounter;
        auto xskOpt = master.Derive(coinType, account);

        metadata.hdKeypath = "m/32'/" + std::to_string(coinType) + "'/" + std::to_string(account) + "'";
        metadata.seedFp = hdChain.seedFp;

        // Set Primary key for diversification
        if (hdChain.ironwoodAccountCounter == 0) {
            if (xskOpt != std::nullopt) {
                SetPrimaryIronwoodSpendingKey(xskOpt.value());
            }
        }

        // Increment childkey index
        hdChain.ironwoodAccountCounter++;

        if (xskOpt == std::nullopt){
            continue;
        }
        xsk = xskOpt.value();

        auto extfvkOpt = xsk.GetXFVK();
        if (extfvkOpt == std::nullopt) {
            continue;
        }
        extfvk = extfvkOpt.value();

    } while (HaveIronwoodSpendingKey(extfvk));

    // Get external IVK and address
    IronwoodIncomingViewingKey ivk;
    IronwoodPaymentAddress address;

    if (!extfvk.fvk.DeriveIVK(&ivk) || !extfvk.fvk.DeriveDefaultAddress(&address)) {
        throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): Address Generation failed");
    }

    // Update the chain model in the database (a legacy key changes nothing in it)
    if (!fLegacy && !WriteHDChainToDisk(hdChain))
        throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): Writing HD chain model failed");

    // Populate metadata for external IVK
    mapIronwoodSpendingKeyMetadata[ivk] = metadata;

    if (!AddIronwoodZKey(xsk)) {
        throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): AddIronwoodZKey failed");
    }

    // Register the internal change address in the address book immediately so
    // the Qt model shows it without needing a rescan or restart.
    IronwoodPaymentAddress changeAddr;
    if (extfvk.fvk.DeriveDefaultAddressInternal(&changeAddr)) {
        SetZAddressBook(changeAddr, "Ironwood", "receive");
    }

    nTimeFirstKey = 1;
    // return default ironwood payment address.
    return address;
}

/**
 * @brief Generate a new Sapling diversified payment address
 * @return A new diversified Sapling payment address
 * @throws std::runtime_error if HD seed not found, key derivation fails, or address addition fails
 * 
 * Generates a diversified Sapling payment address from the primary spending key.
 * If no primary key exists, derives one from the HD seed using the default path.
 * Diversified addresses allow multiple payment addresses from a single spending key
 * for improved privacy. The function:
 * - Uses the primary Sapling spending key or derives one if needed
 * - Iterates through diversifier values to find an unused address
 * - Stores the new address and diversifier path in the wallet
 * - Returns the generated diversified payment address
 */
SaplingPaymentAddress CWallet::GenerateNewSaplingDiversifiedAddress()
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    // Only the wallet's owner creates addresses: an encrypted wallet must
    // be unlocked, even where the key could be derived without it.
    if (IsCrypted() && IsLocked())
        throw std::runtime_error("CWallet::GenerateNewSaplingDiversifiedAddress(): the wallet is locked");

    libzcash::SaplingExtendedSpendingKey extsk;
    if (primarySaplingSpendingKey == std::nullopt) {
        // Try to get the seed
        HDSeed seed;
        if (!GetHDSeed(seed))
            throw std::runtime_error("CWallet::GenerateNewSaplingDiversifiedAddress(): HD seed not found");

        auto m = libzcash::SaplingExtendedSpendingKey::Master(seed, bip39Enabled);
        uint32_t bip44CoinType = Params().BIP44CoinType();

        //Derive default key
        auto m_32h = m.Derive(32 | HARDENED_KEY_LIMIT);
        auto m_32h_cth = m_32h.Derive(bip44CoinType | HARDENED_KEY_LIMIT);
        extsk = m_32h_cth.Derive(0 | HARDENED_KEY_LIMIT);

        //Check of default spending key
        SaplingIncomingViewingKey ivk;
        libzcash::SaplingFullViewingKey fvk;
        extsk.expsk.DeriveFVK(&fvk);
        fvk.DeriveIVK(&ivk);
        libzcash::SaplingExtendedFullViewingKey extfvk;
        GetSaplingFullViewingKey(ivk, extfvk);
        if (!HaveSaplingSpendingKey(extfvk)) {

          //Set metadata
          int64_t nCreationTime = GetTime();
          CKeyMetadata metadata(nCreationTime);
          metadata.hdKeypath = "m/32'/" + std::to_string(bip44CoinType) + "'/0'";
          metadata.seedFp = hdChain.seedFp;
          mapSaplingSpendingKeyMetadata[ivk] = metadata;

          //Add Address to wallet
          auto addr = extsk.DefaultAddress();
          if (!AddSaplingZKey(extsk)) {
              throw std::runtime_error("CWallet::GenerateNewSaplingDiversifiedAddress(): AddSaplingZKey failed");
          }

          // Register the internal change address in the address book immediately so
          // the Qt model shows it without needing a rescan or restart.
          libzcash::SaplingPaymentAddress changeAddr;
          if (extsk.ToXFVK().DefaultAddressInternal(&changeAddr)) {
              SetZAddressBook(changeAddr, "Sapling", "receive");
          }

          //Return default address for default key
          return addr;
        } else {
            SetPrimarySaplingSpendingKey(extsk);
        }
    } else {
        extsk = primarySaplingSpendingKey.value();
    }

    SaplingIncomingViewingKey ivk;
    SaplingFullViewingKey fvk;
    extsk.expsk.DeriveFVK(&fvk);
    fvk.DeriveIVK(&ivk);
    SaplingPaymentAddress addr;
    blob88 diversifier;
    arith_uint88 div;

    //Initalize diversifier
    diversifier = ArithToUint88(div);

    //Get Last used diversifier if one exists
    for (auto entry : mapLastSaplingDiversifierPath) {
        if (entry.first == ivk) {
            diversifier = entry.second;
            div = UintToArith88(diversifier);
        }
    }

    bool found = false;
    do {
      addr = extsk.ToXFVK().Address(diversifier).value().second;
      if (!GetSaplingExtendedSpendingKey(addr, extsk)) {
          found = true;
          //Save last used diversifier by ivk
          if (!AddLastSaplingDiversifierUsed(ivk, diversifier)) {
              throw std::runtime_error("CWallet::GenerateNewSaplingDiversifiedAddress(): AddLastSaplingDiversifierUsed failed");
          }

      }

      //increment the diversifier
      div++;
      diversifier = ArithToUint88(div);

    }
    while (!found);

    //Add to wallet
    if (!AddSaplingIncomingViewingKey(ivk, addr)) {
        throw std::runtime_error("CWallet::GenerateNewSaplingDiversifiedAddress(): AddSaplingIncomingViewingKey failed");
    }

    //Add to wallet
    if (!AddSaplingDiversifiedAddress(addr, ivk, diversifier)) {
        throw std::runtime_error("CWallet::GenerateNewSaplingDiversifiedAddress(): AddSaplingDiversifiedAddress failed");
    }

    // return diversified sapling payment address
    return addr;
}

/**
 * @brief Generate a new Ironwood diversified payment address
 * @return A new diversified Ironwood payment address
 * @throws std::runtime_error if HD seed not found, key derivation fails, or address addition fails
 * 
 * Generates a diversified Ironwood payment address from the primary spending key.
 * If no primary key exists, derives one from the HD seed using the default path.
 * Diversified addresses allow multiple payment addresses from a single spending key
 * for improved privacy. The function:
 * - Uses the primary Ironwood spending key or derives one if needed
 * - Iterates through diversifier values to find an unused address
 * - Stores the new address and diversifier path in the wallet
 * - Returns the generated diversified payment address
 */
IronwoodPaymentAddress CWallet::GenerateNewIronwoodDiversifiedAddress(bool fLegacy)
{
    AssertLockHeld(cs_wallet); // mapIronwoodSpendingKeyMetadata

    // Only the wallet's owner creates addresses: an encrypted wallet must
    // be unlocked, even where the key could be derived without it.
    if (IsCrypted() && IsLocked())
        throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): the wallet is locked");

    libzcash::IronwoodExtendedSpendingKeyPirate extsk;
    libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;
    libzcash::IronwoodIncomingViewingKey ivk;
    libzcash::IronwoodPaymentAddress addr;

    if (fLegacy) {
        // Diversified addresses from the legacy (pre-6.0.7, non-ZIP-32) account key: the first
        // valid legacy account, the counterpart of the primary key for ZIP-32. Nothing about it
        // is persisted beyond the key itself, and the real primary key is not touched.
        int64_t nCreationTime = GetTime();
        CKeyMetadata metadata(nCreationTime);

        HDSeed seed;
        if (!GetHDSeed(seed))
            throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): HD seed not found");

        auto master = libzcash::IronwoodExtendedSpendingKeyPirate::Master(seed, bip39Enabled);
        uint32_t coinType = Params().BIP44CoinType();

        uint32_t legacyAccount = 0;
        while (true) {
            if (legacyAccount >= (1u << 31)) {
                throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): no valid legacy account found");
            }
            auto account = legacyAccount++;
            auto extskOpt = master.Derive(coinType, account, /* fLegacy */ true);

            metadata.hdKeypath = "m/32'/" + std::to_string(coinType) + "'/" + std::to_string(account) + "'";
            metadata.seedFp = hdChain.seedFp;

            if (extskOpt == std::nullopt) {
                continue;
            }
            extsk = extskOpt.value();

            auto extfvkOpt = extsk.GetXFVK();
            if (extfvkOpt == std::nullopt) {
                continue;
            }
            extfvk = extfvkOpt.value();

            IronwoodIncomingViewingKey ivkDerived;
            if (!extfvk.fvk.DeriveIVK(&ivkDerived)) {
                continue;
            }
            ivk = ivkDerived;

            if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
                continue;
            }
            break;
        }

        // First use of this legacy key: add it and return its default address, as the primary key does.
        if (!HaveIronwoodSpendingKey(extfvk)) {
            mapIronwoodSpendingKeyMetadata[ivk] = metadata;
            if (!AddIronwoodZKey(extsk)) {
                throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): AddIronwoodZKey failed");
            }

            IronwoodPaymentAddress changeAddr;
            if (extfvk.fvk.DeriveDefaultAddressInternal(&changeAddr)) {
                SetZAddressBook(changeAddr, "Ironwood", "receive");
            }
            return addr;
        }

    } else if (primaryIronwoodSpendingKey == std::nullopt) {

        // Create new metadata
        int64_t nCreationTime = GetTime();
        CKeyMetadata metadata(nCreationTime);

        // Try to get the seed
        HDSeed seed;
        if (!GetHDSeed(seed))
            throw std::runtime_error("CWallet::GenerateNewIronwoodZKey(): HD seed not found");

        auto master = libzcash::IronwoodExtendedSpendingKeyPirate::Master(seed, bip39Enabled);
        uint32_t bip44CoinType = Params().BIP44CoinType();

        // We use a fixed keypath scheme of m/32'/coin_type'/account'
        // Derive m/32'/coin_type'
        auto coinType = bip44CoinType;
        uint32_t accountCounter = 0;
        auto account = accountCounter;

        do {

            account = accountCounter;
            auto extskOpt = master.Derive(coinType, account);

            metadata.hdKeypath = "m/32'/" + std::to_string(coinType) + "'/" + std::to_string(account) + "'";
            metadata.seedFp = hdChain.seedFp;

            LogPrint("sensitive", "Ironwood Keypath %s\n", metadata.hdKeypath);

            // Increment childkey index
            accountCounter++;

            if (extskOpt == std::nullopt){
                continue;
            }
            extsk = extskOpt.value();

            auto extfvkOpt = extsk.GetXFVK();
            if (extfvkOpt == std::nullopt) {
                continue;
            }
            extfvk = extfvkOpt.value();

            IronwoodIncomingViewingKey ivkDerived;
            if (!extfvk.fvk.DeriveIVK(&ivkDerived)) {
                continue;
            }
            ivk = ivkDerived;

            if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
                continue;
            }

            break;
        } while (true);

        //Set first key found
        SetPrimaryIronwoodSpendingKey(extsk);

        //Return default address if the key does not exist in the wallet
        if (!HaveIronwoodSpendingKey(extfvk)) {
            mapIronwoodSpendingKeyMetadata[ivk] = metadata;
            if (!AddIronwoodZKey(extsk)) {
                throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): AddIronwoodZKey failed");
            }

            // Register the internal change address in the address book immediately so
            // the Qt model shows it without needing a rescan or restart.
            IronwoodPaymentAddress changeAddr;
            if (extfvk.fvk.DeriveDefaultAddressInternal(&changeAddr)) {
                SetZAddressBook(changeAddr, "Ironwood", "receive");
            }

            return addr;
        }

    } else {
        extsk = primaryIronwoodSpendingKey.value();
        extfvk = extsk.GetXFVK().value();
        IronwoodIncomingViewingKey ivkDerived;
        if (!extfvk.fvk.DeriveIVK(&ivkDerived)) {
            throw std::runtime_error("Failed to derive IVK from FVK");
        }
        ivk = ivkDerived;
    }

    blob88 diversifierIndex;
    arith_uint88 diversifierIndexCounter;

    //Initalize diversifier
    diversifierIndex = ArithToUint88(diversifierIndexCounter);

    //Get Last used diversifier if one exists
    for (auto entry : mapLastIronwoodDiversifierPath) {
        if (entry.first == ivk) {
            diversifierIndex = entry.second;
            diversifierIndexCounter = UintToArith88(diversifierIndex);
        }
    }

    bool found = false;
    do {
      if (extfvk.fvk.DeriveAddressFromIndex(&addr, diversifierIndex)) {
          if (!GetIronwoodExtendedSpendingKey(addr, extsk)) {
              found = true;
              //Save last used diversifier by ivk
              if (!AddLastIronwoodDiversifierUsed(ivk, diversifierIndex)) {
                  throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): AddLastIronwoodDiversifierUsed failed");
              }

          }
      }

      //increment the diversifier
      diversifierIndexCounter++;
      diversifierIndex = ArithToUint88(diversifierIndexCounter);

    }
    while (!found);

    //Add to wallet
    if (!AddIronwoodIncomingViewingKey(ivk, addr, KeyScope::External)) {
        throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): AddIronwoodIncomingViewingKey failed");
    }

    //Add to wallet
    if (!AddIronwoodDiversifiedAddress(addr, ivk, diversifierIndex)) {
        throw std::runtime_error("CWallet::GenerateNewIronwoodDiversifiedAddress(): AddIronwoodDiversifiedAddress failed");
    }

    // return diversified ironwood payment address
    return addr;
}

/**
 * @brief Set the primary Sapling spending key for diversified address generation
 * @param extsk The Sapling extended spending key to set as primary
 * @return true if successfully set and persisted, false otherwise
 * 
 * Sets the primary Sapling spending key used for generating diversified addresses.
 * This key serves as the base for creating multiple payment addresses from a single
 * spending key. If the wallet is encrypted, the key will be encrypted before storage.
 * Returns false if the wallet is encrypted and locked.
 */
bool CWallet::SetPrimarySaplingSpendingKey(
    const libzcash::SaplingExtendedSpendingKey &extsk)
{
      AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

      if (IsCrypted() && IsLocked()) {
          return false;
      }

      primarySaplingSpendingKey = extsk;

      if (!fFileBacked) {
          return true;
      }

      if (!IsCrypted()) {
          return CWalletDB(strWalletFile).WritePrimarySaplingSpendingKey(extsk);
      } else {

          std::vector<unsigned char> vchCryptedSecret;
          uint256 chash = extsk.ToXFVK().fvk.GetFingerprint();
          CKeyingMaterial vchSecret = SerializeForEncryptionInput(extsk);

          if (!EncryptSerializedWalletObjects(vchSecret, chash, vchCryptedSecret)) {
              LogPrintf("Encrypting Spending key failed!!!\n");
              return false;
          }

          return CWalletDB(strWalletFile).WriteCryptedPrimarySaplingSpendingKey(extsk, vchCryptedSecret);
      }

      return true;
}

/**
 * @brief Set the primary Ironwood spending key for diversified address generation
 * @param extsk The Ironwood extended spending key to set as primary
 * @return true if successfully set and persisted, false otherwise
 * 
 * Sets the primary Ironwood spending key used for generating diversified addresses.
 * This key serves as the base for creating multiple payment addresses from a single
 * spending key. If the wallet is encrypted, the key will be encrypted before storage.
 * Returns false if the wallet is encrypted and locked.
 */
bool CWallet::SetPrimaryIronwoodSpendingKey(
    const libzcash::IronwoodExtendedSpendingKeyPirate &extsk)
{
      AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

      if (IsCrypted() && IsLocked()) {
          return false;
      }

      primaryIronwoodSpendingKey = extsk;

      if (!fFileBacked) {
          return true;
      }

      if (!IsCrypted()) {
          return CWalletDB(strWalletFile).WritePrimaryIronwoodSpendingKey(extsk);
      } else {

          auto extfvkOpt = extsk.GetXFVK();
          if (extfvkOpt == std::nullopt) {
              LogPrintf("Setting encrypted primary spending key failed!!!\n");
              return false;
          }
          auto extfvk = extfvkOpt.value();

          std::vector<unsigned char> vchCryptedSecret;
          uint256 chash = extfvk.fvk.GetFingerprint();
          CKeyingMaterial vchSecret = SerializeForEncryptionInput(extsk);

          if (!EncryptSerializedWalletObjects(vchSecret, chash, vchCryptedSecret)) {
              LogPrintf("Encrypting Spending key failed!!!\n");
              return false;
          }

          return CWalletDB(strWalletFile).WriteCryptedPrimaryIronwoodSpendingKey(extsk, vchCryptedSecret);
      }

      return true;
}

/**
 * @brief Load an encrypted primary Sapling spending key from the database
 * @param extfvkFinger Fingerprint of the extended full viewing key for validation
 * @param vchCryptedSecret The encrypted spending key data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads the primary Sapling spending key from encrypted storage.
 * The fingerprint is used to validate the integrity of the decrypted key.
 * This function is called during wallet initialization when loading encrypted keys.
 */
bool CWallet::LoadCryptedPrimarySaplingSpendingKey(const uint256 &extfvkFinger, const std::vector<unsigned char> &vchCryptedSecret)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSerializedWalletObjects(vchCryptedSecret, extfvkFinger, vchSecret)) {
        LogPrintf("Decrypting Primary Spending Key failed!!!\n");
        return false;
    }

    libzcash::SaplingExtendedSpendingKey extsk;
    DeserializeFromDecryptionOutput(vchSecret, extsk);

    if (extsk.ToXFVK().fvk.GetFingerprint() != extfvkFinger) {
        LogPrintf("Decrypted Primary Spending Key fingerprint is invalid!!!\n");
        return false;
    }

    primarySaplingSpendingKey = extsk;
    return true;
}

/**
 * @brief Load an encrypted primary Ironwood spending key from the database
 * @param extfvkFinger Fingerprint of the extended full viewing key for validation
 * @param vchCryptedSecret The encrypted spending key data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads the primary Ironwood spending key from encrypted storage.
 * The fingerprint is used to validate the integrity of the decrypted key.
 * This function is called during wallet initialization when loading encrypted keys.
 */
bool CWallet::LoadCryptedPrimaryIronwoodSpendingKey(const uint256 &extfvkFinger, const std::vector<unsigned char> &vchCryptedSecret)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSerializedWalletObjects(vchCryptedSecret, extfvkFinger, vchSecret)) {
        LogPrintf("Decrypting Primary Ironwood Spending Key failed!!!\n");
        return false;
    }

    libzcash::IronwoodExtendedSpendingKeyPirate extsk;
    DeserializeFromDecryptionOutput(vchSecret, extsk);

    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt == std::nullopt) {
        LogPrintf("Decrypting primary ironwood spending key failed!!!\n");
        return false;
    }
    auto extfvk = extfvkOpt.value();

    if (extfvk.fvk.GetFingerprint() != extfvkFinger) {
        LogPrintf("Decrypted Primary Spending Key fingerprint is invalid!!!\n");
        return false;
    }

    primaryIronwoodSpendingKey = extsk;
    return true;
}

/**
 * @brief Add a Sapling extended spending key to the wallet
 * @param extsk The Sapling extended spending key to add
 * @return true if successfully added and persisted, false otherwise
 * 
 * Adds a Sapling spending key to both the in-memory keystore and wallet database.
 * For encrypted wallets, the key is encrypted before storage along with its metadata.
 * The function handles both file-backed and memory-only wallets. Returns false if
 * the wallet is encrypted and locked. Sets nTimeFirstKey to 1 since viewing keys
 * don't have birthday information.
 */
bool CWallet::AddSaplingZKey(
    const libzcash::SaplingExtendedSpendingKey &extsk)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata


    if (IsCrypted() && IsLocked()) {
        return false;
    }

    SaplingIncomingViewingKey ivk;
    extsk.ToXFVK().fvk.DeriveIVK(&ivk);

    if (!IsCrypted()) {
        if (!CCryptoKeyStore::AddSaplingSpendingKey(extsk)) {
            LogPrintf("Adding unencrypted Sapling Spending Key failed!!!\n");
            return false;
        }

        if (!fFileBacked) {
            return true;
        }   

        if(!CWalletDB(strWalletFile).WriteSaplingZKey(ivk, extsk, mapSaplingSpendingKeyMetadata[ivk])) {
            LogPrintf("Writing unencrypted Sapling Spending Key failed!!!\n");
            return false;
        }
    } else {
        
        if (!fFileBacked) {
            return true;
        }

        //Encrypt Sapling Extended Speding Key
        auto extfvk = extsk.ToXFVK();

        std::vector<unsigned char> vchCryptedSpendingKey;
        uint256 chash = extfvk.fvk.GetFingerprint();
        CKeyingMaterial vchSpendingKey = SerializeForEncryptionInput(extsk);

        if (!EncryptSerializedWalletObjects(vchSpendingKey, chash, vchCryptedSpendingKey)) {
            LogPrintf("Encrypting Sapling Spending Key failed!!!\n");
            return false;
        }

        //Encrypt metadata
        CKeyMetadata metadata = mapSaplingSpendingKeyMetadata[ivk];
        std::vector<unsigned char> vchCryptedMetaData;
        CKeyingMaterial vchMetaData = SerializeForEncryptionInput(metadata);
        if (!EncryptSerializedWalletObjects(vchMetaData, chash, vchCryptedMetaData)) {
            LogPrintf("Encrypting Sapling Spending Key metadata failed!!!\n");
            return false;
        }

        if (!CCryptoKeyStore::AddCryptedSaplingSpendingKey(extfvk, vchCryptedSpendingKey)) {
            LogPrintf("Adding encrypted Sapling Spending Key failed!!!\n");
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedSaplingZKey(extfvk, vchCryptedSpendingKey, vchCryptedMetaData)) {
            LogPrintf("Writing encrypted Sapling Spending Key failed!!!\n");
            return false;
        }
    }

    nTimeFirstKey = 1; // No birthday information for viewing keys.
    return true;
}

/**
 * @brief Add a mapping between Sapling payment address and incoming viewing key
 * @param ivk The Sapling incoming viewing key
 * @param addr The corresponding Sapling payment address
 * @return true if successfully added and persisted, false otherwise
 * 
 * Creates a mapping that allows the wallet to detect incoming transactions to
 * the specified Sapling address using the incoming viewing key. This is essential
 * for note decryption and balance calculation. For encrypted wallets, both the
 * address and key are encrypted before storage. Returns false if the wallet is
 * encrypted and locked.
 */
bool CWallet::AddSaplingIncomingViewingKey(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const libzcash::SaplingPaymentAddress &addr,
    KeyScope scope)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddSaplingIncomingViewingKey(ivk, addr, scope)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    // Only persist explicitly-registered external addresses; internal change
    // addresses are re-derived from the FVK on every wallet load.
    if (scope == KeyScope::Internal) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteSaplingPaymentAddress(ivk, addr);
    } else {

        std::vector<unsigned char> vchCryptedSecret;
        uint256 chash = HashWithFP(addr);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, ivk);

        if (!EncryptWalletDataSecret("csapzaddr", vchSecret, chash, vchCryptedSecret)) {
            LogPrintf("Encrypting Diversified Address failed!!!\n");
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedSaplingPaymentAddress(addr, chash, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Add a Sapling extended full viewing key to the wallet
 * @param extfvk The Sapling extended full viewing key to add
 * @return true if successfully added and persisted, false otherwise
 * 
 * Adds a Sapling extended full viewing key to both the in-memory keystore and
 * wallet database. This enables watch-only functionality for Sapling addresses,
 * allowing the wallet to detect incoming transactions without having the spending key.
 * For encrypted wallets, the viewing key is encrypted before storage using the
 * key's fingerprint as the encryption hash. Returns false if the wallet is
 * encrypted and locked.
 */
bool CWallet::AddSaplingExtendedFullViewingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    AssertLockHeld(cs_wallet);

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddSaplingExtendedFullViewingKey(extfvk)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteSaplingExtendedFullViewingKey(extfvk);
    } else {

        std::vector<unsigned char> vchCryptedSecret;
        uint256 chash = extfvk.fvk.GetFingerprint();
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(extfvk);

        if (!EncryptWalletDataSecret("csapextfvk", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedSaplingExtendedFullViewingKey(extfvk, vchCryptedSecret);
    }
}

/**
 * @brief Add a Sapling diversified address mapping to the wallet
 * @param addr The Sapling payment address (diversified address)
 * @param ivk The corresponding incoming viewing key
 * @param path The diversification path used to generate this address
 * @return true if successfully added and persisted, false otherwise
 * 
 * Creates a mapping between a diversified Sapling payment address and its
 * corresponding incoming viewing key and diversification path. This allows
 * the wallet to properly handle multiple addresses derived from the same
 * spending key. For encrypted wallets, the address data is encrypted before
 * storage. Returns false if the wallet is encrypted and locked.
 */
bool CWallet::AddSaplingDiversifiedAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const libzcash::SaplingIncomingViewingKey &ivk,
    const blob88 &path)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddSaplingDiversifiedAddress(addr, ivk, path)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteSaplingDiversifiedAddress(addr, ivk, path);
    }
    else {

        std::vector<unsigned char> vchCryptedSecret;
        uint256 chash = HashWithFP(addr);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, ivk, path);

        if (!EncryptWalletDataSecret("csapzdivaddr", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedSaplingDiversifiedAddress(addr, chash, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Add an Ironwood diversified address mapping to the wallet
 * @param addr The Ironwood payment address (diversified address)
 * @param ivk The corresponding incoming viewing key
 * @param path The diversification path used to generate this address
 * @return true if successfully added and persisted, false otherwise
 * 
 * Creates a mapping between a diversified Ironwood payment address and its
 * corresponding incoming viewing key and diversification path. This allows
 * the wallet to properly handle multiple addresses derived from the same
 * spending key. For encrypted wallets, the address data is encrypted before
 * storage. Returns false if the wallet is encrypted and locked.
 */
bool CWallet::AddIronwoodDiversifiedAddress(
    const libzcash::IronwoodPaymentAddress &addr,
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const blob88 &path)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddIronwoodDiversifiedAddress(addr, ivk, path)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteIronwoodDiversifiedAddress(addr, ivk, path);
    }
    else {

        std::vector<unsigned char> vchCryptedSecret;
        uint256 chash = HashWithFP(addr);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, ivk, path);

        if (!EncryptWalletDataSecret("cironzdivaddr", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedIronwoodDiversifiedAddress(addr, chash, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Store the last used Sapling diversifier for an incoming viewing key
 * @param ivk The Sapling incoming viewing key
 * @param path The diversifier path that was last used
 * @return true if successfully stored, false otherwise
 * 
 * Tracks the last diversifier used for a given incoming viewing key to ensure
 * that subsequent diversified address generation continues from where it left off.
 * This prevents reuse of diversifiers and maintains proper address generation
 * ordering. For encrypted wallets, the diversifier data is encrypted before storage.
 * Returns false if the wallet is encrypted and locked.
 */
bool CWallet::AddLastSaplingDiversifierUsed(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const blob88 &path)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddLastSaplingDiversifierUsed(ivk, path)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteLastSaplingDiversifierUsed(ivk, path);
    }
    else {

        uint256 chash = HashWithFP(ivk);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(ivk,path);
        std::vector<unsigned char> vchCryptedSecret;

        if (!EncryptWalletDataSecret("csapzlastdiv", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        return CWalletDB(strWalletFile).WriteLastCryptedSaplingDiversifierUsed(chash, ivk, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Store the last used Ironwood diversifier for an incoming viewing key
 * @param ivk The Ironwood incoming viewing key
 * @param path The diversifier path that was last used
 * @return true if successfully stored, false otherwise
 * 
 * Tracks the last diversifier used for a given incoming viewing key to ensure
 * that subsequent diversified address generation continues from where it left off.
 * This prevents reuse of diversifiers and maintains proper address generation
 * ordering. For encrypted wallets, the diversifier data is encrypted before storage.
 * Returns false if the wallet is encrypted and locked.
 */
bool CWallet::AddLastIronwoodDiversifierUsed(
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const blob88 &path)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddLastIronwoodDiversifierUsed(ivk, path)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteLastIronwoodDiversifierUsed(ivk, path);
    }
    else {

        uint256 chash = HashWithFP(ivk);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(ivk,path);
        std::vector<unsigned char> vchCryptedSecret;

        if (!EncryptWalletDataSecret("cironzlastdiv", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        return CWalletDB(strWalletFile).WriteLastCryptedIronwoodDiversifierUsed(chash, ivk, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Add an Ironwood extended spending key to the wallet
 * @param extsk The Ironwood extended spending key to add
 * @return true if successfully added and persisted, false otherwise
 * 
 * Adds an Ironwood spending key to both the in-memory keystore and wallet database.
 * The function extracts the extended full viewing key and incoming viewing key
 * from the spending key for proper storage organization. For encrypted wallets,
 * the key is encrypted before storage along with its metadata. Returns false if
 * the wallet is encrypted and locked, or if key extraction fails. Sets nTimeFirstKey
 * to 1 since viewing keys don't have birthday information.
 */
bool CWallet::AddIronwoodZKey(
    const libzcash::IronwoodExtendedSpendingKeyPirate &extsk)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata


    if (IsCrypted() && IsLocked()) {
        return false;
    }

    //Get IronwoodExtendedFullViewingKey
    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt == std::nullopt) {
        return false;
    }
    auto extfvk = extfvkOpt.value();

    //Get IronwoodIncomingViewingKey (external)
    IronwoodIncomingViewingKey ivk;
    if (!extfvk.fvk.DeriveIVK(&ivk)) {
        return false;
    }

    if (!IsCrypted()) {
        if (!CCryptoKeyStore::AddIronwoodSpendingKey(extsk)) {
            LogPrintf("Adding unencrypted Ironwood Spending Key failed!!!\n");
            return false;
        }

        if (!fFileBacked) {
            return true;
        }

        // Write spending key once (using external IVK as primary key)
        if(!CWalletDB(strWalletFile).WriteIronwoodZKey(ivk, extsk, mapIronwoodSpendingKeyMetadata[ivk])) {
            LogPrintf("Writing unencrypted Ironwood Spending Key failed!!!\n");
            return false;
        }
    } else {

        if (!fFileBacked) {
            return true;
        }

        //Encrypt Ironwood Extended Spending Key
        std::vector<unsigned char> vchCryptedSpendingKey;
        uint256 chash = extfvk.fvk.GetFingerprint();
        CKeyingMaterial vchSpendingKey = SerializeForEncryptionInput(extsk);

        if (!EncryptSerializedWalletObjects(vchSpendingKey, chash, vchCryptedSpendingKey)) {
            LogPrintf("Encrypting Ironwood Spending Key failed!!!\n");
            return false;
        }

        //Encrypt metadata
        CKeyMetadata metadata = mapIronwoodSpendingKeyMetadata[ivk];
        std::vector<unsigned char> vchCryptedMetaData;
        CKeyingMaterial vchMetaData = SerializeForEncryptionInput(metadata);
        if (!EncryptSerializedWalletObjects(vchMetaData, chash, vchCryptedMetaData)) {
            LogPrintf("Encrypting Ironwood Spending Key metadata failed!!!\n");
            return false;
        }

        if (!CCryptoKeyStore::AddCryptedIronwoodSpendingKey(extfvk, vchCryptedSpendingKey)) {
            LogPrintf("Adding encrypted Ironwood Spending Key failed!!!\n");
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedIronwoodZKey(extfvk, vchCryptedSpendingKey, vchCryptedMetaData)) {
            LogPrintf("Writing encrypted Ironwood Spending Key failed!!!\n");
            return false;
        }
    }

    nTimeFirstKey = 1; // No birthday information for viewing keys.
    return true;
}

/**
 * @brief Add an Ironwood extended full viewing key to the wallet
 * @param extfvk The Ironwood extended full viewing key to add
 * @return true if successfully added, false otherwise
 * 
 * Adds an Ironwood extended full viewing key to both the in-memory keystore
 * and persistent wallet database. If the wallet is encrypted, the key will
 * be encrypted before storage. The wallet must be unlocked for encrypted wallets.
 */
bool CWallet::AddIronwoodExtendedFullViewingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{
    AssertLockHeld(cs_wallet);

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddIronwoodExtendedFullViewingKey(extfvk)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteIronwoodFullViewingKey(extfvk);
    } else {
        std::vector<unsigned char> vchCryptedSecret;
        uint256 chash = extfvk.fvk.GetFingerprint();
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(extfvk);

        if (!EncryptWalletDataSecret("cironextfvk", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedIronwoodFullViewingKey(extfvk, vchCryptedSecret);
    }
}

/**
 * @brief Add an Ironwood incoming viewing key and payment address mapping to the wallet
 * @param ivk The Ironwood incoming viewing key
 * @param addr The corresponding Ironwood payment address
 * @return true if successfully added, false otherwise
 * 
 * Creates a mapping between an Ironwood payment address and its corresponding
 * incoming viewing key. This allows the wallet to detect incoming transactions
 * to the address. For encrypted wallets, both the address and key are encrypted
 * before storage.
 */
bool CWallet::AddIronwoodIncomingViewingKey(
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const libzcash::IronwoodPaymentAddress &addr,
    KeyScope scope)
{
    AssertLockHeld(cs_wallet);

    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddIronwoodIncomingViewingKey(ivk, addr, scope)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteIronwoodPaymentAddress(ivk, addr, scope);
    } else {

        std::vector<unsigned char> vchCryptedSecret;
        uint256 chash = HashWithFP(addr);
        uint8_t scopeValue = static_cast<uint8_t>(scope);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, ivk, scopeValue);

        if (!EncryptWalletDataSecret("cironzaddr", vchSecret, chash, vchCryptedSecret)) {
            LogPrintf("Encrypting Address failed!!!\n");
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedIronwoodPaymentAddress(addr, chash, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Rederive the correct scope for all Ironwood addresses in the wallet
 * @return true if all scopes were successfully rederived and updated, false otherwise
 * 
 * This function is used to fix wallets that were created before scope tracking was
 * implemented. It iterates through all Ironwood full viewing keys and derives both
 * external (scope 0) and internal (scope 1) IVKs from each FVK. Each address in the
 * wallet is then checked to determine which IVK it belongs to, and the correct scope
 * is updated in the database.
 * 
 * This is critical for proper change address detection and transaction scanning.
 * Should be called during wallet upgrade or when scope inconsistencies are detected.
 */
bool CWallet::RederiveIronwoodAddressScopes()
{
    AssertLockHeld(cs_wallet);
    
    LogPrintf("RederiveIronwoodAddressScopes: Starting scope validation for Ironwood addresses\n");
    
    // Build a map of IVK -> scope from all full viewing keys
    std::map<libzcash::IronwoodIncomingViewingKey, KeyScope> ivkScopeMap;
    
    // Process full viewing keys (includes spending keys, view-only keys, and watch-only keys)
    // Each FVK has both an external IVK (scope 0) and internal IVK (scope 1)
    for (const auto& [ivkWithScope, extfvk] : mapIronwoodFullViewingKeys) {
        // Derive external IVK (scope 0)
        IronwoodIncomingViewingKey ivkExternal;
        if (extfvk.fvk.DeriveIVK(&ivkExternal)) {
            ivkScopeMap[ivkExternal] = KeyScope::External;
            LogPrintf("RederiveIronwoodAddressScopes: Registered external IVK (scope: 0)\n");
        } else {
            LogPrintf("RederiveIronwoodAddressScopes: Failed to derive external IVK from FVK\n");
        }
        
        // Derive internal IVK (scope 1)
        IronwoodIncomingViewingKey ivkInternal;
        if (extfvk.fvk.DeriveIVKinternal(&ivkInternal)) {
            ivkScopeMap[ivkInternal] = KeyScope::Internal;
            LogPrintf("RederiveIronwoodAddressScopes: Registered internal IVK (scope: 1)\n");
        } else {
            LogPrintf("RederiveIronwoodAddressScopes: Failed to derive internal IVK from FVK\n");
        }
    }
    
    if (ivkScopeMap.empty()) {
        LogPrintf("RederiveIronwoodAddressScopes: No Ironwood keys found in wallet\n");
        return true; // Nothing to do
    }
    
    // Now update all addresses with their correct scope
    int updated = 0;
    int failed = 0;
    
    for (auto& [addr, ivkScopePair] : mapIronwoodIncomingViewingKeys) {
        const auto& currentIvk = ivkScopePair.first;
        KeyScope currentScope = ivkScopePair.second;
        
        // Look up the correct scope for this IVK
        auto it = ivkScopeMap.find(currentIvk);
        if (it == ivkScopeMap.end()) {
            LogPrintf("RederiveIronwoodAddressScopes: Warning - IVK not found in derived map, keeping current scope\n");
            continue;
        }
        
        KeyScope correctScope = it->second;
        
        // Update if scope differs
        if (currentScope != correctScope) {
            LogPrintf("RederiveIronwoodAddressScopes: Updating address scope from %d to %d\n", 
                     static_cast<int>(currentScope), static_cast<int>(correctScope));
            
            // Update in-memory map
            ivkScopePair.second = correctScope;
            
            // Update database
            if (fFileBacked) {
                if (!IsCrypted()) {
                    if (!CWalletDB(strWalletFile).WriteIronwoodPaymentAddress(currentIvk, addr, correctScope)) {
                        LogPrintf("RederiveIronwoodAddressScopes: Failed to write updated scope to database\n");
                        failed++;
                        continue;
                    }
                } else {
                    // For encrypted wallets, we need to re-encrypt with the new scope
                    std::vector<unsigned char> vchCryptedSecret;
                    uint256 chash = HashWithFP(addr);
                    uint8_t scopeValue = static_cast<uint8_t>(correctScope);
                    CKeyingMaterial vchSecret = SerializeForEncryptionInput(addr, currentIvk, scopeValue);
                    
                    if (!EncryptWalletDataSecret("cironzaddr", vchSecret, chash, vchCryptedSecret)) {
                        LogPrintf("RederiveIronwoodAddressScopes: Failed to encrypt address with new scope\n");
                        failed++;
                        continue;
                    }
                    
                    if (!CWalletDB(strWalletFile).WriteCryptedIronwoodPaymentAddress(addr, chash, vchCryptedSecret)) {
                        LogPrintf("RederiveIronwoodAddressScopes: Failed to write encrypted scope to database\n");
                        failed++;
                        continue;
                    }
                }
            }
            
            updated++;
        }
    }
    
    LogPrint("sensitive", "RederiveIronwoodAddressScopes: Complete - updated %d addresses, %d failed\n", updated, failed);
    
    return (failed == 0);
}

/**
 * @section Shielded Protocol Support Functions
 * 
 * Functions for managing shielded protocols including Sapling and Ironwood
 * note commitment trees, nullifier tracking, and protocol-specific operations.
 */

/**
 * @brief Get a loader for the Sapling note commitment tree
 * @return A SaplingWalletNoteCommitmentTreeLoader instance
 * 
 * Returns a loader that can be used to read a Sapling note commitment
 * tree from a stream into the Sapling wallet. This is used during
 * wallet synchronization and state restoration.
 */
SaplingWalletNoteCommitmentTreeLoader CWallet::GetSaplingNoteCommitmentTreeLoader() {
    return SaplingWalletNoteCommitmentTreeLoader(saplingWallet);
}

/**
 * @brief Get a loader for the Ironwood note commitment tree
 * @return An IronwoodWalletNoteCommitmentTreeLoader instance
 * 
 * Returns a loader that can be used to read an Ironwood note commitment
 * tree from a stream into the Ironwood wallet. This is used during
 * wallet synchronization and state restoration.
 */
IronwoodWalletNoteCommitmentTreeLoader CWallet::GetIronwoodNoteCommitmentTreeLoader() {
    return IronwoodWalletNoteCommitmentTreeLoader(ironwoodWallet);
}

/**
 * @brief Add a Sprout shielded spending key to the wallet
 * @param key The Sprout spending key to add
 * @return true if the key was successfully added, false otherwise
 * 
 * Adds the given Sprout spending key to both the keystore and wallet database.
 * If a viewing key already exists for this address, it will be removed since
 * the full spending key supersedes the viewing key. The function requires
 * wallet lock to be held and only persists to disk if the wallet is file-backed.
 */
bool CWallet::AddSproutZKey(const libzcash::SproutSpendingKey &key)
{
    AssertLockHeld(cs_wallet); // mapSproutZKeyMetadata
    auto addr = key.address();

    if (!CCryptoKeyStore::AddSproutSpendingKey(key))
        return false;

    // check if we need to remove from viewing keys
    if (HaveSproutViewingKey(addr))
        RemoveSproutViewingKey(key.viewing_key());

    if (!fFileBacked)
        return true;

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteZKey(addr,
                                                  key,
                                                  mapSproutZKeyMetadata[addr]);
    }
    return true;
}

/**
 * @brief Generate a new transparent (t-address) key pair for the wallet
 * @return The public key of the newly generated key pair
 * @throws std::runtime_error if key addition fails
 * 
 * Generates a new ECDSA key pair for transparent addresses. The type of key
 * (compressed or uncompressed) depends on wallet version capabilities.
 * The private key is stored in the wallet along with creation metadata,
 * and the public key is returned for address generation.
 * 
 * This function requires the wallet lock to be held and will update the
 * wallet's minimum version if compressed keys are used.
 */
CPubKey CWallet::GenerateNewKey()
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    // Only the wallet's owner creates addresses: an encrypted wallet must
    // be unlocked, even where the key could be derived without it.
    if (IsCrypted() && IsLocked())
        throw std::runtime_error("CWallet::GenerateNewKey(): the wallet is locked");
    
    // Use compressed public keys if wallet supports the feature
    bool fCompressed = CanSupportFeature(FEATURE_COMPRPUBKEY);

    // Generate a new private key
    CKey secret;
    secret.MakeNewKey(fCompressed);

    // Compressed public keys were introduced in version 0.6.0
    if (fCompressed)
        SetMinVersion(FEATURE_COMPRPUBKEY);

    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));

    // Create metadata for the new key
    int64_t nCreationTime = GetTime();
    mapKeyMetadata[pubkey.GetID()] = CKeyMetadata(nCreationTime);
    
    // Update first key timestamp if this is earlier
    if (!nTimeFirstKey || nCreationTime < nTimeFirstKey)
        nTimeFirstKey = nCreationTime;

    // Add the key pair to the wallet
    if (!AddKeyPubKey(secret, pubkey))
        throw std::runtime_error("CWallet::GenerateNewKey(): AddKey failed");
        
    return pubkey;
}

/**
 * @brief Add a private key and its corresponding public key to the wallet
 * @param secret The private key to add
 * @param pubkey The corresponding public key
 * @return true if successfully added, false otherwise
 * 
 * Adds a key pair to the wallet's key store and persistent storage.
 * This function handles both encrypted and unencrypted wallets, encrypting
 * the private key when necessary. It also removes any existing watch-only
 * entries for the same key and updates HD chain information if applicable.
 * 
 * The wallet must be unlocked if it is encrypted.
 */
bool CWallet::AddKeyPubKey(const CKey& secret, const CPubKey &pubkey)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    if (IsCrypted() && IsLocked()) {
        return false;
    }

    // Check if we need to remove from watch-only
    CScript script;
    script = GetScriptForDestination(pubkey.GetID());
    if (HaveWatchOnly(script))
        RemoveWatchOnly(script);


    if (!IsCrypted()) {
        if (!CCryptoKeyStore::AddKeyPubKey(secret, pubkey)) {
            LogPrintf("Adding Transparent Spending Key failed!!!\n");
            return false;
        }

        if (!fFileBacked) {
            return true;
        }

        if (!CWalletDB(strWalletFile).WriteKey(pubkey, secret.GetPrivKey(), mapKeyMetadata[pubkey.GetID()])) {
            LogPrintf("Writing Transparent Spending Key failed!!!\n");
            return false;
        }
    } else {

        if (!fFileBacked) {
            return true;
        }

        //Encrypt Key
        std::vector<unsigned char> vchCryptedSpendingKey;
        CKeyingMaterial vchSpendingKey(secret.begin(), secret.end());
        if (!EncryptSerializedWalletObjects(vchSpendingKey, pubkey.GetHash(), vchCryptedSpendingKey)) {
            LogPrintf("Encrypting Transparent Spending Key failed!!!\n");
            return false;
        }

        //Add to in-memory structures
        if (!CCryptoKeyStore::AddCryptedKey(pubkey, vchCryptedSpendingKey)) {
            LogPrintf("Adding encrypted Transparent Spending Key failed!!!\n");
            return false;
        }

        //Encrypt Key for saving to Disk
        std::vector<unsigned char> vchCryptedSpendingKeySave;
        uint256 chash = HashWithFP(pubkey);
        CKeyingMaterial vchSpendingKeySave = SerializeForEncryptionInput(pubkey, vchCryptedSpendingKey);
        if (!EncryptSerializedWalletObjects(vchSpendingKeySave, chash, vchCryptedSpendingKeySave)) {
            LogPrintf("Encrypting Transparent Spending Key for Disk failed!!!\n");
            return false;
        }

        //Encrypt metadata
        CKeyMetadata metadata = mapKeyMetadata[pubkey.GetID()];
        std::vector<unsigned char> vchCryptedMetaData;
        CKeyingMaterial vchMetaData = SerializeForEncryptionInput(pubkey, metadata);
        if (!EncryptSerializedWalletObjects(vchMetaData, chash, vchCryptedMetaData)) {
            LogPrintf("Encrypting Transparent Spending Key metadata failed!!!\n");
            return false;
        }

        //Write to Disk
        if (!CWalletDB(strWalletFile).WriteCryptedKey(pubkey, vchCryptedSpendingKeySave, chash, vchCryptedMetaData)) {
            LogPrintf("Writing encrypted Transparent Spending Key failed!!!\n");
            return false;
        }
    }
    return true;
}

/**
 * @section Key Loading and Database Functions
 * 
 * Functions for loading keys and addresses from the wallet database during
 * wallet initialization. These functions handle both encrypted and unencrypted
 * key material and populate the in-memory key stores.
 */

/**
 * @brief Load a transparent key pair into the wallet
 * @param key The private key to load
 * @param pubkey The corresponding public key
 * @return true if successfully loaded
 * 
 * Loads an existing key pair into the in-memory key store. This is typically
 * called during wallet initialization when reading keys from the database.
 */
bool CWallet::LoadKey(const CKey& key, const CPubKey &pubkey)
{
    return CCryptoKeyStore::AddKeyPubKey(key, pubkey);
}

/**
 * @brief Load an encrypted transparent key from the database
 * @param chash Hash identifier for the encrypted key
 * @param vchCryptedSecret The encrypted key material
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted transparent key into the in-memory key store.
 * The wallet must be unlocked for this operation to succeed. The hash is used
 * to verify the integrity of the decrypted key material.
 */
bool CWallet::LoadCryptedKey(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    AssertLockHeld(cs_wallet);
    if (IsLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptSerializedWalletObjects(vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    CPubKey vchPubKey;
    std::vector<unsigned char> vchCryptedSpendingKey;
    DeserializeFromDecryptionOutput(vchSecret, vchPubKey, vchCryptedSpendingKey);
    if (HashWithFP(vchPubKey) != chash) {
        return false;
    }

    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSpendingKey);
}

/**
 * @brief Add an encrypted Sprout spending key to the wallet
 * @param address The Sprout payment address
 * @param rk The receiving key component
 * @param vchCryptedSecret The encrypted spending key data
 * @return true if successfully added
 * 
 * Adds an encrypted Sprout spending key to both the in-memory key store and
 * persistent storage. This function is used during wallet encryption or when
 * loading encrypted keys from the database.
 */
bool CWallet::AddCryptedSproutSpendingKey(
    const libzcash::SproutPaymentAddress &address,
    const libzcash::ReceivingKey &rk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    if (!CCryptoKeyStore::AddCryptedSproutSpendingKey(address, rk, vchCryptedSecret))
        return false;
    if (!fFileBacked)
        return true;
    {
        LOCK(cs_wallet);
        if (pwalletdbEncryption) {
            return pwalletdbEncryption->WriteCryptedZKey(address,
                                                         rk,
                                                         vchCryptedSecret,
                                                         mapSproutZKeyMetadata[address]);
        } else {
            return CWalletDB(strWalletFile).WriteCryptedZKey(address,
                                                             rk,
                                                             vchCryptedSecret,
                                                             mapSproutZKeyMetadata[address]);
        }
    }
    return false;
}

/**
 * @brief Load metadata for a transparent key
 * @param pubkey The public key to associate metadata with
 * @param meta The key metadata containing creation time and other info
 * @return true if successfully loaded
 * 
 * Loads key metadata into the wallet's metadata map. Updates the wallet's
 * first key timestamp if this key is older than previously recorded keys.
 * This is typically called during wallet initialization.
 */
bool CWallet::LoadKeyMetadata(const CPubKey &pubkey, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    if (meta.nCreateTime && (!nTimeFirstKey || meta.nCreateTime < nTimeFirstKey))
        nTimeFirstKey = meta.nCreateTime;

    mapKeyMetadata[pubkey.GetID()] = meta;
    return true;
}

/**
 * @brief Load encrypted metadata for a transparent key
 * @param chash Hash identifier for the encrypted metadata
 * @param vchCryptedSecret The encrypted metadata
 * @param metadata[out] The decrypted metadata object
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads key metadata from encrypted storage. The wallet must
 * be unlocked for this operation. The metadata is then loaded using LoadKeyMetadata.
 */
bool CWallet::LoadCryptedKeyMetadata(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, CKeyMetadata &metadata)
{
    AssertLockHeld(cs_wallet);
    if (IsLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptSerializedWalletObjects(vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    CPubKey vchPubKey;
    DeserializeFromDecryptionOutput(vchSecret, vchPubKey, metadata);
    if (HashWithFP(vchPubKey) != chash) {
        return false;
    }

    return LoadKeyMetadata(vchPubKey, metadata);
}

/**
 * @brief Load metadata for a Sprout shielded key
 * @param addr The Sprout payment address
 * @param meta The key metadata containing creation time and other info
 * @return true if successfully loaded
 * 
 * Loads Sprout key metadata into the wallet's metadata map. Updates the wallet's
 * first key timestamp if this key is older than previously recorded keys.
 */
bool CWallet::LoadZKeyMetadata(const SproutPaymentAddress &addr, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapSproutZKeyMetadata
    if (meta.nCreateTime && (!nTimeFirstKey || meta.nCreateTime < nTimeFirstKey))
        nTimeFirstKey = meta.nCreateTime;

    mapSproutZKeyMetadata[addr] = meta;
    return true;
}

/**
 * @brief Load an encrypted Sprout spending key from the database
 * @param addr The Sprout payment address
 * @param rk The receiving key component
 * @param vchCryptedSecret The encrypted spending key data
 * @return true if successfully loaded
 * 
 * Loads an encrypted Sprout spending key into the in-memory key store.
 * This is typically called during wallet initialization when loading keys from disk.
 */
bool CWallet::LoadCryptedZKey(const libzcash::SproutPaymentAddress &addr, const libzcash::ReceivingKey &rk, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedSproutSpendingKey(addr, rk, vchCryptedSecret);
}

/**
 * @brief Load temporarily held encrypted Sapling metadata
 * @return true if successfully processed
 * 
 * Processes encrypted Sapling key metadata that was temporarily stored during
 * wallet loading. This function matches metadata to the appropriate viewing keys
 * and integrates it into the wallet's metadata maps. Called during wallet initialization
 * to handle cases where metadata is loaded before the corresponding keys.
 */
bool CWallet::LoadTempHeldCryptedData()
{
    AssertLockHeld(cs_wallet);

    std::map<uint256, libzcash::SaplingExtendedFullViewingKey> mapSaplingFingerPrints;

    // Get a map of all the Sapling full viewing key fingerprints
    for (map<libzcash::SaplingIncomingViewingKey, libzcash::SaplingExtendedFullViewingKey>::iterator it = mapSaplingFullViewingKeys.begin(); it != mapSaplingFullViewingKeys.end(); ++it) {
          libzcash::SaplingExtendedFullViewingKey extfvk = (*it).second;
          mapSaplingFingerPrints[extfvk.fvk.GetFingerprint()] = extfvk;
    }

    for (map<uint256, std::vector<unsigned char>>::iterator it = mapTempHoldCryptedSaplingMetadata.begin(); it != mapTempHoldCryptedSaplingMetadata.end(); ++it) {
        for (map<uint256, libzcash::SaplingExtendedFullViewingKey>::iterator iit = mapSaplingFingerPrints.begin(); iit != mapSaplingFingerPrints.end(); iit++) {
            if ((*it).first == (*iit).first) {

                libzcash::SaplingExtendedFullViewingKey extfvk = (*iit).second;
                uint256 chash = (*it).first;
                std::vector<unsigned char> vchCryptedSecret = (*it).second;

                CKeyingMaterial vchSecret;
                if (!DecryptSerializedWalletObjects(vchCryptedSecret, chash, vchSecret)) {
                    return false;
                }

                CKeyMetadata metadata;
                DeserializeFromDecryptionOutput(vchSecret, metadata);

                SaplingIncomingViewingKey ivk;
                extfvk.fvk.DeriveIVK(&ivk);
                if (!LoadSaplingZKeyMetadata(ivk, metadata)) {
                    return false;
                }

                continue;
            }
        }
    }
    mapTempHoldCryptedSaplingMetadata.clear();
    return true;
}

/**
 * @brief Load metadata for a Sapling shielded key
 * @param ivk The Sapling incoming viewing key
 * @param meta The key metadata containing creation time, keypath, and seed fingerprint
 * @return true if successfully loaded
 * 
 * Loads Sapling key metadata into the wallet's metadata map. Updates the wallet's
 * first key timestamp if this key is older than previously recorded keys. If the
 * seed fingerprint is empty (indicating a legacy key), sets nTimeFirstKey to 1.
 */
bool CWallet::LoadSaplingZKeyMetadata(const libzcash::SaplingIncomingViewingKey &ivk, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata
    if (meta.nCreateTime && (!nTimeFirstKey || meta.nCreateTime < nTimeFirstKey))
        nTimeFirstKey = meta.nCreateTime;

    if (meta.seedFp == uint256()) {
        nTimeFirstKey = 1;
    }

    mapSaplingSpendingKeyMetadata[ivk] = meta;
    return true;
}

/**
 * @brief Load metadata for an Ironwood shielded key
 * @param ivk The Ironwood incoming viewing key
 * @param meta The key metadata containing creation time, keypath, and seed fingerprint
 * @return true if successfully loaded
 * 
 * Loads Ironwood key metadata into the wallet's metadata map. Updates the wallet's
 * first key timestamp if this key is older than previously recorded keys. If the
 * seed fingerprint is empty (indicating a legacy key), sets nTimeFirstKey to 1.
 */
bool CWallet::LoadIronwoodZKeyMetadata(const libzcash::IronwoodIncomingViewingKey &ivk, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapSaplingSpendingKeyMetadata
    if (meta.nCreateTime && (!nTimeFirstKey || meta.nCreateTime < nTimeFirstKey))
        nTimeFirstKey = meta.nCreateTime;

    if (meta.seedFp == uint256()) {
        nTimeFirstKey = 1;
    }

    mapIronwoodSpendingKeyMetadata[ivk] = meta;
    return true;
}

/**
 * @brief Load a Sapling spending key into the wallet
 * @param key The Sapling extended spending key to load
 * @return true if successfully loaded
 * 
 * Loads a Sapling spending key into the in-memory key store. This is typically
 * called during wallet initialization when loading keys from the database.
 */
bool CWallet::LoadSaplingZKey(const libzcash::SaplingExtendedSpendingKey &key)
{
    return CCryptoKeyStore::AddSaplingSpendingKey(key);
}

/**
 * @brief Load an Ironwood spending key into the wallet
 * @param key The Ironwood extended spending key to load
 * @return true if successfully loaded
 * 
 * Loads an Ironwood spending key into the in-memory key store. This is typically
 * called during wallet initialization when loading keys from the database.
 */
bool CWallet::LoadIronwoodZKey(const libzcash::IronwoodExtendedSpendingKeyPirate &key)
{
    return CCryptoKeyStore::AddIronwoodSpendingKey(key);
}

/**
 * @brief Load an encrypted Sapling spending key from the database
 * @param chash Hash identifier for the encrypted key
 * @param vchCryptedSecret The encrypted spending key data
 * @param extfvk[out] The decrypted extended full viewing key
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Sapling spending key from the database.
 * The wallet must be unlocked for this operation. The hash is used to verify
 * the integrity of the decrypted key material by comparing fingerprints.
 */
bool CWallet::LoadCryptedSaplingZKey(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    AssertLockHeld(cs_wallet);
    if (IsLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptSerializedWalletObjects(vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::SaplingExtendedSpendingKey extsk;
    DeserializeFromDecryptionOutput(vchSecret, extsk);
    extfvk = extsk.ToXFVK();

    if(extfvk.fvk.GetFingerprint() != chash) {
        return false;
    }

     return CCryptoKeyStore::AddCryptedSaplingSpendingKey(extfvk, vchCryptedSecret);
}

/**
 * @brief Load an encrypted Ironwood spending key from the database
 * @param chash Hash identifier for the encrypted key
 * @param vchCryptedSecret The encrypted spending key data
 * @param extfvk[out] The decrypted extended full viewing key
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Ironwood spending key from the database.
 * The wallet must be unlocked for this operation. The hash is used to verify
 * the integrity of the decrypted key material by comparing fingerprints.
 */
bool CWallet::LoadCryptedIronwoodZKey(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{
    AssertLockHeld(cs_wallet);
    if (IsLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptSerializedWalletObjects(vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::IronwoodExtendedSpendingKeyPirate extsk;
    DeserializeFromDecryptionOutput(vchSecret, extsk);

    //Get ext viewingkey from ext spending key
    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt == std::nullopt) {
        return false;
    }
    extfvk = extfvkOpt.value();


    if(extfvk.fvk.GetFingerprint() != chash) {
        return false;
    }

     return CCryptoKeyStore::AddCryptedIronwoodSpendingKey(extfvk, vchCryptedSecret);
}

/**
 * @brief Load a Sapling extended full viewing key into the wallet
 * @param extfvk The Sapling extended full viewing key to load
 * @return true if successfully loaded
 * 
 * Loads a Sapling extended full viewing key into the in-memory key store.
 * This allows the wallet to detect incoming transactions without having
 * the spending key. Typically called during wallet initialization.
 */
bool CWallet::LoadSaplingFullViewingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    return CCryptoKeyStore::AddSaplingExtendedFullViewingKey(extfvk);
}

/**
 * @brief Load an Ironwood extended full viewing key into the wallet
 * @param extfvk The Ironwood extended full viewing key to load
 * @return true if successfully loaded
 * 
 * Loads an Ironwood extended full viewing key into the in-memory key store.
 * This allows the wallet to detect incoming transactions without having
 * the spending key. Typically called during wallet initialization.
 */
bool CWallet::LoadIronwoodFullViewingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{
    return CCryptoKeyStore::AddIronwoodExtendedFullViewingKey(extfvk);
}

/**
 * @brief Load an encrypted Sapling extended full viewing key
 * @param chash Hash identifier for the encrypted key
 * @param vchCryptedSecret The encrypted viewing key data
 * @param extfvk[out] The decrypted extended full viewing key
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Sapling extended full viewing key.
 * The wallet must be unlocked for this operation. Used for watch-only
 * functionality where spending keys are not available.
 */
bool CWallet::LoadCryptedSaplingExtendedFullViewingKey(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("csapextfvk", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    DeserializeFromDecryptionOutput(vchSecret, extfvk);
    if(extfvk.fvk.GetFingerprint() != chash) {
        return false;
    }

     return CCryptoKeyStore::AddSaplingExtendedFullViewingKey(extfvk);
}

/**
 * @brief Load an encrypted Ironwood extended full viewing key
 * @param chash Hash identifier for the encrypted key
 * @param vchCryptedSecret The encrypted viewing key data
 * @param extfvk[out] The decrypted extended full viewing key
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Ironwood extended full viewing key.
 * The wallet must be unlocked for this operation. Used for watch-only
 * functionality where spending keys are not available.
 */
bool CWallet::LoadCryptedIronwoodExtendedFullViewingKey(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{

    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cironextfvk", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    DeserializeFromDecryptionOutput(vchSecret, extfvk);
    if(extfvk.fvk.GetFingerprint() != chash) {
        return false;
    }

     return CCryptoKeyStore::AddIronwoodExtendedFullViewingKey(extfvk);
}

/**
 * @brief Load a Sapling payment address and incoming viewing key into the wallet
 * @param addr The Sapling payment address to load
 * @param ivk The corresponding incoming viewing key
 * @return true if successfully loaded
 * 
 * Loads a Sapling payment address and its corresponding incoming viewing key
 * into the wallet's in-memory key store. This is typically called during
 * wallet initialization when loading address mappings from the database.
 */
bool CWallet::LoadSaplingPaymentAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const libzcash::SaplingIncomingViewingKey &ivk)
{
    return CCryptoKeyStore::AddSaplingIncomingViewingKey(ivk, addr, KeyScope::External);
}

/**
 * @brief Load an Ironwood payment address and incoming viewing key into the wallet
 * @param addr The Ironwood payment address to load
 * @param ivk The corresponding incoming viewing key
 * @return true if successfully loaded
 * 
 * Loads an Ironwood payment address and its corresponding incoming viewing key
 * into the wallet's in-memory key store. This is typically called during
 * wallet initialization when loading address mappings from the database.
 */
bool CWallet::LoadIronwoodPaymentAddress(
    const libzcash::IronwoodPaymentAddress &addr,
    const libzcash::IronwoodIncomingViewingKey &ivk,
    KeyScope scope)
{
    // Use the persisted scope from database
    return CCryptoKeyStore::AddIronwoodIncomingViewingKey(ivk, addr, scope);
}

/**
 * @brief Load an encrypted Sapling payment address from the database
 * @param chash Hash identifier for the encrypted address data
 * @param vchCryptedSecret The encrypted address and viewing key data
 * @param addr[out] The decrypted Sapling payment address
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Sapling payment address and its corresponding
 * incoming viewing key from the database. The wallet must be unlocked for this
 * operation. The hash is used to verify the integrity of the decrypted data.
 */
bool CWallet::LoadCryptedSaplingPaymentAddress(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, libzcash::SaplingPaymentAddress& addr)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("csapzaddr", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::SaplingIncomingViewingKey ivk;
    DeserializeFromDecryptionOutput(vchSecret, addr, ivk);
    if(HashWithFP(addr) != chash) {
        return false;
    }

    return CCryptoKeyStore::AddSaplingIncomingViewingKey(ivk, addr);
}

/**
 * @brief Load an encrypted Ironwood payment address from the database
 * @param chash Hash identifier for the encrypted address data
 * @param vchCryptedSecret The encrypted address and viewing key data
 * @param addr[out] The decrypted Ironwood payment address
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Ironwood payment address and its corresponding
 * incoming viewing key from the database. The wallet must be unlocked for this
 * operation. The hash is used to verify the integrity of the decrypted data.
 */
bool CWallet::LoadCryptedIronwoodPaymentAddress(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret, libzcash::IronwoodPaymentAddress& addr)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cironzaddr", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    // Manually deserialize to handle backward compatibility
    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    libzcash::IronwoodIncomingViewingKey ivk;
    ss >> addr >> ivk;
    
    // Try to read scope if available (new format), otherwise default to External (old format)
    uint8_t scopeValue = static_cast<uint8_t>(KeyScope::External);
    try {
        if (!ss.empty()) {
            ss >> scopeValue;
        }
    } catch (...) {
        // Ignore error, use default External scope
    }
    
    if(HashWithFP(addr) != chash) {
        return false;
    }

    KeyScope scope = static_cast<KeyScope>(scopeValue);
    return CCryptoKeyStore::AddIronwoodIncomingViewingKey(ivk, addr, scope);
}

/**
 * @brief Load a Sapling diversified address into the wallet
 * @param addr The Sapling diversified payment address
 * @param ivk The corresponding incoming viewing key
 * @param path The diversification path used to generate this address
 * @return true if successfully loaded
 * 
 * Loads a Sapling diversified address mapping into the wallet's in-memory store.
 * This is typically called during wallet initialization when loading diversified
 * address data from the database.
 */
bool CWallet::LoadSaplingDiversifiedAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const libzcash::SaplingIncomingViewingKey &ivk,
    const blob88 &path)
{
    return CCryptoKeyStore::AddSaplingDiversifiedAddress(addr, ivk, path);
}

/**
 * @brief Load an Ironwood diversified address into the wallet
 * @param addr The Ironwood diversified payment address
 * @param ivk The corresponding incoming viewing key
 * @param path The diversification path used to generate this address
 * @return true if successfully loaded
 * 
 * Loads an Ironwood diversified address mapping into the wallet's in-memory store.
 * This is typically called during wallet initialization when loading diversified
 * address data from the database.
 */
bool CWallet::LoadIronwoodDiversifiedAddress(
    const libzcash::IronwoodPaymentAddress &addr,
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const blob88 &path)
{
    return CCryptoKeyStore::AddIronwoodDiversifiedAddress(addr, ivk, path);
}

/**
 * @brief Load an encrypted Sapling diversified address from the database
 * @param chash Hash identifier for the encrypted address data
 * @param vchCryptedSecret The encrypted diversified address data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Sapling diversified address mapping from
 * the database. The wallet must be unlocked for this operation. The address,
 * incoming viewing key, and diversification path are all recovered from the
 * encrypted data.
 */
bool CWallet::LoadCryptedSaplingDiversifiedAddress(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("csapzdivaddr", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::SaplingPaymentAddress addr;
    libzcash::SaplingIncomingViewingKey ivk;
    blob88 path;
    DeserializeFromDecryptionOutput(vchSecret, addr, ivk, path);
    if(HashWithFP(addr) != chash) {
        return false;
    }

    return CCryptoKeyStore::AddSaplingDiversifiedAddress(addr, ivk, path);
}

/**
 * @brief Load an encrypted Ironwood diversified address from the database
 * @param chash Hash identifier for the encrypted address data
 * @param vchCryptedSecret The encrypted diversified address data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted Ironwood diversified address mapping from
 * the database. The wallet must be unlocked for this operation. The address,
 * incoming viewing key, and diversification path are all recovered from the
 * encrypted data.
 */
bool CWallet::LoadCryptedIronwoodDiversifiedAddress(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cironzdivaddr", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::IronwoodPaymentAddress addr;
    libzcash::IronwoodIncomingViewingKey ivk;
    blob88 path;
    DeserializeFromDecryptionOutput(vchSecret, addr, ivk, path);
    if(HashWithFP(addr) != chash) {
        return false;
    }

    return CCryptoKeyStore::AddIronwoodDiversifiedAddress(addr, ivk, path);
}

/**
 * @brief Load the last used Sapling diversifier for an incoming viewing key
 * @param ivk The Sapling incoming viewing key
 * @param path The diversifier path that was last used
 * @return true if successfully loaded
 * 
 * Loads the last used diversifier path for a Sapling incoming viewing key.
 * This is used to continue generating addresses from where the wallet left off.
 */
bool CWallet::LoadLastSaplingDiversifierUsed(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const blob88 &path)
{
    return CCryptoKeyStore::AddLastSaplingDiversifierUsed(ivk, path);
}

/**
 * @brief Load the last used Ironwood diversifier for an incoming viewing key
 * @param ivk The Ironwood incoming viewing key
 * @param path The diversifier path that was last used
 * @return true if successfully loaded
 * 
 * Loads the last used diversifier path for an Ironwood incoming viewing key.
 * This is used to continue generating addresses from where the wallet left off.
 */
bool CWallet::LoadLastIronwoodDiversifierUsed(
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const blob88 &path)
{
    return CCryptoKeyStore::AddLastIronwoodDiversifierUsed(ivk, path);
}

/**
 * @brief Load an encrypted last used Sapling diversifier from database
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted diversifier data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads the last used diversifier path for a Sapling incoming
 * viewing key. The encrypted data contains both the IVK and diversifier path.
 */
bool CWallet::LoadLastCryptedSaplingDiversifierUsed(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("csapzlastdiv", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::SaplingIncomingViewingKey ivk;
    blob88 path;
    DeserializeFromDecryptionOutput(vchSecret, ivk, path);
    if (HashWithFP(ivk) != chash) {
        return false;
    }

    return LoadLastSaplingDiversifierUsed(ivk, path);
}

/**
 * @brief Load an encrypted last used Ironwood diversifier from database
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted diversifier data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads the last used diversifier path for an Ironwood incoming
 * viewing key. The encrypted data contains both the IVK and diversifier path.
 */
bool CWallet::LoadLastCryptedIronwoodDiversifierUsed(const uint256 &chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cironzlastdiv", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    libzcash::IronwoodIncomingViewingKey ivk;
    blob88 path;
    DeserializeFromDecryptionOutput(vchSecret, ivk, path);
    if (HashWithFP(ivk) != chash) {
        return false;
    }

    return LoadLastIronwoodDiversifierUsed(ivk, path);
}

/**
 * @brief Load a Sprout spending key into the keystore
 * @param key The Sprout spending key to load
 * @return true if successfully loaded
 * 
 * Loads a Sprout spending key into the in-memory keystore. This is typically
 * called during wallet initialization when reading keys from the database.
 */
bool CWallet::LoadZKey(const libzcash::SproutSpendingKey &key)
{
    return CCryptoKeyStore::AddSproutSpendingKey(key);
}

/**
 * @brief Add a Sprout viewing key to the wallet
 * @param vk The Sprout viewing key to add
 * @return true if successfully added
 * 
 * Adds a Sprout viewing key to both the keystore and database. Viewing keys
 * allow watching for incoming transactions without spending capability.
 * Sets first key time to 1 since viewing keys don't have birthday info.
 */
bool CWallet::AddSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    if (!CCryptoKeyStore::AddSproutViewingKey(vk)) {
        return false;
    }
    nTimeFirstKey = 1; // No birthday information for viewing keys.
    if (!fFileBacked) {
        return true;
    }
    return CWalletDB(strWalletFile).WriteSproutViewingKey(vk);
}

/**
 * @brief Remove a Sprout viewing key from the wallet
 * @param vk The Sprout viewing key to remove
 * @return true if successfully removed
 * 
 * Removes the Sprout viewing key from both the keystore and database.
 * Requires wallet lock to be held.
 */
bool CWallet::RemoveSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveSproutViewingKey(vk)) {
        return false;
    }
    if (fFileBacked) {
        if (!CWalletDB(strWalletFile).EraseSproutViewingKey(vk)) {
            return false;
        }
    }

    return true;
}

/**
 * @brief Load a Sprout viewing key into the keystore
 * @param vk The Sprout viewing key to load
 * @return true if successfully loaded
 * 
 * Loads a Sprout viewing key into the in-memory keystore. This is typically
 * called during wallet initialization when reading keys from the database.
 */
bool CWallet::LoadSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    return CCryptoKeyStore::AddSproutViewingKey(vk);
}

/**
 * @brief Add a redeem script to the wallet
 * @param redeemScript The script to add
 * @return true if successfully added
 * 
 * Adds a redeem script to the wallet's script store and persists it to disk.
 * Redeem scripts are used for P2SH (Pay-to-Script-Hash) addresses.
 * Returns false if wallet is encrypted and locked.
 */
bool CWallet::AddCScript(const CScript& redeemScript)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddCScript(redeemScript))
        return false;

    if (!fFileBacked)
        return true;

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteCScript(Hash160(redeemScript), redeemScript);
    }
    else {
      uint160 scriptId = Hash160(redeemScript);

      uint256 chash = HashWithFP(*(const CScriptBase*)(&redeemScript));

      CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
      ss << *(const CScriptBase*)(&redeemScript);
      CKeyingMaterial vchSecret(ss.begin(), ss.end());

      std::vector<unsigned char> vchCryptedSecret;
      if (!EncryptWalletDataSecret("ccscript", vchSecret, chash, vchCryptedSecret)) {
          LogPrintf("Encrypting CScripts  failed!!!\n");
          return false;
      }

      return CWalletDB(strWalletFile).WriteCryptedCScript(chash, scriptId, vchCryptedSecret);

    }

    return true;

}

/**
 * @brief Load a redeem script into the wallet
 * @param redeemScript The script to load
 * @return true if successfully loaded
 * 
 * Loads a redeem script into the in-memory script store. Includes validation
 * to prevent loading scripts that exceed maximum size limits. This is typically
 * called during wallet initialization when reading scripts from the database.
 */
bool CWallet::LoadCScript(const CScript& redeemScript)
{
    /* A sanity check was added in pull #3843 to avoid adding redeemScripts
     * that never can be redeemed. However, old wallets may still contain
     * these. Do not add them to the wallet and warn. */
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        std::string strAddr = EncodeDestination(CScriptID(redeemScript));
        LogPrintf("%s: Warning: This wallet contains a redeemScript of size %i which exceeds maximum size %i thus can never be redeemed. Do not use address %s.\n",
            __func__, redeemScript.size(), MAX_SCRIPT_ELEMENT_SIZE, strAddr);
        return true;
    }

    return CCryptoKeyStore::AddCScript(redeemScript);
}

/**
 * @brief Load an encrypted redeem script from the database
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted script data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted redeem script from the wallet database.
 * Returns false if wallet is locked or decryption fails.
 */
bool CWallet::LoadCryptedCScript(const uint256 &chash, std::vector<unsigned char> &vchCryptedSecret)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("ccscript", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    CScript redeemScript;
    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> *(CScriptBase*)(&redeemScript);
    if (HashWithFP(*(const CScriptBase*)(&redeemScript)) != chash) {
        return false;
    }

    return LoadCScript(redeemScript);
}

/**
 * @brief Add a watch-only address to the wallet
 * @param dest The script/address to watch
 * @return true if successfully added
 * 
 * Adds a watch-only address to the wallet, allowing monitoring of transactions
 * without spending capability. Sets first key time to 1 since watch-only
 * addresses don't have birthday info. Notifies UI of the change and persists
 * to disk if wallet is file-backed.
 */
bool CWallet::AddWatchOnly(const CScript &dest)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    if (!CCryptoKeyStore::AddWatchOnly(dest))
        return false;

    nTimeFirstKey = 1; // No birthday information for watch-only keys.
    NotifyWatchonlyChanged(true);

    if (!fFileBacked)
        return true;

    if (!IsCrypted()) {
        return CWalletDB(strWalletFile).WriteWatchOnly(dest);
    } else {
        uint256 chash = HashWithFP(*(const CScriptBase*)(&dest));

        CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << *(const CScriptBase*)(&dest);
        CKeyingMaterial vchSecret(ss.begin(), ss.end());

        std::vector<unsigned char> vchCryptedSecret;
        if (!EncryptWalletDataSecret("cwatchs", vchSecret, chash, vchCryptedSecret)) {
            LogPrintf("Encrypting watch-only address failed!!!\n");
            return false;
        }

        return CWalletDB(strWalletFile).WriteCryptedWatchOnly(chash, dest, vchCryptedSecret);

    }

    return true;
}

/**
 * @brief Remove a watch-only address from the wallet
 * @param dest The script/address to stop watching
 * @return true if successfully removed
 * 
 * Removes a watch-only address from both keystore and database.
 * Updates UI notification if no watch-only addresses remain.
 * Requires wallet lock to be held.
 */
bool CWallet::RemoveWatchOnly(const CScript &dest)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveWatchOnly(dest))
        return false;
    if (!HaveWatchOnly())
        NotifyWatchonlyChanged(false);
    if (fFileBacked)
        if (!CWalletDB(strWalletFile).EraseWatchOnly(dest))
            return false;

    return true;
}

/**
 * @brief Load a watch-only address into the wallet
 * @param dest The script/address to load
 * @return true if successfully loaded
 * 
 * Loads a watch-only address into the in-memory keystore. This is typically
 * called during wallet initialization when reading addresses from the database.
 */
bool CWallet::LoadWatchOnly(const CScript &dest)
{
    return CCryptoKeyStore::AddWatchOnly(dest);
}

/**
 * @brief Load an encrypted watch-only address from the database
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted address data
 * @return true if successfully decrypted and loaded
 * 
 * Decrypts and loads an encrypted watch-only address from the wallet database.
 * Returns false if wallet is locked or decryption fails.
 */
bool CWallet::LoadCryptedWatchOnly(const uint256 &chash, std::vector<unsigned char> &vchCryptedSecret)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cwatchs", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    CScript dest;
    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> *(CScriptBase*)(&dest);
    if (HashWithFP(*(const CScriptBase*)(&dest)) != chash) {
        return false;
    }

    return LoadWatchOnly(dest);
}

/**
 * @brief Load a Sapling watch-only extended full viewing key
 * @param extfvk The Sapling extended full viewing key to load
 * @return true if successfully loaded
 * 
 * Loads a Sapling extended full viewing key for watch-only functionality.
 * This allows monitoring of Sapling transactions without spending capability.
 * Notifies UI of the change when successful.
 */
bool CWallet::LoadSaplingWatchOnly(const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    if (CCryptoKeyStore::AddSaplingWatchOnly(extfvk)) {
        NotifyWatchonlyChanged(true);
        return true;
    }

    return false;
}

/**
 * @brief Load an Ironwood watch-only extended full viewing key
 * @param extfvk The Ironwood extended full viewing key to load
 * @return true if successfully loaded
 * 
 * Loads an Ironwood extended full viewing key for watch-only functionality.
 * This allows monitoring of Ironwood transactions without spending capability.
 * Notifies UI of the change when successful.
 */
bool CWallet::LoadIronwoodWatchOnly(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{
    if (CCryptoKeyStore::AddIronwoodWatchOnly(extfvk)) {
        NotifyWatchonlyChanged(true);
        return true;
    }

    return false;
}

/**
 * @section Wallet Encryption and Unlocking Functions
 * 
 * Functions for managing wallet encryption, unlocking, and password operations.
 * These functions handle the cryptographic operations needed to protect private keys.
 */

//! Why a passphrase could not be checked at all. Deriving the key fails only
//! for reasons unrelated to the passphrase, so it must not be reported as wrong.
static std::string KeyDerivationFailure()
{
    return _("Unable to derive the wallet key from the passphrase, so the passphrase was not checked. The system may be low on memory, or the wallet's key record may be damaged; see debug.log.");
}

//! Why a correct passphrase still could not open the wallet. A wrong passphrase
//! decrypts the master key to its exact size only by a 2^-128 chance, so a
//! master key that decrypts cleanly while the seed or keys under it do not
//! means the wallet is damaged, not that the passphrase is wrong.
static bool MasterKeyDecryptedCleanly(const CKeyingMaterial& vMasterKey)
{
    return vMasterKey.size() == WALLET_CRYPTO_KEY_SIZE;
}

static std::string DamagedWalletFailure()
{
    return _("The passphrase is correct, but the wallet's seed or keys could not be decrypted with it. The wallet file may be damaged; restore it from a backup or from its recovery phrase. See debug.log.");
}

/**
 * @brief Open (unlock) an encrypted wallet using the provided passphrase
 * @param strWalletPassphrase The wallet encryption passphrase
 * @return true if wallet was successfully unlocked
 * 
 * Attempts to unlock an encrypted wallet by trying the passphrase against
 * all stored master keys. When successful, decrypts the master key and
 * stores the passphrase for session use. This function tries each master
 * key until one succeeds or all fail.
 */
bool CWallet::OpenWallet(const SecureString& strWalletPassphrase)
{
    std::string strFailReason;
    return OpenWallet(strWalletPassphrase, strFailReason);
}

bool CWallet::OpenWallet(const SecureString& strWalletPassphrase, std::string& strFailReason)
{
    strFailReason.clear();
    CCrypter crypter;
    CKeyingMaterial vMasterKey;
    bool fMasterKeyDecrypted = false;

    {
        LOCK(cs_wallet);
        // Opening holds the seed in memory in a different form from the one
        // on disk, so an open wallet can't be opened again; its seed would no
        // longer read as a stored seed record.
        if (IsCrypted() && !IsWalletDataLocked()) {
            strFailReason = _("The wallet is already open. Unlock it instead of opening it again.");
            return false;
        }
        BOOST_FOREACH(const MasterKeyMap::value_type& pMasterKey, mapMasterKeys)
        {
            if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod)) {
                LogPrintf("OpenWallet: key derivation failed (method %u)\n", pMasterKey.second.nDerivationMethod);
                strFailReason = KeyDerivationFailure();
                return false;
            }
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey))
                continue; // try another master key
            if (MasterKeyDecryptedCleanly(vMasterKey)) {
                fMasterKeyDecrypted = true;
            }
            if (CCryptoKeyStore::OpenWallet(vMasterKey)) {
                strOpeningWalletPassphrase = new SecureString(strWalletPassphrase);
                return true;
            }
        }
    }
    if (fMasterKeyDecrypted) {
        LogPrintf("OpenWallet: the passphrase decrypted the master key, but the wallet's seed did not decrypt under it\n");
        strFailReason = DamagedWalletFailure();
    }
    return false;
}

bool CWallet::Lock()
{
    LOCK(cs_wallet);
    return CCryptoKeyStore::Lock();
}

/**
 * @brief Unlock an encrypted wallet using the provided passphrase
 * @param strWalletPassphrase The wallet encryption passphrase
 * @return true if wallet was successfully unlocked
 * 
 * Attempts to unlock an encrypted wallet by trying the passphrase against
 * all stored master keys. When successful, decrypts the master key and
 * derives the operational key. The unlocked state allows access to
 * private keys for transaction signing and key operations.
 * 
 * This function is thread-safe and will try all available master keys
 * until one succeeds or all fail.
 */
bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    std::string strFailReason;
    return Unlock(strWalletPassphrase, strFailReason);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase, std::string& strFailReason)
{
    strFailReason.clear();
    CCrypter crypter;
    CKeyingMaterial vMasterKey;
    bool fMasterKeyDecrypted = false;

    {
        LOCK(cs_wallet);
        BOOST_FOREACH(const MasterKeyMap::value_type& pMasterKey, mapMasterKeys)
        {
            if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod)) {
                LogPrintf("Unlock: key derivation failed (method %u)\n", pMasterKey.second.nDerivationMethod);
                strFailReason = KeyDerivationFailure();
                return false;
            }
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey))
                continue; // try another master key
            if (MasterKeyDecryptedCleanly(vMasterKey)) {
                fMasterKeyDecrypted = true;
            }
            // Nothing waits for the unlock to be saved: the wallet saves under
            // its operational key while locked too.
            if (CCryptoKeyStore::Unlock(vMasterKey)) {
                return true;
            }
        }
    }
    if (fMasterKeyDecrypted) {
        LogPrintf("Unlock: the passphrase decrypted the master key, but the wallet's seed or keys did not decrypt under it\n");
        strFailReason = DamagedWalletFailure();
    }
    return false;
}

/**
 * @brief Change the wallet encryption passphrase
 * @param strOldWalletPassphrase The current wallet passphrase
 * @param strNewWalletPassphrase The new wallet passphrase
 * @return true if passphrase was successfully changed
 * 
 * Changes the wallet encryption passphrase by decrypting all master keys
 * with the old passphrase and re-encrypting them with the new one. The
 * wallet is temporarily locked during this operation for security.
 * 
 * This is a critical security operation that updates all encrypted data
 * in the wallet database. If the operation fails partway through, the
 * wallet state may be inconsistent and require recovery from backup.
 */
bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    std::string strFailReason;
    return ChangeWalletPassphrase(strOldWalletPassphrase, strNewWalletPassphrase, strFailReason);
}

bool CWallet::WriteMasterKeyRecord(unsigned int nID, const CMasterKey& kMasterKey)
{
    return CWalletDB(strWalletFile).WriteMasterKey(nID, kMasterKey);
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase, std::string& strFailReason)
{
    strFailReason.clear();
    bool fWasLocked = IsLocked();

    {
        LOCK(cs_wallet);
        Lock();
        // However this returns, including by an exception, a wallet that was
        // locked is locked again.
        struct RelockOnExit {
            CWallet* pwallet;
            bool fRelock;
            ~RelockOnExit()
            {
                if (fRelock) {
                    pwallet->Lock();
                }
            }
        } relock{this, fWasLocked};

        CCrypter crypter;
        CKeyingMaterial vMasterKey;
        bool fMasterKeyDecrypted = false;
        BOOST_FOREACH(MasterKeyMap::value_type& pMasterKey, mapMasterKeys)
        {
            if (!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod)) {
                LogPrintf("ChangeWalletPassphrase: key derivation failed (method %u)\n", pMasterKey.second.nDerivationMethod);
                strFailReason = KeyDerivationFailure();
                return false;
            }
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey)) {
                return false;
            }
            if (MasterKeyDecryptedCleanly(vMasterKey)) {
                fMasterKeyDecrypted = true;
            }
            if (CCryptoKeyStore::Unlock(vMasterKey)) {
                // Wrap a copy of the master key under the new passphrase, and
                // replace the stored one only once the copy is saved. Until
                // then the old passphrase is the one on disk and in memory.
                CMasterKey kNewMasterKey = pMasterKey.second;
                int64_t nStartTime = GetTimeMillis();

                // Re-encrypt the master key, upgrading the KDF to scrypt (memory-hard).
                unsigned int newMethod = WALLET_DERIVATION_METHOD_SCRYPT;
                unsigned int newParam  = WALLET_SCRYPT_DEFAULT_N;

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, kNewMasterKey.vchSalt, newParam, newMethod)) {
                    // Fallback: hardened legacy KDF (iterated SHA-512), calibrated to ~1s with a high floor.
                    newMethod = WALLET_DERIVATION_METHOD_SHA512;
                    nStartTime = GetTimeMillis();
                    crypter.SetKeyFromPassphrase(strNewWalletPassphrase, kNewMasterKey.vchSalt, 25000, newMethod);
                    newParam = 25000000 / std::max((int64_t)1, GetTimeMillis() - nStartTime);
                    if (newParam < WALLET_PBKDF2_MIN_ITERATIONS) {
                        newParam = WALLET_PBKDF2_MIN_ITERATIONS;
                    }
                    if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, kNewMasterKey.vchSalt, newParam, newMethod)) {
                        LogPrintf("ChangeWalletPassphrase: key derivation for the new passphrase failed\n");
                        strFailReason = _("Unable to derive a wallet key from the new passphrase, so the passphrase was not changed. The system may be low on memory; see debug.log.");
                        return false;
                    }
                }

                kNewMasterKey.nDerivationMethod = newMethod;
                kNewMasterKey.nDeriveIterations = newParam;

                if (!crypter.Encrypt(vMasterKey, kNewMasterKey.vchCryptedKey)) {
                    LogPrintf("ChangeWalletPassphrase: encrypting the master key under the new passphrase failed\n");
                    strFailReason = _("Unable to encrypt the wallet key under the new passphrase, so the passphrase was not changed.");
                    return false;
                }
                if (!WriteMasterKeyRecord(pMasterKey.first, kNewMasterKey)) {
                    LogPrintf("ChangeWalletPassphrase: saving the re-encrypted master key failed; the old passphrase should still apply\n");
                    strFailReason = _("Unable to save the new passphrase to the wallet file, so the passphrase was not changed and the old one should still apply. Check disk space and debug.log.");
                    return false;
                }
                pMasterKey.second = kNewMasterKey;

                LogPrintf("Wallet passphrase changed; master key re-encrypted (method=%i, param=%i) in %.0f ms\n",
                          newMethod, newParam, (double)(GetTimeMillis() - nStartTime));

                return true;
            }
        }
        if (fMasterKeyDecrypted) {
            LogPrintf("ChangeWalletPassphrase: the old passphrase decrypted the master key, but the wallet's seed or keys did not decrypt under it\n");
            strFailReason = DamagedWalletFailure();
        }
    }

    return false;
}

/**
 * @brief Report whether any master key still uses the weak legacy (SHA-512) KDF.
 * @return true if at least one master key has nDerivationMethod == legacy SHA-512.
 *
 * Used at startup to decide whether to transparently re-encrypt the wallet with
 * the current memory-hard KDF (scrypt) via ChangeWalletPassphrase.
 */
bool CWallet::NeedsKDFUpgrade() const
{
    LOCK(cs_wallet);
    for (const auto& entry : mapMasterKeys) {
        if (entry.second.nDerivationMethod == WALLET_DERIVATION_METHOD_SHA512)
            return true;
    }
    return false;
}

/**
 * @section Blockchain Integration Functions
 * 
 * Functions for integrating wallet operations with blockchain events,
 * including block connection/disconnection and chain reorganizations.
 */

/**
 * Whether a shielded pool's commitment tree has processed pindex, or had
 * nothing to process there because its upgrade is not yet active.
 */
static bool ShieldedPoolReached(const CBlockIndex* pindex, Consensus::UpgradeIndex upgrade, int lastCheckpoint)
{
    return !NetworkUpgradeActive(pindex->nHeight, Params().GetConsensus(), upgrade) ||
           lastCheckpoint >= pindex->nHeight;
}

/**
 * @brief Handle blockchain tip changes
 * @param pindex The block connected at the chain tip, or the block just
 *               disconnected from it (the tip is then its parent)
 * @param pblock The block data (if available)
 * @param added True if block was added, false if removed
 * 
 * Called when the blockchain tip changes to update wallet state accordingly.
 * This function handles both block additions and removals (during reorganizations).
 * 
 * For block additions:
 * - Updates Sapling and Ironwood wallet commitment trees
 * - Schedules automatic consolidation operations for fresh blocks
 * - Manages transaction confirmation status
 * 
 * For block removals:
 * - Reverts wallet state changes from the removed block
 * - Updates transaction depths and confirmation status
 * 
 * This function is critical for maintaining wallet synchronization with
 * the blockchain and ensuring accurate balance and transaction status.
 */
void CWallet::ChainTip(const CBlockIndex *pindex,
                       const CBlock *pblock,
                       bool added)
{
    LOCK2(cs_main, cs_wallet);

    // A wallet whose file was detached by encryption follows the chain no
    // further; the node is shutting down.
    if (fWalletFileDetached)
        return;

    try {
        if (added) {
            // The position is saved together with both trees, and must never
            // trail a tree saved with it: on the next start, a pool whose tree is
            // ahead of the saved position is rebuilt from the wallet's oldest
            // note. A pool behind it is harmless, because startup rescans from
            // the saved position and the pool rebuilds itself on that block.
            //
            // Only a rebuild stops for shutdown, and it stops before the block
            // it was rebuilding towards. If Sapling stops short, nothing has
            // passed the previous position yet, so keep it. Once Sapling has
            // reached pindex the position must follow it, whether or not
            // Ironwood then stops short.
            IncrementSaplingWallet(pindex, pblock);
            if (ShutdownRequested() &&
                !ShieldedPoolReached(pindex, Consensus::UPGRADE_SAPLING, saplingWallet.GetLastCheckpointHeight())) {
                return;
            }
            IncrementIronwoodWallet(pindex, pblock);
            // Skip consolidation, sweep and cleanup once shutdown has been
            // requested. The position reached above is still recorded below.
            if (!ShutdownRequested()) {
                // Prevent consolidation & sweep transactions
                // from being created when node is syncing after launch,
                // and also when node wakes up from suspension/hibernation and incoming blocks are old.
                bool initialDownloadCheck = IsInitialBlockDownload();
                if (!initialDownloadCheck &&
                    pblock->GetBlockTime() > GetTime() - 8640) //Last 144 blocks 2.4 * 60 * 60
                {
                    RunSaplingConsolidation(pindex->nHeight);
                    RunIronwoodConsolidation(pindex->nHeight);
                    RunSaplingSweep(pindex->nHeight);
                    while(DeleteWalletTransactions(pindex, false)) {}
                } else {
                    if (initialDownloadCheck && pindex->nHeight % fDeleteInterval == 0) {
                        while(DeleteWalletTransactions(pindex, false)) {}
                    }
                }
            }

        } else {
            DecrementSaplingWallet(pindex);
            DecrementIronwoodWallet(pindex);
            UpdateNullifierNoteMapForBlock(pblock);
        }
    } catch (const std::exception& error) {
        // Keep the previous locator if witness processing or cleanup failed.
        ReportWalletSaveFailure(strprintf(_("Unable to update wallet state: %s. Check disk space and debug.log before restarting."), error.what()));
        return;
    }

    // SetBestChain() can be expensive for large wallets, so do only
    // this sometimes; the wallet state will be brought up to date
    // during rescanning on startup.
    {
        // The position is the block the wallet has processed through. When
        // pindex was connected that is pindex (Sapling has reached it; see the
        // guards above for Ironwood). When it was disconnected it is the
        // parent: the decrements above rewound both trees to it, and the chain
        // tip has already moved back there. Recording pindex itself would name
        // a block that is no longer in the chain, one above the trees.
        // Derive the locator from that block, not from chainActive.Tip().
        // set the currentBlock and chainHeight in memory even if the wallet is not flushed to Disk
        // Needed to report to the GUI on Locked wallets
        const CBlockIndex* pindexWallet = added ? pindex : pindex->pprev;
        if (pindexWallet) {
            currentBlock = chainActive.GetLocator(pindexWallet);
            chainHeight = pindexWallet->nHeight;
        }
    }
    int64_t nNow = GetTimeMicros();
    if (nLastSetChain == 0) {
        // Don't flush during startup.
        nLastSetChain = nNow;
    }
    // Also save early once enough changes are waiting, so no single save grows
    // past what one database transaction can write.
    if (++nSetChainUpdates >= WITNESS_WRITE_UPDATES ||
            nLastSetChain + (int64_t)WITNESS_WRITE_INTERVAL * 1000000 < nNow || fRunSetBestChain ||
            SaveDueToPendingWrites()) {
        nLastSetChain = nNow;
        nSetChainUpdates = 0;

        // An encrypted wallet saves under its operational key, locked or not.
        bool fSaved = true;
        if (!IsWalletDataLocked()) {
            fSaved = SetBestChain(currentBlock, chainHeight);
        }
        if (!fSaved) {
            ReportWalletSaveFailure(_("Unable to save wallet state. The previous recovery point has been retained. Check disk space and debug.log before restarting."));
        }
    }

}

/**
 * @brief Run sweep operations at the specified block height
 * @param blockHeight The current block height
 * 
 * Automatically sweeps notes to consolidate and clean up the wallet across all protocols.
 * Only runs if:
 * - Sapling upgrade is active (for Sapling notes)
 * - Ironwood upgrade is active (for Ironwood notes) 
 * - Sweeping is enabled (fSweepEnabled)
 * - It's time for next sweep (nextSweep <= blockHeight)
 * - No consolidation is running or scheduled soon
 * - No other sweep operation is currently running
 * 
 * Creates an AsyncRPCOperation_sweeptoaddress operation to handle the
 * sweeping process asynchronously for all supported protocols.
 */
void CWallet::RunSaplingSweep(int blockHeight) {
    if (!NetworkUpgradeActive(blockHeight, Params().GetConsensus(), Consensus::UPGRADE_SAPLING)) {
        return;
    }
    AssertLockHeld(cs_wallet);
    
    // Use unified sweep flag with fallback to legacy flag for compatibility
    if (!fSweepEnabled) {
        return;
    }

    if (nextSweep > blockHeight) {
        return;
    }

    //Don't Run if consolidation will run soon.
    if (fSaplingConsolidationEnabled && nextSaplingConsolidation - 15 <= blockHeight) {
        return;
    }
    if (fIronwoodConsolidationEnabled && nextIronwoodConsolidation - 15 <= blockHeight) {
        return;
    }

    //Don't Run While consolidation is running.
    if (fSaplingConsolidationRunning || fIronwoodConsolidationRunning) {
        return;
    }

    fSweepRunning = true;

    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(saplingSweepOperationId);
    if (lastOperation != nullptr) {
        lastOperation->cancel();
    }
    pendingSaplingSweepTxs.clear();
    std::shared_ptr<AsyncRPCOperation> operation(new AsyncRPCOperation_sweeptoaddress(blockHeight + 5));
    saplingSweepOperationId = operation->getId();
    q->addOperation(operation);
}


/**
 * @section Transaction Automation Functions
 * 
 * Functions for automated transaction management including note consolidation,
 * sweeping operations, and transaction cleanup. These operations help maintain
 * wallet performance and privacy by managing note fragmentation and cleanup.
 */

/**
 * @brief Run Sapling note consolidation at the specified block height
 * @param blockHeight The current block height
 * 
 * Automatically consolidates fragmented Sapling notes to improve wallet performance
 * and reduce transaction complexity. Only runs if:
 * - Sapling upgrade is active
 * - Consolidation is enabled (fSaplingConsolidationEnabled)
 * - It's time for next consolidation (nextSaplingConsolidation <= blockHeight)
 * - No sweep operation is currently running
 * 
 * Creates an AsyncRPCOperation_saplingconsolidation operation to handle the
 * consolidation process asynchronously.
 */
void CWallet::RunSaplingConsolidation(int blockHeight) {
    if (!NetworkUpgradeActive(blockHeight, Params().GetConsensus(), Consensus::UPGRADE_SAPLING)) {
        return;
    }
    AssertLockHeld(cs_wallet);
    if (!fSaplingConsolidationEnabled) {
        return;
    }

    if (nextSaplingConsolidation > blockHeight) {
        return;
    }

    //Don't Run While sweep is running.
    if (fSweepRunning) {
        return;
    }

    fSaplingConsolidationRunning = true;
    
    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(saplingConsolidationOperationId);
    if (lastOperation != nullptr) {
        lastOperation->cancel();
    }
    pendingSaplingConsolidationTxs.clear();
    std::shared_ptr<AsyncRPCOperation> operation(new AsyncRPCOperation_saplingconsolidation(blockHeight + 5));
    saplingConsolidationOperationId = operation->getId();
    q->addOperation(operation);

}

/**
 * @brief Run Ironwood note consolidation at the specified block height
 * @param blockHeight The current block height to process consolidation for
 * 
 * Initiates Ironwood note consolidation if conditions are met:
 * - Ironwood protocol is active (post-NU5 activation)
 * - Consolidation is enabled (fIronwoodConsolidationEnabled)
 * - It's time for next consolidation (nextIronwoodConsolidation <= blockHeight)
 * - No sweep operations are currently running
 * 
 * Creates an AsyncRPCOperation_ironwoodconsolidation operation to handle the
 * consolidation process asynchronously.
 */
void CWallet::RunIronwoodConsolidation(int blockHeight) {
    if (!NetworkUpgradeActive(blockHeight, Params().GetConsensus(), Consensus::UPGRADE_IRONWOOD)) {
        return;
    }
    AssertLockHeld(cs_wallet);
    if (!fIronwoodConsolidationEnabled) {
        return;
    }

    if (nextIronwoodConsolidation > blockHeight) {
        return;
    }

    //Don't Run While sweep is running.
    if (fSweepRunning) {
        return;
    }

    fIronwoodConsolidationRunning = true;
    
    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(ironwoodConsolidationOperationId);
    if (lastOperation != nullptr) {
        lastOperation->cancel();
    }
    pendingIronwoodConsolidationTxs.clear();
    std::shared_ptr<AsyncRPCOperation> operation(new AsyncRPCOperation_ironwoodconsolidation(blockHeight + 5));
    ironwoodConsolidationOperationId = operation->getId();
    q->addOperation(operation);

}

/**
 * @brief Commit an automated transaction to the memory pool and network
 * @param tx The transaction to commit
 * @return true if successfully committed to mempool and relayed, false otherwise
 * 
 * Processes automated transactions (such as consolidation or sweeping operations)
 * by first accepting them into the local memory pool and then broadcasting them
 * to the network. This function is used by automated wallet operations to
 * ensure proper transaction propagation.
 * 
 * The function performs two critical steps:
 * 1. Accepts the transaction into the local mempool for validation
 * 2. Relays the transaction to connected network peers
 * 
 * Returns false if either step fails, ensuring atomic commit behavior.
 */
bool CWallet::CommitAutomatedTx(const CTransaction& tx) {
  CWalletTx wtx(this, tx);

  // push to local node and sync with wallets
  if(!wtx.AcceptToMemoryPool(false)) {
      return false;
  }

  // The mempool only notifies wallets from the txnotify thread, up to a second
  // later. Record the spend now so the caller can release its note locks
  // without another operation reselecting those notes in the meantime.
  SyncTransactions({tx}, NULL, chainActive.Tip()->nHeight + 1);

  // push to network
  if (!wtx.RelayWalletTransaction()) {
      return false;
  }

  return true;

}

/**
 * @brief Update the wallet's best chain locator and height
 * @param loc The block locator representing the current chain tip
 * @param height The height of the current chain tip
 * 
 * Updates the wallet's internal record of the best chain state and persists
 * it to the database. This function is only active in online mode (when
 * nMaxConnections > 0) and is ignored in cold storage offline mode.
 * Requires the wallet lock to be held.
 */
bool CWallet::SetBestChain(const CBlockLocator& loc, const int& height)
{
    // Encryption detached the file: after a failure it holds the restored
    // unencrypted wallet, which nothing from this part-encrypted one is saved
    // over; after a success whose last rewrite stopped short, nothing more is
    // saved to it until a restart.
    if (fWalletFileDetached)
        return true;

    //Only execute in online mode, otherwise ignore this function
    //for cold storage offline mode
    if (nMaxConnections > 0 ) {
        AssertLockHeld(cs_wallet);
        fRunSetBestChain = true;
        try {
            CWalletDB walletdb(strWalletFile);
            return SetBestChainINTERNAL(walletdb, loc, height);
        } catch (const std::exception& error) {
            LogPrintf("SetBestChain(): Cannot save wallet state: %s\n", error.what());
            return false;
        }
    }
    return true;
}

bool CWallet::FlushBestChain()
{
    LOCK2(cs_main, cs_wallet);
    if (!currentBlock.vHave.empty() && !IsWalletDataLocked()) {
        return SetBestChain(currentBlock, chainHeight);
    }
    return true;
}

/**
 * @brief Set the wallet's birthday block height
 * @param nHeight The block height to set as the wallet's birthday
 * 
 * Sets the wallet's birthday to the specified block height and persists it
 * to the database. The birthday marks the earliest block that needs to be
 * scanned for wallet transactions, improving sync performance.
 */
void CWallet::SetWalletBirthday(int nHeight)
{
    CWalletDB walletdb(strWalletFile);
    walletdb.WriteWalletBirthday(nHeight);
}

/**
 * @brief Get nullifiers for a set of payment addresses
 * @param addresses Set of payment addresses to get nullifiers for
 * @return Set of pairs containing (payment address, nullifier hash)
 * 
 * Retrieves all nullifiers associated with the given payment addresses.
 * This includes nullifiers for both Sapling and Ironwood protocols.
 * Nullifiers are used to prevent double-spending in shielded transactions.
 */
std::set<std::pair<libzcash::PaymentAddress, uint256>> CWallet::GetNullifiersForAddresses(
        const std::set<libzcash::PaymentAddress> & addresses)
{
    std::set<std::pair<libzcash::PaymentAddress, uint256>> nullifierSet;
    // Sapling ivk -> list of addrs map

    // (There may be more than one diversified address for a given ivk.)
    std::map<libzcash::SaplingIncomingViewingKey, std::vector<libzcash::SaplingPaymentAddress>> ivkMapSapling;
    for (const auto & addr : addresses) {
        auto saplingAddr = std::get_if<libzcash::SaplingPaymentAddress>(&addr);
        if (saplingAddr != nullptr) {
            libzcash::SaplingIncomingViewingKey ivk;
            this->GetSaplingIncomingViewingKey(*saplingAddr, ivk);
            ivkMapSapling[ivk].push_back(*saplingAddr);
        }
    }

    // (There may be more than one diversified address for a given ivk.)
    std::map<libzcash::IronwoodIncomingViewingKey, std::vector<libzcash::IronwoodPaymentAddress>> ivkMapIronwood;
    for (const auto & addr : addresses) {
        auto ironwoodAddr = std::get_if<libzcash::IronwoodPaymentAddress>(&addr);
        if (ironwoodAddr != nullptr) {
            libzcash::IronwoodIncomingViewingKey ivk;
            this->GetIronwoodIncomingViewingKey(*ironwoodAddr, ivk);
            ivkMapIronwood[ivk].push_back(*ironwoodAddr);
        }
    }

    for (const auto & txPair : mapWallet) {
        // Sprout
        for (const auto & noteDataPair : txPair.second.mapSproutNoteData) {
            auto & noteData = noteDataPair.second;
            auto & nullifier = noteData.nullifier;
            auto & address = noteData.address;
            if (nullifier && addresses.count(address)) {
                nullifierSet.insert(std::make_pair(address, nullifier.value()));
            }
        }
        // Sapling
        for (const auto & noteDataPair : txPair.second.mapSaplingNoteData) {
            auto & noteData = noteDataPair.second;
            auto & nullifier = noteData.nullifier;
            auto & ivk = noteData.ivk;
            if (nullifier && ivkMapSapling.count(ivk)) {
                for (const auto & addr : ivkMapSapling[ivk]) {
                    nullifierSet.insert(std::make_pair(addr, nullifier.value()));
                }
            }
        }
        // Ironwood
        for (const auto & noteDataPair : txPair.second.mapIronwoodNoteData) {
            auto & noteData = noteDataPair.second;
            auto & nullifier = noteData.nullifier;
            auto & ivk = noteData.ivk;
            if (nullifier && ivkMapIronwood.count(ivk)) {
                for (const auto & addr : ivkMapIronwood[ivk]) {
                    nullifierSet.insert(std::make_pair(addr, nullifier.value()));
                }
            }
        }
    }
    return nullifierSet;
}

/**
 * @brief Determine if a Sprout note is change from the same transaction
 * @param nullifierSet Set of nullifiers for addresses in the transaction
 * @param address The payment address that received the note
 * @param jsop The JoinSplit output point of the note
 * @return true if the note is considered change, false otherwise
 * 
 * A note is marked as "change" if the address that received it also spent
 * notes in the same transaction. This detects:
 * - Change created by spending fractions of notes (z_sendmany change)
 * - "Chaining Notes" used to connect JoinSplits together
 * - Notes created by consolidation transactions (z_mergetoaddress)
 * - Notes sent from one address to itself
 * 
 * The function examines all JoinSplit descriptions in the transaction to
 * find if any nullifiers match the receiving address.
 */
bool CWallet::IsNoteSproutChange(
        const std::set<std::pair<libzcash::PaymentAddress, uint256>> & nullifierSet,
        const PaymentAddress & address,
        const JSOutPoint & jsop)
{
    // A Note is marked as "change" if the address that received it
    // also spent Notes in the same transaction. This will catch,
    // for instance:
    // - Change created by spending fractions of Notes (because
    //   z_sendmany sends change to the originating z-address).
    // - "Chaining Notes" used to connect JoinSplits together.
    // - Notes created by consolidation transactions (e.g. using
    //   z_mergetoaddress).
    // - Notes sent from one address to itself.
    for (const JSDescription & jsd : mapWallet[jsop.hash].vjoinsplit) {
        for (const uint256 & nullifier : jsd.nullifiers) {
            if (nullifierSet.count(std::make_pair(address, nullifier))) {
                return true;
            }
        }
    }
    return false;
}

/**
 * @brief Determine if a Sapling note is change
 * @param nullifierSet Set of (address, nullifier) pairs for all notes spent in the transaction
 * @param address The payment address that received the note
 * @param op The Sapling output point of the note
 * @return true if the note is considered change, false otherwise
 * 
 * A note is marked as "change" using two complementary checks, applied in order:
 * 
 * 1. ZIP-32 internal scope (primary): If the receiving address belongs to the
 *    wallet's internal key scope (KeyScope::Internal), it is unconditionally
 *    treated as change. Internal addresses are derived at scope index 1 from
 *    the Sapling extended full viewing key and are the canonical ZIP-32 change
 *    addresses — they are never shared with external parties.
 * 
 * 2. Legacy nullifier match (fallback): If the receiving address also appears
 *    as a spending address in the same transaction (i.e. its nullifier is in
 *    nullifierSet), the note is treated as change. This handles:
 *    - Change created by spending fractions of notes (z_sendmany)
 *    - Notes created by consolidation transactions (z_mergetoaddress)
 *    - Notes sent from one address to itself
 */
bool CWallet::IsNoteSaplingChange(const std::set<std::pair<libzcash::PaymentAddress, uint256>> & nullifierSet,
        const libzcash::PaymentAddress & address,
        const SaplingOutPoint & op)
{
    // A note is change if its receiving address is the internal (change) address
    // derived from the spending key, regardless of transaction structure.
    auto saplingAddr = std::get_if<libzcash::SaplingPaymentAddress>(&address);
    if (saplingAddr) {
        KeyScope scope;
        if (GetSaplingKeyScope(*saplingAddr, scope) && scope == KeyScope::Internal) {
            return true;
        }
    }

    // Legacy: also mark as change if the receiving address spent notes in the same tx.
    for (const auto& spend : mapWallet[op.hash].GetSaplingSpends())  {
        uint256 nullifier = uint256::FromRawBytes(spend.nullifier());
        if (nullifierSet.count(std::make_pair(address, nullifier))) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Determine if an Ironwood note is change
 * @param nullifierSet Set of (address, nullifier) pairs for all notes spent in the transaction
 * @param address The payment address that received the note
 * @param op The Ironwood output point of the note
 * @return true if the note is considered change, false otherwise
 * 
 * A note is marked as "change" using two complementary checks, applied in order:
 * 
 * 1. ZIP-32 internal scope (primary): If the receiving address belongs to the
 *    wallet's internal key scope (KeyScope::Internal), it is unconditionally
 *    treated as change. Internal addresses are derived at scope index 1 from
 *    the Ironwood extended full viewing key and are the canonical ZIP-32 change
 *    addresses — they are never shared with external parties.
 * 
 * 2. Legacy nullifier match (fallback): If the receiving address also appears
 *    as a spending address in the same transaction (i.e. its nullifier is in
 *    nullifierSet), the note is treated as change. This handles:
 *    - Change created by spending fractions of notes (z_sendmany)
 *    - Notes created by consolidation transactions (z_mergetoaddress)
 *    - Notes sent from one address to itself
 */
bool CWallet::IsNoteIronwoodChange(const std::set<std::pair<libzcash::PaymentAddress, uint256>> & nullifierSet,
        const libzcash::PaymentAddress & address,
        const IronwoodOutPoint & op)
{
    // A note is change if its receiving address is the internal (change) address
    // derived from the spending key (ZIP-32 scope 1), regardless of transaction structure.
    auto ironwoodAddr = std::get_if<libzcash::IronwoodPaymentAddress>(&address);
    if (ironwoodAddr) {
        KeyScope scope;
        if (GetIronwoodKeyScope(*ironwoodAddr, scope) && scope == KeyScope::Internal) {
            return true;
        }
    }

    // Legacy: also mark as change if the receiving address spent notes in the same tx.
    for (const auto& action : mapWallet[op.hash].GetIronwoodActions())  {
        uint256 nullifier = uint256::FromRawBytes(action.nullifier());
        if (nullifierSet.count(std::make_pair(address, nullifier))) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Set the wallet's encrypted status in the database
 * @param pwalletdb Pointer to the wallet database instance
 * @return true if successfully written to database, false otherwise
 * 
 * Marks the wallet as encrypted in the persistent database. This function
 * is called during the wallet encryption process to permanently record
 * the wallet's encrypted state. Only works for file-backed wallets.
 * 
 * The wallet lock must be held when calling this function.
 */
bool CWallet::SetWalletCrypted(CWalletDB* pwalletdb) {
    LOCK(cs_wallet);

    if (fFileBacked)
    {
            return pwalletdb->WriteIsCrypted(true);
    }

    return false;
}

/**
 * @brief Set the minimum wallet version for feature support
 * @param nVersion The minimum wallet version to set
 * @param pwalletdbIn Optional wallet database instance to use
 * @param fExplicit True if this is an explicit upgrade request
 * @return true if version was successfully updated
 * 
 * Updates the wallet's minimum version to enable new features. When doing
 * an explicit upgrade, if the requested version exceeds the maximum permitted
 * version, upgrades all the way to the latest feature set.
 * 
 * The function updates both in-memory version variables and persists the
 * change to the database for file-backed wallets. Version numbers above
 * 40000 are written to the database as minimum version requirements.
 */
bool CWallet::SetMinVersion(enum WalletFeature nVersion, CWalletDB* pwalletdbIn, bool fExplicit)
{
    LOCK(cs_wallet); // nWalletVersion
    if (nWalletVersion >= nVersion)
        return true;

    // when doing an explicit upgrade, if we pass the max version permitted, upgrade all the way
    if (fExplicit && nVersion > nWalletMaxVersion)
            nVersion = FEATURE_LATEST;

    nWalletVersion = nVersion;

    if (nVersion > nWalletMaxVersion)
        nWalletMaxVersion = nVersion;

    bool fWritten = true;
    if (fFileBacked)
    {
        CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(strWalletFile);
        if (nWalletVersion > 40000)
            fWritten = pwalletdb->WriteMinVersion(nWalletVersion);
        if (!pwalletdbIn)
            delete pwalletdb;
    }

    return fWritten;
}

/**
 * @brief Set the maximum allowed wallet version
 * @param nVersion The maximum wallet version to allow
 * @return true if successfully set, false if trying to downgrade below current version
 * 
 * Sets the maximum wallet version that can be used. This prevents the wallet
 * from upgrading beyond the specified version, which can be useful for
 * maintaining compatibility with older software versions.
 * 
 * The function will fail if attempting to set a maximum version lower than
 * the wallet's current version, as this would be a downgrade operation.
 * The wallet lock is held during this operation for thread safety.
 */
bool CWallet::SetMaxVersion(int nVersion)
{
    LOCK(cs_wallet); // nWalletVersion, nWalletMaxVersion
    // cannot downgrade below current version
    if (nWalletVersion > nVersion)
        return false;

    nWalletMaxVersion = nVersion;

    return true;
}

/**
 * @brief Get all transactions that conflict with the specified transaction
 * @param txid The transaction ID to check for conflicts
 * @return Set of transaction IDs that conflict with the given transaction
 * 
 * Identifies all transactions in the wallet that conflict with the specified
 * transaction by examining spent outputs and nullifiers. Conflicts occur when:
 * - Multiple transactions spend the same transparent UTXO
 * - Multiple transactions spend the same Sprout, Sapling, or Ironwood note (same nullifier)
 * 
 * This function is essential for handling double-spend situations and chain
 * reorganizations where conflicting transactions may become valid or invalid.
 * The wallet lock must be held when calling this function.
 */
set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    set<uint256> result;
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    BOOST_FOREACH(const CTxIn& txin, wtx.vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
            result.insert(it->second);
    }

    std::pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range_n;

    for (const JSDescription& jsdesc : wtx.vjoinsplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (mapTxSproutNullifiers.count(nullifier) <= 1) {
                continue;  // No conflict if zero or one spends
            }
            range_n = mapTxSproutNullifiers.equal_range(nullifier);
            for (TxNullifiers::const_iterator it = range_n.first; it != range_n.second; ++it) {
                result.insert(it->second);
            }
        }
    }

    std::pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range_s;

    for (const auto& spend : wtx.GetSaplingSpends())  {
        uint256 nullifier = uint256::FromRawBytes(spend.nullifier());
        if (mapTxSaplingNullifiers.count(nullifier) <= 1) {
            continue;  // No conflict if zero or one spends
        }
        range_s = mapTxSaplingNullifiers.equal_range(nullifier);
        for (TxNullifiers::const_iterator it = range_s.first; it != range_s.second; ++it) {
            result.insert(it->second);
        }
    }

    std::pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range_o;

    for (const auto& action : wtx.GetIronwoodActions())  {
        uint256 nullifier = uint256::FromRawBytes(action.nullifier());
        if (mapTxIronwoodNullifiers.count(nullifier) <= 1) {
            continue;  // No conflict if zero or one spends
        }
        range_o = mapTxIronwoodNullifiers.equal_range(nullifier);
        for (TxNullifiers::const_iterator it = range_o.first; it != range_o.second; ++it) {
            result.insert(it->second);
        }
    }
    return result;
}

/**
 * @brief Flush the wallet database to disk
 * @param shutdown True if this is a shutdown flush, false for periodic flush
 * 
 * Forces all pending wallet database writes to be flushed to disk. This
 * ensures data persistence and prevents loss of recent wallet changes.
 * The shutdown parameter indicates whether this is part of application
 * shutdown, which may trigger additional cleanup operations.
 */
void CWallet::Flush(bool shutdown)
{
    bitdb->Flush(shutdown);
}

// A rewrite removes the wallet file and then renames its copy into place. If
// it stopped between the two, the copy is the wallet; put it back. Starting
// without it would create a new, empty wallet file, beside which the copy
// would later be taken for a leftover, so failing to put it back stops the
// start, as does not knowing whether either file is there. A copy beside a
// wallet file that is there is reported, not removed: it may be an earlier
// wallet.
static void ResolveInterruptedRewrite(const std::string& strWalletFile, std::string& warningString, std::string& errorString)
{
    const boost::filesystem::path pathWallet = bitdb->FilePath(strWalletFile);
    const boost::filesystem::path pathCopy = bitdb->FilePath(strWalletFile + ".rewrite");
    bool fCopy = false;
    bool fWalletFile = false;
    const bool fCopyKnown = CDBEnv::CheckFileExists(pathCopy, fCopy);
    if (fCopyKnown && !fCopy)
        return;
    if (!CDBEnv::CheckFileExists(pathWallet, fWalletFile)) {
        errorString += strprintf(_("Cannot tell whether the wallet file %s is there, nor whether %s, left by an interrupted rewrite, "
                                   "holds the wallet. Check both before starting again."), pathWallet.string(), pathCopy.string()) + "\n";
        return;
    }
    // A link to a file that is not there would open as a new, empty wallet,
    // beside the copy.
    if (fWalletFile) {
        boost::system::error_code ec;
        if (!boost::filesystem::exists(boost::filesystem::status(pathWallet, ec)) || ec) {
            errorString += strprintf(_("The wallet file %s links to a file that cannot be found, and %s, left by an interrupted rewrite, "
                                       "may hold the wallet. Check both before starting again."), pathWallet.string(), pathCopy.string()) + "\n";
            return;
        }
    }
    if (!fCopyKnown) {
        LogPrintf("Cannot check for %s, which an interrupted rewrite would leave\n", pathCopy.string());
        if (!fWalletFile)
            errorString += strprintf(_("The wallet file %s is missing, and it cannot be told whether %s, which an interrupted rewrite "
                                       "would leave, holds the wallet. Check before starting again."), pathWallet.string(), pathCopy.string()) + "\n";
        return;
    }
    if (fWalletFile) {
        LogPrintf("%s, left by a rewrite that did not finish, is beside the wallet file\n", pathCopy.string());
        // It is not opened here: through the database cache, a byte copy of
        // the wallet file would share its file id and its cached pages. A copy
        // left by a crash before its log positions were reset may not open
        // once a clean shutdown has removed the log; it can be reset offline.
        warningString += strprintf(_("%s, left by a wallet rewrite that did not finish, is in the data folder. It may be an earlier "
                                     "copy of the wallet, unencrypted. If funds or keys are missing from the wallet, it may hold them: "
                                     "stop, move %s elsewhere, and move the copy into its place. Otherwise, delete it."),
                                   pathCopy.string(), pathWallet.string()) + "\n";
        return;
    }
    boost::system::error_code ec;
    boost::filesystem::rename(pathCopy, pathWallet, ec);
    if (ec) {
        LogPrintf("Cannot move %s, left by an interrupted rewrite, into place: %s\n", pathCopy.string(), ec.message());
        errorString += strprintf(_("The wallet file %s is missing, and %s, left by an interrupted rewrite, holds the wallet but could not be "
                                   "moved into its place. Move it there before starting again."), pathWallet.string(), pathCopy.string()) + "\n";
        return;
    }
    // If the move is lost, the next start finds the copy again.
    if (!CDBEnv::SyncFile(pathWallet))
        LogPrintf("Cannot sync %s after moving it into place\n", pathWallet.string());
    LogPrintf("Moved %s, left by an interrupted rewrite, into place\n", pathCopy.string());
    warningString += strprintf(_("The wallet file %s was missing; it has been put back from %s, left by an interrupted rewrite."),
                               pathWallet.string(), pathCopy.string()) + "\n";
}

// Names each copy of the wallet left in the data folder that may hold it
// unencrypted: one encryption kept when it could not finish safely or left by
// a crash, and one a rewrite moved aside because an earlier rewrite had left
// it.
static void WarnAboutUnencryptedCopies(const std::string& strWalletFile, std::string& warningString)
{
    const std::string strBackupPrefix = "unencrypted_walletbackup";
    const std::string strAsidePrefix = strWalletFile + ".rewrite-";
    const boost::filesystem::path pathWallet = bitdb->FilePath(strWalletFile);
    const boost::filesystem::path folder = pathWallet.parent_path();
    boost::system::error_code ec;
    for (boost::filesystem::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string strName = it->path().filename().string();
        if (strName.compare(0, strBackupPrefix.size(), strBackupPrefix) == 0) {
            LogPrintf("An unencrypted copy of the wallet is in the data folder: %s\n", it->path().string());
            warningString += strprintf(_("An unencrypted copy of the wallet, %s, is in the data folder. "
                                         "Once the wallet has loaded correctly, delete it."), it->path().string()) + "\n";
        } else if (strName.compare(0, strAsidePrefix.size(), strAsidePrefix) == 0) {
            LogPrintf("A copy left by an earlier wallet rewrite is in the data folder: %s\n", it->path().string());
            warningString += strprintf(_("%s, left by a wallet rewrite that did not finish, is in the data folder. It may be an earlier "
                                         "copy of the wallet, unencrypted. If funds or keys are missing from the wallet, it may hold them: "
                                         "stop, move %s elsewhere, and move the copy into its place. Otherwise, delete it."),
                                       it->path().string(), pathWallet.string()) + "\n";
        }
    }
}

// Removes the copy a restore writes beside the wallet file, left behind if
// the process stopped partway. It holds the unencrypted wallet.
static void RemoveStaleRestoreCopy(const std::string& strWalletFile)
{
    const boost::filesystem::path pathCopy = bitdb->FilePath(strWalletFile + ".restore");
    boost::system::error_code ec;
    if (boost::filesystem::remove(pathCopy, ec))
        LogPrintf("Removed the unencrypted copy %s left by an interrupted restore\n", pathCopy.string());
    else if (ec)
        LogPrintf("Cannot remove the unencrypted copy %s left by an interrupted restore: %s\n", pathCopy.string(), ec.message());
}

/**
 * @brief Verify the integrity of a wallet file
 * @param walletFile Name of the wallet file to verify
 * @param warningString[out] String to append warnings to
 * @param errorString[out] String to append errors to
 * @return true if verification completed (regardless of issues found), false on critical failure
 * 
 * Performs integrity checks on the specified wallet file. This function:
 * - Attempts to open the wallet database environment
 * - Handles database corruption by moving old database files and retrying
 * - Performs salvage operations if -salvagewallet flag is set
 * - Validates wallet data structures and consistency
 * 
 * Any warnings or errors encountered are appended to the provided strings.
 * The function attempts recovery operations when possible, including moving
 * corrupted database files to backup locations.
 */
bool CWallet::Verify(const string& walletFile, string& warningString, string& errorString)
{
    if (!bitdb->Open(GetDataDir()))
    {
        // try moving the database env out of the way
        boost::filesystem::path pathDatabase = GetDataDir() / "database";
        boost::filesystem::path pathDatabaseBak = GetDataDir() / strprintf("database.%d.bak", GetTime());
        try {
            boost::filesystem::rename(pathDatabase, pathDatabaseBak);
            LogPrintf("Moved old %s to %s. Retrying.\n", pathDatabase.string(), pathDatabaseBak.string());
        } catch (const boost::filesystem::filesystem_error&) {
            // failure is ok (well, not really, but it's not worse than what we started with)
        }

        // try again
        if (!bitdb->Open(GetDataDir())) {
            // if it still fails, it probably means we can't even create the database env
            string msg = strprintf(_("Error initializing wallet database environment %s!"), GetDataDir());
            errorString += msg;
            return true;
        }
    }

    RemoveStaleRestoreCopy(walletFile);
    ResolveInterruptedRewrite(walletFile, warningString, errorString);
    if (!errorString.empty())
        return true;
    WarnAboutUnencryptedCopies(walletFile, warningString);

    if (GetBoolArg("-salvagewallet", false))
    {
        // Recover readable keypairs:
        if (!CWalletDB::Recover(*bitdb, walletFile, true))
            return false;
    }

    if (boost::filesystem::exists(bitdb->FilePath(walletFile)))
    {
        CDBEnv::VerifyResult r = bitdb->Verify(walletFile, CWalletDB::Recover);
        if (r == CDBEnv::RECOVER_OK)
        {
            warningString += strprintf(_("Warning: wallet.dat corrupt, data salvaged!"
                                     " Original wallet.dat saved as wallet.{timestamp}.bak in %s; if"
                                     " your balance or transactions are incorrect you should"
                                     " restore from a backup."), GetDataDir());
        }
        if (r == CDBEnv::RECOVER_FAIL)
            errorString += _("wallet.dat corrupt, salvage failed");
    }

    return true;
}

/**
 * @brief Synchronize metadata across conflicting transactions
 * @tparam T The type of the spend map key (COutPoint for transparent, uint256 for shielded)
 * @param range Iterator range of transactions that spend the same output/nullifier
 * 
 * Ensures all wallet transactions in the given range have consistent metadata
 * by copying metadata from the oldest transaction (smallest nOrderPos) to all others.
 * This maintains consistency when multiple transactions conflict by spending the same
 * output or using the same nullifier.
 * 
 * The function synchronizes the following metadata fields:
 * - mapValue: Key-value pairs with transaction metadata
 * - vOrderForm: Ordered form data for the transaction
 * - nTimeSmart: Smart timestamp for transaction ordering
 * - fFromMe: Flag indicating if transaction originated from this wallet
 * - strFromAccount: Source account name for the transaction
 * 
 * Note data (mapSproutNoteData, mapSaplingNoteData, mapIronwoodNoteData) is
 * intentionally not copied as it should remain unique per transaction.
 * Similarly, nTimeReceived, fTimeReceivedIsTxTime, and nOrderPos are preserved
 * to maintain transaction-specific timing and ordering information.
 * 
 * This function is critical for handling double-spend scenarios and chain
 * reorganizations where conflicting transactions may become valid/invalid.
 */
template <class T>
void CWallet::SyncMetaData(pair<typename TxSpendMap<T>::iterator, typename TxSpendMap<T>::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    const CWalletTx* copyFrom = NULL;
    for (typename TxSpendMap<T>::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;

        const auto itmw = mapWallet.find(hash);
        if (itmw != mapWallet.end()) {
            if (!copyFrom || itmw->second.nOrderPos < copyFrom->nOrderPos)
            {
                copyFrom = &(itmw->second);
            }
        }
    }
    // Now copy data from copyFrom to rest:
    for (typename TxSpendMap<T>::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;

        const auto itmw = mapWallet.find(hash);
        if (itmw != mapWallet.end()) {

            CWalletTx* copyTo = &(itmw->second);
            if (copyFrom == copyTo) continue;
            copyTo->mapValue = copyFrom->mapValue;
            // mapSproutNoteData and mapSaplingNoteData not copied on purpose
            // (it is always set correctly for each CWalletTx)
            copyTo->vOrderForm = copyFrom->vOrderForm;
            // fTimeReceivedIsTxTime not copied on purpose
            // nTimeReceived not copied on purpose
            copyTo->nTimeSmart = copyFrom->nTimeSmart;
            copyTo->fFromMe = copyFrom->fFromMe;
            copyTo->strFromAccount = copyFrom->strFromAccount;
            // nOrderPos not copied on purpose
            // cached members not copied on purpose
        }
    }
}

/**
 * @brief Check if a transparent output is spent by any non-conflicted transaction
 * @param hash The transaction hash containing the output
 * @param n The output index within the transaction
 * @return true if the output is spent by a confirmed transaction, false otherwise
 * 
 * Determines if a specific transparent output (UTXO) has been spent by examining
 * all transactions that reference this output. An output is considered spent if
 * any non-conflicted transaction (depth >= 0) includes it as an input.
 * 
 * This function is essential for:
 * - Determining available balance in transparent addresses
 * - Validating transaction inputs during creation
 * - Detecting double-spend attempts
 * - Maintaining accurate UTXO state
 */
bool CWallet::IsSpent(const uint256& hash, unsigned int n) const
{
    const COutPoint outpoint(hash, n);
    pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
    {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0)
            return true; // Spent
    }
    return false;
}

/**
 * @brief Get the confirmation depth of a transparent output's spending transaction
 * @param hash The transaction hash containing the output
 * @param n The output index within the transaction
 * @return Depth of the spending transaction (0+ for confirmed, -1 for conflicted, INT_MAX if unspent)
 * 
 * Returns the depth (confirmations) of the transaction that spends a given output:
 * - Positive value: Number of confirmations of the spending transaction
 * - 0: Spending transaction is in mempool (unconfirmed)
 * - -1: Spending transaction conflicts with a block transaction
 * - INT_MAX: Output is not spent by any known transaction
 * 
 * This function is used for:
 * - Determining output availability for new transactions
 * - Calculating wallet balance with different confirmation requirements
 * - Validating transaction chains and dependencies
 */
int CWallet::GetSpendDepth(const uint256& hash, unsigned int n) const
{
    const COutPoint outpoint(hash, n);
    pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
    {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0)
            return mit->second.GetDepthInMainChain(); // Spent
    }
    return 0;
}

/**
 * @brief Check if a Sprout note is spent by any non-conflicted transaction
 * @param nullifier The Sprout nullifier to check for spending
 * @return true if the note is spent by a confirmed transaction, false otherwise
 * 
 * Determines if a specific Sprout note has been spent by examining all transactions
 * that use the given nullifier. A note is considered spent if any non-conflicted
 * transaction (depth >= 0) includes this nullifier in its JoinSplit descriptions.
 * 
 * This function is essential for:
 * - Determining available balance in Sprout addresses
 * - Preventing double-spend attempts in new transactions
 * - Validating transaction inputs during creation
 * - Maintaining accurate note state across chain reorganizations
 */
bool CWallet::IsSproutSpent(const uint256& nullifier) const {
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxSproutNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0) {
            return true; // Spent
        }
    }
    return false;
}

/**
 * @brief Get the confirmation depth of a Sprout note's spending transaction
 * @param nullifier The Sprout nullifier to check for spending depth
 * @return Depth of the spending transaction (0+ for confirmed, 0 if unspent)
 * 
 * Returns the depth (confirmations) of the transaction that spends a Sprout note
 * with the given nullifier:
 * - Positive value: Number of confirmations of the spending transaction
 * - 0: Note is not spent by any confirmed transaction
 * 
 * This function is used for:
 * - Determining note availability with different confirmation requirements
 * - Calculating wallet balance based on confirmation depth
 * - Validating transaction chains and dependencies in Sprout protocol
 */
int CWallet::GetSproutSpendDepth(const uint256& nullifier) const {
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxSproutNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0) {
            return mit->second.GetDepthInMainChain(); // Spent
        }
    }
    return 0;
}

/**
 * @brief Check if a Sapling note is spent by any non-conflicted transaction
 * @param nullifier The Sapling nullifier to check for spending
 * @return true if the note is spent by a confirmed transaction, false otherwise
 * 
 * Determines if a specific Sapling note has been spent by examining all transactions
 * that use the given nullifier. A note is considered spent if any non-conflicted
 * transaction (depth >= 0) includes this nullifier in its Sapling spend descriptions.
 * 
 * This function is essential for:
 * - Determining available balance in Sapling addresses
 * - Preventing double-spend attempts in new transactions
 * - Validating transaction inputs during creation
 * - Maintaining accurate note state across chain reorganizations
 */
bool CWallet::IsSaplingSpent(const uint256& nullifier) const {
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxSaplingNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0) {
            return true; // Spent
        }
    }
    return false;
}

/**
 * @brief Get the confirmation depth of a Sapling note's spending transaction
 * @param nullifier The Sapling nullifier to check for spending depth
 * @return Depth of the spending transaction (0+ for confirmed, 0 if unspent)
 * 
 * Returns the depth (confirmations) of the transaction that spends a Sapling note
 * with the given nullifier:
 * - Positive value: Number of confirmations of the spending transaction
 * - 0: Note is not spent by any confirmed transaction
 * 
 * This function is used for:
 * - Determining note availability with different confirmation requirements
 * - Calculating wallet balance based on confirmation depth
 * - Validating transaction chains and dependencies in Sapling protocol
 */
int CWallet::GetSaplingSpendDepth(const uint256& nullifier) const {
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxSaplingNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0) {
            return mit->second.GetDepthInMainChain(); // Spent
        }
    }
    return 0;
}

/**
 * @brief Check if an Ironwood note is spent by any non-conflicted transaction
 * @param nullifier The Ironwood nullifier to check for spending
 * @return true if the note is spent by a confirmed transaction, false otherwise
 * 
 * Determines if a specific Ironwood note has been spent by examining all transactions
 * that use the given nullifier. A note is considered spent if any non-conflicted
 * transaction (depth >= 0) includes this nullifier in its Ironwood action descriptions.
 * 
 * This function is essential for:
 * - Determining available balance in Ironwood addresses
 * - Preventing double-spend attempts in new transactions
 * - Validating transaction inputs during creation
 * - Maintaining accurate note state across chain reorganizations
 */
bool CWallet::IsIronwoodSpent(const uint256& nullifier) const {
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxIronwoodNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0) {
            return true; // Spent
        }
    }
    return false;
}

/**
 * @brief Get the confirmation depth of an Ironwood note's spending transaction
 * @param nullifier The Ironwood nullifier to check for spending depth
 * @return Depth of the spending transaction (0+ for confirmed, 0 if unspent)
 * 
 * Returns the depth (confirmations) of the transaction that spends an Ironwood note
 * with the given nullifier:
 * - Positive value: Number of confirmations of the spending transaction
 * - 0: Note is not spent by any confirmed transaction
 * 
 * This function is used for:
 * - Determining note availability with different confirmation requirements
 * - Calculating wallet balance based on confirmation depth
 * - Validating transaction chains and dependencies in Ironwood protocol
 */
int CWallet::GetIronwoodSpendDepth(const uint256& nullifier) const {
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxIronwoodNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain() >= 0) {
            return mit->second.GetDepthInMainChain(); // Spent
        }
    }
    return 0;
}

/**
 * @brief Add a transparent output to the spend tracking map
 * @param outpoint The transparent output point being spent
 * @param wtxid The wallet transaction ID that spends this output
 * 
 * Records that a specific transparent UTXO is being spent by a transaction.
 * This function:
 * - Retains distinct spenders while ignoring duplicate entries for the same transaction
 * - Adds the spending relationship to mapTxSpends
 * - Synchronizes metadata across all transactions that spend the same output
 * 
 * This tracking is essential for detecting double-spends, managing conflicted
 * transactions, and maintaining accurate wallet state during chain reorganizations.
 */
void CWallet::AddToTransparentSpends(const COutPoint& outpoint, const uint256& wtxid)
{
    const auto existing = mapTxSpends.equal_range(outpoint);
    if (std::none_of(existing.first, existing.second,
            [&wtxid](const TxSpends::value_type& spend) { return spend.second == wtxid; })) {
        mapTxSpends.insert(make_pair(outpoint, wtxid));
    }

    pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData<COutPoint>(range);
}

/**
 * @brief Add a Sprout nullifier to the spend tracking map
 * @param nullifier The Sprout nullifier being spent
 * @param wtxid The wallet transaction ID that spends this nullifier
 * 
 * Records that a specific Sprout note is being spent by a transaction.
 * This function:
 * - Retains distinct spenders while ignoring duplicate entries for the same transaction
 * - Adds the spending relationship to mapTxSproutNullifiers
 * - Synchronizes metadata across all transactions that spend the same nullifier
 * 
 * This tracking is essential for detecting double-spends in Sprout transactions,
 * managing conflicted transactions, and maintaining accurate note state.
 */
void CWallet::AddToSproutSpends(const uint256& nullifier, const uint256& wtxid)
{
    const auto existing = mapTxSproutNullifiers.equal_range(nullifier);
    if (std::none_of(existing.first, existing.second,
            [&wtxid](const TxNullifiers::value_type& spend) { return spend.second == wtxid; })) {
        mapTxSproutNullifiers.insert(make_pair(nullifier, wtxid));
    }

    pair<TxNullifiers::iterator, TxNullifiers::iterator> range;
    range = mapTxSproutNullifiers.equal_range(nullifier);
    SyncMetaData<uint256>(range);
}

/**
 * @brief Add a Sapling nullifier to the spend tracking map
 * @param nullifier The Sapling nullifier being spent
 * @param wtxid The wallet transaction ID that spends this nullifier
 * 
 * Records that a specific Sapling note is being spent by a transaction.
 * This function:
 * - Retains distinct spenders while ignoring duplicate entries for the same transaction
 * - Adds the spending relationship to mapTxSaplingNullifiers
 * - Synchronizes metadata across all transactions that spend the same nullifier
 * 
 * This tracking is essential for detecting double-spends in Sapling transactions,
 * managing conflicted transactions, and maintaining accurate note state.
 */
void CWallet::AddToSaplingSpends(const uint256& nullifier, const uint256& wtxid)
{
    const auto existing = mapTxSaplingNullifiers.equal_range(nullifier);
    if (std::none_of(existing.first, existing.second,
            [&wtxid](const TxNullifiers::value_type& spend) { return spend.second == wtxid; })) {
        mapTxSaplingNullifiers.insert(make_pair(nullifier, wtxid));
    }

    pair<TxNullifiers::iterator, TxNullifiers::iterator> range;
    range = mapTxSaplingNullifiers.equal_range(nullifier);
    SyncMetaData<uint256>(range);
}

/**
 * @brief Add an Ironwood nullifier to the spend tracking map
 * @param nullifier The Ironwood nullifier being spent
 * @param wtxid The wallet transaction ID that spends this nullifier
 * 
 * Records that a specific Ironwood note is being spent by a transaction.
 * This function:
 * - Retains distinct spenders while ignoring duplicate entries for the same transaction
 * - Adds the spending relationship to mapTxIronwoodNullifiers
 * - Synchronizes metadata across all transactions that spend the same nullifier
 * 
 * This tracking is essential for detecting double-spends in Ironwood transactions,
 * managing conflicted transactions, and maintaining accurate note state.
 */
void CWallet::AddToIronwoodSpends(const uint256& nullifier, const uint256& wtxid)
{
    const auto existing = mapTxIronwoodNullifiers.equal_range(nullifier);
    if (std::none_of(existing.first, existing.second,
            [&wtxid](const TxNullifiers::value_type& spend) { return spend.second == wtxid; })) {
        mapTxIronwoodNullifiers.insert(make_pair(nullifier, wtxid));
    }

    pair<TxNullifiers::iterator, TxNullifiers::iterator> range;
    range = mapTxIronwoodNullifiers.equal_range(nullifier);
    SyncMetaData<uint256>(range);
}

/**
 * @brief Remove all spending relationships for a transaction
 * @param wtxid The wallet transaction ID to remove from all spend maps
 * 
 * Removes all spending relationships (transparent, Sprout, Sapling, and Ironwood)
 * for the specified transaction. This is called when a transaction is removed
 * from the wallet, typically during chain reorganizations or transaction cleanup.
 * 
 * This ensures that spend tracking maps remain consistent and don't contain
 * references to non-existent transactions.
 */
void CWallet::RemoveFromSpends(const uint256& wtxid)
{
    RemoveFromTransparentSpends(wtxid);
    RemoveFromSproutSpends(wtxid);
    RemoveFromSaplingSpends(wtxid);
    RemoveFromIronwoodSpends(wtxid);
}

/**
 * @brief Remove transparent spending relationships for a transaction
 * @param wtxid The wallet transaction ID to remove from transparent spend map
 * 
 * Removes all transparent UTXO spending relationships for the specified transaction
 * from mapTxSpends. This is called during transaction removal or chain reorganizations
 * to maintain accurate spend tracking state.
 */
void CWallet::RemoveFromTransparentSpends(const uint256& wtxid)
{
    if (mapTxSpends.size() > 0)
    {
        std::multimap<COutPoint, uint256>::const_iterator itr = mapTxSpends.cbegin();
        while (itr != mapTxSpends.cend())
        {
            if (itr->second == wtxid)
            {
                itr = mapTxSpends.erase(itr);
            }
            else
            {
                ++itr;
            }
        }
    }
}

/**
 * @brief Remove Sprout spending relationships for a transaction
 * @param wtxid The wallet transaction ID to remove from Sprout nullifier map
 * 
 * Removes all Sprout nullifier spending relationships for the specified transaction
 * from mapTxSproutNullifiers. This is called during transaction removal or chain
 * reorganizations to maintain accurate Sprout note spend tracking state.
 */
void CWallet::RemoveFromSproutSpends(const uint256& wtxid)
{
    if (mapTxSproutNullifiers.size() > 0)
    {
        std::multimap<uint256, uint256>::const_iterator itr = mapTxSproutNullifiers.cbegin();
        while (itr != mapTxSproutNullifiers.cend())
        {
            if (itr->second == wtxid)
            {
                itr = mapTxSproutNullifiers.erase(itr);
            }
            else
            {
                ++itr;
            }
        }
    }
}

/**
 * @brief Remove Sapling spending relationships for a transaction
 * @param wtxid The wallet transaction ID to remove from Sapling nullifier map
 * 
 * Removes all Sapling nullifier spending relationships for the specified transaction
 * from mapTxSaplingNullifiers. This is called during transaction removal or chain
 * reorganizations to maintain accurate Sapling note spend tracking state.
 */
void CWallet::RemoveFromSaplingSpends(const uint256& wtxid)
{
    if (mapTxSaplingNullifiers.size() > 0)
    {
        std::multimap<uint256, uint256>::const_iterator itr = mapTxSaplingNullifiers.cbegin();
        while (itr != mapTxSaplingNullifiers.cend())
        {
            if (itr->second == wtxid)
            {
                itr = mapTxSaplingNullifiers.erase(itr);
            }
            else
            {
                ++itr;
            }
        }
    }
}

/**
 * @brief Remove Ironwood spending relationships for a transaction
 * @param wtxid The wallet transaction ID to remove from Ironwood nullifier map
 * 
 * Removes all Ironwood nullifier spending relationships for the specified transaction
 * from mapTxIronwoodNullifiers. This is called during transaction removal or chain
 * reorganizations to maintain accurate Ironwood note spend tracking state.
 */
void CWallet::RemoveFromIronwoodSpends(const uint256& wtxid)
{
    if (mapTxIronwoodNullifiers.size() > 0)
    {
        std::multimap<uint256, uint256>::const_iterator itr = mapTxIronwoodNullifiers.cbegin();
        while (itr != mapTxIronwoodNullifiers.cend())
        {
            if (itr->second == wtxid)
            {
                itr = mapTxIronwoodNullifiers.erase(itr);
            }
            else
            {
                ++itr;
            }
        }
    }
}

/**
 * @brief Load archived transaction data into the wallet
 * @param wtxid The wallet transaction ID to associate with archive data
 * @param arcTxPt The archive transaction point containing viewing keys and metadata
 * 
 * Loads previously archived transaction data back into the wallet's archive map.
 * This is typically called during wallet initialization to restore archived
 * transaction metadata including viewing keys and address information.
 * 
 * Archived transactions maintain essential metadata for historical transaction
 * analysis while reducing the wallet's memory footprint.
 */
void CWallet::LoadArcTxs(const uint256& wtxid, const ArchiveTxPoint& arcTxPt)
{
    mapArcTxs[wtxid] = arcTxPt;
}

/**
 * @brief Add wallet transaction to archive with direct key extraction
 * @param wtx The wallet transaction to archive
 * @param txHeight The block height where this transaction was confirmed
 * @param arcTxPt[in,out] Archive transaction point to populate with key data
 * 
 * Archives a wallet transaction by directly extracting its Sapling and Ironwood
 * viewing keys. This function:
 * - Extracts Sapling viewing keys directly from the transaction
 * - Extracts Ironwood viewing keys directly from the transaction
 * - Updates the address-to-transaction mapping for efficient lookups
 * - Marks the archive point for disk persistence
 * 
 * This variant is used when the full CWalletTx object is available and allows
 * for more efficient key extraction without going through the RPC interface.
 */
void CWallet::AddToArcTxs(const CWalletTx& wtx, int txHeight, ArchiveTxPoint& arcTxPt)
{
    // The saved-record hash belongs to the record stored under this id.
    std::map<uint256, ArchiveTxPoint>::const_iterator saved = mapArcTxs.find(wtx.GetHash());
    arcTxPt.hashSavedRecord = saved != mapArcTxs.end() ? saved->second.hashSavedRecord : uint256();
    ++nPendingWalletWrites;
    mapArcTxs[wtx.GetHash()] = arcTxPt;

    CWalletTx tx = wtx;
    RpcArcTransaction arcTx;

    getRpcArcTxSaplingKeys(wtx, txHeight, arcTx, true);
    getRpcArcTxIronwoodKeys(wtx, txHeight, arcTx, true);

    arcTxPt.saplingIvks = arcTx.saplingIvks;
    arcTxPt.saplingOvks = arcTx.saplingOvks;
    arcTxPt.ironwoodIvks = arcTx.ironwoodIvks;
    arcTxPt.ironwoodOvks = arcTx.ironwoodOvks;
    mapArcTxs[wtx.GetHash()] = arcTxPt;

    //Update Address txid map
    for (auto it = arcTx.addresses.begin(); it != arcTx.addresses.end(); ++it) {
        std::string addr = *it;
        std::set<uint256> txids;
        std::map<std::string, std::set<uint256>>::iterator ait;

        ait = mapAddressTxids.find(addr);
        if (ait != mapAddressTxids.end()) {
            txids = ait->second;
        }

        txids.insert(arcTx.txid);

        mapAddressTxids[addr] = txids;

    }
}

/**
 * @brief Add a nullifier to Sprout JoinSplit output point mapping
 * @param nullifier The Sprout nullifier to map
 * @param op The corresponding JSOutPoint
 * 
 * Maintains a mapping between Sprout nullifiers and their corresponding
 * JoinSplit output points for archived transactions. This is used for
 * tracking and managing Sprout note usage in transaction archives.
 */
void CWallet::AddToArcJSOutPoints(const uint256& nullifier, const JSOutPoint& op)
{
    mapArcJSOutPoints[nullifier] = op;
}

/**
 * @brief Add a nullifier to Sapling output point mapping
 * @param nullifier The Sapling nullifier to map
 * @param op The corresponding SaplingOutPoint
 * 
 * Maintains a mapping between Sapling nullifiers and their corresponding
 * output points for archived transactions. This is used for tracking
 * and managing Sapling note usage in transaction archives.
 */
void CWallet::AddToArcSaplingOutPoints(const uint256& nullifier, const SaplingOutPoint& op)
{
    mapArcSaplingOutPoints[nullifier] = op;
}

/**
 * @brief Add a nullifier to Ironwood output point mapping
 * @param nullifier The Ironwood nullifier to map
 * @param op The corresponding IronwoodOutPoint
 * 
 * Maintains a mapping between Ironwood nullifiers and their corresponding
 * output points for archived transactions. This is used for tracking
 * and managing Ironwood note usage in transaction archives.
 */
void CWallet::AddToArcIronwoodOutPoints(const uint256& nullifier, const IronwoodOutPoint& op)
{
    mapArcIronwoodOutPoints[nullifier] = op;
}

/**
 * @brief Map a Sapling nullifier to its note in the archive
 * @param nullifier The Sapling nullifier
 * @param op The note it spends
 *
 * Whether the record is saved again is decided by its saved-record hash when
 * the wallet is saved; a new or changed mapping only counts as a pending change.
 */
void CWallet::UpdateArcSaplingOutPoint(const uint256& nullifier, SaplingOutPoint op)
{
    std::map<uint256, SaplingOutPoint>::const_iterator it = mapArcSaplingOutPoints.find(nullifier);
    if (it != mapArcSaplingOutPoints.end() && it->second == op) {
        return;
    }
    mapArcSaplingOutPoints[nullifier] = op;
    ++nPendingWalletWrites;
}

/**
 * @brief Map an Ironwood nullifier to its note in the archive
 * @param nullifier The Ironwood nullifier
 * @param op The note it spends
 *
 * As UpdateArcSaplingOutPoint.
 */
void CWallet::UpdateArcIronwoodOutPoint(const uint256& nullifier, IronwoodOutPoint op)
{
    std::map<uint256, IronwoodOutPoint>::const_iterator it = mapArcIronwoodOutPoints.find(nullifier);
    if (it != mapArcIronwoodOutPoints.end() && it->second == op) {
        return;
    }
    mapArcIronwoodOutPoints[nullifier] = op;
    ++nPendingWalletWrites;
}

/**
 * @brief Whether enough changes are waiting that the wallet should be saved now
 *
 * A save writes every changed record in one database transaction, and the lock
 * table caps how many records that can be. Saving once this many changes are
 * waiting keeps each save well below the cap, however large the wallet is or
 * however long it has been since the last save.
 */
bool CWallet::SaveDueToPendingWrites() const
{
    AssertLockHeld(cs_wallet);
    const int64_t pending = nPendingWalletWrites +
        static_cast<int64_t>(mapUnsavedSaplingIncomingViewingKeys.size() + mapUnsavedIronwoodIncomingViewingKeys.size());
    return pending >= nPendingWritesSaveThreshold;
}

/**
 * @brief Drop every wallet transaction and archive record held in memory
 *
 * For when the stored transaction and archive records have been erased for a
 * rescan to rebuild. Nothing is left to write back, so the rebuilt wallet is
 * saved as the rescan finds it, a bounded amount at a time.
 */
void CWallet::ClearWalletTransactions()
{
    AssertLockHeld(cs_wallet);
    mapWallet.clear();
    mapTxSpends.clear();
    mapTxSproutNullifiers.clear();
    mapTxSaplingNullifiers.clear();
    mapTxIronwoodNullifiers.clear();
    mapSproutNullifiersToNotes.clear();
    mapSaplingNullifiersToNotes.clear();
    mapIronwoodNullifiersToNotes.clear();
    mapArcTxs.clear();
    mapArcJSOutPoints.clear();
    mapArcSaplingOutPoints.clear();
    mapArcSaplingOutPointsSaved.clear();
    mapArcIronwoodOutPoints.clear();
    mapArcIronwoodOutPointsSaved.clear();
    mapAddressTxids.clear();
    nPendingWalletWrites = 0;
}

/**
 * @brief Add all transaction inputs and nullifiers to spend tracking maps
 * @param wtxid The wallet transaction ID to process
 * 
 * Processes a wallet transaction and adds all its spending operations to
 * the appropriate tracking maps. This includes:
 * - Transparent inputs (UTXOs) to mapTxTransparentSpends
 * - Sprout nullifiers to mapTxSproutNullifiers  
 * - Sapling nullifiers to mapTxSaplingNullifiers
 * - Ironwood nullifiers to mapTxIronwoodNullifiers
 * 
 * This function is essential for maintaining accurate spending state and
 * preventing double-spend attempts across all transaction types.
 * Coinbase transactions are skipped as they don't spend any inputs.
 */
void CWallet::AddToSpends(const uint256& wtxid)
{
    assert(mapWallet.count(wtxid));
    CWalletTx& thisTx = mapWallet[wtxid];
    if (thisTx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : thisTx.vin) {
        AddToTransparentSpends(txin.prevout, wtxid);
    }
    for (const JSDescription& jsdesc : thisTx.vjoinsplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            AddToSproutSpends(nullifier, wtxid);
        }
    }

    for (const auto& spend : thisTx.GetSaplingSpends())  {
        uint256 nullifier = uint256::FromRawBytes(spend.nullifier());
        AddToSaplingSpends(nullifier, wtxid);
    }

    for (const auto& action : thisTx.GetIronwoodActions())  {
        uint256 nullifier = uint256::FromRawBytes(action.nullifier());
        AddToIronwoodSpends(nullifier, wtxid);
    }
}

/**
 * @brief Process Sapling transactions in a block and update commitment tree
 * @param pblockindex The block index being processed
 * @param pblock The block containing transactions to process
 * 
 * Processes all transactions in a block for Sapling wallet state updates.
 * For transactions belonging to the wallet:
 * - Creates empty positions for tracking
 * - Appends individual note commitments with tracking enabled
 * - Updates note positions in wallet transaction data
 * - Updates nullifier mappings
 * 
 * For transactions not in the wallet:
 * - Batch-appends all commitments without tracking
 * 
 * This function is used during both wallet rebuild and incremental updates.
 */
void CWallet::ProcessSaplingBlockTransactions(const CBlockIndex* pblockindex, const CBlock* pblock)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    const auto requireUpdate = [this, pblockindex](bool success) {
        if (!success) {
            saplingWalletValidated = false;
            saplingWalletPositionsValidated = false;
            fBuilingWitnessCache = true;
            throw std::runtime_error(strprintf("Sapling witness update failed at block %d", pblockindex->nHeight));
        }
    };

    //Create Checkpoint before incrementing wallet
    requireUpdate(saplingWallet.CheckpointNoteCommitmentTree(pblockindex->nHeight));

    for (int i = 0; i < pblock->vtx.size(); i++) {
        uint256 txid = pblock->vtx[i].GetHash();
        auto it = mapWallet.find(txid);

        //Use single output appending for transaction that belong to the wallet so that they can be marked
        if (it != mapWallet.end()) {
            requireUpdate(saplingWallet.CreateEmptyPositionsForTxid(pblockindex->nHeight, txid));
            CWalletTx *pwtx = &(*it).second;
            auto vOutputs = pblock->vtx[i].GetSaplingOutputs();
            for (int j = 0; j < vOutputs.size(); j++) {
                SaplingOutPoint op = SaplingOutPoint(txid, j);
                auto opit = pwtx->mapSaplingNoteData.find(op);

                if (opit != pwtx->mapSaplingNoteData.end()) {
                    requireUpdate(saplingWallet.AppendNoteCommitment(pblockindex->nHeight, txid, i, j, &vOutputs[j], true));
                    //Get note position
                    uint64_t position = UINT64_MAX;
                    assert(saplingWallet.IsNoteTracked(txid, j, position));
                    pwtx->mapSaplingNoteData[op].setPosition(position);

                    if (LogAcceptCategory("saplingwallet") && LogAcceptCategory("sensitive")) {
                        const uint256 treeRoot = saplingWallet.GetLatestAnchor();
                        LogPrintPrivate("saplingwallet", "Sapling Wallet - Note tracked: txid=%s outidx=%d position=%llu root=%s\n",
                            txid.ToString(), j, (unsigned long long)position, treeRoot.ToString());
                    }
                    
                    // Sanity check: position should be less than tree size
                    if (position == UINT64_MAX) {
                        LogPrintf("ERROR: Sapling Wallet - Invalid position (UINT64_MAX) for a tracked note\n");
                        LogPrint("sensitive", "Sapling Wallet - the note with the invalid position: txid=%s outidx=%d\n",
                            txid.ToString(), j);
                    }


                } else {
                    requireUpdate(saplingWallet.AppendNoteCommitment(pblockindex->nHeight, txid, i, j, &vOutputs[j], false));
                }
            }                    
            // Only update nullifiers if we have Sapling notes for this transaction
            if (pwtx->mapSaplingNoteData.size() > 0) {
                UpdateSaplingNullifierNoteMapWithTx(pwtx);
            } else {
                requireUpdate(saplingWallet.ClearPositionsForTxid(txid));
            }
        } else {
            //No transactions in this tx belong to the wallet, use full tx appending
            requireUpdate(saplingWallet.ClearPositionsForTxid(txid));
            requireUpdate(saplingWallet.AppendNoteCommitments(pblockindex->nHeight,pblock->vtx[i],i));
        }
    }
}

/**
 * @brief Process all Ironwood transactions in a block
 * @param pblockindex The block index containing the transactions
 * @param pblock Pointer to the block data
 * 
 * Processes all transactions in the block, handling wallet transactions differently
 * from non-wallet transactions. Wallet transactions use individual commitment appending
 * to track note positions, while non-wallet transactions use batch appending.
 */
void CWallet::ProcessIronwoodBlockTransactions(const CBlockIndex* pblockindex, const CBlock* pblock)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    const auto requireUpdate = [this, pblockindex](bool success) {
        if (!success) {
            ironwoodWalletValidated = false;
            ironwoodWalletPositionsValidated = false;
            fBuilingWitnessCache = true;
            throw std::runtime_error(strprintf("Ironwood witness update failed at block %d", pblockindex->nHeight));
        }
    };

    //Create Checkpoint before incrementing wallet
    requireUpdate(ironwoodWallet.CheckpointNoteCommitmentTree(pblockindex->nHeight));

    for (int i = 0; i < pblock->vtx.size(); i++) {
        uint256 txid = pblock->vtx[i].GetHash();
        auto it = mapWallet.find(txid);

        //Use single output appending for transaction that belong to the wallet so that they can be marked
        if (it != mapWallet.end()) {
            requireUpdate(ironwoodWallet.CreateEmptyPositionsForTxid(pblockindex->nHeight, txid));
            CWalletTx *pwtx = &(*it).second;
            auto vActions = pblock->vtx[i].GetIronwoodActions();
            for (int j = 0; j < vActions.size(); j++) {
                IronwoodOutPoint op = IronwoodOutPoint(txid, j);
                auto opit = pwtx->mapIronwoodNoteData.find(op);

                if (opit != pwtx->mapIronwoodNoteData.end()) {
                    requireUpdate(ironwoodWallet.AppendNoteCommitment(pblockindex->nHeight, txid, i, j, &vActions[j], true));
                    //Get note position
                    uint64_t position = UINT64_MAX;
                    assert(ironwoodWallet.IsNoteTracked(txid, j, position));
                    pwtx->mapIronwoodNoteData[op].setPosition(position);

                    if (LogAcceptCategory("ironwoodwallet") && LogAcceptCategory("sensitive")) {
                        const uint256 treeRoot = ironwoodWallet.GetLatestAnchor();
                        LogPrintPrivate("ironwoodwallet", "Ironwood Wallet - Note tracked: txid=%s outidx=%d position=%llu root=%s\n",
                            txid.ToString(), j, (unsigned long long)position, treeRoot.ToString());
                    }
                    
                    // Sanity check: position should be less than tree size
                    if (position == UINT64_MAX) {
                        LogPrintf("ERROR: Ironwood Wallet - Invalid position (UINT64_MAX) for a tracked note\n");
                        LogPrint("sensitive", "Ironwood Wallet - the note with the invalid position: txid=%s outidx=%d\n",
                            txid.ToString(), j);
                    }


                } else {
                    requireUpdate(ironwoodWallet.AppendNoteCommitment(pblockindex->nHeight, txid, i, j, &vActions[j], false));
                }
            }                   
            // Only update nullifiers if we have Ironwood notes for this transaction
            if (pwtx->mapIronwoodNoteData.size() > 0) {
                UpdateIronwoodNullifierNoteMapWithTx(pwtx);
            } else {
                requireUpdate(ironwoodWallet.ClearPositionsForTxid(txid));
            }
        } else {
            //No transactions in this tx belong to the wallet, use full tx appending
            requireUpdate(ironwoodWallet.ClearPositionsForTxid(txid));
            requireUpdate(ironwoodWallet.AppendNoteCommitments(pblockindex->nHeight,pblock->vtx[i],i));
        }
    }
}

/**
 * @brief Validate Sapling wallet tracked positions against Rust wallet state
 * @param pindex The current block index for validation context
 * @return false if the SaplingWallet needs to be rebuilt, true if valid
 * 
 * Validates the positions of all Sapling notes tracked in the C++ wallet
 * against the corresponding positions in the Rust SaplingWallet. This ensures
 * consistency between the two wallet implementations and detects any drift
 * or corruption in note position tracking.
 * 
 * The function:
 * - Iterates through all wallet transactions with Sapling notes
 * - Compares note positions between C++ and Rust wallet states
 * - Shows progress UI for large validation operations
 * - Returns false if inconsistencies require wallet rebuilding
 * 
 * This is a critical validation function that maintains wallet integrity
 * across different wallet backend implementations.
 */
bool CWallet::ValidateSaplingWalletTrackedPositions(const CBlockIndex* pindex, bool suppressProgress) {

    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int64_t nNow = GetTime();
    const int64_t progressStart = nNow;
    int64_t lastProgressTime = nNow;
    int lastProgressTransaction = 0;
    int valperc = 0;
    int t = -1;
    int walletSize = mapWallet.size();
    bool uiShown = false;
    const std::string progressTitle = _("Validating Sapling note positions...");
    const auto finishValidation = [&](bool valid) {
        if (uiShown && !suppressProgress) {
            uiInterface.ShowProgress(progressTitle, 100, false);
        }
        return valid;
    };

    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
        uint256 txid = (*it).first;
        CWalletTx *pwtx = &(*it).second;

        t++;
        valperc = static_cast<int>(100LL * t / walletSize);
        if (GetTime() >= nNow + 60) {
            nNow = GetTime();
            LogPrintf("Validating Note Postions... Progress=%d\n", valperc );
        }

        if ((suppressProgress || GetTime() >= progressStart + 10) &&
            (t == 0 || t - lastProgressTransaction >= 100 || GetTime() >= lastProgressTime + 1)) {
            if (!uiShown && !suppressProgress) {
                uiInterface.ShowProgress(progressTitle, 0, false);
            }
            uiShown = true;
            lastProgressTime = GetTime();
            lastProgressTransaction = t;
            uiInterface.ShowProgress(progressTitle, std::max(1, std::min(99, valperc)), false);
        }

        //Exclude transactions with no Sapling Data
        if (pwtx->mapSaplingNoteData.empty()) {
            continue;
        }

        //Exclude transactions that are in invalid blocks
        if (mapBlockIndex.count(pwtx->hashBlock) == 0) {
            continue;
        }

        // The tree only includes notes mined at or before the supplied height.
        // During block processing this is the predecessor, before new appends.
        if (!pindex || mapBlockIndex.at(pwtx->hashBlock)->nHeight > pindex->nHeight) {
            continue;
        }

        //Exclude unconfirmed transactions
        if (pwtx->GetDepthInMainChain() <= 0) {
            continue;
        }

        //exit loop if trying to shutdown
        if (ShutdownRequested()) {
            break;
        }

        // Reject missing tracked notes before reading or replaying their block.
        for (const auto& item : pwtx->mapSaplingNoteData) {
            uint64_t position;
            if (!saplingWallet.IsNoteTracked(item.first.hash, item.first.n, position)) {
                return finishValidation(false);
            }
        }

        CBlockIndex* pCheckIndex = mapBlockIndex.at(pwtx->hashBlock);
        SaplingMerkleFrontier saplingCheckFrontierTree;
        if (pCheckIndex->pprev && NetworkUpgradeActive(pCheckIndex->pprev->nHeight, Params().GetConsensus(), Consensus::UPGRADE_SAPLING) &&
            !pcoinsTip->GetSaplingFrontierAnchorAt(pCheckIndex->pprev->hashFinalSaplingRoot, saplingCheckFrontierTree)) {
            return finishValidation(false);
        }
        SaplingWallet saplingWalletCheck;
        saplingWalletCheck.InitNoteCommitmentTree(saplingCheckFrontierTree);

        CBlock checkBlock;
        if (!ReadBlockFromDisk(checkBlock, pCheckIndex, 1)) {
            return finishValidation(false);
        }

        // Replay once per wallet transaction, preserving the full block order.
        // Mark all of its owned outputs so their positions can be checked together.
        for (int i = 0; i < checkBlock.vtx.size(); i++) {
            const uint256 txid = checkBlock.vtx[i].GetHash();
            if (pwtx->GetHash() == txid) {
                if (!saplingWalletCheck.CreateEmptyPositionsForTxid(pCheckIndex->nHeight, txid)) {
                    return finishValidation(false);
                }
                auto vOutputs = checkBlock.vtx[i].GetSaplingOutputs();
                for (int j = 0; j < vOutputs.size(); j++) {
                    const bool isMine = pwtx->mapSaplingNoteData.count(SaplingOutPoint(txid, j)) != 0;
                    if (!saplingWalletCheck.AppendNoteCommitment(pCheckIndex->nHeight, txid, i, j, &vOutputs[j], isMine)) {
                        return finishValidation(false);
                    }
                }
            } else {
                if (!saplingWalletCheck.AppendNoteCommitments(pCheckIndex->nHeight, checkBlock.vtx[i], i)) {
                    return finishValidation(false);
                }
            }
        }

        for (auto& item : pwtx->mapSaplingNoteData) {
            const SaplingOutPoint& op = item.first;
            uint64_t position;
            uint64_t positionCheck;
            if (!saplingWallet.IsNoteTracked(op.hash, op.n, position) ||
                !saplingWalletCheck.IsNoteTracked(op.hash, op.n, positionCheck) ||
                position != positionCheck) {
                LogPrint("saplingwallet", "Sapling Wallet Validation failed, rebuilding witnesses\n");
                return finishValidation(false);
            }
            if (item.second.getPosition() != position) {
                ++nPendingWalletWrites;
            }
            item.second.setPosition(position);
        }
        UpdateSaplingNullifierNoteMapWithTx(pwtx);
    }

    return finishValidation(true);

}

/**
 * @brief Validate Ironwood wallet tracked positions against Rust wallet state
 * @param pindex The current block index for validation context
 * @return false if the IronwoodWallet needs to be rebuilt, true if valid
 * 
 * Validates the positions of all Ironwood notes tracked in the C++ wallet
 * against the corresponding positions in the Rust IronwoodWallet. This ensures
 * consistency between the two wallet implementations and detects any drift
 * or corruption in note position tracking.
 * 
 * The function:
 * - Iterates through all wallet transactions with Ironwood notes
 * - Compares note positions between C++ and Rust wallet states
 * - Shows progress UI for large validation operations
 * - Returns false if inconsistencies require wallet rebuilding
 * 
 * This is a critical validation function that maintains wallet integrity
 * across different wallet backend implementations for the Ironwood protocol.
 */
bool CWallet::ValidateIronwoodWalletTrackedPositions(const CBlockIndex* pindex, bool suppressProgress) {

    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int64_t nNow = GetTime();
    const int64_t progressStart = nNow;
    int64_t lastProgressTime = nNow;
    int lastProgressTransaction = 0;
    int valperc = 0;
    int t = -1;
    int walletSize = mapWallet.size();
    bool uiShown = false;
    const std::string progressTitle = _("Validating Ironwood note positions...");
    const auto finishValidation = [&](bool valid) {
        if (uiShown && !suppressProgress) {
            uiInterface.ShowProgress(progressTitle, 100, false);
        }
        return valid;
    };

    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
        uint256 txid = (*it).first;
        CWalletTx *pwtx = &(*it).second;

        t++;
        valperc = static_cast<int>(100LL * t / walletSize);
        if (GetTime() >= nNow + 60) {
            nNow = GetTime();
            LogPrintf("Validating Note Postions... Progress=%d\n", valperc );
        }

        if ((suppressProgress || GetTime() >= progressStart + 10) &&
            (t == 0 || t - lastProgressTransaction >= 100 || GetTime() >= lastProgressTime + 1)) {
            if (!uiShown && !suppressProgress) {
                uiInterface.ShowProgress(progressTitle, 0, false);
            }
            uiShown = true;
            lastProgressTime = GetTime();
            lastProgressTransaction = t;
            uiInterface.ShowProgress(progressTitle, std::max(1, std::min(99, valperc)), false);
        }

        //Exclude transactions with no Sapling Data
        if (pwtx->mapIronwoodNoteData.empty()) {
            continue;
        }

        //Exclude transactions that are in invalid blocks
        if (mapBlockIndex.count(pwtx->hashBlock) == 0) {
            continue;
        }

        // The tree only includes notes mined at or before the supplied height.
        // During block processing this is the predecessor, before new appends.
        if (!pindex || mapBlockIndex.at(pwtx->hashBlock)->nHeight > pindex->nHeight) {
            continue;
        }

        //Exclude unconfirmed transactions
        if (pwtx->GetDepthInMainChain() <= 0) {
            continue;
        }

        //exit loop if trying to shutdown
        if (ShutdownRequested()) {
            break;
        }

        // Reject missing tracked notes before reading or replaying their block.
        for (const auto& item : pwtx->mapIronwoodNoteData) {
            uint64_t position;
            if (!ironwoodWallet.IsNoteTracked(item.first.hash, item.first.n, position)) {
                return finishValidation(false);
            }
        }

        CBlockIndex* pCheckIndex = mapBlockIndex.at(pwtx->hashBlock);
        IronwoodMerkleFrontier ironwoodCheckFrontierTree;
        if (pCheckIndex->pprev && NetworkUpgradeActive(pCheckIndex->pprev->nHeight, Params().GetConsensus(), Consensus::UPGRADE_IRONWOOD) &&
            !pcoinsTip->GetIronwoodFrontierAnchorAt(pCheckIndex->pprev->hashFinalIronwoodRoot, ironwoodCheckFrontierTree)) {
            return finishValidation(false);
        }
        IronwoodWallet ironwoodWalletCheck;
        ironwoodWalletCheck.InitNoteCommitmentTree(ironwoodCheckFrontierTree);

        CBlock checkBlock;
        if (!ReadBlockFromDisk(checkBlock, pCheckIndex, 1)) {
            return finishValidation(false);
        }

        // Replay once per wallet transaction, preserving the full block order.
        // Mark all of its owned outputs so their positions can be checked together.
        for (int i = 0; i < checkBlock.vtx.size(); i++) {
            const uint256 txid = checkBlock.vtx[i].GetHash();
            if (pwtx->GetHash() == txid) {
                if (!ironwoodWalletCheck.CreateEmptyPositionsForTxid(pCheckIndex->nHeight, txid)) {
                    return finishValidation(false);
                }
                auto vActions = checkBlock.vtx[i].GetIronwoodActions();
                for (int j = 0; j < vActions.size(); j++) {
                    const bool isMine = pwtx->mapIronwoodNoteData.count(IronwoodOutPoint(txid, j)) != 0;
                    if (!ironwoodWalletCheck.AppendNoteCommitment(pCheckIndex->nHeight, txid, i, j, &vActions[j], isMine)) {
                        return finishValidation(false);
                    }
                }
            } else {
                if (!ironwoodWalletCheck.AppendNoteCommitments(pCheckIndex->nHeight, checkBlock.vtx[i], i)) {
                    return finishValidation(false);
                }
            }
        }

        for (auto& item : pwtx->mapIronwoodNoteData) {
            const IronwoodOutPoint& op = item.first;
            uint64_t position;
            uint64_t positionCheck;
            if (!ironwoodWallet.IsNoteTracked(op.hash, op.n, position) ||
                !ironwoodWalletCheck.IsNoteTracked(op.hash, op.n, positionCheck) ||
                position != positionCheck) {
                LogPrint("ironwoodwallet", "Ironwood Wallet Validation failed, rebuilding witnesses\n");
                return finishValidation(false);
            }
            if (item.second.getPosition() != position) {
                ++nPendingWalletWrites;
            }
            item.second.setPosition(position);
        }
        UpdateIronwoodNullifierNoteMapWithTx(pwtx);
    }

    return finishValidation(true);

}

/**
 * @brief Increment Sapling wallet state for a new block
 * @param pindex The block index being added to the chain
 * 
 * Updates the Sapling wallet's internal state when a new block is added
 * to the blockchain. This function:
 * - Advances the Sapling note commitment tree
 * - Updates witness information for existing notes
 * - Processes new Sapling transactions in the block
 * - Maintains proper note position tracking
 * 
 * This function is called during block connection to keep the Sapling
 * wallet synchronized with the blockchain state. It ensures that all
 * Sapling notes can be properly spent and that witnesses remain valid.
 */
void CWallet::IncrementSaplingWallet(const CBlockIndex* pindex, const CBlock* pblock, bool suppressProgress) {

    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int64_t nNow1 = GetTime();
    int64_t nNow2 = GetTime();
    bool rebuildWallet = false;
    int nMinimumHeight = pindex->nHeight;
    int lastCheckpoint = saplingWallet.GetLastCheckpointHeight();
    LogPrint("saplingwallet","Sapling Wallet - Last Checkpoint %i, Block Height %i\n", lastCheckpoint, nMinimumHeight);

    if (NetworkUpgradeActive(pindex->nHeight, Params().GetConsensus(), Consensus::UPGRADE_SAPLING)) {

        if (lastCheckpoint >= pindex->nHeight && lastCheckpoint <= chainActive.Height()) {
            // Earlier rescan blocks are already covered. At the cached height,
            // check the root once so a partial saved block cannot be skipped.
            const uint256 expectedRoot = pindex->pprev ? pindex->hashFinalSaplingRoot : SaplingMerkleFrontier::empty_root();
            if (lastCheckpoint != pindex->nHeight) {
                saplingWalletValidated = false;
                LogPrint("saplingwallet", "Sapling Wallet - Block already covered by witness cache, skipping block\n");
                return;
            }
            // Matching roots do not establish that newly discovered wallet notes
            // were marked. Validate them before treating this height as complete.
            if (saplingWallet.GetLatestAnchor() == expectedRoot &&
                ValidateSaplingWalletTrackedPositions(pindex, suppressProgress)) {
                saplingWalletValidated = true;
                saplingWalletPositionsValidated = true;
                return;
            }
        }

        //Rebuild if wallet does not exisit
        if (lastCheckpoint<0) {
            LogPrint("saplingwallet","Sapling Wallet - Last Checkpoint doesn't exist, rebuild witnesses\n");
            rebuildWallet = true;
        }

        //Rebuild if wallet is out of sync with the blockchain
        if (lastCheckpoint != pindex->nHeight - 1 ) {
            LogPrint("saplingwallet","Sapling Wallet - Last Checkpoint is out of sync with the blockchain, rebuild witnesses\n");
            rebuildWallet = true;
        }

        //Rebuild wallet if anchor does not match, only check on wallet opening due to performance issues, or rescan without wallet reset
        if (lastCheckpoint == pindex->nHeight - 1 && !saplingWalletValidated) {
            if (pindex->pprev && pindex->pprev->hashFinalSaplingRoot != saplingWallet.GetLatestAnchor()) {
                LogPrint("saplingwallet","Sapling Wallet - Sapling Root is out of sync with the blockchain, rebuild witnesses\n");
                rebuildWallet = true;
            }

            //Should never run here, should only run at initialization
            if (!saplingWalletPositionsValidated) {
                rebuildWallet = !ValidateSaplingWalletTrackedPositions(pindex->pprev, suppressProgress) || rebuildWallet;
                saplingWalletPositionsValidated = true;
            }

            saplingWalletValidated = true;
        }

        //Rebuild
        if (rebuildWallet) {
            //Disable the RPC z_sendmany RPC while rebuilding
            fBuilingWitnessCache = true;

            // A failed or interrupted rebuild must still be checked on retry.
            saplingWalletValidated = false;
            saplingWalletPositionsValidated = false;

            // Start at the oldest active-chain Sapling note that needs a witness.
            // The preceding chain frontier contains all earlier commitments.
            for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
                CWalletTx* pwtx = &(*it).second;

                if (pwtx->mapSaplingNoteData.empty()) {
                    continue;
                }

                // Find the block it claims to be in
                BlockMap::iterator mi = mapBlockIndex.find(pwtx->hashBlock);
                if (mi == mapBlockIndex.end() || !chainActive.Contains(mi->second) || mi->second->nHeight > pindex->nHeight) {
                    continue;
                }

                nMinimumHeight = std::min(mi->second->nHeight, nMinimumHeight);

            }

            nMinimumHeight = std::max(nMinimumHeight, Params().GetConsensus().vUpgrades[Consensus::UPGRADE_SAPLING].nActivationHeight);

            LogPrintPrivate("saplingwallet", "Sapling Wallet - rebuilding wallet from block %i\n\n", nMinimumHeight);

            //No transactions exists to begin wallet at this hieght
            if (nMinimumHeight > pindex->nHeight) {
                LogPrintPrivate("saplingwallet", "Sapling Wallet - no transactions exist at height %i to rebuild wallet\n\n", nMinimumHeight);
                saplingWallet.Reset();
                return;
            }

            // Set Starting Values
            CBlockIndex* pblockindex = chainActive[nMinimumHeight];

            //Create a new wallet
            SaplingMerkleFrontier saplingFrontierTree;
            if (pblockindex->pprev && NetworkUpgradeActive(pblockindex->pprev->nHeight, Params().GetConsensus(), Consensus::UPGRADE_SAPLING) &&
                !pcoinsTip->GetSaplingFrontierAnchorAt(pblockindex->pprev->hashFinalSaplingRoot, saplingFrontierTree)) {
                throw std::runtime_error("Cannot rebuild Sapling wallet: preceding commitment frontier is unavailable");
            }
            // Reset in memory only. The rebuilt tree is saved by SetBestChain
            // together with the wallet's position, so a rebuild that fails part
            // way leaves the saved tree as it was.
            saplingWallet.Reset();
            saplingWallet.InitNoteCommitmentTree(saplingFrontierTree);

            //Show in UI
            const int startHeight = pblockindex->nHeight;
            const int targetHeight = pindex->nHeight;
            int lastProgressHeight = startHeight;
            bool progressReported = false;
            if (!suppressProgress) {
                uiInterface.ShowProgress(_("Rebuilding Sapling witnesses..."), 0, false);
            }

            //Loop thru blocks to rebuild saplingWallet commitment tree
            while (pblockindex) {

                if (GetTime() >= nNow2 + 60) {
                    nNow2 = GetTime();
                    // The height would let a reader work back to the wallet's oldest note.
                    LogPrintf("Rebuilding Sapling Wallet. Progress=%f\n", Checkpoints::GuessVerificationProgress(Params().Checkpoints(), pblockindex));
                    LogPrint("sensitive", "Rebuilding Sapling Wallet for block %d\n", pblockindex->nHeight);
                }

                //Report Progress to the GUI and log file
                int witnessHeight = pblockindex->nHeight;
                if (!progressReported || witnessHeight - lastProgressHeight >= 100 || GetTime() >= nNow1 + 1) {
                    nNow1 = GetTime();
                    lastProgressHeight = witnessHeight;
                    progressReported = true;
                    const int progress = static_cast<int>(100LL * (witnessHeight - startHeight) /
                        (static_cast<int64_t>(targetHeight) - startHeight + 1));
                    uiInterface.ShowProgress(strprintf(_("Rebuilding Sapling witnesses: block %d of %d..."),
                        witnessHeight, targetHeight), std::max(1, std::min(99, progress)), false);
                }

                //exit loop if trying to shutdown
                if (ShutdownRequested()) {
                    break;
                }

                //Retrieve the full block to get all of the transaction commitments
                CBlock block;
                const CBlock* scanBlock = pblock;
                if (pblockindex != pindex || !scanBlock) {
                    if (!ReadBlockFromDisk(block, pblockindex, 1)) {
                        throw std::runtime_error("Cannot rebuild Sapling witnesses: block data is unavailable");
                    }
                    scanBlock = &block;
                }

                ProcessSaplingBlockTransactions(pblockindex, scanBlock);

                //Check completeness
                if (pblockindex == pindex)
                    break;

                //Set Variables for next loop
                pblockindex = chainActive.Next(pblockindex);
            }

            if (saplingWallet.GetLastCheckpointHeight() == pindex->nHeight) {
                // Genesis predates the shielded-root header fields.
                const uint256 expectedRoot = pindex->pprev ? pindex->hashFinalSaplingRoot : SaplingMerkleFrontier::empty_root();
                if (saplingWallet.GetLatestAnchor() != expectedRoot) {
                    throw std::runtime_error("Cannot rebuild Sapling wallet: commitment root does not match the active chain");
                }
                saplingWalletValidated = true;
                saplingWalletPositionsValidated = true;
            }

            if (!suppressProgress) {
                uiInterface.ShowProgress(_("Rebuilding Sapling witnesses..."), 100, false);
            }

        } else {

            //Retrieve the full block to get all of the transaction commitments
            if (pblock == nullptr) {
                CBlock block;
                if (!ReadBlockFromDisk(block, pindex, 1)) {
                    throw std::runtime_error("Cannot update Sapling witnesses: block data is unavailable");
                }
                ProcessSaplingBlockTransactions(pindex, &block);
            } else {
                ProcessSaplingBlockTransactions(pindex, pblock);
            }
        }
    }

    fInitWitnessesBuilt = true;
    fBuilingWitnessCache = false;

    // This assertion slows scanning for blocks with few shielded transactions by an
    // order of magnitude. It is only intended as a consistency check between the node
    // and wallet computing trees. Commented out until we have figured out what is
    // causing the slowness and fixed it.
    // https://github.com/zcash/zcash/issues/6052
    // LogPrintf("Chain Height %i\n", pindex->nHeight);
    // LogPrintf("Sapling Hash Root   - %s\n", pindex->hashFinalSaplingRoot.ToString());
    // LogPrintf("Sapling Wallet Root - %s\n\n", saplingWallet.GetLatestAnchor().ToString());
    // LogPrintf("New Checkpoint %i\n", saplingWallet.GetLastCheckpointHeight());

}

/**
 * @brief Increment Ironwood wallet state for a new block
 * @param pindex The block index being added to the chain
 * 
 * Updates the Ironwood wallet's internal state when a new block is added
 * to the blockchain. This function:
 * - Advances the Ironwood note commitment tree
 * - Updates witness information for existing notes
 * - Processes new Ironwood transactions in the block
 * - Maintains proper note position tracking
 * 
 * This function is called during block connection to keep the Ironwood
 * wallet synchronized with the blockchain state. It ensures that all
 * Ironwood notes can be properly spent and that witnesses remain valid.
 */
void CWallet::IncrementIronwoodWallet(const CBlockIndex* pindex, const CBlock* pblock, bool suppressProgress) {

    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int64_t nNow1 = GetTime();
    int64_t nNow2 = GetTime();
    bool rebuildWallet = false;
    int nMinimumHeight = pindex->nHeight;
    int lastCheckpoint = ironwoodWallet.GetLastCheckpointHeight();
    LogPrint("ironwoodwallet","Ironwood Wallet - Last Checkpoint %i, Block Height %i\n", lastCheckpoint, nMinimumHeight);

    if (NetworkUpgradeActive(pindex->nHeight, Params().GetConsensus(), Consensus::UPGRADE_IRONWOOD)) {

        if (lastCheckpoint >= pindex->nHeight && lastCheckpoint <= chainActive.Height()) {
            // Earlier rescan blocks are already covered. At the cached height,
            // check the root once so a partial saved block cannot be skipped.
            const uint256 expectedRoot = pindex->pprev ? pindex->hashFinalIronwoodRoot : IronwoodMerkleFrontier::empty_root();
            if (lastCheckpoint != pindex->nHeight) {
                ironwoodWalletValidated = false;
                LogPrint("ironwoodwallet", "Ironwood Wallet - Block already covered by witness cache, skipping block\n");
                return;
            }
            // Matching roots do not establish that newly discovered wallet notes
            // were marked. Validate them before treating this height as complete.
            if (ironwoodWallet.GetLatestAnchor() == expectedRoot &&
                ValidateIronwoodWalletTrackedPositions(pindex, suppressProgress)) {
                ironwoodWalletValidated = true;
                ironwoodWalletPositionsValidated = true;
                return;
            }
        }

        //Rebuild if wallet does not exisit
        if (lastCheckpoint<0) {
            LogPrint("ironwoodwallet","Ironwood Wallet - Last Checkpoint doesn't exist, rebuild witnesses\n");
            rebuildWallet = true;
        }

        //Rebuild if wallet is out of sync with the blockchain
        if (lastCheckpoint != pindex->nHeight - 1 ) {
            LogPrint("ironwoodwallet","Ironwood Wallet - Last Checkpoint is out of sync with the blockchain, rebuild witnesses\n");
            rebuildWallet = true;
        }

        //Rebuild wallet if anchor does not match, only check on wallet opening due to performance issues, or rescan without wallet reset
        if (lastCheckpoint == pindex->nHeight - 1 && !ironwoodWalletValidated) {
            if (pindex->pprev && pindex->pprev->hashFinalIronwoodRoot != ironwoodWallet.GetLatestAnchor()) {
                LogPrint("ironwoodwallet","Ironwood Wallet - Ironwood Root is out of sync with the blockchain, rebuild witnesses\n");
                rebuildWallet = true;
            }

            //Should never run here, should only run at initialization
            if (!ironwoodWalletPositionsValidated) {
                rebuildWallet = !ValidateIronwoodWalletTrackedPositions(pindex->pprev, suppressProgress) || rebuildWallet;
                ironwoodWalletPositionsValidated = true;
            }

            ironwoodWalletValidated = true;
        }

        //Rebuild
        if (rebuildWallet) {
            //Disable the RPC z_sendmany RPC while rebuilding
            fBuilingWitnessCache = true;

            // A failed or interrupted rebuild must still be checked on retry.
            ironwoodWalletValidated = false;
            ironwoodWalletPositionsValidated = false;

            // Start at the oldest active-chain Ironwood note that needs a witness.
            // Other pools and blocks before activation cannot contain such notes.
            for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
                CWalletTx* pwtx = &(*it).second;

                if (pwtx->mapIronwoodNoteData.empty()) {
                    continue;
                }

                // Find the block it claims to be in
                BlockMap::iterator mi = mapBlockIndex.find(pwtx->hashBlock);
                if (mi == mapBlockIndex.end() || !chainActive.Contains(mi->second) || mi->second->nHeight > pindex->nHeight) {
                    continue;
                }

                nMinimumHeight = std::min(mi->second->nHeight, nMinimumHeight);

            }

            nMinimumHeight = std::max(nMinimumHeight, Params().GetConsensus().vUpgrades[Consensus::UPGRADE_IRONWOOD].nActivationHeight);

            LogPrintPrivate("ironwoodwallet", "Ironwood Wallet - rebuilding wallet from block %i\n\n", nMinimumHeight);

            //No transactions exists to begin wallet at this hieght
            if (nMinimumHeight > pindex->nHeight) {
                LogPrintPrivate("ironwoodwallet", "Ironwood Wallet - no transactions exist at height %i to rebuild wallet\n\n", nMinimumHeight);
                ironwoodWallet.Reset();
                return;
            }

            // Set Starting Values
            CBlockIndex* pblockindex = chainActive[nMinimumHeight];

            //Create a new wallet
            IronwoodMerkleFrontier ironwoodFrontierTree;
            if (pblockindex->pprev && NetworkUpgradeActive(pblockindex->pprev->nHeight, Params().GetConsensus(), Consensus::UPGRADE_IRONWOOD) &&
                !pcoinsTip->GetIronwoodFrontierAnchorAt(pblockindex->pprev->hashFinalIronwoodRoot, ironwoodFrontierTree)) {
                throw std::runtime_error("Cannot rebuild Ironwood wallet: preceding commitment frontier is unavailable");
            }
            // Reset in memory only, as for Sapling above.
            ironwoodWallet.Reset();
            ironwoodWallet.InitNoteCommitmentTree(ironwoodFrontierTree);

            //Show in UI
            const int startHeight = pblockindex->nHeight;
            const int targetHeight = pindex->nHeight;
            int lastProgressHeight = startHeight;
            bool progressReported = false;
            if (!suppressProgress) {
                uiInterface.ShowProgress(_("Rebuilding Ironwood witnesses..."), 0, false);
            }

            //Loop thru blocks to rebuild saplingWallet commitment tree
            while (pblockindex) {

                if (GetTime() >= nNow2 + 60) {
                    nNow2 = GetTime();
                    // The height would let a reader work back to the wallet's oldest note.
                    LogPrintf("Rebuilding Ironwood Wallet. Progress=%f\n", Checkpoints::GuessVerificationProgress(Params().Checkpoints(), pblockindex));
                    LogPrint("sensitive", "Rebuilding Ironwood Wallet for block %d\n", pblockindex->nHeight);
                }

                //Report Progress to the GUI and log file
                int witnessHeight = pblockindex->nHeight;
                if (!progressReported || witnessHeight - lastProgressHeight >= 100 || GetTime() >= nNow1 + 1) {
                    nNow1 = GetTime();
                    lastProgressHeight = witnessHeight;
                    progressReported = true;
                    const int progress = static_cast<int>(100LL * (witnessHeight - startHeight) /
                        (static_cast<int64_t>(targetHeight) - startHeight + 1));
                    uiInterface.ShowProgress(strprintf(_("Rebuilding Ironwood witnesses: block %d of %d..."),
                        witnessHeight, targetHeight), std::max(1, std::min(99, progress)), false);
                }

                //exit loop if trying to shutdown
                if (ShutdownRequested()) {
                    break;
                }

                //Retrieve the full block to get all of the transaction commitments
                CBlock block;
                const CBlock* scanBlock = pblock;
                if (pblockindex != pindex || !scanBlock) {
                    if (!ReadBlockFromDisk(block, pblockindex, 1)) {
                        throw std::runtime_error("Cannot rebuild Ironwood witnesses: block data is unavailable");
                    }
                    scanBlock = &block;
                }

                ProcessIronwoodBlockTransactions(pblockindex, scanBlock);

                //Check completeness
                if (pblockindex == pindex)
                    break;

                //Set Variables for next loop
                pblockindex = chainActive.Next(pblockindex);
            }

            if (ironwoodWallet.GetLastCheckpointHeight() == pindex->nHeight) {
                // Genesis predates the shielded-root header fields.
                const uint256 expectedRoot = pindex->pprev ? pindex->hashFinalIronwoodRoot : IronwoodMerkleFrontier::empty_root();
                if (ironwoodWallet.GetLatestAnchor() != expectedRoot) {
                    throw std::runtime_error("Cannot rebuild Ironwood wallet: commitment root does not match the active chain");
                }
                ironwoodWalletValidated = true;
                ironwoodWalletPositionsValidated = true;
            }

            if (!suppressProgress) {
                uiInterface.ShowProgress(_("Rebuilding Ironwood witnesses..."), 100, false);
            }

        } else {

            //Retrieve the full block to get all of the transaction commitments
            if (pblock == nullptr) {
                CBlock block;
                if (!ReadBlockFromDisk(block, pindex, 1)) {
                    throw std::runtime_error("Cannot update Ironwood witnesses: block data is unavailable");
                }
                ProcessIronwoodBlockTransactions(pindex, &block);
            } else {
                ProcessIronwoodBlockTransactions(pindex, pblock);
            }
        }
    }

    fInitWitnessesBuilt = true;
    fBuilingWitnessCache = false;

    // This assertion slows scanning for blocks with few shielded transactions by an
    // order of magnitude. It is only intended as a consistency check between the node
    // and wallet computing trees. Commented out until we have figured out what is
    // causing the slowness and fixed it.
    // https://github.com/zcash/zcash/issues/6052
    // LogPrintf("Chain Height %i\n", pindex->nHeight);
    // LogPrintf("Sapling Hash Root   - %s\n", pindex->hashFinalSaplingRoot.ToString());
    // LogPrintf("Sapling Wallet Root - %s\n\n", saplingWallet.GetLatestAnchor().ToString());
    // LogPrintf("New Checkpoint %i\n", saplingWallet.GetLastCheckpointHeight());

}

/**
 * @brief Check both witness trees when the wallet is loaded, rebuilding any that do not match
 * @param pindex The chain tip the trees must match
 * @param strError[out] Why a rebuild failed, naming the pool, for the startup error
 * @return false if a rebuild failed
 *
 * The trees are reset in memory only. Rebuilt trees are saved by the next
 * SetBestChain, together with the wallet's position, so a rebuild that fails
 * here - on damaged block files, for example - leaves the saved trees as they
 * were, and the startup error says what failed.
 */
bool CWallet::ValidateWitnessTreesOnLoad(const CBlockIndex* pindex, std::string& strError)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    std::string pool = "Sapling";
    try {
        LogPrintf("Validating Sapling Note Positions from height %i\n", pindex->nHeight);
        if (!ValidateSaplingWalletTrackedPositions(pindex)) {
            saplingWallet.Reset();
            IncrementSaplingWallet(pindex);
            // Save the rebuilt tree at the next block rather than after the
            // usual interval, so a crash does not repeat the rebuild.
            fRunSetBestChain = true;
        }
        saplingWalletPositionsValidated = true;

        pool = "Ironwood";
        LogPrintf("Validating Ironwood Note Positions from height %i\n", pindex->nHeight);
        if (!ValidateIronwoodWalletTrackedPositions(pindex)) {
            ironwoodWallet.Reset();
            IncrementIronwoodWallet(pindex);
            fRunSetBestChain = true;
        }
        ironwoodWalletPositionsValidated = true;
    } catch (const std::exception& error) {
        LogPrintf("%s: %s witness rebuild failed: %s\n", __func__, pool, error.what());
        strError = strprintf(_("Unable to rebuild the wallet's %s witnesses (%s). The saved witnesses have been kept. If the block or chain state files are damaged, restart with -reindex."),
            pool, error.what());
        return false;
    }
    return true;
}

/**
 * @brief Decrement Sapling wallet state when a block is removed
 * @param pindex The block index being removed from the chain
 * 
 * Reverts the Sapling wallet's internal state when a block is removed
 * from the blockchain during chain reorganizations. This function:
 * - Rewinds the Sapling note commitment tree to the previous block
 * - Validates the rewind operation completed successfully
 * - Updates checkpoint heights to maintain consistency
 * 
 * This function is called during block disconnection to keep the Sapling
 * wallet synchronized with the blockchain state during reorganizations.
 * It ensures that wallet state accurately reflects the current chain state.
 */
void CWallet::DecrementSaplingWallet(const CBlockIndex* pindex) {

      uint32_t uResultHeight{0};
      assert(pindex->nHeight >= 1);
      assert(saplingWallet.Rewind(pindex->nHeight - 1, uResultHeight));
      assert(uResultHeight == pindex->nHeight - 1);
      // If we have no checkpoints after the rewind, then the latest anchor of the
      // wallet's Ironwood note commitment tree will be in an indeterminate state and it
      // will be overwritten in the next `IncrementNoteWitnesses` call, so we can skip
      // the check against `hashFinalIronwoodRoot`.

      auto walletLastCheckpointHeight = saplingWallet.GetLastCheckpointHeight();
      if (saplingWallet.GetLastCheckpointHeight()>0) {
          assert(pindex->pprev->hashFinalSaplingRoot == saplingWallet.GetLatestAnchor());
      }

}

/**
 * @brief Decrement Ironwood wallet state when a block is removed
 * @param pindex The block index being removed from the chain
 * 
 * Reverts the Ironwood wallet's internal state when a block is removed
 * from the blockchain during chain reorganizations. This function:
 * - Rewinds the Ironwood note commitment tree to the previous block
 * - Validates the rewind operation completed successfully
 * - Updates checkpoint heights to maintain consistency
 * 
 * This function is called during block disconnection to keep the Ironwood
 * wallet synchronized with the blockchain state during reorganizations.
 * It ensures that wallet state accurately reflects the current chain state.
 */
void CWallet::DecrementIronwoodWallet(const CBlockIndex* pindex) {

      uint32_t uResultHeight{0};
      assert(pindex->nHeight >= 1);
      assert(ironwoodWallet.Rewind(pindex->nHeight - 1, uResultHeight));
      assert(uResultHeight == pindex->nHeight - 1);
      // If we have no checkpoints after the rewind, then the latest anchor of the
      // wallet's Ironwood note commitment tree will be in an indeterminate state and it
      // will be overwritten in the next `IncrementNoteWitnesses` call, so we can skip
      // the check against `hashFinalIronwoodRoot`.

      auto walletLastCheckpointHeight = ironwoodWallet.GetLastCheckpointHeight();
      if (ironwoodWallet.GetLastCheckpointHeight()>0) {
          assert(pindex->pprev->hashFinalIronwoodRoot == ironwoodWallet.GetLatestAnchor());
      }

}

/**
 * @brief Decrypt wallet transaction data from encrypted storage
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted transaction data
 * @param hash[out] The decrypted transaction hash
 * @param wtx[out] The decrypted wallet transaction
 * @return true if successfully decrypted and hash matches
 * 
 * Decrypts a wallet transaction that was previously encrypted for storage.
 * Used during wallet loading to recover transaction data from the database.
 * Returns false if wallet is locked, decryption fails, or hash verification fails.
 */
bool CWallet::DecryptWalletTransaction(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& hash, CWalletTx& wtx) {

    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("ctx", vchCryptedSecret, chash, vchSecret)) {
        LogPrintf("Decrypting Wallet Transaction failed!!!\n");
        return false;
    }
    DeserializeFromDecryptionOutput(vchSecret, hash, wtx);
    return HashWithFP(hash) == chash;
}

/**
 * @brief Decrypt archived wallet transaction data from encrypted storage
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted archive transaction data
 * @param txid[out] The decrypted transaction ID
 * @param arcTxPt[out] The decrypted archive transaction point
 * @return true if successfully decrypted and hash matches
 * 
 * Decrypts archived wallet transaction data that was previously encrypted for
 * long-term storage. Used to recover transaction history and metadata from
 * archived transaction storage. Returns false if wallet is locked or decryption fails.
 */
bool CWallet::DecryptWalletArchiveTransaction(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& txid, ArchiveTxPoint& arcTxPt) {

    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("carctx", vchCryptedSecret, chash, vchSecret)) {
        LogPrintf("Decrypting ArchiveTxPoint failed!!!\n");
        return false;
    }
    DeserializeFromDecryptionOutput(vchSecret, txid, arcTxPt);
    return HashWithFP(txid) == chash;
}

/**
 * @brief Decrypt an archived Sapling outpoint from encrypted storage
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted outpoint data
 * @param nullifier[out] The decrypted nullifier value
 * @param op[out] The decrypted Sapling outpoint
 * @return true if successfully decrypted and hash matches
 * 
 * Decrypts archived Sapling outpoint data that was previously encrypted for
 * long-term storage. Used to recover transaction history and state information.
 * Returns false if wallet is locked or decryption fails.
 */
bool CWallet::DecryptArchivedSaplingOutpoint(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& nullifier, SaplingOutPoint& op) {

    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("carczsop", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }
    DeserializeFromDecryptionOutput(vchSecret, nullifier, op);
    return HashWithFP(nullifier) == chash;
}

/**
 * @brief Decrypt an archived Ironwood outpoint from encrypted storage
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted outpoint data
 * @param nullifier[out] The decrypted nullifier value
 * @param op[out] The decrypted Ironwood outpoint
 * @return true if successfully decrypted
 * 
 * Decrypts archived Ironwood outpoint data that was previously encrypted for
 * long-term storage. Used to recover transaction history and state information.
 * Returns false if wallet is locked or decryption fails.
 */
bool CWallet::DecryptArchivedIronwoodOutpoint(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, uint256& nullifier, IronwoodOutPoint& op) {

    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("carcironop", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }
    DeserializeFromDecryptionOutput(vchSecret, nullifier, op);
    return HashWithFP(nullifier) == chash;
}

/**
 * @brief Encrypt the wallet with a passphrase
 * @param strWalletPassphrase The passphrase to encrypt the wallet with
 * @return true if wallet was successfully encrypted
 * 
 * Encrypts an unencrypted wallet using the provided passphrase. This operation:
 * - Generates a random master key for encryption
 * - Creates encryption salt and parameters from HD seed
 * - Encrypts all private keys and sensitive data
 * - Locks the wallet after encryption
 * - Persists encrypted data to disk
 * 
 * Returns false if wallet is already encrypted or HD seed is missing.
 * This is a one-way operation - wallets cannot be unencrypted.
 *
 * Records are replaced one at a time, so a copy of the unencrypted file is
 * taken first. If encryption then fails or throws, the copy is put back and
 * the file detached: the wallet in memory is part encrypted and must not
 * write to it. HasFailedEncryption() then reports true, and the caller shuts
 * down so the next start loads the unencrypted wallet.
 */
bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    LOCK2(cs_wallet, cs_KeyStore);

    if (IsCrypted() || fEncryptionFailed)
        return false;

    // Encryption writes every record back to the wallet file.
    if (!fFileBacked) {
        LogPrintf("EncryptWallet(): the wallet has no file to encrypt\n");
        return false;
    }

    HDSeed seed;
    if (!GetHDSeed(seed)) {
        LogPrintf("HD seed not found. Exiting.\n");
        return false;
    }

    //Create a uniquie seedFP used to salt encryption hashes, DO NOT SAVE THIS TO THE WALLET!!!!
    //This will be used to salt hashes of know values such as transaction ids and public addresses
    seedEncyptionFP = seed.EncryptionFingerprint();

    CKeyingMaterial vMasterKey;

    vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetRandBytes(&vMasterKey[0], WALLET_CRYPTO_KEY_SIZE);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetRandBytes(&kMasterKey.vchSalt[0], WALLET_CRYPTO_SALT_SIZE);

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();

    // Prefer scrypt (memory-hard) for new wallet encryption.
    kMasterKey.nDerivationMethod = WALLET_DERIVATION_METHOD_SCRYPT;
    kMasterKey.nDeriveIterations = WALLET_SCRYPT_DEFAULT_N;

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
    {
        // Fallback: hardened legacy KDF (iterated SHA-512), calibrated to ~1s with a high floor.
        kMasterKey.nDerivationMethod = WALLET_DERIVATION_METHOD_SHA512;
        nStartTime = GetTimeMillis();
        crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
        kMasterKey.nDeriveIterations = 25000000 / std::max((int64_t)1, GetTimeMillis() - nStartTime);

        nStartTime = GetTimeMillis();
        crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
        kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + kMasterKey.nDeriveIterations * 1000 / std::max((int64_t)1, GetTimeMillis() - nStartTime)) / 2;

        if (kMasterKey.nDeriveIterations < WALLET_PBKDF2_MIN_ITERATIONS)
            kMasterKey.nDeriveIterations = WALLET_PBKDF2_MIN_ITERATIONS;

        if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
            return false;
    }

    LogPrintf("Encrypting wallet (method=%i, param=%i) in %.0f ms\n",
              kMasterKey.nDerivationMethod, kMasterKey.nDeriveIterations, (double)(GetTimeMillis() - nStartTime));

    if (!crypter.Encrypt(vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    // An in-memory database has no file to copy; it is only detached.
    const bool fBackup = !bitdb->IsMock();
    const boost::filesystem::path pathBackup = bitdb->FilePath(strprintf("unencrypted_walletbackup%d.dat", GetTime()));
    if (fBackup) {
        RemoveStaleRestoreCopy(strWalletFile);
        // The copy must survive a power loss once the wallet file starts to
        // change. One that failed partway would leave part of the unencrypted
        // wallet behind.
        if (!bitdb->BackupFile(strWalletFile, pathBackup) || !CDBEnv::SyncFile(pathBackup)) {
            boost::system::error_code ec;
            boost::filesystem::remove(pathBackup, ec);
            LogPrintf("EncryptWallet(): backing up the unencrypted wallet failed\n");
            return false;
        }
    }

    bool fEncrypted = false;
    try {
        fEncrypted = EncryptWalletINTERNAL(strWalletPassphrase, seed, vMasterKey, kMasterKey);
    } catch (const std::exception& e) {
        LogPrintf("EncryptWallet(): %s\n", e.what());
    } catch (...) {
        LogPrintf("EncryptWallet(): unknown exception\n");
    }

    if (fEncrypted) {
        if (fBackup) {
            // The final rewrite writes a ".rewrite" copy, removes the file and
            // renames the copy into its place. A rewrite that stopped between
            // the two detaches the file, so nothing more of this wallet is
            // saved to it this run; finish the move, and the encrypted file is
            // complete. If the file is still missing, the unencrypted copy is
            // the only wallet file there is.
            const bool fRewriteStopped = bitdb->IsDetached(strWalletFile);
            const boost::filesystem::path pathWallet = bitdb->FilePath(strWalletFile);
            bool fWalletFile = false;
            const bool fWalletFileKnown = CDBEnv::CheckFileExists(pathWallet, fWalletFile);
            if (fWalletFileKnown && !fWalletFile) {
                boost::system::error_code ec;
                boost::filesystem::rename(bitdb->FilePath(strWalletFile + ".rewrite"), pathWallet, ec);
                fWalletFile = !ec;
                if (fWalletFile)
                    LogPrintf("EncryptWallet(): moved the rewritten wallet file into place\n");
            }
            const bool fSynced = fWalletFileKnown && fWalletFile && CDBEnv::SyncFile(pathWallet);
            if (fSynced) {
                boost::system::error_code ecRemove;
                boost::filesystem::remove(pathBackup, ecRemove);
                if (ecRemove)
                    LogPrintf("EncryptWallet(): removing the unencrypted copy %s failed: %s\n", pathBackup.string(), ecRemove.message());
                if (fRewriteStopped) {
                    fWalletFileDetached = true;
                    LogPrintf("EncryptWallet(): the encrypted wallet file is in place, but nothing more is saved to it until a restart\n");
                }
            } else if (fRewriteStopped || (fWalletFileKnown && !fWalletFile)) {
                // Nothing of this wallet may be saved until the copy is moved
                // into place.
                fWalletFileDetached = true;
                bitdb->DetachFile(strWalletFile);
                LOCK(cs_wallet);
                strEncryptionBackupKept = pathBackup.string();
                LogPrintf("EncryptWallet(): the encrypted wallet file could not be saved safely; the unencrypted wallet is kept at %s\n", strEncryptionBackupKept);
            } else {
                // Not known to be missing, so nothing is reported; the copy is
                // only kept.
                LogPrintf("EncryptWallet(): cannot check or sync the encrypted wallet file; the unencrypted wallet is kept at %s\n", pathBackup.string());
            }
        }
        NotifyStatusChanged(this);
        return true;
    }

    fEncryptionFailed = true;
    fWalletFileDetached = true;
    if (!fBackup) {
        bitdb->DetachFile(strWalletFile);
        return false;
    }

    LogPrintf("EncryptWallet(): encryption failed; restoring the unencrypted wallet from %s\n", pathBackup.string());
    if (bitdb->RestoreFileAndDetach(strWalletFile, pathBackup)) {
        boost::system::error_code ec;
        boost::filesystem::remove(pathBackup, ec);
        if (ec)
            LogPrintf("EncryptWallet(): removing the unencrypted copy %s failed: %s\n", pathBackup.string(), ec.message());
        LogPrintf("EncryptWallet(): the unencrypted wallet has been restored\n");
    } else {
        LOCK(cs_wallet);
        strEncryptionBackupKept = pathBackup.string();
        LogPrintf("EncryptWallet(): the unencrypted wallet could not be restored; a copy is kept at %s\n", strEncryptionBackupKept);
    }
    return false;
}

bool CWallet::EncryptWalletINTERNAL(const SecureString& strWalletPassphrase, const HDSeed& seed,
                                    const CKeyingMaterial& vMasterKey, const CMasterKey& kMasterKey)
{
    AssertLockHeld(cs_wallet);
    AssertLockHeld(cs_KeyStore);

    {
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;

        // Every exit, including a failure or a throw, closes the encryption
        // handle. Closing aborts any write left open on it and releases the
        // file, which backups and the rewrite below wait for.
        struct EncryptionHandle {
            CWalletDB*& pwalletdb;
            void Close() noexcept {
                delete pwalletdb;
                pwalletdb = NULL;
            }
            ~EncryptionHandle() noexcept { Close(); }
        } encryptionHandle{pwalletdbEncryption};

        pwalletdbEncryption = new CWalletDB(strWalletFile);
        // Without the stored master key nothing encrypted below could be
        // decrypted again.
        if (!pwalletdbEncryption->WriteMasterKey(nMasterKeyMaxID, kMasterKey)) {
            LogPrintf("Writing the master key failed!!!\n");
            return false;
        }

        // Records under the operational key need a version that can read
        // them; raise it before writing any.
        if (!SetMinVersion(FEATURE_WALLETDATAKEY, pwalletdbEncryption)) {
            LogPrintf("Writing the operational key version failed!!!\n");
            return false;
        }

        //Set fUseCrypto = true
        CCryptoKeyStore::SetDBCrypted();
        CCryptoKeyStore::UnlockUnchecked(vMasterKey);
        // Every record other than the spending keys and the HD seed goes under
        // the operational key.
        SetOperationalKey(seed);

        //Encrypt HDSeed
        if (!seed.IsNull()) {
            if (!SetHDSeed(seed)) {
                LogPrintf("Setting encrypted HDSeed failed!!!\n");
                return false;
            }
        }

        //Encrypt Primary Spending Key for diversified addresses
        if (primarySaplingSpendingKey != std::nullopt) {
            if (!SetPrimarySaplingSpendingKey(primarySaplingSpendingKey.value())) {
                LogPrintf("Setting encrypted primary sapling spending key failed!!!\n");
                return false;
            }
        }

        if (primaryIronwoodSpendingKey != std::nullopt) {
            if (!SetPrimaryIronwoodSpendingKey(primaryIronwoodSpendingKey.value())) {
                LogPrintf("Setting encrypted primary ironwood spending key failed!!!\n");
                return false;
            }
        }

        //Encrypt All wallet transactions
        for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
            CWalletTx wtx = (*it).second;
            uint256 txid = wtx.GetHash();

            std::vector<unsigned char> vchCryptedSecret;
            uint256 chash = HashWithFP(txid);
            CKeyingMaterial vchSecret = SerializeForEncryptionInput(txid, wtx);

            if (!EncryptWalletDataSecret("ctx", vchSecret, chash, vchCryptedSecret)) {
                LogPrintf("Encrypting CWalletTx failed!!!\n");
                return false;
            }

            if (!pwalletdbEncryption->WriteCryptedTx(txid, chash, vchCryptedSecret, true)) {
                LogPrintf("Writing Encrypted CWalletTx failed!!!\n");
                return false;
            }
            // Each record is committed as it is written.
            (*it).second.hashSavedRecord = SavedRecordHash(wtx, true);
        }

        //Encrypt All wallet archived transactions
        for (map<uint256, ArchiveTxPoint>::iterator it = mapArcTxs.begin(); it != mapArcTxs.end(); ++it) {
            ArchiveTxPoint arcTxPt = (*it).second;
            uint256 txid = (*it).first;

            std::vector<unsigned char> vchCryptedSecret;
            uint256 chash = HashWithFP(txid);
            CKeyingMaterial vchSecret = SerializeForEncryptionInput(txid, arcTxPt);

            if (!EncryptWalletDataSecret("carctx", vchSecret, chash, vchCryptedSecret)) {
                LogPrintf("Encrypting ArchiveTxPoint failed!!!\n");
                return false;
            }

            if (!pwalletdbEncryption->WriteCryptedArcTx(txid, chash, vchCryptedSecret, true)) {
                LogPrintf("Writing Encrypted ArchiveTxPoint failed!!!\n");
                return false;
            }
            (*it).second.hashSavedRecord = SavedRecordHash(arcTxPt, true);
        }

        for (map<uint256, SaplingOutPoint>::iterator it = mapArcSaplingOutPoints.begin(); it != mapArcSaplingOutPoints.end(); ++it) {
            uint256 nullifier = (*it).first;
            SaplingOutPoint op = (*it).second;

            std::vector<unsigned char> vchCryptedSecret;
            uint256 chash = HashWithFP(nullifier);
            CKeyingMaterial vchSecret = SerializeForEncryptionInput(nullifier, op);

            if (!EncryptWalletDataSecret("carczsop", vchSecret, chash, vchCryptedSecret)) {
                LogPrintf("Encrypting Archive Sapling Outpoint failed!!!\n");
                return false;
            }

            // Write all archived sapling outpoint
            if (!pwalletdbEncryption->WriteCryptedArcSaplingOp(nullifier, chash, vchCryptedSecret, true)) {
                LogPrintf("Writing Archive Sapling Outpoint failed!!!\n");
                return false;
            }
            mapArcSaplingOutPointsSaved[nullifier] = SavedRecordHash(op, true);
        }

        // Encrypt all archived Ironwood outpoints. Writing the encrypted record
        // erases the plaintext one.
        for (map<uint256, IronwoodOutPoint>::iterator it = mapArcIronwoodOutPoints.begin(); it != mapArcIronwoodOutPoints.end(); ++it) {
            uint256 nullifier = (*it).first;
            IronwoodOutPoint op = (*it).second;

            std::vector<unsigned char> vchCryptedSecret;
            uint256 chash = HashWithFP(nullifier);
            CKeyingMaterial vchSecret = SerializeForEncryptionInput(nullifier, op);

            if (!EncryptWalletDataSecret("carcironop", vchSecret, chash, vchCryptedSecret)) {
                LogPrintf("Encrypting Archive Ironwood Outpoint failed!!!\n");
                return false;
            }

            if (!pwalletdbEncryption->WriteCryptedArcIronwoodOp(nullifier, chash, vchCryptedSecret, true)) {
                LogPrintf("Writing Archive Ironwood Outpoint failed!!!\n");
                return false;
            }
            mapArcIronwoodOutPointsSaved[nullifier] = SavedRecordHash(op, true);
        }

        //Encrypt Transparent Keys
        for (map<CKeyID, CKey>::iterator it = mapKeys.begin(); it != mapKeys.end(); ++it) {
            if (!AddKeyPubKey((*it).second, (*it).second.GetPubKey())) {
                LogPrintf("Setting encrypted transparent spending key failed!!!\n");
                return false;
            }
        }

        //Encrypt Sapling Extended Spending Key
        for (map<libzcash::SaplingExtendedFullViewingKey, libzcash::SaplingExtendedSpendingKey>::iterator it = mapSaplingSpendingKeys.begin(); it != mapSaplingSpendingKeys.end(); ++it) {
              if (!AddSaplingZKey((*it).second)) {
                  LogPrintf("Setting encrypted sapling spending key failed!!!\n");
                  return false;
              }
        }

        //Encrypt Ironwood Extended Spending Key
        for (map<libzcash::IronwoodExtendedFullViewingKeyPirate, libzcash::IronwoodExtendedSpendingKeyPirate>::iterator it = mapIronwoodSpendingKeys.begin(); it != mapIronwoodSpendingKeys.end(); ++it) {
              if (!AddIronwoodZKey((*it).second)) {
                  LogPrintf("Setting encrypted ironwood spending key failed!!!\n");
                  return false;
              }
        }

        //Encrypt Sapling Extended Full Viewing keys
        for (map<libzcash::SaplingIncomingViewingKey, libzcash::SaplingExtendedFullViewingKey>::iterator it = mapSaplingFullViewingKeys.begin(); it != mapSaplingFullViewingKeys.end(); ++it) {
              if (!HaveSaplingSpendingKey((*it).second)) {
                  if (!AddSaplingExtendedFullViewingKey((*it).second)) {
                      LogPrintf("Setting encrypted sapling viewing key failed!!!\n");
                      return false;
                  }
              }
        }

        //Encrypt Ironwood Extended Full Viewing keys
        for (IronwoodFullViewingKeyMap::iterator it = mapIronwoodFullViewingKeys.begin(); it != mapIronwoodFullViewingKeys.end(); ++it) {
              if (!HaveIronwoodSpendingKey((*it).second)) {
                  if (!AddIronwoodExtendedFullViewingKey((*it).second)) {
                      LogPrintf("Setting encrypted ironwood viewing key failed!!!\n");
                      return false;
                  }
              }
        }

        //Encrypt SaplingPaymentAddress
        for (auto it = mapSaplingIncomingViewingKeys.begin(); it != mapSaplingIncomingViewingKeys.end(); it++)
        {
            const auto& addr  = it->first;
            const auto& ivk   = it->second.first;
            const auto& scope = it->second.second;
            if (!AddSaplingIncomingViewingKey(ivk, addr, scope)) {
                LogPrintf("Setting encrypted sapling payment address failed!!!\n");
                return false;
            }
        }

        //Encrypt IronwoodPaymentAddress
        for (auto it = mapIronwoodIncomingViewingKeys.begin(); it != mapIronwoodIncomingViewingKeys.end(); it++)
        {
            const auto& addr = it->first;
            const auto& ivk = it->second.first;
            const auto& scope = it->second.second;
            if (!AddIronwoodIncomingViewingKey(ivk, addr, scope)) {
                LogPrintf("Setting encrypted ironwood payment address failed!!!\n");
                return false;
            }
        }

        //Encrypt Sapling Diversified Addresses
        for (map<libzcash::SaplingPaymentAddress, SaplingDiversifierPath>::iterator it = mapSaplingPaymentAddresses.begin(); it != mapSaplingPaymentAddresses.end(); ++it) {
            if (!AddSaplingDiversifiedAddress((*it).first, (*it).second.first, (*it).second.second)) {
                LogPrintf("Setting encrypted sapling diversified payment address failed!!!\n");
                return false;
            }
        }

        //Encrypt Ironwood Diversified Addresses
        for (map<libzcash::IronwoodPaymentAddress, IronwoodDiversifierPath>::iterator it = mapIronwoodPaymentAddresses.begin(); it != mapIronwoodPaymentAddresses.end(); ++it) {
            if (!AddIronwoodDiversifiedAddress((*it).first, (*it).second.first, (*it).second.second)) {
                LogPrintf("Setting encrypted ironwood diversified payment address failed!!!\n");
                return false;
            }
        }

        //Encrypt the last sapling diversifier path used for each spendingkey
        for (map<libzcash::SaplingIncomingViewingKey, blob88>::iterator it = mapLastSaplingDiversifierPath.begin(); it != mapLastSaplingDiversifierPath.end(); ++it) {
            if (!AddLastSaplingDiversifierUsed((*it).first, (*it).second)) {
                LogPrintf("Setting encrypted last sapling diversified path failed!!!\n");
                return false;
            }
        }

        //Encrypt the last ironwood diversifier path used for each spendingkey
        for (map<libzcash::IronwoodIncomingViewingKey, blob88>::iterator it = mapLastIronwoodDiversifierPath.begin(); it != mapLastIronwoodDiversifierPath.end(); ++it) {
            if (!AddLastIronwoodDiversifierUsed((*it).first, (*it).second)) {
                LogPrintf("Setting encrypted last ironwood diversified path failed!!!\n");
                return false;
            }
        }

        //Encrypt Sapling wallet frontier tree
        {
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
                LogPrintf("Encrypting Sapling wallet frontier tree failed!!!\n");
                return false;
            }

            if (!pwalletdbEncryption->WriteCryptedSaplingWitnesses(chash, vchCryptedSecret, legacyChash)) {
                LogPrintf("Writing encrypted Sapling wallet frontier tree failed!!!\n");
                return false;
            }
        }

        //Encrypt Ironwood wallet frontier tree
        {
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
                LogPrintf("Encrypting Ironwood wallet frontier tree failed!!!\n");
                return false;
            }

            if (!pwalletdbEncryption->WriteCryptedIronwoodWitnesses(chash, vchCryptedSecret, legacyChash)) {
                LogPrintf("Writing encrypted Ironwood wallet frontier tree failed!!!\n");
                return false;
            }
        }

        //Encrypt all CScripts
        for (map<CScriptID, CScript>::iterator it = mapScripts.begin(); it != mapScripts.end(); ++it) {
            if (!AddCScript((*it).second)) {
                LogPrintf("Setting encrypted CScript failed!!!\n");
                return false;
            }
        }

        //Encrypt Watchonly addresses
        for (std::set<CScript>::iterator it = setWatchOnly.begin(); it != setWatchOnly.end(); ++it) {
            if (!AddWatchOnly(*it)) {
                LogPrintf("Setting encrypted watch failed!!!\n");
                return false;
            }
        }

        //Encrypt Addressbook entries
        for (std::map<CTxDestination, CAddressBookData>::iterator it = mapAddressBook.begin(); it != mapAddressBook.end(); ++it) {
            if (!SetAddressBook((*it).first, (*it).second.name, (*it).second.purpose)) {
                LogPrintf("Setting encrypted addressbook failed!!!\n");
                return false;
            }
        }

        //Encrypt shielded addressbook entries
        for (std::map<libzcash::PaymentAddress, CAddressBookData>::iterator it = mapZAddressBook.begin(); it != mapZAddressBook.end(); ++it) {
            if (!SetZAddressBook((*it).first, (*it).second.name, (*it).second.purpose, false)) {
                LogPrintf("Setting encrypted shielded addressbook failed!!!\n");
                return false;
            }
        }

        //Encrypt destination data tuples (payment-request metadata, etc.). Re-persisting
        //each tuple encrypts it on disk and erases the plaintext form whose DB key would
        //otherwise expose the transparent address.
        for (std::map<CTxDestination, CAddressBookData>::iterator it = mapAddressBook.begin(); it != mapAddressBook.end(); ++it) {
            for (CAddressBookData::StringMap::iterator dit = (*it).second.destdata.begin(); dit != (*it).second.destdata.end(); ++dit) {
                if (!WriteDestDataToDisk((*it).first, dit->first, dit->second)) {
                    LogPrintf("Setting encrypted dest data failed!!!\n");
                    return false;
                }
            }
        }

        //Encrypt DefaultKey
        if (!SetDefaultKey(vchDefaultKey)) {
            LogPrintf("Setting encrypted default key failed!!!\n");
            return false;
        }

        //Clear All unencrypted Spending Keys
        mapKeys.clear();
        mapSaplingSpendingKeys.clear();
        mapIronwoodSpendingKeys.clear();

        //Write Crypted statuses
        if (!SetWalletCrypted(pwalletdbEncryption)) {
            LogPrintf("Writing the encrypted status failed!!!\n");
            return false;
        }
        SetDBCrypted();

        // Encryption was introduced in version 0.4.0
        if (!SetMinVersion(FEATURE_WALLETCRYPT, pwalletdbEncryption, true)) {
            LogPrintf("Writing the encryption version failed!!!\n");
            return false;
        }

        // Every record is under the operational key.
        if (!pwalletdbEncryption->WriteOperationalKeyMigrated()) {
            LogPrintf("Writing the operational key migration record failed!!!\n");
            return false;
        }

        encryptionHandle.Close();

        Lock();
        Unlock(strWalletPassphrase);
        NewKeyPool();
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        if (!CDB::Rewrite(strWalletFile))
            LogPrintf("Rewriting the encrypted wallet file failed!!!\n");

    }

    return true;
}

/**
 * @brief Move an encrypted wallet's records from the master key to the
 * operational key, once
 * @return true once every readable record is under the operational key
 *
 * Every record other than the spending keys and the HD seed is re-encrypted
 * under the operational key. Each record keeps its key and its hash; only the
 * ciphertext changes, and each is written on its own, so the move can stop at
 * any point: records are read under whichever key they are under, and the move
 * runs again on the next load until it completes and writes its completion record. A
 * record that cannot be decrypted is left as it is.
 *
 * The minimum version is raised before any record moves (loading an encrypted
 * wallet already raises it), so a version that cannot read records under the
 * operational key refuses the wallet even if the move is interrupted.
 */
bool CWallet::MigrateToOperationalKey()
{
    // Keyed by (type, hash), with the ciphertext as the value.
    static const std::set<std::string> setHashKeyedTypes = {
        "ctx", "carctx", "carczsop", "carcironop",
        "csapextfvk", "cironextfvk", "csapzaddr", "cironzaddr",
        "csapzdivaddr", "cironzdivaddr", "csapzlastdiv", "cironzlastdiv",
        "ccscript", "cwatchs", "cname", "cpurpose", "czname", "czpurpose",
        "cdestdata", "csaplingwitness", "cironwoodwitness"};
    // Keyed by the type alone, with (hash, ciphertext) as the value.
    static const std::set<std::string> setSingleTypes = {
        "cdefaultkey", "chdchain", "csaplingwitnessenc", "cironwoodwitnessenc"};

    if (!fFileBacked || !IsCrypted())
        return true;

    LOCK(cs_wallet);
    CWalletDB walletdb(strWalletFile);
    if (walletdb.ReadOperationalKeyMigrated())
        return true;

    // Reading the old records takes the master key, writing them the operational key.
    if (IsLocked() || IsWalletDataLocked())
        return false;

    if (!SetMinVersion(FEATURE_WALLETDATAKEY, &walletdb))
        return false;

    std::vector<std::pair<std::string, uint256>> vHashKeyed;
    std::vector<std::string> vSingle;
    std::vector<int64_t> vPool;
    if (!walletdb.ListEncryptedRecords(setHashKeyedTypes, setSingleTypes, vHashKeyed, vSingle, vPool))
        return false;

    int nMoved = 0;
    int nUnreadable = 0;
    bool fFailed = false;
    // Re-encrypts one record in place; false if it is left as it is.
    auto reencrypt = [&](const std::string& strType, const uint256& chash, std::vector<unsigned char>& vchCryptedSecret) {
        CKeyingMaterial vchSecret;
        if (!DecryptWalletDataSecret(strType, vchCryptedSecret, chash, vchSecret)) {
            nUnreadable++;
            return false;
        }
        std::vector<unsigned char> vchMoved;
        if (!EncryptWalletDataSecret(strType, vchSecret, chash, vchMoved)) {
            fFailed = true;
            return false;
        }
        vchCryptedSecret = vchMoved;
        return true;
    };

    for (const auto& [strType, chash] : vHashKeyed) {
        std::vector<unsigned char> vchCryptedSecret;
        if (!walletdb.ReadEncryptedRecord(strType, chash, vchCryptedSecret))
            return false;
        if (reencrypt(strType, chash, vchCryptedSecret)) {
            if (!walletdb.WriteEncryptedRecord(strType, chash, vchCryptedSecret))
                return false;
            nMoved++;
        }
        if (fFailed)
            return false;
    }

    for (const std::string& strType : vSingle) {
        std::pair<uint256, std::vector<unsigned char>> value;
        if (!walletdb.ReadEncryptedRecord(strType, value))
            return false;
        if (reencrypt(strType, value.first, value.second)) {
            if (!walletdb.WriteEncryptedRecord(strType, value))
                return false;
            nMoved++;
        }
        if (fFailed)
            return false;
    }

    for (int64_t nIndex : vPool) {
        std::pair<uint256, std::vector<unsigned char>> value;
        if (!walletdb.ReadCryptedPool(nIndex, value))
            return false;
        if (reencrypt("cpool", value.first, value.second)) {
            if (!walletdb.WriteCryptedPool(nIndex, value.first, value.second))
                return false;
            nMoved++;
        }
        if (fFailed)
            return false;
    }

    LogPrintf("Moved %d wallet records to the operational key, %d unreadable records left as they were\n", nMoved, nUnreadable);
    return walletdb.WriteOperationalKeyMigrated();
}

/**
 * @brief Encrypt serialized wallet objects using default master key
 * @param vchSecret The secret data to encrypt
 * @param chash Hash used for verification
 * @param vchCryptedSecret[out] The resulting encrypted data
 * @return true if encryption was successful, false otherwise
 * 
 * Encrypts serialized wallet objects (like keys, addresses) using the wallet's
 * default master key. This is used for securing sensitive wallet data in storage.
 */
bool CWallet::EncryptSerializedWalletObjects(
    const CKeyingMaterial &vchSecret,
    const uint256 chash,
    std::vector<unsigned char> &vchCryptedSecret){

    return CCryptoKeyStore::EncryptSerializedSecret(vchSecret, chash, vchCryptedSecret);
}

/**
 * @brief Decrypt serialized wallet objects
 * @param vchCryptedSecret The encrypted data to decrypt
 * @param chash Hash used for verification
 * @param vchSecret[out] The resulting decrypted secret data
 * @return true if decryption was successful, false otherwise
 * 
 * Decrypts previously encrypted wallet objects back to their original form.
 * This is used when loading encrypted wallet data from storage or when the
 * wallet needs to access private keys for transaction signing.
 */
bool CWallet::DecryptSerializedWalletObjects(
     const std::vector<unsigned char>& vchCryptedSecret,
     const uint256 chash,
     CKeyingMaterial &vchSecret) {

    return CCryptoKeyStore::DecryptSerializedSecret(vchCryptedSecret, chash, vchSecret);
 }

/**
 * @brief Generate hash with fingerprint for wallet objects
 * @tparam WalletObject Type of the wallet object to hash
 * @param wObj The wallet object to hash
 * @return A unique hash for the object including fingerprint data
 * 
 * Creates a unique hash for wallet objects that includes fingerprint information.
 * This is used to create unique identifiers for wallet objects that can be
 * used for encryption keys and database indexing.
 */
template<typename WalletObject>
uint256 CWallet::HashWithFP(WalletObject &wObj) {

    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    s << wObj;

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << seedEncyptionFP;

    return Hash(s.begin(), s.end(), ss.begin(), ss.end());
}

/**
 * @brief Deserialize a single wallet object from decrypted data
 * @tparam WalletObject1 Type of the wallet object to deserialize
 * @param vchSecret The decrypted keying material containing serialized data
 * @param wObj1[out] The wallet object to populate with deserialized data
 * 
 * Deserializes a single wallet object from decrypted secure data stream.
 * Used to recover wallet objects after successful decryption from storage.
 */
template<typename WalletObject1>
void CWallet::DeserializeFromDecryptionOutput(CKeyingMaterial &vchSecret, WalletObject1 &wObj1) {

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> wObj1;
}

/**
 * @brief Deserialize two wallet objects from decrypted data
 * @tparam WalletObject1 Type of the first wallet object
 * @tparam WalletObject2 Type of the second wallet object
 * @param vchSecret The decrypted keying material containing serialized data
 * @param wObj1[out] The first wallet object to populate
 * @param wObj2[out] The second wallet object to populate
 * 
 * Deserializes two wallet objects from decrypted secure data stream.
 * Used to recover multiple related objects after decryption from storage.
 */
template<typename WalletObject1, typename WalletObject2>
void CWallet::DeserializeFromDecryptionOutput(CKeyingMaterial &vchSecret, WalletObject1 &wObj1, WalletObject2 &wObj2) {

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> wObj1;
    ss >> wObj2;
}

/**
 * @brief Deserialize three wallet objects from decrypted data
 * @tparam WalletObject1 Type of the first wallet object
 * @tparam WalletObject2 Type of the second wallet object
 * @tparam WalletObject3 Type of the third wallet object
 * @param vchSecret The decrypted keying material containing serialized data
 * @param wObj1[out] The first wallet object to populate
 * @param wObj2[out] The second wallet object to populate
 * @param wObj3[out] The third wallet object to populate
 * 
 * Deserializes three wallet objects from decrypted secure data stream.
 * Used to recover multiple related objects after decryption from storage.
 */
template<typename WalletObject1, typename WalletObject2, typename WalletObject3>
void CWallet::DeserializeFromDecryptionOutput(CKeyingMaterial &vchSecret, WalletObject1 &wObj1, WalletObject2 &wObj2, WalletObject3 &wObj3) {

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> wObj1;
    ss >> wObj2;
    ss >> wObj3;
}

/**
 * @brief Increment the wallet's order position counter
 * @param pwalletdb Optional wallet database instance to use
 * @return The next available order position number
 * 
 * Generates and returns the next order position number for wallet transactions.
 * Order positions are used to maintain transaction ordering within the wallet
 * for display and processing purposes. The counter is persisted to the database
 * to ensure continuity across wallet restarts.
 */
int64_t CWallet::IncOrderPosNext(CWalletDB *pwalletdb)
{
    AssertLockHeld(cs_wallet); // nOrderPosNext
    int64_t nRet = nOrderPosNext++;
    if (pwalletdb) {
        pwalletdb->WriteOrderPosNext(nOrderPosNext);
    } else {
        CWalletDB(strWalletFile).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

/**
 * @brief Get ordered transaction items for display and accounting
 * @param acentries[out] List to populate with accounting entries
 * @param strAccount Account name to filter by (empty for all accounts)
 * @param pwalletdbIn Optional wallet database instance to use
 * @return Ordered multimap of transaction items by order position
 * 
 * Retrieves and orders all wallet transactions and accounting entries by their
 * order position for display and accounting purposes. This function:
 * - Combines wallet transactions and accounting entries
 * - Sorts them by order position (nOrderPos)
 * - Filters by account if specified
 * - Returns a multimap suitable for chronological display
 * 
 * The returned TxItems multimap contains pointers to both CWalletTx and
 * CAccountingEntry objects, ordered by their position in the wallet's
 * transaction history.
 */
CWallet::TxItems CWallet::OrderedTxItems(std::list<CAccountingEntry>& acentries, std::string strAccount, CWalletDB *pwalletdbIn)
{
    AssertLockHeld(cs_wallet); // mapWallet

    // First: get all CWalletTx and CAccountingEntry into a sorted-by-order multimap.
    TxItems txOrdered;

    // Note: maintaining indices in the database of (account,time) --> txid and (account, time) --> acentry
    // would make this much faster for applications that do this a lot.
    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        CWalletTx* wtx = &((*it).second);
        txOrdered.insert(make_pair(wtx->nOrderPos, TxPair(wtx, (CAccountingEntry*)0)));
        //fprintf(stderr,"ordered iter.%d %s\n",(int32_t)wtx->nOrderPos,wtx->GetHash().GetHex().c_str());
    }

    CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(strWalletFile);
    acentries.clear();
    pwalletdb->ListAccountCreditDebit(strAccount, acentries);
    BOOST_FOREACH(CAccountingEntry& entry, acentries)
    {
        txOrdered.insert(make_pair(entry.nOrderPos, TxPair((CWalletTx*)0, &entry)));
    }
    if (!pwalletdbIn) delete pwalletdb;

    return txOrdered;
}

/**
 * @brief Mark all wallet transactions as dirty for recalculation
 * 
 * Marks every transaction in the wallet as "dirty", forcing recalculation of
 * cached values like balances, confirmations, and other derived data on next
 * access. This is typically called when blockchain state changes that could
 * affect transaction validity or confirmation status.
 * 
 * The function iterates through all wallet transactions and calls MarkDirty()
 * on each one to invalidate cached computations.
 */
void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
            item.second.MarkDirty();
    }
}

/**
 * @brief Ensure that every note in the wallet has a cached nullifier
 * @return true if all nullifiers were successfully computed and cached
 * 
 * Iterates through all notes in the wallet (for which we possess a spending key)
 * and ensures that their nullifiers are computed and cached. This function:
 * 
 * - Processes Sprout notes using JoinSplit witnesses
 * - Processes Sapling notes using Sapling witnesses  
 * - Processes Ironwood notes using Ironwood witnesses
 * - Updates nullifier-to-note mapping for efficient lookups
 * 
 * Nullifiers are essential for preventing double-spending of shielded notes.
 * This function ensures that all spendable notes have their nullifiers readily
 * available for transaction creation and validation.
 * 
 * Returns false if any nullifier computation fails, indicating potential
 * wallet corruption or missing witness data.
 */
bool CWallet::UpdateNullifierNoteMap()
{
    {
        LOCK(cs_wallet);

        if (IsLocked())
            return false;

        ZCNoteDecryption dec;
        for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
            for (mapSproutNoteData_t::value_type& item : wtxItem.second.mapSproutNoteData) {
                if (!item.second.nullifier) {
                    if (GetNoteDecryptor(item.second.address, dec)) {
                        auto i = item.first.js;
                        auto hSig = wtxItem.second.vjoinsplit[i].h_sig(
                            *pzcashParams, wtxItem.second.joinSplitPubKey);
                        item.second.nullifier = GetSproutNoteNullifier(
                            wtxItem.second.vjoinsplit[i],
                            item.second.address,
                            dec,
                            hSig,
                            item.first.n);
                    }
                }
            }

            // TODO: Sapling.  This method is only called from RPC walletpassphrase, which is currently unsupported
            // as RPC encryptwallet is hidden behind two flags: -developerencryptwallet -experimentalfeatures

            UpdateNullifierNoteMapWithTx(wtxItem.second);
        }
    }
    return true;
}

/**
 * @brief Update nullifier-to-note mappings with transaction data
 * @param wtx The wallet transaction to process for nullifier updates
 * 
 * Updates the wallet's internal nullifier-to-note mappings with the cached
 * nullifiers from the specified transaction. This function processes:
 * 
 * - Sprout nullifiers and their corresponding JSOutPoints
 * - Sapling nullifiers and their corresponding SaplingOutPoints
 * - Ironwood nullifiers and their corresponding IronwoodOutPoints
 * 
 * These mappings are essential for:
 * - Quickly determining if a note has been spent
 * - Finding the outpoint corresponding to a given nullifier
 * - Validating transaction inputs during creation
 * - Maintaining wallet state consistency
 * 
 * This function is called after nullifiers are computed or when loading
 * transactions from storage to ensure mappings remain current.
 */
void CWallet::UpdateNullifierNoteMapWithTx(const CWalletTx& wtx)
{
    {
        LOCK(cs_wallet);
        for (const mapSproutNoteData_t::value_type& item : wtx.mapSproutNoteData) {
            if (item.second.nullifier) {
                mapSproutNullifiersToNotes[*item.second.nullifier] = item.first;
                mapArcJSOutPoints[*item.second.nullifier] = item.first;
            }
        }

        for (const mapSaplingNoteData_t::value_type& item : wtx.mapSaplingNoteData) {
            if (item.second.nullifier) {
                const SaplingOutPoint& op = item.first;
                mapSaplingNullifiersToNotes[*item.second.nullifier] = op;
                UpdateArcSaplingOutPoint(*item.second.nullifier, op);
            }
        }

        for (const mapIronwoodNoteData_t::value_type& item : wtx.mapIronwoodNoteData) {
            if (item.second.nullifier) {
                const IronwoodOutPoint& op = item.first;
                mapIronwoodNullifiersToNotes[*item.second.nullifier] = op;
                UpdateArcIronwoodOutPoint(*item.second.nullifier, op);
            }
        }
    }
}

/**
 * @brief Update Sprout nullifier mappings, computing nullifiers if needed
 * @param wtx The wallet transaction to process
 * 
 * Updates mapSproutNullifiersToNotes by computing nullifiers from cached
 * witnesses if necessary. For each Sprout note in the transaction:
 * 
 * - Retrieves the cached witness for the note
 * - Computes the nullifier using the spending key and witness
 * - Updates the nullifier cache in the note data
 * - Updates the global nullifier-to-note mapping
 * 
 * This function is essential for maintaining the ability to detect when
 * Sprout notes have been spent and for creating new transactions that
 * spend existing notes.
 */
void CWallet::UpdateSproutNullifierNoteMapWithTx(CWalletTx& wtx) {
    LOCK(cs_wallet);

    ZCNoteDecryption dec;
    for (mapSproutNoteData_t::value_type& item : wtx.mapSproutNoteData) {
        SproutNoteData nd = item.second;

        if (nd.witnesses.empty()) {
            // If there are no witnesses, erase the nullifier and associated mapping.
            if (nd.nullifier) {
                mapSproutNullifiersToNotes.erase(nd.nullifier.value());
            }
            nd.nullifier = std::nullopt;
        }
        else {
            if (GetNoteDecryptor(nd.address, dec)) {
                auto i = item.first.js;
                auto hSig = wtx.vjoinsplit[i].h_sig(
                    *pzcashParams, wtx.joinSplitPubKey);
                auto optNullifier = GetSproutNoteNullifier(
                    wtx.vjoinsplit[i],
                    item.second.address,
                    dec,
                    hSig,
                    item.first.n);

                if (!optNullifier) {
                    // This should not happen.  If it does, maybe the position has been corrupted or miscalculated?
                    assert(false);
                }

                uint256 nullifier = optNullifier.value();
                mapSproutNullifiersToNotes[nullifier] = item.first;
                mapArcJSOutPoints[nullifier] = item.first;
                item.second.nullifier = nullifier;

            }
        }
    }
}

/**
 * @brief Update Sapling nullifier mappings, computing nullifiers if needed
 * @param wtx The wallet transaction to process
 * 
 * Updates mapSaplingNullifiersToNotes by computing nullifiers from cached
 * witnesses if necessary. For each Sapling note in the transaction:
 * 
 * - Retrieves the cached witness for the note
 * - Computes the nullifier using the spending key and witness
 * - Updates the nullifier cache in the note data
 * - Updates the global nullifier-to-note mapping
 * 
 * This function is essential for maintaining the ability to detect when
 * Sapling notes have been spent and for creating new transactions that
 * spend existing notes.
 */
void CWallet::UpdateSaplingNullifierNoteMapWithTx(CWalletTx* wtx) {
    LOCK(cs_wallet);

    auto vOutputs = wtx->GetSaplingOutputs();

    for (mapSaplingNoteData_t::value_type &item : wtx->mapSaplingNoteData) {
        SaplingOutPoint op = item.first;
        SaplingNoteData nd = item.second;

        if (nd.getPosition() == std::nullopt) {
            // If there are no witnesses, erase the nullifier and associated mapping.
            if (item.second.nullifier) {
                mapSaplingNullifiersToNotes.erase(item.second.nullifier.value());
            }
            item.second.nullifier = std::nullopt;
        }
        else {
            uint64_t position = nd.getPosition().value();
            // Skip if we only have incoming viewing key
            if (mapSaplingFullViewingKeys.count(nd.ivk) != 0) {
                SaplingExtendedFullViewingKey extfvk = mapSaplingFullViewingKeys.at(nd.ivk);

                // For internal (change) notes, nk_internal differs from the external nk.
                // Detect whether nd.ivk is the internal IVK and derive nk_internal when so.
                // Using the external nk for an internal note produces the wrong nullifier.
                uint256 nk_for_nullifier = extfvk.fvk.nk;
                libzcash::SaplingIncomingViewingKey ivkInternal;
                if (extfvk.DeriveIVKinternal(&ivkInternal) && nd.ivk == ivkInternal) {
                    if (!extfvk.DeriveNKinternal(&nk_for_nullifier)) {
                        LogPrintf("ERROR: DeriveNKinternal failed for a wallet note\n");
                        LogPrint("sensitive", "DeriveNKinternal failed for output %d in tx %s\n",
                                 op.n, wtx->GetHash().ToString());
                        assert(false);
                    }
                }

                // Compute nullifier directly from Output, passing the correct nk for this scope.
                auto optNullifier = libzcash::SaplingNotePlaintext::ComputeNullifierFromOutput(
                    vOutputs[op.n],
                    nd.ivk,
                    extfvk.fvk.ak,
                    nk_for_nullifier,
                    position
                );

                if (!optNullifier) {
                    // This should not happen. If it does, maybe the position has been corrupted or miscalculated?
                    LogPrintf("ERROR: ComputeNullifierFromOutput failed for a wallet note\n");
                    LogPrint("sensitive", "ComputeNullifierFromOutput failed for output %d in tx %s\n",
                             op.n, wtx->GetHash().ToString());
                    assert(false);
                }
                
                uint256 nullifier = optNullifier.value();
                mapSaplingNullifiersToNotes[nullifier] = op;
                UpdateArcSaplingOutPoint(nullifier, op);
                if (item.second.nullifier != nullifier) {
                    ++nPendingWalletWrites;
                }
                item.second.nullifier = nullifier;
            }
        }
    }
}

/**
 * @brief Update Ironwood nullifier mappings, computing nullifiers if needed  
 * @param wtx The wallet transaction to process
 * 
 * Updates mapIronwoodNullifiersToNotes by computing nullifiers from cached
 * witnesses if necessary. For each Ironwood note in the transaction:
 * 
 * - Retrieves the cached witness for the note
 * - Computes the nullifier using the spending key and witness
 * - Updates the nullifier cache in the note data
 * - Updates the global nullifier-to-note mapping
 * 
 * This function is essential for maintaining the ability to detect when
 * Ironwood notes have been spent and for creating new transactions that
 * spend existing notes.
 */
/**
* Update mapSaplingNullifiersToNotes, computing the nullifier from a cached witness if necessary.
*/
void CWallet::UpdateIronwoodNullifierNoteMapWithTx(CWalletTx* wtx) {
   LOCK(cs_wallet);

   auto vActions = wtx->GetIronwoodActions();

   for (mapIronwoodNoteData_t::value_type &item : wtx->mapIronwoodNoteData) {
       IronwoodOutPoint op = item.first;
       IronwoodNoteData nd = item.second;

       if (nd.getPosition() == std::nullopt) {
           // If there are no witnesses, erase the nullifier and associated mapping.
           if (item.second.nullifier) {
               mapIronwoodNullifiersToNotes.erase(item.second.nullifier.value());
           }
           item.second.nullifier = std::nullopt;
       }
       else {
           uint64_t position = nd.getPosition().value();
           // Skip if we only have incoming viewing key
           IronwoodIVKWithScope ivkExternal = {nd.ivk, KeyScope::External};
           IronwoodIVKWithScope ivkInternal = {nd.ivk, KeyScope::Internal};
           if (mapIronwoodFullViewingKeys.count(ivkExternal) != 0 || mapIronwoodFullViewingKeys.count(ivkInternal) != 0) {
               IronwoodExtendedFullViewingKeyPirate extfvk = mapIronwoodFullViewingKeys.count(ivkExternal) != 0 
                   ? mapIronwoodFullViewingKeys.at(ivkExternal)
                   : mapIronwoodFullViewingKeys.at(ivkInternal);

               // Compute nullifier directly from Action using bridge
               // Use the IVK stored in note data (could be external or internal)
               auto optNullifier = libzcash::IronwoodNotePlaintext::ComputeNullifierFromAction(
                   vActions[op.n],
                   extfvk.fvk
               );

               if (!optNullifier) {
                   // This should not happen. If it does, maybe the witness or action data is corrupted?
                   LogPrintf("ERROR: ComputeNullifierFromAction failed for a wallet note\n");
                   LogPrint("sensitive", "ComputeNullifierFromAction failed for action %d in tx %s\n",
                            op.n, wtx->GetHash().ToString());
                   assert(false);
               }
               
               uint256 nullifier = optNullifier.value();
               mapIronwoodNullifiersToNotes[nullifier] = op;
               UpdateArcIronwoodOutPoint(nullifier, op);
               if (item.second.nullifier != nullifier) {
                   ++nPendingWalletWrites;
               }
               item.second.nullifier = nullifier;
           }
       }
   }
}

/**
 * @brief Update nullifier mappings for all transactions in a block
 * @param pblock The block containing transactions to process
 * 
 * Iterates over all transactions in a block and updates the cached Sapling
 * nullifiers for transactions which belong to the wallet. This function:
 * 
 * - Processes each transaction in the block
 * - Identifies transactions that belong to this wallet
 * - Updates nullifier caches for Sapling notes in those transactions
 * - Maintains consistency of nullifier-to-note mappings
 * 
 * This function is called during block processing to ensure that wallet
 * state remains synchronized with the blockchain and that all nullifiers
 * are properly cached for efficient spending detection.
 */
/**
 * Iterate over transactions in a block and update the cached Sapling nullifiers
 * for transactions which belong to the wallet.
 */
void CWallet::UpdateNullifierNoteMapForBlock(const CBlock *pblock) {
    LOCK(cs_wallet);

    for (const CTransaction& tx : pblock->vtx) {
        auto hash = tx.GetHash();
        bool txIsOurs = mapWallet.count(hash);
        if (txIsOurs) {
            UpdateSproutNullifierNoteMapWithTx(mapWallet[hash]);
            UpdateSaplingNullifierNoteMapWithTx(&mapWallet[hash]);
            UpdateIronwoodNullifierNoteMapWithTx(&mapWallet[hash]);
        }
    }
}

#ifdef ENABLE_SYSTEM_COMMAND
//! Runs a -walletnotify command. It holds a wallet transaction's txid, and a
//! line per failure would time each of the wallet's, so failures are logged
//! only under the sensitive debug category.
static void RunWalletNotifyCommand(const std::string& strCommand)
{
    int nErr = ::system(strCommand.c_str());
    if (nErr) {
        LogPrint("sensitive", "-walletnotify error: system(%s) returned %d\n", strCommand, nErr);
    }
}
#endif

/**
 * @brief Add a transaction to the wallet
 * @param wtxIn The wallet transaction to add
 * @param fFromLoadWallet True if loading from wallet file (vs. new transaction)
 * @param pwalletdb Optional database handle for batch operations
 * @param nHeight Block height where transaction was mined (0 if unconfirmed)
 * @param fRescan True if this is part of a wallet rescan operation
 * @return true if transaction was successfully added or updated
 * 
 * Adds or updates a transaction in the wallet. This is the primary function
 * for incorporating transactions into the wallet, handling both new incoming
 * transactions and wallet file loading. The function:
 * 
 * - Updates the wallet's transaction map
 * - Processes shielded notes (Sapling/Ironwood) and nullifier mappings
 * - Handles transaction conflicts and reorganizations
 * - Updates spent transaction tracking
 * - Persists changes to the wallet database
 * - Notifies UI of balance changes
 * 
 * This function is critical for maintaining wallet state consistency and
 * ensuring all transaction-related data structures remain synchronized.
 */
bool CWallet::AddToWallet(const CWalletTx& wtxIn, bool fFromLoadWallet, CWalletDB* pwalletdb, int nHeight, bool fRescan)
{
    uint256 hash = wtxIn.GetHash();

    if (fFromLoadWallet)
    {
        mapWallet[hash] = wtxIn;
        mapWallet[hash].BindWallet(this);
        UpdateNullifierNoteMapWithTx(mapWallet[hash]);
        AddToSpends(hash);
    }
    else
    {
        LOCK(cs_wallet);
        // Inserts only if not already there, returns tx inserted or tx found
        pair<map<uint256, CWalletTx>::iterator, bool> ret = mapWallet.insert(make_pair(hash, wtxIn));
        CWalletTx& wtx = (*ret.first).second;
        wtx.BindWallet(this);
        UpdateNullifierNoteMapWithTx(wtx);
        bool fInsertedNew = ret.second;
        if (fInsertedNew) {
            wtx.nOrderPos = IncOrderPosNext(pwalletdb);
            // A copy of a transaction erased from the wallet may carry the hash of
            // a record that no longer exists. A new entry is written regardless.
            wtx.hashSavedRecord.SetNull();
        }
        ++nPendingWalletWrites;

        //Set Transaction Time
        wtx.nTimeReceived = GetTime();
        wtx.nTimeSmart = wtx.nTimeReceived;
        if (!wtxIn.hashBlock.IsNull()) {
            if (mapBlockIndex.count(wtxIn.hashBlock)) {
                int64_t blocktime = mapBlockIndex[wtxIn.hashBlock]->GetBlockTime();
                wtx.nTimeSmart = blocktime;
                wtx.nTimeReceived = blocktime;
            } else {
                LogPrint("sensitive", "AddToWallet(): found %s in block %s not in index\n", wtxIn.GetHash().ToString(), wtxIn.hashBlock.ToString());
            }
        }

        bool fUpdated = false;
        if (!fInsertedNew)
        {
            // Merge
            if (!wtxIn.hashBlock.IsNull() && wtxIn.hashBlock != wtx.hashBlock)
            {
                wtx.hashBlock = wtxIn.hashBlock;
                fUpdated = true;
            }
            if (wtxIn.nIndex != -1 && (wtxIn.vMerkleBranch != wtx.vMerkleBranch || wtxIn.nIndex != wtx.nIndex))
            {
                wtx.vMerkleBranch = wtxIn.vMerkleBranch;
                wtx.nIndex = wtxIn.nIndex;
                fUpdated = true;
            }
            if (wtxIn.mapSaplingNoteData.size() > 0 && wtxIn.mapSaplingNoteData != wtx.mapSaplingNoteData) {
                wtx.mapSaplingNoteData = wtxIn.mapSaplingNoteData;
                fUpdated = true;
            }
            if (wtxIn.mapIronwoodNoteData.size() > 0 && wtxIn.mapIronwoodNoteData != wtx.mapIronwoodNoteData) {
                wtx.mapIronwoodNoteData = wtxIn.mapIronwoodNoteData;
                fUpdated = true;
            }
            if (wtxIn.fFromMe && wtxIn.fFromMe != wtx.fFromMe)
            {
                wtx.fFromMe = wtxIn.fFromMe;
                fUpdated = true;
            }
        }

        // Initialize ordering and merge updates before synchronizing metadata
        // with competing spends, so a new attempt cannot appear to be oldest.
        AddToSpends(hash);

        LogPrint("sensitive", "AddToWallet %s  %s%s\n", wtxIn.GetHash().ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

        // Write to disk and update tx archive map
        if (fInsertedNew || fUpdated) {
            ArchiveTxPoint arcTxPt = ArchiveTxPoint(wtx.hashBlock, wtx.nIndex);

            if (nHeight > 0) {
              AddToArcTxs(wtx, nHeight, arcTxPt);
            }
        }

        // Break debit/credit balance caches:
        wtx.MarkDirty();

        // Notify UI of new or updated transaction
        if (!fRescan) {
            NotifyTransactionChanged(this, hash, fInsertedNew ? CT_NEW : CT_UPDATED);
            NotifyBalanceChanged();
        }
#ifdef ENABLE_SYSTEM_COMMAND
        // notify an external script when a wallet transaction comes in or is updated
        std::string strCmd = GetArg("-walletnotify", "");

        if ( !strCmd.empty())
        {
            boost::replace_all(strCmd, "%s", wtxIn.GetHash().GetHex());
            boost::thread t(RunWalletNotifyCommand, strCmd); // thread runs free
        }
#endif

    }
    return true;
}

/**
 * @brief Add transactions to wallet if they involve wallet addresses
 * @param vtx Vector of transactions to examine
 * @param vAddedTxes[out] Vector to store transactions that were added
 * @param pblock The block containing the transactions (optional)
 * @param nHeight Block height where transactions were mined
 * @param fUpdate Whether to update existing transactions
 * @param saplingAddressesFound[out] Set of newly discovered Sapling addresses
 * @param ironwoodAddressesFound[out] Set of newly discovered Ironwood addresses
 * @param fRescan True if this is part of a wallet rescan operation
 * 
 * Examines a vector of transactions and adds any that involve this wallet's
 * addresses to the wallet. This function:
 * 
 * - Decrypts Sapling and Ironwood notes to find wallet-relevant transactions
 * - Adds newly discovered addresses to the wallet's viewing key store
 * - Creates CWalletTx objects for relevant transactions with note data
 * - Updates wallet transaction maps and spend tracking
 * 
 * This is the primary function for batch processing of transactions during
 * block connection and wallet synchronization operations.
 */
void CWallet::AddToWalletIfInvolvingMe(
    const std::vector<CTransaction> &vtx,
    std::vector<CTransaction> &vAddedTxes,
    const CBlock* pblock,
    const int nHeight,
    bool fUpdate,
    std::set<SaplingPaymentAddress>& saplingAddressesFound,
    std::set<IronwoodPaymentAddress>& ironwoodAddressesFound,
    bool fRescan)
{
    {
        AssertLockHeld(cs_wallet);

        //Step 1a -- decrypt sapling transactions
        auto saplingNoteDataAndAddressesToAdd = FindMySaplingNotes(vtx, nHeight);
        auto saplingNoteData = saplingNoteDataAndAddressesToAdd.first;
        auto saplingAddressesToAdd = saplingNoteDataAndAddressesToAdd.second;

        //Step 1B -- decrypt ironwood transactions
        auto ironwoodNoteDataAndAddressesToAdd = FindMyIronwoodNotes(vtx, nHeight);
        auto ironwoodNoteData = ironwoodNoteDataAndAddressesToAdd.first;
        auto ironwoodAddressesToAdd = ironwoodNoteDataAndAddressesToAdd.second;

        //Step 2a -- add sapling addresses
        for (const auto &saplingAddressToAdd : saplingAddressesToAdd) {
            //Loaded into memory only
            //This will be saved during the wallet SetBestChainINTERNAL
            const auto& saplingAddr  = saplingAddressToAdd.first;
            const auto& saplingIvk   = saplingAddressToAdd.second.first;
            const auto& saplingScope = saplingAddressToAdd.second.second;
            CCryptoKeyStore::AddSaplingIncomingViewingKey(saplingIvk, saplingAddr, saplingScope);
            // Notify the GUI for all scopes so the address persists in mapZAddressBook
            // (Internal/change addresses shown as "Change" in the UI, same as Ironwood)
            saplingAddressesFound.insert(saplingAddr);
        }

        //Step 2b -- add ironwood addresses
        for (const auto &ironwoodAddressToAdd : ironwoodAddressesToAdd) {
            //Loaded into memory only
            //This will be saved during the wallet SetBestChainINTERNAL
            const auto& ivk = ironwoodAddressToAdd.second.first;
            const auto& scope = ironwoodAddressToAdd.second.second;
            CCryptoKeyStore::AddIronwoodIncomingViewingKey(ivk, ironwoodAddressToAdd.first, scope);
            //Store addresses to notify GUI later
            ironwoodAddressesFound.insert(ironwoodAddressToAdd.first);
        }

        //Step 3 -- add transactions
        for (int i = 0; i < vtx.size(); i++) {

            uint256 hash = vtx[i].GetHash();

            //Format Decrypted Sapling Note data for insertion into CWalletTx
            // Outpoints are ordered by (transaction hash, output index).
            mapSaplingNoteData_t mapSaplingNoteData(
                saplingNoteData.lower_bound(SaplingOutPoint(hash, 0)),
                saplingNoteData.upper_bound(SaplingOutPoint(hash, UINT32_MAX)));

            //Format Decrypted Ironwood Note data for insertion into CWalletTx
            mapIronwoodNoteData_t mapIronwoodNoteData(
                ironwoodNoteData.lower_bound(IronwoodOutPoint(hash, 0)),
                ironwoodNoteData.upper_bound(IronwoodOutPoint(hash, UINT32_MAX)));

            bool fExisted = mapWallet.count(vtx[i].GetHash()) != 0;

            if (fExisted || IsMine(vtx[i]) || IsFromMe(vtx[i]) || mapSaplingNoteData.size() > 0 || mapIronwoodNoteData.size() > 0)
            {
                /**
                 * New implementation of wallet filter code.
                 *
                 * If any vout of tx is belongs to wallet (IsMine(tx) == true) and tx
                 * is not from us, mean, if every vin not belongs to our wallet
                 * (IsFromMe(tx) == false), then tx need to be checked through wallet
                 * filter. If tx haven't any vin from trusted / whitelisted address it
                 * shouldn't be added into wallet.
                */

                if (!mapMultiArgs["-whitelistaddress"].empty())
                {
                    if (IsMine(vtx[i]) && !vtx[i].IsCoinBase() && !IsFromMe(vtx[i]))
                    {
                        bool fIsFromWhiteList = false;
                        BOOST_FOREACH(const CTxIn& txin, vtx[i].vin)
                        {
                            if (fIsFromWhiteList) break;
                            uint256 hashBlock; CTransaction prevTx; CTxDestination dest;
                            if (GetTransaction(txin.prevout.hash, prevTx, hashBlock, true) && ExtractDestination(prevTx.vout[txin.prevout.n].scriptPubKey,dest))
                            {
                                BOOST_FOREACH(const std::string& strWhiteListAddress, mapMultiArgs["-whitelistaddress"])
                                {
                                    if (EncodeDestination(dest) == strWhiteListAddress)
                                    {
                                        fIsFromWhiteList = true;
                                        LogPrint("sensitive", "tx.%s passed wallet filter! whitelistaddress.%s\n", vtx[i].GetHash().ToString(), EncodeDestination(dest));
                                        break;
                                    }
                                }
                            }
                        }
                        if (!fIsFromWhiteList)
                        {
                            LogPrint("sensitive", "tx.%s is NOT passed wallet filter!\n", vtx[i].GetHash().ToString());
                            continue;
                        }
                    }
                }

                CWalletTx wtx(this,vtx[i]);

                //Set Decrypted Sapling Note Data in CWalletTx
                wtx.SetSaplingNoteData(mapSaplingNoteData);

                //Set Decrypted Sapling Note Data in CWalletTx
                wtx.SetIronwoodNoteData(mapIronwoodNoteData);

                // Get merkle branch if transaction was found in a block
                if (pblock)
                    wtx.SetMerkleBranch(*pblock);

                //Set Wallet Birthday on first transaction found
                if (nBirthday > 0 && nHeight < nBirthday) {
                    nBirthday = nHeight;
                    SetWalletBirthday(nBirthday);
                }

                // Do not flush the wallet here for performance reasons
                // this is safe, as in case of a crash, we rescan the necessary blocks on startup through our SetBestChain-mechanism
                CWalletDB walletdb(strWalletFile, "r+", false);

                if (AddToWallet(wtx, false, &walletdb, nHeight, fRescan)) {
                    vAddedTxes.emplace_back(vtx[i]);
                }
            }
        }
    }
}

/**
 * @brief Synchronize wallet with a vector of transactions
 * @param vtx Vector of transactions to synchronize
 * @param pblock The block containing the transactions (optional)
 * @param nHeight Block height where transactions were mined
 * 
 * Synchronizes the wallet state with a set of transactions, typically called
 * during block processing. This function:
 * 
 * - Identifies transactions that involve this wallet
 * - Discovers new Sapling and Ironwood addresses
 * - Updates the wallet's address book and viewing keys
 * - Notifies the UI of newly discovered addresses and transactions
 * 
 * This function ensures that the wallet remains synchronized with the
 * blockchain and that all relevant transactions are properly incorporated.
 */
void CWallet::SyncTransactions(const std::vector<CTransaction> &vtx, const CBlock* pblock, const int nHeight)
{
    LOCK(cs_wallet);
    std::set<SaplingPaymentAddress> saplingAddressesFound;
    std::set<IronwoodPaymentAddress> ironwoodAddressesFound;

    std::vector<CTransaction> vOurs;
    AddToWalletIfInvolvingMe(vtx, vOurs, pblock, nHeight, true, saplingAddressesFound, ironwoodAddressesFound, false);

    for (std::set<SaplingPaymentAddress>::iterator it = saplingAddressesFound.begin(); it != saplingAddressesFound.end(); it++) {
        SetZAddressBook(*it, "Sapling", "", true);
    }

    for (std::set<IronwoodPaymentAddress>::iterator it = ironwoodAddressesFound.begin(); it != ironwoodAddressesFound.end(); it++) {
        // Internal (change) Ironwood addresses are added so the UI can label them "Change".
        SetZAddressBook(*it, "Ironwood", "", true);
    }

    for (int i = 0; i < vOurs.size(); i++) {
        MarkAffectedTransactionsDirty(vOurs[i]);
    }
}

/**
 * @brief Mark transactions affected by a given transaction as dirty
 * @param tx The transaction that affects other wallet transactions
 * 
 * When a transaction changes its 'conflicted' state, it affects the balance
 * available from the outputs it spends. This function marks all transactions
 * that spend the same inputs as dirty, forcing recalculation of their cached
 * values on next access.
 * 
 * The function processes all input types:
 * - Transparent inputs (UTXOs)
 * - Sprout nullifiers from JoinSplit descriptions  
 * - Sapling nullifiers from spend descriptions
 * - Ironwood nullifiers from action descriptions
 */
void CWallet::MarkAffectedTransactionsDirty(const CTransaction& tx)
{
    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    BOOST_FOREACH(const CTxIn& txin, tx.vin)
    {
        if (mapWallet.count(txin.prevout.hash))
            mapWallet[txin.prevout.hash].MarkDirty();
    }
    for (const JSDescription& jsdesc : tx.vjoinsplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (mapSproutNullifiersToNotes.count(nullifier) &&
                mapWallet.count(mapSproutNullifiersToNotes[nullifier].hash)) {
                mapWallet[mapSproutNullifiersToNotes[nullifier].hash].MarkDirty();
            }
        }
    }

    for (const auto& spend : tx.GetSaplingSpends())  {
        uint256 nullifier = uint256::FromRawBytes(spend.nullifier());
        if (mapSaplingNullifiersToNotes.count(nullifier) &&
            mapWallet.count(mapSaplingNullifiersToNotes[nullifier].hash)) {
            mapWallet[mapSaplingNullifiersToNotes[nullifier].hash].MarkDirty();
        }
    }

    for (const auto& action : tx.GetIronwoodActions())  {
        uint256 nullifier = uint256::FromRawBytes(action.nullifier());
        if (mapIronwoodNullifiersToNotes.count(nullifier) &&
            mapWallet.count(mapIronwoodNullifiersToNotes[nullifier].hash)) {
            mapWallet[mapIronwoodNullifiersToNotes[nullifier].hash].MarkDirty();
        }
    }
}

/**
 * @brief Remove a transaction from the wallet
 * @param hash The hash of the transaction to remove
 * @return true if the transaction was successfully removed, false otherwise
 * 
 * Removes a transaction from both the wallet's in-memory map and the persistent
 * database storage. The function:
 * 
 * - Only works with file-backed wallets
 * - Handles both encrypted and unencrypted wallet storage
 * - Removes the transaction from mapWallet if found
 * - Deletes the corresponding database entry
 * - For encrypted wallets, requires the wallet to be unlocked
 * 
 * Returns false if wallet is not file-backed, transaction not found, or
 * database deletion fails.
 */
bool CWallet::EraseFromWallet(const uint256 &hash)
{
    if (!fFileBacked)
        return false;

    LOCK2(cs_wallet, cs_KeyStore);
    const auto transaction = mapWallet.find(hash);
    if (transaction == mapWallet.end() || IsWalletDataLocked()) {
        return false;
    }

    CWalletDB walletdb(strWalletFile);
    const bool erased = IsCrypted() ? walletdb.EraseCryptedTx(HashWithFP(hash)) : walletdb.EraseTx(hash);
    if (!erased) {
        return false;
    }
    // Keep the in-memory record available for retry if persistence fails.
    mapWallet.erase(transaction);
    return true;
}

/**
 * @brief Force a complete rescan of the wallet from genesis
 * 
 * Initiates a full wallet rescan starting from the genesis block.
 * This function will scan the entire blockchain for transactions
 * that involve this wallet's addresses and rebuild the wallet state.
 * Used when wallet corruption is detected or after importing keys.
 */
void CWallet::ForceRescanWallet() {
    CBlockIndex* pindex = chainActive.Genesis();
    ScanForWalletTransactions(pindex, true, true, true, true);
}

/**
 * @brief Rescan wallet if needed based on internal flags
 * 
 * Checks if the wallet needs a rescan and performs one if required.
 * The rescan starts from block height 1 (skipping genesis) and updates
 * the wallet state with any transactions found. Sets needsRescan flag
 * to false after completion.
 */
void CWallet::RescanWallet()
{
    if (needsRescan)
    {
        CBlockIndex *start = chainActive.Height() > 0 ? chainActive[1] : NULL;
        if (start && ScanForWalletTransactions(start, true, true, true, true) >= 0 && !ShutdownRequested()) {
            needsRescan = false;
        }
    }
}


/**
 * @brief Get nullifier for a Sprout note if spending key is available
 * @param jsdesc The JoinSplit description containing the encrypted note
 * @param address The Sprout payment address to check
 * @param dec The note decryption context
 * @param hSig The signature hash for the JoinSplit
 * @param n The output index within the JoinSplit
 * @return The nullifier if spending key is available, nullopt otherwise
 * @throws std::runtime_error if the decryptor doesn't match this note
 * 
 * Attempts to compute the nullifier for a Sprout note by decrypting it
 * and using the spending key if available. The nullifier is only computed
 * if the wallet has the spending key (not just viewing key) and the wallet
 * is unlocked. This is essential for detecting spent notes.
 */
std::optional<uint256> CWallet::GetSproutNoteNullifier(const JSDescription &jsdesc,
                                                         const libzcash::SproutPaymentAddress &address,
                                                         const ZCNoteDecryption &dec,
                                                         const uint256 &hSig,
                                                         uint8_t n) const
{
    std::optional<uint256> ret;
    auto note_pt = libzcash::SproutNotePlaintext::decrypt(
        dec,
        jsdesc.ciphertexts[n],
        jsdesc.ephemeralKey,
        hSig,
        (unsigned char) n);
    auto note = note_pt.note(address);
    // SpendingKeys are only available if:
    // - We have them (this isn't a viewing key)
    // - The wallet is unlocked
    libzcash::SproutSpendingKey key;
    if (GetSproutSpendingKey(address, key)) {
        ret = note.nullifier(key);
    }
    return ret;
}

/**
 * @brief Find all Sprout notes in a transaction that belong to this wallet
 * @param tx The transaction to scan for Sprout notes
 * @return Map of JSOutPoints to SproutNoteData for notes belonging to this wallet
 * 
 * Scans all JoinSplit outputs in the given transaction and attempts to decrypt
 * them using the wallet's Sprout note decryptors. For each successfully decrypted
 * note, computes the nullifier (if spending key available) and creates note data.
 * 
 * Note: This should rarely be called directly as results are typically cached
 * in CWalletTx.mapSproutNoteData for wallet transactions.
 */
mapSproutNoteData_t CWallet::FindMySproutNotes(const CTransaction &tx) const
{
    LOCK(cs_wallet);
    uint256 hash = tx.GetHash();

    mapSproutNoteData_t noteData;
    for (size_t i = 0; i < tx.vjoinsplit.size(); i++) {
        auto hSig = tx.vjoinsplit[i].h_sig(*pzcashParams, tx.joinSplitPubKey);
        for (uint8_t j = 0; j < tx.vjoinsplit[i].ciphertexts.size(); j++) {
            for (const NoteDecryptorMap::value_type& item : mapNoteDecryptors) {
                try {
                    auto address = item.first;
                    JSOutPoint jsoutpt {hash, i, j};
                    auto nullifier = GetSproutNoteNullifier(
                        tx.vjoinsplit[i],
                        address,
                        item.second,
                        hSig, j);
                    if (nullifier) {
                        SproutNoteData nd {address, *nullifier};
                        noteData.insert(std::make_pair(jsoutpt, nd));
                    } else {
                        SproutNoteData nd {address};
                        noteData.insert(std::make_pair(jsoutpt, nd));
                    }
                    break;
                } catch (const note_decryption_failed &err) {
                    // Couldn't decrypt with this decryptor
                } catch (const std::exception &exc) {
                    // Unexpected failure
                    LogPrintf("FindMySproutNotes(): Unexpected error while testing decrypt: %s\n", exc.what());
                }
            }
        }
    }
    return noteData;
}

// Borrowed work buckets and transaction outputs must outlive every worker,
// including when a later thread cannot be started or cancellation is pending.
class NoteDecryptionThreads
{
    boost::this_thread::disable_interruption interruptionGuard;
public:
    std::vector<boost::thread> threads;

    explicit NoteDecryptionThreads(size_t capacity) { threads.reserve(capacity); }
    // A worker that can't be joined may still be writing to the buffers it
    // borrows, which are freed once this returns. Carrying on would risk
    // corrupting wallet memory, so the node stops, saying why.
    ~NoteDecryptionThreads()
    {
        for (auto& thread : threads) {
            if (!thread.joinable()) {
                continue;
            }
            try {
                thread.join();
            } catch (const std::exception& e) {
                LogPrintf("Unable to wait for a note decryption thread to finish (%s); stopping, since it may still be using wallet memory\n", e.what());
                std::abort();
            }
        }
    }
};

/**
 * @brief Worker thread function for decrypting Ironwood notes
 * @param wallet Pointer to the wallet instance
 * @param vIvk Vector of incoming viewing keys to try for decryption
 * @param vIronwoodEncryptedAction Vector of encrypted Ironwood actions to decrypt
 * @param vPosition Vector of action positions within transactions
 * @param vHash Vector of transaction hashes corresponding to actions
 * @param height Block height for validation context
 * @param noteData[out] Map to store successfully decrypted note data
 * @param viewingKeysToAdd[out] Map to store newly discovered viewing keys
 * @param threadNumber Thread identifier for logging/debugging
 * 
 * Multi-threaded worker function that attempts to decrypt Ironwood actions using
 * the provided incoming viewing keys. Successfully decrypted notes are added to
 * the noteData map if their value exceeds the minimum transaction value threshold.
 * Thread-safe operations use wallet's cs_wallet_threadedfunction mutex.
 */
static void DecryptIronwoodNoteWorker(
    const CWallet *wallet,
    const std::vector<std::pair<const IronwoodIncomingViewingKey*, KeyScope>>& vIvkWithScope,
    const std::vector<ironwood_bundle::Action*>& vIronwoodEncryptedAction,
    const std::vector<uint32_t>& vPosition,
    const std::vector<uint256>& vHash,
    const int &height,
    mapIronwoodNoteData_t *noteData,
    IronwoodIncomingViewingKeyMap *viewingKeysToAdd,
    int threadNumber)
{
    // This cache belongs to this worker only; borrowed keys stay alive under
    // cs_wallet until every worker has joined.
    std::map<const IronwoodIncomingViewingKey*, rust::Box<ironwood_bundle::PreparedIncomingViewingKey>> preparedKeys;
    for (int i = 0; i < vIvkWithScope.size(); i++) {

        IronwoodIncomingViewingKey ivk = *vIvkWithScope[i].first;
        KeyScope scope = vIvkWithScope[i].second;
        std::optional<IronwoodNotePlaintext> result;
        if (vIvkWithScope.size() == 1) {
            // No key can be reused in this bucket.
            result = IronwoodNotePlaintext::AttemptDecryptIronwoodAction(vIronwoodEncryptedAction[i], ivk);
        } else {
            auto prepared = preparedKeys.find(vIvkWithScope[i].first);
            if (prepared == preparedKeys.end()) {
                prepared = preparedKeys.emplace(vIvkWithScope[i].first,
                    IronwoodNotePlaintext::PrepareIncomingViewingKey(ivk)).first;
            }
            result = IronwoodNotePlaintext::AttemptDecryptIronwoodAction(vIronwoodEncryptedAction[i], *prepared->second);
        }
        if (result != std::nullopt) {

            // We don't cache the nullifier here as computing it requires knowledge of the note position
            // in the commitment tree, which can only be determined when the transaction has been mined.
            IronwoodOutPoint op {vHash[i], vPosition[i]};
            IronwoodNoteData nd;
            nd.ivk = ivk;

            //Cache Address, value, and everything needed to rebuild the IronwoodNote
            //(rho/rseed/cmx) without decrypting again - in Memory Only. The memo is
            //deliberately not cached - see the comment on IronwoodNoteData.
            auto notePt = result.value();
            auto ironwoodNote = notePt.note().value();
            nd.value = notePt.value();
            nd.address = notePt.GetAddress();
            nd.rho = ironwoodNote.rho();
            nd.rseed = ironwoodNote.rseed();
            nd.cmx = ironwoodNote.cmx();
            nd.fNoteDataInitialized = true;

            if (nd.value >= minTxValue) {
                //Only add notes greater then this value
                //dust filter
                {
                    LOCK(wallet->cs_wallet_threadedfunction);
                    viewingKeysToAdd->insert(make_pair(nd.address, std::make_pair(nd.ivk, scope)));
                    noteData->insert(std::make_pair(op, nd));
                }
            }
        }
    }
}

/**
 * @brief Find all Ironwood notes in a vector of transactions that belong to this wallet
 * @param vtx Vector of transactions to scan for Ironwood notes
 * @param height Block height for validation context
 * @return Pair containing map of IronwoodOutPoints to IronwoodNoteData and newly discovered viewing keys
 * 
 * Multi-threaded function that scans all Ironwood actions across multiple transactions
 * to find notes belonging to this wallet. The function:
 * 
 * - Distributes decryption work across multiple threads for performance
 * - Attempts decryption using all known Ironwood incoming viewing keys
 * - Applies dust filtering based on minimum transaction value
 * - Returns both successfully decrypted notes and any newly discovered viewing keys
 * 
 * This is the primary method for batch processing Ironwood transactions during
 * block synchronization and wallet scanning operations.
 */
std::pair<mapIronwoodNoteData_t, IronwoodIncomingViewingKeyMap> CWallet::FindMyIronwoodNotes(const std::vector<CTransaction> &vtx, int height) const
{
    LOCK(cs_wallet);

    //Data to be collected
    mapIronwoodNoteData_t noteData;
    IronwoodIncomingViewingKeyMap viewingKeysToAdd;

    //Create key+scope thread buckets
    std::vector<std::pair<const IronwoodIncomingViewingKey*, KeyScope>> vIvkWithScope;
    std::vector<std::vector<std::pair<const IronwoodIncomingViewingKey*, KeyScope>>> vvIvkWithScope;

    //Create Output thread buckets
    std::vector<ironwood_bundle::Action*> vIronwoodEncryptedAction;
    std::vector<std::vector<ironwood_bundle::Action*>> vvIronwoodEncryptedAction;

    //Create transaction position thread buckets
    std::vector<uint32_t> vPosition;
    std::vector<std::vector<uint32_t>> vvPosition;

    //Create transaction hash thread buckets
    std::vector<uint256> vHash;
    std::vector<std::vector<uint256>> vvHash;

    for (uint32_t i = 0; i < maxProcessingThreads; i++) {
        vvIvkWithScope.emplace_back(vIvkWithScope);
        vvIronwoodEncryptedAction.emplace_back(vIronwoodEncryptedAction);
        vvPosition.emplace_back(vPosition);
        vvHash.emplace_back(vHash);
    }

    // Protocol Spec: 4.19 Block Chain Scanning (Sapling)
    uint32_t t = 0;
    for (uint32_t j = 0; j < vtx.size(); j++) {
        //Transaction being processed
        uint256 hash = vtx[j].GetHash();
        auto vActions = vtx[j].GetIronwoodActions();

        for (uint32_t i = 0; i < vActions.size(); i++) {
            auto action = &vActions[i];

            //Create a tread entry for every ivk with the current note.
            for (auto it = setIronwoodIncomingViewingKeys.begin(); it != setIronwoodIncomingViewingKeys.end(); it++) {
                vvIvkWithScope[t].emplace_back(&(it->first), it->second);
                vvPosition[t].emplace_back(i);
                vvHash[t].emplace_back(hash);
                vvIronwoodEncryptedAction[t].emplace_back(action);

                //Increment ivk vector
                t++;
                //reset if ivk vector is greater qty of threads being used
                if (t >= vvIvkWithScope.size()) {
                    t = 0;
                }
            }
        }

        {
            NoteDecryptionThreads decryptionThreads(vvIvkWithScope.size());
            for (uint32_t i = 0; i < vvIvkWithScope.size(); i++) {
                if(!vvIvkWithScope[i].empty()) {
                    decryptionThreads.threads.emplace_back(DecryptIronwoodNoteWorker, this,
                        boost::cref(vvIvkWithScope[i]), boost::cref(vvIronwoodEncryptedAction[i]),
                        boost::cref(vvPosition[i]), boost::cref(vvHash[i]), height,
                        &noteData, &viewingKeysToAdd, i);
                }
            }
        }
        boost::this_thread::interruption_point();

        //Rest Vectors for next transaction
        for (uint32_t i = 0; i < vvIvkWithScope.size(); i++) {
            vvIvkWithScope[i].resize(0);
            vvIronwoodEncryptedAction[i].resize(0);
            vvPosition[i].resize(0);
            vvHash[i].resize(0);
        }

    }

    //clean up vectors
    vvIvkWithScope.resize(0);
    vvIronwoodEncryptedAction.resize(0);
    vvPosition.resize(0);
    vvHash.resize(0);

    return std::make_pair(noteData, viewingKeysToAdd);
}


/**
 * @brief Worker thread function for decrypting Sapling notes
 * @param wallet Pointer to the wallet instance
 * @param vIvk Vector of incoming viewing keys to try for decryption
 * @param vOutputs Vector of Sapling outputs to decrypt
 * @param vPosition Vector of output positions within transactions
 * @param vHash Vector of transaction hashes corresponding to notes
 * @param height Block height for validation context
 * @param noteData[out] Map to store successfully decrypted note data
 * @param viewingKeysToAdd[out] Map to store newly discovered viewing keys
 * @param threadNumber Thread identifier for logging/debugging
 * 
 * Multi-threaded worker function that attempts to decrypt Sapling notes using
 * the provided incoming viewing keys. Successfully decrypted notes are added to
 * the noteData map if their value exceeds the minimum transaction value threshold.
 * Thread-safe operations use wallet's cs_wallet_threadedfunction mutex.
 */
static void DecryptSaplingNoteWorker(
    const CWallet *wallet,
    const std::vector<std::pair<const SaplingIncomingViewingKey*, KeyScope>>& vIvkWithScope,
    const std::vector<const sapling::Output*>& vSaplingOutput,
    const std::vector<uint32_t>& vPosition,
    const std::vector<uint256>& vHash,
    const int &height,
    mapSaplingNoteData_t *noteData,
    SaplingIncomingViewingKeyMap *viewingKeysToAdd,
    int threadNumber)
{
    std::map<const SaplingIncomingViewingKey*, rust::Box<sapling::PreparedIncomingViewingKey>> preparedKeys;
    for (int i = 0; i < vIvkWithScope.size(); i++) {

        SaplingIncomingViewingKey ivk = *vIvkWithScope[i].first;
        KeyScope scope = vIvkWithScope[i].second;
        
        std::optional<SaplingNotePlaintext> result;
        if (vIvkWithScope.size() == 1) {
            result = SaplingNotePlaintext::AttemptDecryptSaplingOutput(*vSaplingOutput[i], ivk);
        } else {
            auto prepared = preparedKeys.find(vIvkWithScope[i].first);
            if (prepared == preparedKeys.end()) {
                prepared = preparedKeys.emplace(vIvkWithScope[i].first,
                    SaplingNotePlaintext::PrepareIncomingViewingKey(ivk)).first;
            }
            result = SaplingNotePlaintext::AttemptDecryptSaplingOutput(*vSaplingOutput[i], *prepared->second);
        }
        if (result) {

            SaplingPaymentAddress address;
            assert(ivk.DeriveAddress(&address, result.value().d));

            // We don't cache the nullifier here as computing it requires knowledge of the note position
            // in the commitment tree, which can only be determined when the transaction has been mined.
            SaplingOutPoint op {vHash[i], vPosition[i]};
            SaplingNoteData nd;
            nd.ivk = ivk;

            //Cache Address, value, and everything needed to rebuild the SaplingNote
            //(rseed/zip212/rcm/cmu) without decrypting again - in Memory Only. The memo
            //is deliberately not cached - see the comment on SaplingNoteData.
            auto notePt = result.value();
            auto saplingNote = notePt.note(ivk).value();
            nd.value = notePt.value();
            nd.address = address;
            nd.rseed = saplingNote.get_rseed();
            nd.zip212Enabled = saplingNote.get_zip_212_enabled();
            // rcm()/cmu() only ever return whatever Rust set on this note during the
            // decrypt just above - see the comment on SaplingNoteData::rcm. Always
            // populated here since AttemptDecryptSaplingOutput just succeeded.
            nd.rcm = saplingNote.rcm();
            auto cmuOpt = saplingNote.cmu();
            assert(cmuOpt.has_value());
            nd.cmu = cmuOpt.value();
            nd.fNoteDataInitialized = true;

            if (nd.value >= minTxValue) {
                //Only add notes greater then this value
                //dust filter
                {
                    LOCK(wallet->cs_wallet_threadedfunction);
                    viewingKeysToAdd->insert(make_pair(address, make_pair(ivk, scope)));
                    noteData->insert(std::make_pair(op, nd));
                }
            }
        }
    }
}

/**
 * @brief Find all Sapling notes in a vector of transactions that belong to this wallet
 * @param vtx Vector of transactions to scan for Sapling notes
 * @param height Block height for validation context  
 * @return Pair containing map of SaplingOutPoints to SaplingNoteData and newly discovered viewing keys
 * 
 * Multi-threaded function that scans all Sapling outputs across multiple transactions
 * to find notes belonging to this wallet. The function:
 * 
 * - Distributes decryption work across multiple threads for performance
 * - Attempts decryption using all known Sapling incoming viewing keys
 * - Applies dust filtering based on minimum transaction value
 * - Returns both successfully decrypted notes and any newly discovered viewing keys
 * 
 * This is the primary method for batch processing Sapling transactions during
 * block synchronization and wallet scanning operations. Results are cached in
 * CWalletTx.mapSaplingNoteData for wallet transactions.
 */
std::pair<mapSaplingNoteData_t, SaplingIncomingViewingKeyMap> CWallet::FindMySaplingNotes(const std::vector<CTransaction> &vtx, int height) const
{
    LOCK(cs_wallet);

    //Data to be collected
    mapSaplingNoteData_t noteData;
    SaplingIncomingViewingKeyMap viewingKeysToAdd;

    //Create key+scope thread buckets
    std::vector<std::pair<const SaplingIncomingViewingKey*, KeyScope>> vIvkWithScope;
    std::vector<std::vector<std::pair<const SaplingIncomingViewingKey*, KeyScope>>> vvIvkWithScope;

    //Create Output thread buckets
    std::vector<const sapling::Output*> vSaplingOutput;
    std::vector<std::vector<const sapling::Output*>> vvSaplingOutput;

    //Create transaction position thread buckets
    std::vector<uint32_t> vPosition;
    std::vector<std::vector<uint32_t>> vvPosition;

    //Create transaction hash thread buckets
    std::vector<uint256> vHash;
    std::vector<std::vector<uint256>> vvHash;

    for (uint32_t i = 0; i < maxProcessingThreads; i++) {
        vvIvkWithScope.emplace_back(vIvkWithScope);
        vvSaplingOutput.emplace_back(vSaplingOutput);
        vvPosition.emplace_back(vPosition);
        vvHash.emplace_back(vHash);
    }

    // Protocol Spec: 4.19 Block Chain Scanning (Sapling)
    uint32_t t = 0;
    for (uint32_t j = 0; j < vtx.size(); j++) {
        //Transaction being processed
        uint256 hash = vtx[j].GetHash();
        auto vOutputs = vtx[j].GetSaplingOutputs();

        for (uint32_t i = 0; i < vOutputs.size(); i++) {
            auto output = &vOutputs[i];

            //Create a thread entry for every ivk with the current note.
            for (auto it = setSaplingIncomingViewingKeys.begin(); it != setSaplingIncomingViewingKeys.end(); it++) {
                vvIvkWithScope[t].emplace_back(&(it->first), it->second);
                vvPosition[t].emplace_back(i);
                vvHash[t].emplace_back(hash);
                vvSaplingOutput[t].emplace_back(output);

                //Increment ivk vector
                t++;
                //reset if ivk vector is greater qty of threads being used
                if (t >= vvIvkWithScope.size()) {
                    t = 0;
                }
            }
        }

        {
            NoteDecryptionThreads decryptionThreads(vvIvkWithScope.size());
            for (uint32_t i = 0; i < vvIvkWithScope.size(); i++) {
                if(!vvIvkWithScope[i].empty()) {
                    decryptionThreads.threads.emplace_back(DecryptSaplingNoteWorker, this,
                        boost::cref(vvIvkWithScope[i]), boost::cref(vvSaplingOutput[i]),
                        boost::cref(vvPosition[i]), boost::cref(vvHash[i]), height,
                        &noteData, &viewingKeysToAdd, i);
                }
            }
        }
        boost::this_thread::interruption_point();

        //Reset Vectors for next transaction
        for (uint32_t i = 0; i < vvIvkWithScope.size(); i++) {
            vvIvkWithScope[i].resize(0);
            vvSaplingOutput[i].resize(0);
            vvPosition[i].resize(0);
            vvHash[i].resize(0);
        }

    }

    //clean up vectors
    vvIvkWithScope.resize(0);
    vvSaplingOutput.resize(0);
    vvPosition.resize(0);
    vvHash.resize(0);

    return std::make_pair(noteData, viewingKeysToAdd);
}

/**
 * @brief Check if a Sprout nullifier belongs to this wallet
 * @param nullifier The Sprout nullifier to check
 * @return true if this wallet owns the note corresponding to the nullifier
 * 
 * Determines if a given Sprout nullifier corresponds to a note that belongs to
 * this wallet by checking the nullifier-to-note mapping. This is used to detect
 * when this wallet's Sprout notes are being spent in transactions.
 */
bool CWallet::IsSproutNullifierFromMe(const uint256& nullifier) const
{
    {
        LOCK(cs_wallet);
        if (mapSproutNullifiersToNotes.count(nullifier) &&
                mapWallet.count(mapSproutNullifiersToNotes.at(nullifier).hash)) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Check if a Sapling nullifier belongs to this wallet
 * @param nullifier The Sapling nullifier to check
 * @return true if this wallet owns the note corresponding to the nullifier
 * 
 * Determines if a given Sapling nullifier corresponds to a note that belongs to
 * this wallet by checking the nullifier-to-note mapping. This is used to detect
 * when this wallet's Sapling notes are being spent in transactions.
 */
bool CWallet::IsSaplingNullifierFromMe(const uint256& nullifier) const
{
    {
        LOCK(cs_wallet);
        if (mapSaplingNullifiersToNotes.count(nullifier) &&
                mapWallet.count(mapSaplingNullifiersToNotes.at(nullifier).hash)) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Check if an Ironwood nullifier belongs to this wallet
 * @param nullifier The Ironwood nullifier to check
 * @return true if this wallet owns the note corresponding to the nullifier
 * 
 * Determines if a given Ironwood nullifier corresponds to a note that belongs to
 * this wallet by checking the nullifier-to-note mapping. This is used to detect
 * when this wallet's Ironwood notes are being spent in transactions.
 */
bool CWallet::IsIronwoodNullifierFromMe(const uint256& nullifier) const
{
    {
        LOCK(cs_wallet);
        if (mapIronwoodNullifiersToNotes.count(nullifier) &&
                mapWallet.count(mapIronwoodNullifiersToNotes.at(nullifier).hash)) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Get Sprout note witnesses for a vector of notes
 * @param notes Vector of JSOutPoints identifying the notes to get witnesses for
 * @param witnesses[out] Vector to populate with witnesses (may contain nullopt for missing witnesses)
 * @param final_anchor[out] The common anchor/root hash for all returned witnesses
 * 
 * Retrieves cached Sprout witnesses for the specified notes. All returned witnesses
 * must have the same anchor (Merkle tree root) to be usable together in a transaction.
 * The function:
 * 
 * - Looks up each note in the wallet's transaction map
 * - Retrieves the first (most recent) witness for each note if available
 * - Verifies all witnesses share the same anchor
 * - Returns the common anchor for use in transaction creation
 * 
 * Notes without witnesses or that don't exist will have nullopt in the output vector.
 * This function is used when preparing Sprout notes for spending in transactions.
 */
void CWallet::GetSproutNoteWitnesses(std::vector<JSOutPoint> notes,
                                     std::vector<std::optional<SproutWitness>>& witnesses,
                                     uint256 &final_anchor)
{
    LOCK(cs_wallet);
    witnesses.resize(notes.size());
    std::optional<uint256> rt;
    int i = 0;
    for (JSOutPoint note : notes) {
        if (mapWallet.count(note.hash) &&
                mapWallet[note.hash].mapSproutNoteData.count(note) &&
                mapWallet[note.hash].mapSproutNoteData[note].witnesses.size() > 0) {
            witnesses[i] = mapWallet[note.hash].mapSproutNoteData[note].witnesses.front();
            if (!rt) {
                rt = witnesses[i]->root();
            } else {
                assert(*rt == witnesses[i]->root());
            }
        }
        i++;
    }
    // All returned witnesses have the same anchor
    if (rt) {
        final_anchor = *rt;
    }
}

/**
 * @brief Get Sapling note Merkle paths for spending
 * @param notes Vector of SaplingOutPoints identifying the notes to get paths for
 * @param saplingMerklePaths[out] Vector to populate with Merkle paths (same order as notes)
 * @param final_anchor[out] The common anchor/root hash for all returned paths
 * @return true if all paths were successfully retrieved, false otherwise
 * 
 * Retrieves the Merkle paths for the specified Sapling notes from the Sapling wallet,
 * which are required to create valid spend proofs. All returned paths must have the
 * same root hash (anchor) to be used together in a transaction. The function:
 * 
 * - Looks up each note in the wallet's transaction map
 * - Retrieves the Merkle path from the Sapling wallet
 * - Computes and verifies the anchor for each path
 * - Ensures all anchors match for transaction consistency
 * 
 * Returns false if any note is not found, path retrieval fails, or anchor
 * computation fails. This function is essential for creating Sapling spend
 * transactions that require valid authentication paths.
 */
bool CWallet::GetSaplingNoteMerklePaths(std::vector<SaplingOutPoint> notes,
                                      std::vector<MerklePath>& saplingMerklePaths,
                                      uint256 &final_anchor)
{
    LOCK(cs_wallet);
    saplingMerklePaths.resize(notes.size());
    std::optional<uint256> rt;
    int i = 0;
    for (SaplingOutPoint op : notes) {

        const CWalletTx* wtx = GetWalletTx(op.hash);
        if (wtx == NULL) {
            return false;
        }

        if (wtx->mapSaplingNoteData.count(op)) {

            if (!saplingWallet.GetMerklePathOfNote(op.hash, op.n, saplingMerklePaths[i])) {
                return false;
            }

            //Calculate the anchor
            uint256 anchor;
            auto vOutputs = wtx->GetSaplingOutputs();
            auto cmu = uint256::FromRawBytes(vOutputs[op.n].cmu());
            if (!saplingWallet.GetPathRootWithCMU(saplingMerklePaths[i], cmu, anchor)) {
                return false;
            }

            //Check first anchor found and assert all following achors match
            if (!rt) {
                rt = anchor;
            } else {
                assert(*rt == anchor);
            }
            i++;
        }
    }

    // All returned witnesses have the same anchor
    if (rt) {
        final_anchor = *rt;
    }

    return true;
}

/**
 * @brief Get Ironwood note Merkle paths for spending
 * @param notes Vector of IronwoodOutPoints identifying the notes to get paths for
 * @param ironwoodMerklePaths[out] Vector to populate with Merkle paths (same order as notes)
 * @param final_anchor[out] The common anchor/root hash for all returned paths
 * @return true if all paths were successfully retrieved, false otherwise
 * 
 * Retrieves the Merkle paths for the specified Ironwood notes from the Ironwood wallet,
 * which are required to create valid spend proofs. All returned paths must have the
 * same root hash (anchor) to be used together in a transaction. The function:
 * 
 * - Looks up each note in the wallet's transaction map
 * - Retrieves the Merkle path from the Ironwood wallet
 * - Computes and verifies the anchor for each path using note commitments
 * - Ensures all anchors match for transaction consistency
 * 
 * Returns false if any note is not found, path retrieval fails, or anchor
 * computation fails. This function is essential for creating Ironwood spend
 * transactions that require valid authentication paths.
 */
bool CWallet::GetIronwoodNoteMerklePaths(std::vector<IronwoodOutPoint> notes,
                                      std::vector<MerklePath>& ironwoodMerklePaths,
                                      uint256 &final_anchor)
{
    LOCK(cs_wallet);
    ironwoodMerklePaths.resize(notes.size());
    std::optional<uint256> rt;
    int i = 0;
    for (IronwoodOutPoint op : notes) {

        const CWalletTx* wtx = GetWalletTx(op.hash);
        if (wtx == NULL) {
            return false;
        }

        if (wtx->mapIronwoodNoteData.count(op)) {

            if (!ironwoodWallet.GetMerklePathOfNote(op.hash, op.n, ironwoodMerklePaths[i])) {
                return false;
            }

            //Calculate the anchor
            uint256 anchor;
            auto vActions = wtx->GetIronwoodActions();
            auto cmu = uint256::FromRawBytes(vActions[op.n].cmx());
            if (!ironwoodWallet.GetPathRootWithCMU(ironwoodMerklePaths[i], cmu, anchor)) {
                return false;
            }

            //Check first anchor found and assert all following achors match
            if (!rt) {
                rt = anchor;
            } else {
                assert(*rt == anchor);
            }
            i++;
        }
    }

    // All returned witnesses have the same anchor
    if (rt) {
        final_anchor = *rt;
    }

    return true;
}

/**
 * @brief Check if a transaction input belongs to this wallet
 * @param txin The transaction input to check
 * @return ISMINE_SPENDABLE if the input belongs to this wallet, ISMINE_NO otherwise
 * 
 * Determines if a transaction input spends an output that belongs to this wallet.
 * The function looks up the previous transaction being spent and checks if the
 * wallet owns the referenced output. This is used for determining transaction
 * ownership and calculating debits.
 */
isminetype CWallet::IsMine(const CTxIn &txin) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size())
                return (::IsMine(*this, prev.vout[txin.prevout.n].scriptPubKey));
        }
    }
    return ISMINE_NO;
}

/**
 * @brief Get the debit amount for a transaction input
 * @param txin The transaction input to calculate debit for
 * @param filter Filter specifying which types of ownership to consider
 * @return The value being debited from this wallet, or 0 if not ours
 * 
 * Calculates how much value is being spent from this wallet by the given
 * transaction input. The function looks up the previous transaction output
 * being spent and returns its value if the wallet owns it and it matches
 * the ownership filter criteria.
 */
CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size())
                if (::IsMine(*this, prev.vout[txin.prevout.n].scriptPubKey) & filter)
                    return prev.vout[txin.prevout.n].nValue; // komodo_interest?
        }
    }
    return 0;
}

/**
 * @brief Check if a transaction output belongs to this wallet
 * @param txout The transaction output to check
 * @return ISMINE_SPENDABLE if output belongs to this wallet, ISMINE_NO otherwise
 * 
 * Determines if a transaction output can be spent by this wallet by checking
 * if the wallet has the keys necessary to satisfy the output's scriptPubKey.
 * This is used for determining transaction ownership and calculating credits.
 */
isminetype CWallet::IsMine(const CTxOut& txout) const
{
    return ::IsMine(*this, txout.scriptPubKey);
}

/**
 * @brief Get the credit amount for a transaction output
 * @param txout The transaction output to calculate credit for
 * @param filter Filter specifying which types of ownership to consider
 * @return The value being credited to this wallet, or 0 if not ours
 * 
 * Calculates how much value is being received by this wallet from the given
 * transaction output. Returns the output value if the wallet owns it and it
 * matches the ownership filter criteria, otherwise returns 0.
 */
CAmount CWallet::GetCredit(const CTxOut& txout, const isminefilter& filter) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error("CWallet::GetCredit(): value out of range");
    return ((IsMine(txout) & filter) ? txout.nValue : 0);
}

/**
 * @brief Determine if a transaction output is change from this wallet
 * @param txout The transaction output to examine
 * @return true if the output is likely change, false otherwise
 * 
 * Attempts to identify if a transaction output represents change being returned
 * to this wallet. The current heuristic considers any output that belongs to
 * this wallet but is not in the address book as change. This may not be accurate
 * for multisignature wallets or complex transaction patterns.
 * 
 * @note This is a heuristic and may not be 100% accurate in all cases.
 */
bool CWallet::IsChange(const CTxOut& txout) const
{
    // TODO: fix handling of 'change' outputs. The assumption is that any
    // payment to a script that is ours, but is not in the address book
    // is change. That assumption is likely to break when we implement multisignature
    // wallets that return change back into a multi-signature-protected address;
    // a better way of identifying which outputs are 'the send' and which are
    // 'the change' will need to be implemented (maybe extend CWalletTx to remember
    // which output, if any, was change).
    if (::IsMine(*this, txout.scriptPubKey))
    {
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
            return true;

        LOCK(cs_wallet);
        if (!mapAddressBook.count(address))
            return true;
    }
    return false;
}

/**
 * @brief Get the change amount for a transaction output
 * @param txout The transaction output to examine
 * @return The change value if this output is change, 0 otherwise
 * 
 * Returns the value of the transaction output if it is determined to be
 * change returning to this wallet, otherwise returns 0. Uses the IsChange()
 * heuristic to determine if the output represents change.
 */
CAmount CWallet::GetChange(const CTxOut& txout) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error("CWallet::GetChange(): value out of range");
    return (IsChange(txout) ? txout.nValue : 0);
}

typedef vector<unsigned char> valtype;
unsigned int HaveKeys(const vector<valtype>& pubkeys, const CKeyStore& keystore);

/**
 * @brief Count how many of the given public keys are present in the keystore
 * @param pubkeys Vector of public keys to check
 * @param keystore The keystore to search in
 * @return The number of public keys found in the keystore
 * 
 * Utility function that counts how many of the provided public keys have
 * corresponding private keys in the given keystore. Used for multisignature
 * script evaluation to determine if enough keys are available for spending.
 */
unsigned int HaveKeys(const vector<valtype>& pubkeys, const CKeyStore& keystore)
{
    unsigned int nResult = 0;
    BOOST_FOREACH(const valtype& pubkey, pubkeys)
    {
        CKeyID keyID = CPubKey(pubkey).GetID();
        if (keystore.HaveKey(keyID))
            ++nResult;
    }
    return nResult;
}

/**
 * @brief Check if any output in a transaction belongs to this wallet
 * @param tx The transaction to examine
 * @return true if at least one output belongs to this wallet, false otherwise
 * 
 * Convenience function that checks all outputs in a transaction to determine
 * if the wallet has any interest in the transaction. Returns true as soon as
 * the first owned output is found.
 */
bool CWallet::IsMine(const CTransaction& tx)
{
    for (int i = 0; i < tx.vout.size(); i++)
    {
        if (IsMine(tx, i))
            return true;
    }
    return false;
}

/*
    Before Verus changes CWallet::IsMine(const CTransaction& tx) called other version
    of IsMine for each vout: CWallet::IsMine(const CTxOut& txout), so now we have two
    similar functions:
        - isminetype CWallet::IsMine(const CTransaction& tx, uint32_t voutNum) (wallet.cpp)
        - isminetype IsMineInner(const CKeyStore& keystore, const CScript& _scriptPubKey, IsMineSigVersion sigversion) (wallet_ismine.cpp)
    TODO: sort this out (!)
*/

// special case handling for non-standard/Verus OP_RETURN script outputs, which need the transaction
// to determine ownership

/**
 * @brief Check if a specific transaction output belongs to this wallet (extended version)
 * @param tx The transaction containing the output
 * @param voutNum The index of the output to check
 * @return ISMINE_SPENDABLE if output belongs to this wallet, ISMINE_NO otherwise
 * 
 * Enhanced version of IsMine that handles special cases like non-standard scripts
 * and Verus OP_RETURN outputs that require transaction context for ownership
 * determination. Supports various script types including multisig, P2PKH, P2SH,
 * and crypto-condition scripts.
 * 
 * @note This function includes special handling for Verus-specific script types
 */
isminetype CWallet::IsMine(const CTransaction& tx, uint32_t voutNum)
{
    vector<valtype> vSolutions;
    txnouttype whichType;
    const CScriptExt scriptPubKey = CScriptExt(tx.vout[voutNum].scriptPubKey);

    if (!Solver(scriptPubKey, whichType, vSolutions)) {
        if (this->HaveWatchOnly(scriptPubKey))
            return ISMINE_WATCH_ONLY;
        return ISMINE_NO;
    }

    CKeyID keyID;
    CScriptID scriptID;
    CScriptExt subscript;
    int voutNext = voutNum + 1;

    switch (whichType)
    {
        case TX_NONSTANDARD:
        case TX_NULL_DATA:
            break;

        case TX_CRYPTOCONDITION:
            // for now, default is that the first value returned will be the script, subsequent values will be
            // pubkeys. if we have the first pub key in our wallet, we consider this spendable
            if (vSolutions.size() > 1)
            {
                keyID = CPubKey(vSolutions[1]).GetID();
                if (this->HaveKey(keyID))
                    return ISMINE_SPENDABLE;
            }
            break;

        case TX_PUBKEY:
            keyID = CPubKey(vSolutions[0]).GetID();
            if (this->HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;

        case TX_PUBKEYHASH:
            keyID = CKeyID(uint160(vSolutions[0]));
            if (this->HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;

        case TX_SCRIPTHASH:
            scriptID = CScriptID(uint160(vSolutions[0]));
            if (this->GetCScript(scriptID, subscript))
            {
                // if this is a CLTV, handle it differently
                if (subscript.IsCheckLockTimeVerify())
                {
                    return (::IsMine(*this, subscript));
                }
                else
                {
                    isminetype ret = ::IsMine(*this, subscript);
                    if (ret == ISMINE_SPENDABLE)
                        return ret;
                }
            }
            else if (tx.vout.size() > (voutNext = voutNum + 1) &&
                tx.vout[voutNext].scriptPubKey.size() > 7 &&
                tx.vout[voutNext].scriptPubKey[0] == OP_RETURN)
            {
                // get the opret script from next vout, verify that the front is CLTV and hash matches
                // if so, remove it and use the solver
                opcodetype op;
                std::vector<uint8_t> opretData;
                CScript::const_iterator it = tx.vout[voutNext].scriptPubKey.begin() + 1;
                if (tx.vout[voutNext].scriptPubKey.GetOp2(it, op, &opretData))
                {
                    if (opretData.size() > 0 && opretData[0] == OPRETTYPE_TIMELOCK)
                    {
                        CScript opretScript = CScript(opretData.begin() + 1, opretData.end());

                        if (CScriptID(opretScript) == scriptID &&
                            opretScript.IsCheckLockTimeVerify())
                        {
                            // if we find that this is ours, we need to add this script to the wallet,
                            // and we can then recognize this transaction
                            isminetype t = ::IsMine(*this, opretScript);
                            if (t != ISMINE_NO)
                            {
                                this->AddCScript(opretScript);
                            }
                            return t;
                        }
                    }
                }
            }
            break;

        case TX_MULTISIG:
            // Only consider transactions "mine" if we own ALL the
            // keys involved. Multi-signature transactions that are
            // partially owned (somebody else has a key that can spend
            // them) enable spend-out-from-under-you attacks, especially
            // in shared-wallet situations.
            vector<valtype> keys(vSolutions.begin()+1, vSolutions.begin()+vSolutions.size()-1);
            if (HaveKeys(keys, *this) == keys.size())
                return ISMINE_SPENDABLE;
            break;
    }

    if (this->HaveWatchOnly(scriptPubKey))
        return ISMINE_WATCH_ONLY;

    return ISMINE_NO;
}

/**
 * @brief Check if a transaction originates from this wallet
 * @param tx The transaction to examine
 * @return true if the transaction spends funds from this wallet, false otherwise
 * 
 * Determines if a transaction is spending funds that belong to this wallet by
 * checking both transparent and shielded inputs. The function examines:
 * 
 * - Transparent inputs for wallet ownership (via GetDebit)
 * - Sprout nullifiers to detect spent Sprout notes
 * - Sapling nullifiers to detect spent Sapling notes  
 * - Ironwood nullifiers to detect spent Ironwood notes
 * 
 * Returns true if any input indicates the transaction is spending from this wallet.
 */
bool CWallet::IsFromMe(const CTransaction& tx) const
{
    if (GetDebit(tx, ISMINE_ALL) > 0) {
        return true;
    }
    for (const JSDescription& jsdesc : tx.vjoinsplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (IsSproutNullifierFromMe(nullifier)) {
                return true;
            }
        }
    }
    for (const auto& spend : tx.GetSaplingSpends())  {
        uint256 nullifier = uint256::FromRawBytes(spend.nullifier());
        if (IsSaplingNullifierFromMe(nullifier)) {
            return true;
        }
    }
    for (const auto& action : tx.GetIronwoodActions())  {
        uint256 nullifier = uint256::FromRawBytes(action.nullifier());
        if (IsIronwoodNullifierFromMe(nullifier)) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Calculate total debit amount for a transaction
 * @param tx The transaction to examine
 * @param filter Filter specifying which types of ownership to consider
 * @return Total amount being debited from this wallet
 * 
 * Calculates the total amount being spent from this wallet by summing up
 * the debit amounts for all transaction inputs. Only includes inputs that
 * match the ownership filter criteria.
 */
CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    BOOST_FOREACH(const CTxIn& txin, tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error("CWallet::GetDebit(): value out of range");
    }
    return nDebit;
}

/**
 * @brief Get credit amount for a specific transaction output
 * @param tx The transaction containing the output
 * @param voutNum The index of the output to examine
 * @param filter Filter specifying which types of ownership to consider
 * @return The credit amount for the specified output, or 0 if not ours
 * 
 * Calculates the credit amount for a specific output in a transaction.
 * Returns the output value if the wallet owns it and it matches the
 * ownership filter criteria, otherwise returns 0.
 */
CAmount CWallet::GetCredit(const CTransaction& tx, int32_t voutNum, const isminefilter& filter) const
{
    if (voutNum >= tx.vout.size() || !MoneyRange(tx.vout[voutNum].nValue))
        throw std::runtime_error("CWallet::GetCredit(): value out of range");
    return ((IsMine(tx.vout[voutNum]) & filter) ? tx.vout[voutNum].nValue : 0);
}

/**
 * @brief Calculate total credit amount for a transaction
 * @param tx The transaction to examine
 * @param filter Filter specifying which types of ownership to consider
 * @return Total amount being credited to this wallet
 * 
 * Calculates the total amount being received by this wallet by summing up
 * the credit amounts for all transaction outputs. Only includes outputs that
 * match the ownership filter criteria.
 */
CAmount CWallet::GetCredit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nCredit = 0;
    for (int i = 0; i < tx.vout.size(); i++)
    {
        nCredit += GetCredit(tx, i, filter);
    }
    return nCredit;
}

/**
 * @brief Calculate total change amount for a transaction
 * @param tx The transaction to examine
 * @return Total amount of change outputs in the transaction
 * 
 * Calculates the total value of outputs that are determined to be change
 * returning to this wallet. Uses the IsChange() heuristic to identify
 * change outputs and sums their values.
 */
CAmount CWallet::GetChange(const CTransaction& tx) const
{
    CAmount nChange = 0;
    BOOST_FOREACH(const CTxOut& txout, tx.vout)
    {
        nChange += GetChange(txout);
        if (!MoneyRange(nChange))
            throw std::runtime_error("CWallet::GetChange(): value out of range");
    }
    return nChange;
}

/**
 * @brief Check if hierarchical deterministic (HD) wallet features are fully enabled
 * @return false (HD features are currently limited)
 * 
 * Currently returns false as only Sapling addresses support full HD functionality.
 * This function may return true in the future when HD support is extended to
 * all address types.
 */
bool CWallet::IsHDFullyEnabled() const
{
    // Only Sapling addresses are HD for now
    return false;
}

/**
 * @brief Generate a new random HD seed for the wallet
 * @throws std::runtime_error if SetHDSeed fails
 * 
 * Generates a new random hierarchical deterministic seed and sets it as the
 * wallet's master seed. This function:
 * 
 * - Creates a cryptographically secure random seed
 * - Sets the seed in the wallet (requires unlocked wallet if encrypted)
 * - Creates and stores the HD chain metadata with seed fingerprint
 * - Records the creation time for the seed
 * 
 * This function is used for initial wallet setup or when creating a new seed.
 */
void CWallet::GenerateNewSeed()
{
    LOCK(cs_wallet);

    auto seed = HDSeed::Random(HD_WALLET_SEED_LENGTH);

    int64_t nCreationTime = GetTime();

    // If the wallet is encrypted and locked, this will fail.
    if (!SetHDSeed(seed))
        throw std::runtime_error(std::string(__func__) + ": SetHDSeed failed");

    // store the key creation time together with
    // the child index counter in the database
    // as a hdchain object
    CHDChain newHdChain;
    newHdChain.nVersion = CHDChain::VERSION_HD_BASE;
    newHdChain.seedFp = seed.Fingerprint();
    newHdChain.nCreateTime = nCreationTime;
    SetHDChain(newHdChain, false);
}

/**
 * @brief Validate a BIP39 mnemonic phrase
 * @param phrase The mnemonic phrase to validate
 * @return true if the phrase is valid, false otherwise
 * 
 * Validates a BIP39 mnemonic phrase to ensure it conforms to the standard
 * format and has a valid checksum. This function is used before attempting
 * to restore a wallet from a mnemonic phrase.
 */
bool CWallet::IsValidPhrase(std::string &phrase)
{
    LOCK(cs_wallet);

    HDSeed checkSeed;
    return checkSeed.IsValidPhrase(phrase);
}

bool CWallet::IsValidPhrase(std::string &phrase, uint32_t langCode)
{
    LOCK(cs_wallet);

    HDSeed checkSeed;
    return checkSeed.IsValidPhrase(phrase, langCode);
}

/**
 * @brief Restore wallet seed from a BIP39 mnemonic phrase
 * @param phrase The BIP39 mnemonic phrase to restore from
 * @return true if restoration was successful, false otherwise
 * @throws std::runtime_error if SetHDSeed fails
 * 
 * Restores the wallet's HD seed from a BIP39 mnemonic phrase. This function:
 * 
 * - Validates the mnemonic phrase format and checksum
 * - Converts the phrase to a binary seed
 * - Sets the seed in the wallet (requires unlocked wallet if encrypted)
 * - Creates and stores HD chain metadata
 * - Records the restoration time
 * 
 * Used for wallet recovery from backup phrases.
 */
bool CWallet::RestoreSeedFromPhrase(std::string &phrase)
{
    LOCK(cs_wallet);

    if (!IsValidPhrase(phrase)) {
        return false;
    }

    auto seed = HDSeed::RestoreFromPhrase(phrase);

    int64_t nCreationTime = GetTime();

    // If the wallet is encrypted and locked, this will fail.
    if (!SetHDSeed(seed))
        throw std::runtime_error(std::string(__func__) + ": SetHDSeed failed");

    // store the key creation time together with
    // the child index counter in the database
    // as a hdchain object
    CHDChain newHdChain;
    newHdChain.nVersion = CHDChain::VERSION_HD_BASE;
    newHdChain.seedFp = seed.Fingerprint();
    newHdChain.nCreateTime = nCreationTime;
    SetHDChain(newHdChain, false);

    return true;
}

bool CWallet::RestoreSeedFromPhrase(std::string &phrase, uint32_t langCode)
{
    LOCK(cs_wallet);

    if (!IsValidPhrase(phrase, langCode)) {
        return false;
    }

    auto seed = HDSeed::RestoreFromPhrase(phrase, langCode);

    int64_t nCreationTime = GetTime();

    if (!SetHDSeed(seed))
        throw std::runtime_error(std::string(__func__) + ": SetHDSeed failed");

    CHDChain newHdChain;
    newHdChain.nVersion = CHDChain::VERSION_HD_BASE;
    newHdChain.seedFp = seed.Fingerprint();
    newHdChain.nCreateTime = nCreationTime;
    SetHDChain(newHdChain, false);

    return true;
}

/**
 * @brief Set the hierarchical deterministic seed for the wallet
 * @param seed The HD seed to set
 * @return true if the seed was successfully set, false otherwise
 * 
 * Sets the HD seed in the wallet's keystore. The seed is used as the master
 * secret for deriving all hierarchical deterministic keys. The function:
 * 
 * - Fails if the wallet is encrypted and locked
 * - Handles both encrypted and unencrypted wallets appropriately
 * - Stores the seed in the appropriate keystore (encrypted or plain)
 * - Returns success/failure status
 * 
 * This is a low-level function used by seed generation and restoration operations.
 */
bool CWallet::SetHDSeed(const HDSeed& seed)
{

    if (IsCrypted() && IsLocked()) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    {
        LOCK(cs_wallet);
        if (!IsCrypted()) {

            if (!CCryptoKeyStore::SetHDSeed(seed)) {
                return false;
            }

            return CWalletDB(strWalletFile).WriteHDSeed(seed);
        } else {

            std::vector<unsigned char> vchCryptedSecret;
            auto seedFp = hdSeed.Fingerprint();

            if (!EncryptSerializedWalletObjects(seed.RawSeed(), seedFp, vchCryptedSecret)) {
                LogPrintf("Encrypting HDSeed failed!!!\n");
                return false;
            }

            if (!CCryptoKeyStore::SetCryptedHDSeed(seedFp, vchCryptedSecret)) {
                LogPrintf("Adding encrypted HDSeed failed!!!\n");
                return false;
            }


            //Double Encrypt seed for saving to Disk
            std::vector<unsigned char> vchCryptedSeedPair;
            uint256 chash = HashWithFP(seedFp);
            CKeyingMaterial vchSeedPair = SerializeForEncryptionInput(seedFp, vchCryptedSecret);
            if (!EncryptSerializedWalletObjects(vchSeedPair, chash, vchCryptedSeedPair)) {
                LogPrintf("Double Encrypting seed for Disk failed!!!\n");
                return false;
            }


            if (!CWalletDB(strWalletFile).WriteCryptedHDSeed(seedFp, chash, vchCryptedSeedPair)) {
                LogPrintf("Writing encrypted HDSeed failed!!!\n");
                return false;
            }
            //Clear unencrypted seed
            hdSeed = HDSeed();
        }
    }
    return true;
}

/**
 * @brief Set the HD chain metadata for the wallet
 * @param chain The HD chain metadata to set
 * @param memonly If true, only store in memory; if false, also persist to database
 * @throws std::runtime_error if database write fails
 * 
 * Sets the hierarchical deterministic chain metadata, which includes information
 * about key derivation paths, seed fingerprint, and creation time. The metadata
 * is stored in memory and optionally persisted to the wallet database.
 * 
 * This function is used during wallet initialization, seed generation, and
 * restoration operations to maintain HD key derivation state.
 */
void CWallet::SetHDChain(const CHDChain& chain, bool memonly)
{
    LOCK(cs_wallet);
    if (!memonly && !WriteHDChainToDisk(chain))
        throw std::runtime_error(std::string(__func__) + ": writing chain failed");

    hdChain = chain;
}

/**
 * @brief Persist the HD chain to the wallet database, encrypting it on disk when
 *        the wallet is encrypted and unlocked.
 * @param chain The HD chain to write (the in-memory copy stays plaintext).
 * @return true on success.
 *
 * Mirrors the crypted-with-erase pattern used for other records: on an encrypted,
 * unlocked wallet the chain is serialized, encrypted under the master key with a
 * secret-salted IV, written as `chdchain`, and the plaintext `hdchain` is erased.
 * The seed fingerprint, account counters, and creation time therefore no longer
 * leak from disk. Non-encrypted wallets keep the plaintext `hdchain` record.
 */
bool CWallet::WriteHDChainToDisk(const CHDChain& chain)
{
    if (!fFileBacked)
        return true;

    if (!IsCrypted())
        return CWalletDB(strWalletFile).WriteHDChain(chain);

    // Encrypted wallet: the record goes under the operational key.
    if (IsWalletDataLocked())
        return false;

    CHDChain chainCopy = chain;
    uint256 chash = HashWithFP(chainCopy.seedFp);
    CKeyingMaterial vchSecret = SerializeForEncryptionInput(chainCopy);
    std::vector<unsigned char> vchCryptedSecret;
    if (!EncryptWalletDataSecret("chdchain", vchSecret, chash, vchCryptedSecret)) {
        LogPrintf("Encrypting HD chain failed!!!\n");
        return false;
    }
    return CWalletDB(strWalletFile).WriteCryptedHDChain(chash, vchCryptedSecret);
}

/**
 * @brief Decrypt an on-disk `chdchain` record back into a plaintext CHDChain.
 * @param chash Secret-salted IV/fingerprint stored with the record.
 * @param vchCryptedSecret Encrypted blob.
 * @param chain[out] Decrypted chain.
 * @return true if decryption succeeds and the fingerprint matches.
 */
bool CWallet::DecryptHDChain(const uint256& chash, std::vector<unsigned char>& vchCryptedSecret, CHDChain& chain)
{
    if (IsWalletDataLocked())
        return false;

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("chdchain", vchCryptedSecret, chash, vchSecret)) {
        LogPrintf("Decrypting HD chain failed!!!\n");
        return false;
    }
    DeserializeFromDecryptionOutput(vchSecret, chain);
    return HashWithFP(chain.seedFp) == chash;
}

/**
 * @brief Decrypt and integrity-verify an encrypted Sapling note-commitment-tree blob.
 * @param chash Content-bound, secret-salted hash stored in the record value; used as the AES IV.
 * @param vchCryptedSecret Encrypted blob.
 * @param vchSecret[out] Decrypted serialized tree.
 * @return true if decryption succeeds and `HashWithFP(plaintext) == chash`.
 *
 * The new on-disk format (`csaplingwitnessenc`) binds the plaintext to `chash`, so any
 * tampering with the ciphertext is detected here and the load fails closed. `chash` is
 * secret-salted (via the never-persisted seed fingerprint), so an attacker cannot forge it.
 * Legacy `csaplingwitness` records predate this binding and are read by a separate branch.
 */
bool CWallet::DecryptSaplingWitnessTree(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, CKeyingMaterial& vchSecret)
{
    if (!DecryptWalletDataSecret("csaplingwitnessenc", vchCryptedSecret, chash, vchSecret))
        return false;
    return HashWithFP(vchSecret) == chash;
}

/**
 * @brief Decrypt and integrity-verify an encrypted Ironwood note-commitment-tree blob.
 * @see DecryptSaplingWitnessTree for the verification semantics.
 */
bool CWallet::DecryptIronwoodWitnessTree(const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret, CKeyingMaterial& vchSecret)
{
    if (!DecryptWalletDataSecret("cironwoodwitnessenc", vchCryptedSecret, chash, vchSecret))
        return false;
    return HashWithFP(vchSecret) == chash;
}

/**
 * @brief Load an HD seed during wallet initialization
 * @param seed The HD seed to load
 * @return true if the seed was successfully loaded
 * 
 * Loads an unencrypted HD seed into the basic keystore during wallet loading.
 * This function is called when reading wallet data from the database during
 * wallet initialization. The seed is stored in unencrypted form.
 */
bool CWallet::LoadHDSeed(const HDSeed& seed)
{
    return CBasicKeyStore::SetHDSeed(seed);
}

/**
 * @brief Load an encrypted HD seed during wallet initialization
 * @param seedFp The fingerprint of the encrypted seed
 * @param seed The encrypted seed data
 * @return true if the encrypted seed was successfully loaded
 * 
 * Loads an encrypted HD seed into the crypto keystore during wallet loading.
 * This function is called when reading encrypted wallet data from the database.
 * The seed remains in encrypted form until the wallet is unlocked.
 */
bool CWallet::LoadCryptedHDSeed(const uint256& seedFp, const std::vector<unsigned char>& seed)
{
    return CCryptoKeyStore::SetCryptedHDSeed(seedFp, seed);
}

/**
 * @brief Set Sprout note data for this wallet transaction
 * @param noteData Map of JSOutPoint to SproutNoteData to set
 * @throws std::logic_error if any note reference is invalid
 * 
 * Replaces the Sprout note data for this transaction with the provided data.
 * Validates that all note references (JSOutPoint) correspond to valid outputs
 * in the transaction's JoinSplit descriptions before storing the data.
 * 
 * This function is used when processing transactions to store decrypted note
 * information and associated metadata like addresses and nullifiers.
 */
void CWalletTx::SetSproutNoteData(mapSproutNoteData_t &noteData)
{
    mapSproutNoteData.clear();
    for (const std::pair<JSOutPoint, SproutNoteData> nd : noteData) {
        if (nd.first.js < vjoinsplit.size() &&
                nd.first.n < vjoinsplit[nd.first.js].ciphertexts.size()) {
            // Store the address and nullifier for the Note
            mapSproutNoteData[nd.first] = nd.second;
        } else {
            // If FindMySproutNotes() was used to obtain noteData,
            // this should never happen
            throw std::logic_error("CWalletTx::SetSproutNoteData(): Invalid note");
        }
    }
}

/**
 * @brief Set Sapling note data for this wallet transaction
 * @param noteData Map of SaplingOutPoint to SaplingNoteData to set
 * @throws std::logic_error if any note reference is invalid
 * 
 * Replaces the Sapling note data for this transaction with the provided data.
 * Validates that all note references (SaplingOutPoint) correspond to valid outputs
 * in the transaction's Sapling outputs before storing the data.
 * 
 * This function is used when processing transactions to store decrypted note
 * information and associated metadata like addresses, nullifiers, and witnesses.
 */
void CWalletTx::SetSaplingNoteData(mapSaplingNoteData_t &noteData)
{
    mapSaplingNoteData.clear();
    for (const std::pair<SaplingOutPoint, SaplingNoteData> nd : noteData) {
        if (nd.first.n < GetSaplingOutputsCount()) {
            mapSaplingNoteData[nd.first] = nd.second;
        } else {
            throw std::logic_error("CWalletTx::SetSaplingNoteData(): Invalid note");
        }
    }
}

/**
 * @brief Set Ironwood note data for this wallet transaction
 * @param noteData Map of IronwoodOutPoint to IronwoodNoteData to set
 * @throws std::logic_error if any note reference is invalid
 * 
 * Replaces the Ironwood note data for this transaction with the provided data.
 * Validates that all note references (IronwoodOutPoint) correspond to valid actions
 * in the transaction's Ironwood actions before storing the data.
 * 
 * This function is used when processing transactions to store decrypted note
 * information and associated metadata like addresses, nullifiers, and position data.
 */
void CWalletTx::SetIronwoodNoteData(mapIronwoodNoteData_t &noteData)
{
    mapIronwoodNoteData.clear();
    for (const std::pair<IronwoodOutPoint, IronwoodNoteData> nd : noteData) {
        if (nd.first.n < GetIronwoodActionsCount()) {
            mapIronwoodNoteData[nd.first] = nd.second;
        } else {
            throw std::logic_error("CWalletTx::SetIronwoodNoteData(): Invalid note");
        }
    }
}

/**
 * @brief Decrypt a Sprout note from this wallet transaction
 * @param jsop The JSOutPoint identifying the specific note to decrypt
 * @return Pair containing the decrypted note plaintext and payment address
 * @throws std::runtime_error if note decryptor not found or decryption fails
 * 
 * Decrypts a Sprout note that belongs to this wallet transaction using the cached
 * note data and wallet's note decryptors. The function:
 * 
 * - Retrieves the payment address and note data from cached information
 * - Gets the appropriate note decryptor for the payment address
 * - Computes the signature hash for the JoinSplit
 * - Decrypts the note ciphertext to recover the plaintext
 * 
 * This function is used when the wallet needs to access the details of a received
 * Sprout note, such as for displaying balance information or preparing to spend the note.
 */
std::pair<SproutNotePlaintext, SproutPaymentAddress> CWalletTx::DecryptSproutNote(
    JSOutPoint jsop) const
{
    LOCK(pwallet->cs_wallet);

    auto nd = this->mapSproutNoteData.at(jsop);
    SproutPaymentAddress pa = nd.address;

    // Get cached decryptor
    ZCNoteDecryption decryptor;
    if (!pwallet->GetNoteDecryptor(pa, decryptor)) {
        // Note decryptors are created when the wallet is loaded, so it should always exist
        throw std::runtime_error(strprintf(
            "Could not find note decryptor for payment address %s",
            EncodePaymentAddress(pa)));
    }

    auto hSig = this->vjoinsplit[jsop.js].h_sig(*pzcashParams, this->joinSplitPubKey);
    try {
        SproutNotePlaintext plaintext = SproutNotePlaintext::decrypt(
                decryptor,
                this->vjoinsplit[jsop.js].ciphertexts[jsop.n],
                this->vjoinsplit[jsop.js].ephemeralKey,
                hSig,
                (unsigned char) jsop.n);

        return std::make_pair(plaintext, pa);
    } catch (const note_decryption_failed &err) {
        // Couldn't decrypt with this spending key
        throw std::runtime_error(strprintf(
            "Could not decrypt note for payment address %s",
            EncodePaymentAddress(pa)));
    } catch (const std::exception &exc) {
        // Unexpected failure
        throw std::runtime_error(strprintf(
            "Error while decrypting note for payment address %s: %s",
            EncodePaymentAddress(pa), exc.what()));
    }
}

/**
 * @brief Decrypt a Sapling note from this wallet transaction
 * @param params Consensus parameters for validation
 * @param height Block height for validation context
 * @param op The SaplingOutPoint identifying the specific note to decrypt
 * @return Optional pair containing the decrypted note plaintext and payment address
 * 
 * Decrypts a Sapling note that belongs to this wallet transaction using the cached
 * note data and incoming viewing key. The function:
 * 
 * - Retrieves the cached Sapling note data for the output point
 * - Extracts the encrypted ciphertext and ephemeral key from the output
 * - Uses the cached incoming viewing key to decrypt the note
 * - Derives the payment address from the decrypted note and viewing key
 * - Validates the decryption using consensus parameters and block height
 * 
 * Returns nullopt if the note data is not cached (indicating this wallet
 * doesn't own the note) or if decryption fails for any reason.
 * 
 * This function is used when the wallet needs to access details of received
 * Sapling notes for balance calculations, transaction creation, or display.
 */
std::optional<std::pair<
    SaplingNotePlaintext,
    SaplingPaymentAddress>> CWalletTx::DecryptSaplingNote(const Consensus::Params& params, int height, SaplingOutPoint op) const
{
    // Check whether we can decrypt this SaplingOutPoint
    if (this->mapSaplingNoteData.count(op) == 0) {
        return std::nullopt;
    }

    auto vOutputs = this->GetSaplingOutputs();
    auto nd = this->mapSaplingNoteData.at(op);

    // Use Rust decryption
    auto maybe_pt = SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[op.n], nd.ivk);
    assert(maybe_pt != std::nullopt);
    auto notePt = maybe_pt.value();

    SaplingPaymentAddress pa;
    assert(nd.ivk.DeriveAddress(&pa, notePt.d));

    return std::make_pair(notePt, pa);
}

/**
 * @brief Decrypt a Sapling note without performing lead byte checks
 * @param op The SaplingOutPoint identifying the specific note to decrypt
 * @return Optional pair containing the decrypted note plaintext and payment address
 * 
 * Decrypts a Sapling note that belongs to this wallet transaction without
 * performing the lead byte validation checks. This is a more lenient decryption
 * method that skips height-dependent validation. The function:
 * 
 * - Retrieves the cached Sapling note data for the output point
 * - Extracts the encrypted ciphertext and ephemeral key from the output
 * - Uses the cached incoming viewing key to decrypt the note
 * - Derives the payment address from the decrypted note and viewing key
 * - Validates the decryption without height constraints
 * 
 * This method is useful for recovering notes from transactions that may have
 * been created before certain consensus rules were enforced, or when height
 * information is not available or reliable.
 * 
 * Returns nullopt if the note data is not cached (indicating this wallet
 * doesn't own the note) or if decryption fails for any reason.
 */
std::optional<std::pair<
    SaplingNotePlaintext,
    SaplingPaymentAddress>> CWalletTx::DecryptSaplingNoteWithoutLeadByteCheck(SaplingOutPoint op) const
{
    // Check whether we can decrypt this SaplingOutPoint
    if (this->mapSaplingNoteData.count(op) == 0) {
        return std::nullopt;
    }

    auto vOutputs = this->GetSaplingOutputs();
    auto nd = this->mapSaplingNoteData.at(op);

    // Use Rust decryption
    auto maybe_pt = libzcash::SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[op.n], nd.ivk);
    assert(maybe_pt != std::nullopt);
    auto notePt = maybe_pt.value();

    SaplingPaymentAddress pa;
    assert(nd.ivk.DeriveAddress(&pa, notePt.d));

    return std::make_pair(notePt, pa);
}

/**
 * @brief Recover a Sapling note using outgoing viewing keys
 * @param params Consensus parameters for validation
 * @param height Block height for validation context
 * @param op The SaplingOutPoint identifying the specific note to recover
 * @param ovks Set of outgoing viewing keys to try for recovery
 * @return Optional pair containing the recovered note plaintext and payment address
 * 
 * Attempts to recover a Sapling note by trying decryption with multiple outgoing
 * viewing keys (OVKs). This is used to decrypt notes that were sent by this wallet
 * to other addresses. The function:
 * 
 * - Extracts the encrypted ciphertext, outgoing ciphertext, and cryptographic commitments
 * - Iterates through the provided set of outgoing viewing keys
 * - For each OVK, attempts to decrypt the outgoing plaintext
 * - If successful, uses the recovered ephemeral key to decrypt the note plaintext
 * - Derives the payment address from the decrypted note
 * - Validates all cryptographic commitments and addresses
 * 
 * This is primarily used for recovering sent notes when the wallet needs to
 * display transaction history or verify outgoing payments. Returns nullopt
 * if none of the provided OVKs can successfully decrypt the note.
 */
std::optional<std::pair<
    SaplingNotePlaintext,
    SaplingPaymentAddress>> CWalletTx::RecoverSaplingNote(const Consensus::Params& params, int height, SaplingOutPoint op, std::set<uint256>& ovks) const
{

    auto vOutputs = this->GetSaplingOutputs();

    for (auto ovk : ovks) {
        // Use new Ironwood-style OVK decryption
        auto maybe_pt = SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[op.n], ovk);
        
        if (!maybe_pt) {
            // Try decrypting with the next ovk
            continue;
        }

        auto notePt = maybe_pt.value();

        // For OVK decryption, pk_d is returned in the plaintext
        return std::make_pair(notePt, SaplingPaymentAddress(notePt.d, notePt.pk_d.value()));
    }

    // Couldn't recover with any of the provided OutgoingViewingKeys
    return std::nullopt;
}

/**
 * @brief Recover a Sapling note using outgoing viewing keys without lead byte checks
 * @param op The SaplingOutPoint identifying the specific note to recover
 * @param ovks Set of outgoing viewing keys to try for recovery
 * @return Optional pair containing the recovered note plaintext and payment address
 * 
 * Attempts to recover a Sapling note by trying decryption with multiple outgoing
 * viewing keys (OVKs) without performing lead byte validation checks. This is a
 * more lenient recovery method that skips height-dependent validation. The function:
 * 
 * - Extracts the encrypted ciphertext, outgoing ciphertext, and cryptographic commitments
 * - Iterates through the provided set of outgoing viewing keys
 * - For each OVK, attempts to decrypt the outgoing plaintext
 * - If successful, uses the recovered ephemeral key to decrypt the note plaintext
 * - Derives the payment address from the decrypted note
 * - Validates cryptographic commitments without height constraints
 * 
 * This method is useful for recovering sent notes from transactions that may have
 * been created before certain consensus rules were enforced, or when height
 * information is not available or reliable. Returns nullopt if none of the
 * provided OVKs can successfully decrypt and recover the note.
 */
std::optional<std::pair<
    SaplingNotePlaintext,
    SaplingPaymentAddress>> CWalletTx::RecoverSaplingNoteWithoutLeadByteCheck(SaplingOutPoint op, std::set<uint256>& ovks) const
{

    auto vOutputs = this->GetSaplingOutputs();

    // Try to decrypt with each ovk
    for (auto ovk : ovks) {
        // Use new Ironwood-style OVK decryption
        auto maybe_pt = libzcash::SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[op.n], ovk);
        if (maybe_pt) {
            auto notePt = maybe_pt.value();

            // OVK decryption returns pk_d in the plaintext
            auto maybe_pa = libzcash::SaplingPaymentAddress(notePt.d, notePt.pk_d.value());

            return std::make_pair(notePt, maybe_pa);
        }
    }

    // Couldn't recover with any of the provided OutgoingViewingKeys
    return std::nullopt;
}

/**
 * @brief Decrypt an Ironwood note from this wallet transaction
 * @param op The IronwoodOutPoint identifying the specific note to decrypt
 * @return Optional pair containing the decrypted note plaintext and payment address
 * 
 * Decrypts an Ironwood note that belongs to this wallet transaction using the cached
 * note data and incoming viewing key. The function:
 * 
 * - Retrieves the cached Ironwood note data for the action point
 * - Uses the cached incoming viewing key to decrypt the note from the action
 * - Derives the payment address from the decrypted note plaintext
 * - Validates the decryption using Ironwood cryptographic primitives
 * 
 * Returns nullopt if the note data is not cached (indicating this wallet
 * doesn't own the note) or if decryption fails for any reason.
 * 
 * This function is used when the wallet needs to access details of received
 * Ironwood notes for balance calculations, transaction creation, or display.
 */
std::optional<std::pair<
    IronwoodNotePlaintext,
    IronwoodPaymentAddress>> CWalletTx::DecryptIronwoodNote(IronwoodOutPoint op) const
{
    // Check whether we can decrypt this IronwoodOutPoint
    if (this->mapIronwoodNoteData.count(op) == 0) {
        return std::nullopt;
    }

    auto vActions = this->GetIronwoodActions();
    auto nd = this->mapIronwoodNoteData.at(op);

    auto maybe_pt = IronwoodNotePlaintext::AttemptDecryptIronwoodAction(&vActions[op.n], nd.ivk);
    assert(maybe_pt != std::nullopt);
    auto notePt = maybe_pt.value();
    auto pa = notePt.GetAddress();

    return std::make_pair(notePt, pa);
}

/**
 * @brief Get the effective timestamp for this wallet transaction
 * @return The transaction timestamp (smart time if available, otherwise received time)
 * 
 * Returns the most appropriate timestamp for this transaction. Prefers the
 * "smart time" (nTimeSmart) which is computed based on block timestamps and
 * other heuristics, falling back to the received time (nTimeReceived) if
 * smart time is not available.
 * 
 * Used for transaction ordering and display purposes in the wallet interface.
 */
int64_t CWalletTx::GetTxTime() const
{
    int64_t n = nTimeSmart;
    return n ? n : nTimeReceived;
}

/**
 * @brief Calculate transparent debits and credits for this wallet transaction
 * @param listReceived[out] List of received outputs with destination and amount
 * @param listSent[out] List of sent outputs with destination and amount
 * @param nFee[out] Transaction fee amount (if this wallet sent the transaction)
 * @param strSentAccount[out] Account name used for sending (if applicable)
 * @param filter Filter specifying which types of ownership to consider
 * 
 * Analyzes this wallet transaction to determine the transparent (non-shielded)
 * value flows. The function:
 * 
 * - Calculates transaction fees for outgoing transactions
 * - Identifies received outputs and their destinations
 * - Identifies sent outputs and their destinations
 * - Handles value pool transfers (vpub_old/new)
 * - Processes Sapling and Ironwood value balances
 * - Separates outputs into received vs. sent categories
 * 
 * This is used for transaction display, accounting, and balance calculations
 * in the wallet interface.
 */
// GetAmounts will determine the transparent debits and credits for a given wallet tx.
void CWalletTx::GetAmounts(list<COutputEntry>& listReceived,
                           list<COutputEntry>& listSent, CAmount& nFee, string& strSentAccount, const isminefilter& filter) const
{
    nFee = 0;
    listReceived.clear();
    listSent.clear();
    strSentAccount = strFromAccount;

    // Is this tx sent/signed by me?
    CAmount nDebit = GetDebit(filter);
    bool isFromMyTaddr = nDebit > 0; // debit>0 means we signed/sent this transaction

    // Compute fee if we sent this transaction.
    if (isFromMyTaddr) {
        CAmount nValueOut = GetValueOut();  // transparent outputs plus all Sprout vpub_old and negative Sapling valueBalance
        CAmount nValueIn = GetShieldedValueIn();
        nFee = nDebit - nValueOut + nValueIn;
    }

    // Create output entry for vpub_old/new, if we sent utxos from this transaction
    if (isFromMyTaddr) {
        CAmount myVpubOld = 0;
        CAmount myVpubNew = 0;
        for (const JSDescription& js : vjoinsplit) {
            bool fMyJSDesc = false;

            // Check input side
            for (const uint256& nullifier : js.nullifiers) {
                if (pwallet->IsSproutNullifierFromMe(nullifier)) {
                    fMyJSDesc = true;
                    break;
                }
            }

            // Check output side
            if (!fMyJSDesc) {
                for (const std::pair<JSOutPoint, SproutNoteData> nd : this->mapSproutNoteData) {
                    if (nd.first.js < vjoinsplit.size() && nd.first.n < vjoinsplit[nd.first.js].ciphertexts.size()) {
                        fMyJSDesc = true;
                        break;
                    }
                }
            }

            if (fMyJSDesc) {
                myVpubOld += js.vpub_old;
                myVpubNew += js.vpub_new;
            }

            if (!MoneyRange(js.vpub_old) || !MoneyRange(js.vpub_new) || !MoneyRange(myVpubOld) || !MoneyRange(myVpubNew)) {
                 throw std::runtime_error("CWalletTx::GetAmounts: value out of range");
            }
        }

        // Create an output for the value taken from or added to the transparent value pool by JoinSplits
        if (myVpubOld > myVpubNew) {
            COutputEntry output = {CNoDestination(), myVpubOld - myVpubNew, (int)vout.size()};
            listSent.push_back(output);
        } else if (myVpubNew > myVpubOld) {
            COutputEntry output = {CNoDestination(), myVpubNew - myVpubOld, (int)vout.size()};
            listReceived.push_back(output);
        }
    }

    // If we sent utxos from this transaction, create output for value taken from (negative valueBalance)
    // or added (positive valueBalance) to the transparent value pool by Sapling shielding and unshielding.
    if (isFromMyTaddr) {
        CAmount valueBalance = GetValueBalanceSapling() + GetValueBalanceIronwood();
        if (valueBalance < 0) {
            COutputEntry output = {CNoDestination(), -valueBalance, (int) vout.size()};
            listSent.push_back(output);
        } else if (valueBalance > 0) {
            COutputEntry output = {CNoDestination(), valueBalance, (int) vout.size()};
            listReceived.push_back(output);
        }
    }

    // Sent/received.
    int32_t oneshot = 0;
    for (unsigned int i = 0; i < vout.size(); ++i)
    {
        const CTxOut& txout = vout[i];
        isminetype fIsMine = pwallet->IsMine(txout);
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Don't report 'change' txouts
            if (!(filter & ISMINE_CHANGE) && pwallet->IsChange(txout))
            {
                if ( oneshot++ > 1 )
                {
                    //fprintf(stderr,"skip change vout\n");
                    continue;
                }
            }
        }
        else if (!(fIsMine & filter))
        {
            //fprintf(stderr,"skip filtered vout %d %d\n",(int32_t)fIsMine,(int32_t)filter);
            continue;
        }
        // In either case, we need to get the destination address
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
        {
            //LogPrintf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",this->GetHash().ToString()); complains on the opreturns
            address = CNoDestination();
        }

        COutputEntry output = {address, txout.nValue, (int)i};

        // If we are debited by the transaction, add the output as a "sent" entry
        if (nDebit > 0)
            listSent.push_back(output);
        //else fprintf(stderr,"not sent vout %d %d\n",(int32_t)fIsMine,(int32_t)filter);

        // If we are receiving the output, add it as a "received" entry
        if (fIsMine & filter)
            listReceived.push_back(output);
        //else fprintf(stderr,"not received vout %d %d\n",(int32_t)fIsMine,(int32_t)filter);
    }

}

/**
 * @brief Calculate account-specific amounts for this wallet transaction
 * @param strAccount The account name to calculate amounts for
 * @param nReceived[out] Total amount received by this account
 * @param nSent[out] Total amount sent from this account  
 * @param nFee[out] Transaction fee (if this account sent the transaction)
 * @param filter Filter specifying which types of ownership to consider
 * 
 * Calculates the amounts received, sent, and fees for a specific account
 * in this wallet transaction. The function:
 * 
 * - Uses GetAmounts() to get all transaction flows
 * - Filters results to only include the specified account
 * - Matches sent amounts by account name
 * - Matches received amounts by address book entries
 * - Only includes fees if the specified account sent the transaction
 * 
 * Used for account-based bookkeeping and balance calculations in the wallet.
 */
void CWalletTx::GetAccountAmounts(const string& strAccount, CAmount& nReceived,
                                  CAmount& nSent, CAmount& nFee, const isminefilter& filter) const
{
    nReceived = nSent = nFee = 0;

    CAmount allFee;
    string strSentAccount;
    list<COutputEntry> listReceived;
    list<COutputEntry> listSent;
    GetAmounts(listReceived, listSent, allFee, strSentAccount, filter);

    if (strAccount == strSentAccount)
    {
        BOOST_FOREACH(const COutputEntry& s, listSent)
            nSent += s.amount;
        nFee = allFee;
    }
    {
        LOCK(pwallet->cs_wallet);
        BOOST_FOREACH(const COutputEntry& r, listReceived)
        {
            if (pwallet->mapAddressBook.count(r.destination))
            {
                map<CTxDestination, CAddressBookData>::const_iterator mi = pwallet->mapAddressBook.find(r.destination);
                if (mi != pwallet->mapAddressBook.end() && (*mi).second.name == strAccount)
                    nReceived += r.amount;
            }
            else if (strAccount.empty())
            {
                nReceived += r.amount;
            }
        }
    }
}

/**
 * @brief Generate Sprout witnesses for given note commitments
 * @param commitments Vector of note commitments to generate witnesses for
 * @param witnesses[out] Vector to populate with witnesses for the commitments
 * @param final_anchor[out] The final anchor/root of the Merkle tree
 * 
 * Reconstructs the Sprout Merkle tree by processing all blocks from genesis
 * and generates witnesses for the specified note commitments. The function:
 * 
 * - Rebuilds the Sprout commitment tree from genesis block
 * - Processes all JoinSplit transactions in chronological order
 * - Tracks witness paths for the requested commitments
 * - Updates all witnesses as new commitments are added
 * - Returns the final tree anchor
 * 
 * This is computationally expensive as it processes the entire blockchain.
 * Used for generating witnesses when cached witnesses are not available.
 */
void CWallet::WitnessNoteCommitment(std::vector<uint256> commitments,
                                    std::vector<std::optional<SproutWitness>>& witnesses,
                                    uint256 &final_anchor)
{
    witnesses.resize(commitments.size());
    CBlockIndex* pindex = chainActive.Genesis();
    SproutMerkleTree tree;

    while (pindex) {
        CBlock block;
        ReadBlockFromDisk(block, pindex,1);

        BOOST_FOREACH(const CTransaction& tx, block.vtx)
        {
            BOOST_FOREACH(const JSDescription& jsdesc, tx.vjoinsplit)
            {
                BOOST_FOREACH(const uint256 &note_commitment, jsdesc.commitments)
                {
                    tree.append(note_commitment);

                    BOOST_FOREACH(std::optional<SproutWitness>& wit, witnesses) {
                        if (wit) {
                            wit->append(note_commitment);
                        }
                    }

                    size_t i = 0;
                    BOOST_FOREACH(uint256& commitment, commitments) {
                        if (note_commitment == commitment) {
                            witnesses.at(i) = tree.witness();
                        }
                        i++;
                    }
                }
            }
        }

        uint256 current_anchor = tree.root();

        // Consistency check: we should be able to find the current tree
        // in our CCoins view.
        SproutMerkleTree dummy_tree;
        assert(pcoinsTip->GetSproutAnchorAt(current_anchor, dummy_tree));

        pindex = chainActive.Next(pindex);
    }

    // TODO: #93; Select a root via some heuristic.
    final_anchor = tree.root();

    BOOST_FOREACH(std::optional<SproutWitness>& wit, witnesses) {
        if (wit) {
            assert(final_anchor == wit->root());
        }
    }
}

/**
 * @brief Reorder wallet transactions based on block height and index
 * @param mapSorted[out] Map to populate with sorted transaction pointers
 * @param maxOrderPos[out] Maximum order position found during sorting
 * 
 * Reorders wallet transactions based on their block height and position within
 * blocks to maintain chronological order. This function is needed because
 * transactions can become out of order when they are deleted and subsequently
 * re-added during initial wallet loading or rescanning operations.
 * 
 * The function processes all wallet transactions and sorts them by:
 * 1. Block height (confirmed transactions first, by height)
 * 2. Block index position (for transactions in the same block)
 * 3. Hash-based ordering (for unconfirmed transactions)
 * 
 * Requires cs_main lock to be held for thread safety during block access.
 */
void CWallet::ReorderWalletTransactions(std::map<std::pair<int,int>, CWalletTx*> &mapSorted, int64_t &maxOrderPos) {
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int maxSortNumber = chainActive.Tip()->nHeight + 1;

    for (auto& [hash, wtx] : mapWallet)
    {
        maxOrderPos = std::max(maxOrderPos, wtx.nOrderPos);

        // Use find() to avoid double lookup
        auto blockIt = mapBlockIndex.find(wtx.hashBlock);
        if (blockIt != mapBlockIndex.end() &&
            mapSorted.emplace(std::make_pair(blockIt->second->nHeight, wtx.nIndex), &wtx).second) {
            continue;
        }
        // Unconfirmed, or sharing its block position with another wallet
        // transaction (one left with a stale block after a reorg, or a block
        // above the tip). Place it after every block, on a key of its own:
        // a transaction left out of the map keeps an old position, which can
        // duplicate one assigned here.
        while (!mapSorted.emplace(std::make_pair(maxSortNumber++, 0), &wtx).second) {}
    }
}

/**
 * @brief Number the wallet's transactions in block order and save the new positions
 * @param mapSorted The wallet's transactions, sorted by block height and index
 * @throws std::runtime_error if the new positions cannot be saved
 *
 * Run at startup and when a rescan completes, the only times transactions are
 * out of block order: in between, new transactions arrive in block order and
 * take the next position, and deleting leaves gaps without changing the order.
 *
 * Positions run densely from 1 in block order. Numbering them again shifts
 * every transaction after one that was added or deleted, which can be most of
 * the wallet, so each record whose position changes is written here at once,
 * on its own, rather than all together in the next wallet save.
 *
 * Only a record that matches what is saved, apart from its position, is written
 * here; it then differs from what is saved in nothing but its display order. A
 * record with other changes waiting keeps them for the next wallet save, which
 * writes its new position with them, and the counter of the next position to
 * give out waits with it. While an encrypted wallet is locked, nothing can be
 * written, so every new position waits for that save.
 */
void CWallet::UpdateWalletTransactionOrder(std::map<std::pair<int,int>, CWalletTx*> &mapSorted) {
    // Open the database only once there is something to write.
    std::unique_ptr<CWalletDB> walletdb;
    UpdateWalletTransactionOrderINTERNAL(mapSorted, [&]() -> CWalletDB& {
        if (!walletdb) {
            walletdb.reset(new CWalletDB(strWalletFile));
        }
        return *walletdb;
    });
}

/**
 * @brief Delete specified transactions from the wallet
 * @param removeTxs Vector of transaction hashes to remove from main wallet
 * @param removeArcTxs Vector of transaction hashes to remove from archive  
 * @param fRescan If true, trigger a wallet rescan after deletion
 * @return true if deletion was requested and completed, false if no work was requested
 * @throws std::exception if a requested deletion cannot be persisted
 * 
 * Removes specified transactions from both the wallet's main storage and
 * archived transaction storage. This function:
 * 
 * - Validates that transactions exist before attempting removal
 * - Removes transactions from both main wallet and archive storage
 * - Updates the wallet's transaction ordering after removal
 * - Optionally triggers a rescan to rebuild wallet state
 * - Maintains database consistency during the deletion process
 * 
 * Used for wallet cleanup operations and handling chain reorganizations.
 * Requires cs_wallet lock to be held for thread safety.
 */
bool CWallet::DeleteTransactions(std::vector<uint256> &removeTxs, std::vector<uint256> &removeArcTxs, bool fRescan) {
    AssertLockHeld(cs_wallet);
    LOCK(cs_KeyStore);
    if (removeTxs.empty() && removeArcTxs.empty()) {
        return false;
    }
    if (!fFileBacked || IsWalletDataLocked()) {
        throw std::runtime_error("Cannot delete transactions from an unavailable or locked wallet");
    }
    CWalletDB walletdb(strWalletFile, "r+", false);

    for (int i = 0; i < removeTxs.size(); i++) {
        bool fRemoveFromSpends = !(mapWallet.at(removeTxs[i]).IsCoinBase());

        // Persist deletion before discarding the transaction or its witnesses.
        if (EraseFromWallet(removeTxs[i])) {
            saplingWallet.UnMarkNoteForTransaction(removeTxs[i]);
            ironwoodWallet.UnMarkNoteForTransaction(removeTxs[i]);
            if (fRemoveFromSpends) {
                RemoveFromSpends(removeTxs[i]);
            }
            LogPrintPrivate("deletetx", "Delete Tx - Deleting tx %s, %i.\n", removeTxs[i].ToString(),i);
        } else {
            throw std::runtime_error("Unable to delete a wallet transaction from the database");
        }
    }

    //Remove Conflicted ArcTx transactions from the wallet database
    for (int i = 0; i < removeArcTxs.size(); i++) {
        const bool erased = IsCrypted() ?
            walletdb.EraseCryptedArcTx(HashWithFP(removeArcTxs[i])) : walletdb.EraseArcTx(removeArcTxs[i]);
        if (!erased) {
            throw std::runtime_error("Unable to delete an archived wallet transaction from the database");
        }
        // A conflicted transaction may never have confirmed or been archived.
        if (mapArcTxs.erase(removeArcTxs[i])) {
            //remove conflicted transactions from GUI
            if (!fRescan) {
                NotifyTransactionChanged(this, removeArcTxs[i], CT_DELETED);
            }
            LogPrintPrivate("deletetx", "Delete Tx - Deleting Arc tx %s, %i.\n", removeArcTxs[i].ToString(),i);
        }
    }

    //Cleanup the witness tree
    saplingWallet.GarbageCollect();
    ironwoodWallet.GarbageCollect();

    // Miodrag: release memory back to the OS, only works on linux
    #ifdef __linux__
    malloc_trim(0);
    #endif

    return true;
}

/**
 * @brief Delete wallet transactions based on block height criteria
 * @param pindex The current block index to use as reference point
 * @param fRescan If true, trigger a wallet rescan after deletion
 * @return true if any transactions were deleted, false otherwise
 * 
 * Automatically deletes old wallet transactions based on the configured
 * deletion criteria to manage wallet database size. This function:
 * 
 * - Checks if transaction deletion is enabled (fTxDeleteEnabled)
 * - Identifies transactions older than the deletion threshold
 * - Moves old transactions to archive storage before deletion
 * - Maintains accounting entries and essential transaction data
 * - Leaves the positions of the remaining transactions as they are
 * - Optionally triggers wallet rescan to rebuild state
 * 
 * Used for automatic wallet maintenance to prevent excessive database growth.
 * Requires both cs_main and cs_wallet locks for thread safety.
 */
bool CWallet::DeleteWalletTransactions(const CBlockIndex* pindex, bool fRescan) {

      AssertLockHeld(cs_main);
      AssertLockHeld(cs_wallet);
      LOCK(cs_KeyStore);
      // Encrypted cleanup waits for the operational key.
      if (IsWalletDataLocked()) {
          return false;
      }

      int nDeleteAfter = (int)fDeleteTransactionsAfterNBlocks;
      bool runCompact = false;
      bool deletedTransactions = false;
      auto startTime = GetTime();

      if (pindex && fTxDeleteEnabled) {

        //Check for acentries - exit function if found
        {
            std::list<CAccountingEntry> acentries;
            CWalletDB walletdb(strWalletFile);
            walletdb.ListAccountCreditDebit("*", acentries);
            if (acentries.size() > 0) {
                LogPrintf("deletetx not compatible to account entries\n");
                return false;
            }
        }
        //delete transactions

        // Sort the transactions by block and index in block. Their saved
        // positions are left as they are: deleting leaves gaps but keeps them
        // in order, and they are numbered again at startup and after a rescan.
        int64_t maxOrderPos = 0;
        std::map<std::pair<int,int>, CWalletTx*> mapSorted;
        ReorderWalletTransactions(mapSorted, maxOrderPos);
        auto reorderTime = GetTime();
        LogPrint("deletetx","Delete Tx - Time to Sort %s\n", DateTimeStrFormat("%H:%M:%S", reorderTime-startTime));

        //Process Transactions in sorted order
        int txConflictCount = 0;
        int txUnConfirmed = 0;
        int txCount = 0;
        int txSaveCount = 0;
        std::vector<uint256> removeTxs;
        std::vector<uint256> removeArcTxs;

        for (auto & item : mapSorted)
        {

          CWalletTx* pwtx = item.second;
          const uint256& wtxid = pwtx->GetHash();
          bool deleteTx = true;
          bool txIsConflicted = false;
          txCount += 1;
          int wtxDepth = pwtx->GetDepthInMainChain();

          //Keep anything newer than N Blocks
          if (wtxDepth == 0)
            txUnConfirmed++;

          if (wtxDepth < nDeleteAfter && wtxDepth >= 0) {
            LogPrintPrivate("deletetx", "DeleteTx - Transaction above minimum depth, tx %s\n", pwtx->GetHash().ToString());
            deleteTx = false;
            txSaveCount++;
            continue;
          }

          if (wtxDepth == -1) {
            //Enabled by default
            if (!fTxConflictDeleteEnabled) {
              LogPrintPrivate("deletetx", "DeleteTx - Conflict delete is not enabled tx %s\n", pwtx->GetHash().ToString());
              deleteTx = false;
              txSaveCount++;
              continue;
            }
            // A depth of -1 means the tx is not currently in the active chain or the
            // mempool -- this is also the transient state of any wallet tx sitting in a
            // block that a routine reorg just displaced, before it reconfirms or is
            // re-broadcast. Run it through the same unspent-note/parent-presence checks
            // below rather than deleting it unconditionally: a note this wallet still
            // considers unspent (or that's mid-spend in an in-flight shielded operation)
            // must not be erased and unmarked from the note commitment tree just because
            // of a momentary chain-tip blip.
            txIsConflicted = true;
          }

          {

            //Check for unspent inputs or spend less than N Blocks ago. (Sapling)
            for (auto & pair : pwtx->mapSaplingNoteData) {
              const SaplingNoteData& nd = pair.second;
              if (!nd.fNoteDataInitialized || !nd.nullifier || pwalletMain->GetSaplingSpendDepth(*nd.nullifier) <= fDeleteTransactionsAfterNBlocks) {
                LogPrintPrivate("deletetx", "DeleteTx - Unspent sapling input tx %s\n", pwtx->GetHash().ToString());
                deleteTx = false;
                break;
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }

            //Check for outputs that no longer have parents in the wallet. Exclude parents that are in the same transaction. (Sapling)
            for (const auto& spend : pwtx->GetSaplingSpends())  {
              uint256 saplingNullifier = uint256::FromRawBytes(spend.nullifier());
              if (pwalletMain->IsSaplingNullifierFromMe(saplingNullifier)) {
                const uint256& parentHash = pwalletMain->mapSaplingNullifiersToNotes[saplingNullifier].hash;
                const CWalletTx* parent = pwalletMain->GetWalletTx(parentHash);
                if (parent != NULL && parentHash != wtxid) {
                  LogPrintPrivate("deletetx", "DeleteTx - Parent of sapling tx %s found\n", pwtx->GetHash().ToString());
                  deleteTx = false;
                  continue;
                }
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }




            //Check for unspent inputs or spend less than N Blocks ago. (Ironwood)
            for (auto & pair : pwtx->mapIronwoodNoteData) {
              const IronwoodNoteData& nd = pair.second;
              if (!nd.fNoteDataInitialized || !nd.nullifier || pwalletMain->GetIronwoodSpendDepth(*nd.nullifier) <= fDeleteTransactionsAfterNBlocks) {
                LogPrintPrivate("deletetx", "DeleteTx - Unspent ironwood input tx %s\n", pwtx->GetHash().ToString());
                deleteTx = false;
                break;
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }

            //Check for outputs that no longer have parents in the wallet. Exclude parents that are in the same transaction. (Ironwood)
            for (const auto& action: pwtx->GetIronwoodActions()) {
              uint256 ironwoodNullifier = uint256::FromRawBytes(action.nullifier());
              if (pwalletMain->IsIronwoodNullifierFromMe(ironwoodNullifier)) {
                const uint256& parentHash = pwalletMain->mapIronwoodNullifiersToNotes[ironwoodNullifier].hash;
                const CWalletTx* parent = pwalletMain->GetWalletTx(parentHash);
                if (parent != NULL && parentHash != wtxid) {
                  LogPrintPrivate("deletetx", "DeleteTx - Parent of ironwood tx %s found\n", pwtx->GetHash().ToString());
                  deleteTx = false;
                  continue;
                }
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }





            //Check for unspent inputs or spend less than N Blocks ago. (Sprout)
            for (auto & pair : pwtx->mapSproutNoteData) {
              const SproutNoteData& nd = pair.second;
              if (!nd.nullifier || pwalletMain->GetSproutSpendDepth(*nd.nullifier) <= fDeleteTransactionsAfterNBlocks) {
                LogPrintPrivate("deletetx", "DeleteTx - Unspent sprout input tx %s\n", pwtx->GetHash().ToString());
                deleteTx = false;
                continue;
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }

            //Check for outputs that no longer have parents in the wallet. Exclude parents that are in the same transaction. (Sprout)
            for (int i = 0; i < pwtx->vjoinsplit.size(); i++) {
              const JSDescription& jsdesc = pwtx->vjoinsplit[i];
              for (const uint256 &nullifier : jsdesc.nullifiers) {
                // JSOutPoint op = pwalletMain->mapSproutNullifiersToNotes[nullifier];
                if (pwalletMain->IsSproutNullifierFromMe(nullifier)) {
                  const uint256& parentHash = pwalletMain->mapSproutNullifiersToNotes[nullifier].hash;
                  const CWalletTx* parent = pwalletMain->GetWalletTx(parentHash);
                  if (parent != NULL && parentHash != wtxid) {
                    LogPrintPrivate("deletetx", "DeleteTx - Parent of sprout tx %s found\n", pwtx->GetHash().ToString());
                    deleteTx = false;
                    continue;
                  }
                }
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }

            //Check for unspent inputs or spend less than N Blocks ago. (Transparent)
            for (unsigned int i = 0; i < pwtx->vout.size(); i++) {
              CTxDestination address;
              ExtractDestination(pwtx->vout[i].scriptPubKey, address);
              if(IsMine(pwtx->vout[i])) {
                if (pwalletMain->GetSpendDepth(pwtx->GetHash(), i) <= fDeleteTransactionsAfterNBlocks) {
                  LogPrintPrivate("deletetx", "DeleteTx - Unspent transparent input tx %s\n", pwtx->GetHash().ToString());
                  deleteTx = false;
                  continue;
                }
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }

            //Chcek for output with that no longer have parents in the wallet. (Transparent)
            for (int i = 0; i < pwtx->vin.size(); i++) {
              const CTxIn& txin = pwtx->vin[i];
              const uint256& parentHash = txin.prevout.hash;
              const CWalletTx* parent = pwalletMain->GetWalletTx(txin.prevout.hash);
              if (parent != NULL && parentHash != wtxid) {
                LogPrintPrivate("deletetx", "DeleteTx - Parent of transparent tx %s found\n", pwtx->GetHash().ToString());
                deleteTx = false;
                continue;
              }
            }

            if (!deleteTx) {
              txSaveCount++;
              continue;
            }

            //Keep Last N Transactions
            if (mapSorted.size() - txCount < fKeepLastNTransactions + txConflictCount + txUnConfirmed) {
              LogPrintPrivate("deletetx", "DeleteTx - Transaction set position %i, tx %s\n", mapSorted.size() - txCount, wtxid.ToString());
              deleteTx = false;
              txSaveCount++;
              continue;
            }
          }

          //Collect everything else for deletion
          if (deleteTx && int(removeTxs.size()) < MAX_DELETE_TX_SIZE) {
            removeTxs.push_back(wtxid);
            // Remove an archive only when its wallet transaction fits this batch.
            if (txIsConflicted) {
              removeArcTxs.push_back(wtxid);
              txConflictCount++;
            }
            runCompact = true;
          } else {
            break; //no need to continue with the loop
          }
        }

        auto selectTime = GetTime();
        LogPrint("deletetx","Delete Tx - Time to Select %s\n", DateTimeStrFormat("%H:%M:%S", selectTime - reorderTime));

        //Delete Transactions from wallet
        deletedTransactions = DeleteTransactions(removeTxs, removeArcTxs, fRescan);

        auto deleteTime = GetTime();
        LogPrint("deletetx","Delete Tx - Time to Delete %s\n", DateTimeStrFormat("%H:%M:%S", deleteTime - selectTime));
        LogPrint("sensitive", "Delete Tx - Total Transaction Count %i, Transactions Deleted %i\n", txCount, int(removeTxs.size()));

        if (runCompact) {
          CWalletDB::Compact(*bitdb,strWalletFile);
        }

        auto totalTime = GetTime();
        LogPrint("deletetx","Delete Tx - Time to Run Total Function %s\n", DateTimeStrFormat("%H:%M:%S", totalTime - startTime));
      }

      fRunSetBestChain = fRunSetBestChain || deletedTransactions;
      return deletedTransactions;
}

/**
 * @brief Initialize archived transaction data for all wallet transactions
 * @return false if any confirmed transaction lacks archive data, true otherwise
 * 
 * Validates that all confirmed wallet transactions have corresponding entries
 * in the archived transaction map (mapArcTxs). This function:
 * 
 * - Iterates through all transactions in the wallet
 * - Checks confirmed transactions for archive data presence
 * - Calculates transaction heights for validation
 * - Returns false if any confirmed transaction lacks archive data
 * 
 * Used during wallet initialization and maintenance to ensure archive
 * consistency. This helps maintain transaction history even after
 * transactions are moved to archive storage.
 * 
 * Requires both cs_main and cs_wallet locks for thread safety.
 */
bool CWallet::initalizeArcTx() {
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int txTotal = 0, saplingInitialized = 0, saplingFailed = 0, ironwoodInitialized = 0, ironwoodFailed = 0;

    for (map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
        const uint256& wtxid = (*it).first;
        const CWalletTx wtx = (*it).second;
        int txHeight = chainActive.Tip()->nHeight - wtx.GetDepthInMainChain();
        txTotal++;

        if (wtx.GetDepthInMainChain() > 0) {
            map<uint256, ArchiveTxPoint>::iterator ait = mapArcTxs.find(wtxid);
            if (ait == mapArcTxs.end()){
                LogPrintPrivate("deletetx", "initalizeArcTx - tx %s missing from mapArcTxs, triggering rescan\n", wtxid.ToString());
                return false;
            }
        }

        //Check for sporutdata and rescan if found to remove
        if (wtx.mapSproutNoteData.size() > 0) {
            LogPrintPrivate("deletetx", "initalizeArcTx - tx %s has sprout note data, triggering rescan\n", wtxid.ToString());
            return false;
        }

        //Initalize in memory saplingnotedata
        LogPrintPrivate("deletetx", "initalizeArcTx - tx %s: %u sapling outputs, %u in mapSaplingNoteData\n",
            wtxid.ToString(), wtx.GetSaplingOutputsCount(), wtx.mapSaplingNoteData.size());
        for (uint32_t i = 0; i < wtx.GetSaplingOutputsCount(); ++i) {
            auto op = SaplingOutPoint(wtxid, i);

            if (wtx.mapSaplingNoteData.count(op) != 0) {
                auto nd = wtx.mapSaplingNoteData.at(op);
                auto vOutputs = wtx.GetSaplingOutputs();
                bool decryptSuccess = false;
                // nd.ivk itself is serialized and survives a DB load, but this loop doesn't
                // rely on it - it re-derives the note against every wallet IVK instead.
                for (auto ivkIt = setSaplingIncomingViewingKeys.begin(); ivkIt != setSaplingIncomingViewingKeys.end(); ++ivkIt) {
                    SaplingIncomingViewingKey ivk = ivkIt->first;
                    auto maybe_pt = SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[i], ivk);
                    if (maybe_pt) {
                        SaplingPaymentAddress address;
                        assert(ivk.DeriveAddress(&address, maybe_pt.value().d));
                        auto saplingNote = maybe_pt.value().note(ivk).value();
                        nd.ivk = ivk;
                        nd.value = maybe_pt.value().value();
                        nd.address = address;
                        nd.rseed = saplingNote.get_rseed();
                        nd.zip212Enabled = saplingNote.get_zip_212_enabled();
                        // See the comment on SaplingNoteData::rcm - always populated
                        // here since AttemptDecryptSaplingOutput just succeeded.
                        nd.rcm = saplingNote.rcm();
                        {
                            auto cmuOpt = saplingNote.cmu();
                            assert(cmuOpt.has_value());
                            nd.cmu = cmuOpt.value();
                        }
                        nd.fNoteDataInitialized = true;
                        it->second.mapSaplingNoteData[op] = nd;
                        saplingInitialized++;
                        LogPrintPrivate("deletetx", "initalizeArcTx - tx %s output %u initialized (value=%li)\n",
                            wtxid.ToString(), i, nd.value);
                        decryptSuccess = true;
                        break;
                    }
                }
                if (!decryptSuccess) {
                    saplingFailed++;
                    LogPrintf("initalizeArcTx - a wallet note's decryption FAILED (tried %u IVKs)\n",
                        (unsigned)setSaplingIncomingViewingKeys.size());
                    LogPrint("sensitive", "initalizeArcTx - tx %s output %u decryption FAILED\n",
                        wtxid.ToString(), i);
                }
            }
        }

        //Initalize in memory ironwoodnotedata
        LogPrintPrivate("deletetx", "initalizeArcTx - tx %s: %u ironwood actions, %u in mapIronwoodNoteData\n",
            wtxid.ToString(), wtx.GetIronwoodActionsCount(), wtx.mapIronwoodNoteData.size());
        for (uint32_t i = 0; i < wtx.GetIronwoodActionsCount(); ++i) {
            auto op = IronwoodOutPoint(wtxid, i);

            if (wtx.mapIronwoodNoteData.count(op) != 0) {
                auto nd = wtx.mapIronwoodNoteData.at(op);
                auto vActions = wtx.GetIronwoodActions();
                bool decryptSuccess = false;
                // nd.ivk itself is serialized and survives a DB load, but this loop doesn't
                // rely on it - it re-derives the note against every wallet IVK instead.
                for (auto ivkIt = setIronwoodIncomingViewingKeys.begin(); ivkIt != setIronwoodIncomingViewingKeys.end(); ++ivkIt) {
                    IronwoodIncomingViewingKey ivk = ivkIt->first;
                    auto maybe_pt = IronwoodNotePlaintext::AttemptDecryptIronwoodAction(&vActions[i], ivk);
                    if (maybe_pt) {
                        auto ironwoodNote = maybe_pt.value().note().value();
                        nd.ivk = ivk;
                        nd.value = maybe_pt.value().value();
                        nd.address = maybe_pt.value().GetAddress();
                        nd.rho = ironwoodNote.rho();
                        nd.rseed = ironwoodNote.rseed();
                        nd.cmx = ironwoodNote.cmx();
                        nd.fNoteDataInitialized = true;
                        it->second.mapIronwoodNoteData[op] = nd;
                        ironwoodInitialized++;
                        LogPrintPrivate("deletetx", "initalizeArcTx - tx %s action %u initialized (value=%li)\n",
                            wtxid.ToString(), i, nd.value);
                        decryptSuccess = true;
                        break;
                    }
                }
                if (!decryptSuccess) {
                    ironwoodFailed++;
                    LogPrintf("initalizeArcTx - a wallet note's decryption FAILED (tried %u IVKs)\n",
                        (unsigned)setIronwoodIncomingViewingKeys.size());
                    LogPrint("sensitive", "initalizeArcTx - tx %s action %u decryption FAILED\n",
                        wtxid.ToString(), i);
                }
            }
        }

        // Keep the block position the archive already holds; only the keys are
        // derived again here.
        std::map<uint256, ArchiveTxPoint>::const_iterator archived = mapArcTxs.find(wtxid);
        ArchiveTxPoint arcTx = archived != mapArcTxs.end() ?
            ArchiveTxPoint(archived->second.hashBlock, archived->second.nIndex) : ArchiveTxPoint();
        AddToArcTxs(wtx, txHeight, arcTx);
    }

    LogPrint("sensitive", "initalizeArcTx - complete: %d txs, sapling initialized=%d failed=%d, ironwood initialized=%d failed=%d\n",
        txTotal, saplingInitialized, saplingFailed, ironwoodInitialized, ironwoodFailed);

  return true;

}

/**
 * @brief Scan the blockchain for wallet-relevant transactions starting from a specified block
 * @param pindexStart The block index to start scanning from
 * @param fUpdate If true, update existing wallet transactions that are found
 * @param fIgnoreBirthday If true, scan all blocks regardless of wallet birthday
 * @param LockOnFinish If true, lock the wallet after scanning completes (for encrypted wallets)
 * @param resetWallets If true, reset Sapling and Ironwood wallet states before scanning
 * @return Number of transactions found, or -1 when scanning or persistence fails,
 *         or when the wallet is encrypted and locked
 * 
 * Performs a comprehensive blockchain scan to find transactions involving this wallet.
 * This is the primary function used for wallet synchronization and recovery operations.
 * The function:
 * 
 * - Scans from the specified starting block to the chain tip
 * - Discovers new Sapling and Ironwood addresses and adds them to the wallet
 * - Updates wallet transaction maps with newly found transactions
 * - Maintains witness trees for shielded notes
 * - Respects wallet birthday to optimize scanning performance
 * - Provides progress updates to the UI during long scans
 * - Handles transaction deletion and archival during scanning
 * - Automatically locks encrypted wallets after completion if requested
 * 
 * This function is used during wallet initialization, recovery from backup,
 * and manual rescans. It requires both cs_main and cs_wallet locks. An encrypted
 * wallet must be unlocked to start a rescan; otherwise the scan is declined
 * without being reported as a save failure. What the scan produces is saved
 * under the operational key, so a lock part way through does not stop it.
 * 
 * @note In cold storage mode (nMaxConnections == 0) no scan runs and this returns
 *       false immediately, still locking an encrypted wallet if LockOnFinish is set.
 */

int CWallet::ScanForWalletTransactions(CBlockIndex* pindexStart, bool fUpdate, bool fIgnoreBirthday, bool LockOnFinish, bool resetWallets)
{
    if (nMaxConnections == 0) {
        //Ignore function for cold storage offline mode
        // The caller unlocked the wallet for this rescan and asked for it to be
        // locked when the rescan is over. Nothing is scanned here, but the rescan
        // is still over, so lock it.
        if (LockOnFinish && IsCrypted()) {
            Lock();
        }
        return false;
    }
    LOCK2(cs_main, cs_wallet);
    //Notify GUI of rescan
    NotifyRescanStarted();
    
    int ret = 0;
    int64_t nNow = GetTime();
    int64_t nLastProgress = nNow;
    const CChainParams& chainParams = Params();
    bool scanComplete = false;

    std::set<uint256> txList;
    std::set<uint256> txListOriginal;

    //Collect Sapling Addresses to notify GUI after rescan
    std::set<SaplingPaymentAddress> saplingAddressesFound;
    std::set<IronwoodPaymentAddress> ironwoodAddressesFound;

    bool fScanDeclined = false;
    try {
        // A rescan is heavy work, so only the wallet's owner starts one: an
        // encrypted wallet must be unlocked, even though saving what the scan
        // finds needs only the operational key. Decline it otherwise. That is
        // not a disk failure: a caller that checked the lock before taking
        // cs_wallet, such as the GUI's rescan, can find it locked by the time
        // the scan starts.
        if (IsCrypted() && (IsLocked() || IsWalletDataLocked())) {
            fScanDeclined = true;
            throw std::runtime_error("the wallet is locked");
        }
        // With the wallet file detached nothing the scan finds could be saved.
        if (fWalletFileDetached) {
            fScanDeclined = true;
            throw std::runtime_error("the wallet file is detached");
        }

        CBlockIndex* pindex = pindexStart;
        // Commit the restart point before changing witnesses or discovering notes.
        const CBlockLocator restartBlock = chainActive.GetLocator(pindex);
        if (!SetBestChain(restartBlock, pindex->nHeight)) {
            throw std::runtime_error("Unable to save the wallet rescan restart point");
        }
        currentBlock = restartBlock;
        chainHeight = pindex->nHeight;

        {
            //Get List of current list of txids
            for (map<uint256, ArchiveTxPoint>::iterator it = pwalletMain->mapArcTxs.begin(); it != pwalletMain->mapArcTxs.end(); ++it)
            {
                txListOriginal.insert((*it).first);
            }
            for (map<uint256, CWalletTx>::iterator it = pwalletMain->mapWallet.begin(); it != pwalletMain->mapWallet.end(); ++it)
            {
                txListOriginal.insert((*it).first);
            }

            // no need to read and scan block, if block was created before
            // our wallet birthday (as adjusted for block time variability)
            while (!fIgnoreBirthday && pindex && nTimeFirstKey && (pindex->GetBlockTime() < (nTimeFirstKey - 7200)) && (pindex->nHeight < pwalletMain->nBirthday))
                pindex = chainActive.Next(pindex);

            uiInterface.ShowProgress(_("Rescanning..."), 0, false); // show rescan progress in GUI as dialog or on splashscreen, if -rescan on startup
            const int progressStartHeight = pindex ? pindex->nHeight : chainActive.Height();
            const int progressEndHeight = chainActive.Height();

            // A restart locator may precede the saved witness checkpoint, for
            // example after a crash between saving the rescan start and its
            // requested reset. Rebuild from the scan position so newly found
            // receipts get nullifiers before later spend-only transactions.
            // Keep resets in memory; SetBestChain commits both trees together.
            if (resetWallets || (pindex && saplingWallet.GetLastCheckpointHeight() > pindex->nHeight)) {
                saplingWallet.Reset();
                saplingWalletValidated = false;
                saplingWalletPositionsValidated = false;
            }
            if (resetWallets || (pindex && ironwoodWallet.GetLastCheckpointHeight() > pindex->nHeight)) {
                ironwoodWallet.Reset();
                ironwoodWalletValidated = false;
                ironwoodWalletPositionsValidated = false;
            }

            while (pindex)
            {
                //exit loop if trying to shutdown
                if (ShutdownRequested()) {
                    break;
                }

                if (pindex->nHeight == progressStartHeight || pindex->nHeight % 100 == 0 || GetTime() >= nLastProgress + 1)
                {
                    nLastProgress = GetTime();
                    const int progress = 100LL * (pindex->nHeight - progressStartHeight) /
                        (int64_t(progressEndHeight) - progressStartHeight + 1);
                    uiInterface.ShowProgress(strprintf(_("Scanning wallet transactions and witnesses: block %d of %d..."),
                        pindex->nHeight, progressEndHeight), std::max(1, std::min(99, progress)), false);
                }

                bool blockInvolvesMe = false;
                CBlock block;
                if (!ReadBlockFromDisk(block, pindex, 1)) {
                    throw std::runtime_error("Unable to read block during wallet rescan");
                }

                std::vector<CTransaction> vOurs;
                AddToWalletIfInvolvingMe(block.vtx, vOurs, &block, pindex->nHeight, fUpdate, saplingAddressesFound, ironwoodAddressesFound, true);

                for (int i = 0; i < vOurs.size(); i++) {
                    blockInvolvesMe = true;
                    txList.insert(vOurs[i].GetHash());
                    ret++;
                }

                if (GetTime() >= nNow + 60) {
                    nNow = GetTime();
                    LogPrintf("Still rescanning. At block %d. Progress=%f\n", pindex->nHeight, Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), pindex));
                }

                if (pindex->nHeight == chainActive.Tip()->nHeight) {
                    //Reset validation flags to force final validation of witness trees
                    //on last loop
                    saplingWalletValidated = false;
                    saplingWalletPositionsValidated = false;
                    ironwoodWalletValidated = false;
                    ironwoodWalletPositionsValidated = false;
                }

                //Update the Sapling and Ironwood Wallet Merkle tree and set transaction nullifiers
                //This needs to be done after processing the block to ensure
                //that subsequent spends can be detected
                // Nested rebuilds update this dialog without opening or closing their own.
                IncrementSaplingWallet(pindex, &block, true);
                IncrementIronwoodWallet(pindex, &block, true);

                // Once enough has been found, save it with the position at this
                // block, which both trees and every transaction found have reached.
                // No single save then grows past what one database transaction can
                // write, and a restart resumes the scan from here.
                if (!ShutdownRequested() && SaveDueToPendingWrites()) {
                    const CBlockLocator progressBlock = chainActive.GetLocator(pindex);
                    if (!SetBestChain(progressBlock, pindex->nHeight)) {
                        throw std::runtime_error("Unable to save the wallet rescan progress");
                    }
                    currentBlock = progressBlock;
                    chainHeight = pindex->nHeight;
                }

                pindex = chainActive.Next(pindex);

            }

            scanComplete = !pindex && !ShutdownRequested();
            if (scanComplete) {
                uiInterface.ShowProgress(_("Saving rescanned wallet..."), 99, false);

                const CBlockLocator completedBlock = chainActive.GetLocator();
                const int completedHeight = chainActive.Tip()->nHeight;
                if (!SetBestChain(completedBlock, completedHeight)) {
                    throw std::runtime_error("Unable to save the rescanned wallet before cleanup");
                }

                while (DeleteWalletTransactions(chainActive.Tip(), true)) {}

                // Transactions the scan found were numbered as they were found.
                // Number the ones the cleanup kept in block order. Each matches
                // what was just saved, so its new position is written at once;
                // anything else waiting goes with the save below.
                {
                    int64_t maxOrderPos = 0;
                    std::map<std::pair<int,int>, CWalletTx*> mapSorted;
                    ReorderWalletTransactions(mapSorted, maxOrderPos);
                    UpdateWalletTransactionOrder(mapSorted);
                }

                if (!SetBestChain(completedBlock, completedHeight)) {
                    throw std::runtime_error("Unable to save the rescanned wallet after cleanup");
                }
                currentBlock = completedBlock;
                chainHeight = completedHeight;
            } else {
                // Keep the last position saved - the starting one, or the last
                // block saved part way through. Restart must revisit blocks whose
                // transactions or witnesses have not finished scanning.
                LogPrintf("Wallet rescan interrupted; retaining the last saved position (height %d)\n", chainHeight);
            }

            if (LockOnFinish && IsCrypted()) {
                Lock();
            }
        }
    } catch (const std::exception& error) {
        scanComplete = false;
        ret = -1;
        if (LockOnFinish && IsCrypted()) {
            Lock();
        }
        if (fScanDeclined) {
            LogPrintf("Wallet rescan declined: %s\n", error.what());
        } else {
            ReportWalletSaveFailure(strprintf(_("Wallet rescan failed: %s. Check disk space and debug.log before restarting."), error.what()));
        }
    }

    // Notify the GUI of addresses after a successful or interrupted scan.
    if (ret >= 0) {
        for (const auto& address : saplingAddressesFound) {
            SetZAddressBook(address, "Sapling", "", true);
        }
        for (const auto& address : ironwoodAddressesFound) {
            SetZAddressBook(address, "Ironwood", "", true);
        }
    }

    //Notify GUI of changes in balances
    NotifyBalanceChanged();

    //Notify GUI Rescan is complete
    uiInterface.ShowProgress(ret < 0 ? _("Wallet rescan failed") :
        (scanComplete ? _("Wallet rescan complete") : _("Wallet rescan interrupted")), 100, false);
    NotifyRescanComplete();

    return ret;
}

/**
 * @brief Re-accept wallet transactions into the memory pool
 * 
 * Attempts to re-submit wallet transactions that may have been removed from
 * the memory pool back into the mempool. This function:
 * 
 * - Skips operation during initial block download
 * - Only processes transactions if broadcasting is enabled
 * - Sorts pending transactions by their original insertion order
 * - Identifies transactions with negative depth (not in main chain)
 * - Attempts to re-add non-coinbase transactions to the mempool
 * - Removes transactions from the wallet if they fail validation
 * 
 * This is typically called after network reconnection or when the mempool
 * may have been cleared, to ensure wallet transactions remain propagated
 * across the network. Requires both cs_main and cs_wallet locks.
 */
void CWallet::ReacceptWalletTransactions()
{
    if ( IsInitialBlockDownload() )
        return;
    // If transactions aren't being broadcasted, don't let them into local mempool either
    if (!fBroadcastTransactions)
        return;
    LOCK2(cs_main, cs_wallet);
    std::map<int64_t, CWalletTx*> mapSorted;

    // Sort pending wallet transactions based on their initial wallet insertion order
    BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
    {
        const uint256& wtxid = item.first;
        CWalletTx& wtx = item.second;
        assert(wtx.GetHash() == wtxid);

        int nDepth = wtx.GetDepthInMainChain();

        if (!wtx.IsCoinBase() && nDepth < 0) {
            mapSorted.insert(std::make_pair(wtx.nOrderPos, &wtx));
        }
    }

    std::vector<uint256> vwtxh;

    // Try to add wallet transactions to memory pool
    BOOST_FOREACH(PAIRTYPE(const int64_t, CWalletTx*)& item, mapSorted)
    {
        CWalletTx& wtx = *(item.second);

        LOCK(mempool.cs);
        CValidationState state;
        // attempt to add them, but don't set any DOS level
        if (!::AcceptToMemoryPool(mempool, state, wtx, false, NULL, true, 0))
        {
            int nDoS;
            bool invalid = state.IsInvalid(nDoS);

            // log rejection and deletion
            //printf("ERROR reaccepting wallet transaction %s to mempool, reason: %s, DoS: %d\n", wtx.GetHash().ToString().c_str(), state.GetRejectReason().c_str(), nDoS);

            if (!wtx.IsCoinBase() && invalid && nDoS > 0 && state.GetRejectReason() != "tx-overwinter-expired")
            {
                LogPrintf("erasing transaction %s\n", wtx.GetHash().GetHex().c_str());
                vwtxh.push_back(wtx.GetHash());
            }
        }
    }
    for (auto hash : vwtxh)
    {
        EraseFromWallet(hash);
    }
}

/**
 * @brief Relay this wallet transaction to the network
 * @return true if the transaction was successfully relayed, false otherwise
 * 
 * Attempts to broadcast this wallet transaction to the network if it meets
 * the criteria for relaying. The function:
 * 
 * - Checks that the wallet instance is valid
 * - Verifies that transaction broadcasting is enabled
 * - Only relays non-coinbase transactions
 * - Only relays transactions with zero depth (not yet in a block)
 * - Uses the global RelayTransaction function to broadcast
 * 
 * This is used to ensure that wallet transactions are propagated across
 * the network, particularly for transactions that may have been created
 * locally but haven't been mined yet.
 */
bool CWalletTx::RelayWalletTransaction()
{
    if ( pwallet == 0 )
    {
        //fprintf(stderr,"unexpected null pwallet in RelayWalletTransaction\n");
        return(false);
    }
    assert(pwallet->GetBroadcastTransactions());
    if (!IsCoinBase())
    {
        if (GetDepthInMainChain() == 0)
        {
            // if tx is expired, dont relay
            LogPrint("sensitive", "Relaying wtx %s\n", GetHash().ToString());
            RelayTransaction((CTransaction)*this, /* fLocalOrigin */ true);
            return true;
        }
    }
    return false;
}

/**
 * @brief Get transactions that conflict with this wallet transaction
 * @return Set of transaction hashes that conflict with this transaction
 * 
 * Returns a set of transaction hashes that conflict with this transaction
 * by spending the same inputs. The function:
 * 
 * - Uses the wallet's conflict detection mechanism
 * - Excludes this transaction's own hash from the result set
 * - Returns empty set if wallet instance is not available
 * 
 * Conflicting transactions typically occur during chain reorganizations
 * or double-spend scenarios. This information is used for transaction
 * validation and display purposes in the wallet interface.
 */
set<uint256> CWalletTx::GetConflicts() const
{
    set<uint256> result;
    if (pwallet != NULL)
    {
        uint256 myHash = GetHash();
        result = pwallet->GetConflicts(myHash);
        result.erase(myHash);
    }
    return result;
}

/**
 * @brief Calculate the total debit amount for this wallet transaction
 * @param filter Filter specifying which ownership types to include in calculation
 * @return The total amount debited from the wallet by this transaction
 * 
 * Calculates how much value this transaction is spending from the wallet.
 * The function uses caching to avoid repeated expensive calculations and
 * supports filtering by ownership type (spendable vs watch-only).
 * 
 * Returns 0 if the transaction has no inputs or if none of the inputs
 * belong to this wallet according to the specified filter criteria.
 * Used for balance calculations and transaction analysis.
 */
CAmount CWalletTx::GetDebit(const isminefilter& filter) const
{
    if (vin.empty())
        return 0;

    CAmount debit = 0;
    if(filter & ISMINE_SPENDABLE)
    {
        if (fDebitCached)
            debit += nDebitCached;
        else
        {
            nDebitCached = pwallet->GetDebit(*this, ISMINE_SPENDABLE);
            fDebitCached = true;
            debit += nDebitCached;
        }
    }
    if(filter & ISMINE_WATCH_ONLY)
    {
        if(fWatchDebitCached)
            debit += nWatchDebitCached;
        else
        {
            nWatchDebitCached = pwallet->GetDebit(*this, ISMINE_WATCH_ONLY);
            fWatchDebitCached = true;
            debit += nWatchDebitCached;
        }
    }
    return debit;
}

/**
 * @brief Calculate the total credit amount for this wallet transaction
 * @param filter Filter specifying which ownership types to include in calculation
 * @return The total amount credited to the wallet by this transaction
 * 
 * Calculates how much value this transaction is providing to the wallet.
 * The function:
 * 
 * - Waits for coinbase transactions to mature before valuing them
 * - Uses caching to avoid repeated expensive calculations
 * - Supports filtering by ownership type (spendable vs watch-only)
 * - Sums up all transaction outputs that belong to this wallet
 * 
 * Returns 0 for immature coinbase transactions or if no outputs belong
 * to this wallet according to the specified filter criteria.
 * Used for balance calculations and transaction analysis.
 */
CAmount CWalletTx::GetCredit(const isminefilter& filter) const
{
    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    int64_t credit = 0;
    if (filter & ISMINE_SPENDABLE)
    {
        // GetBalance can assume transactions in mapWallet won't change
        if (fCreditCached)
            credit += nCreditCached;
        else
        {
            nCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
            fCreditCached = true;
            credit += nCreditCached;
        }
    }
    if (filter & ISMINE_WATCH_ONLY)
    {
        if (fWatchCreditCached)
            credit += nWatchCreditCached;
        else
        {
            nWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
            fWatchCreditCached = true;
            credit += nWatchCreditCached;
        }
    }
    return credit;
}

/**
 * @brief Calculate the immature credit amount for this wallet transaction
 * @param fUseCache If true, use cached value when available
 * @return The immature credit amount for this transaction
 * 
 * Calculates the credit from immature transactions, typically coinbase
 * transactions that haven't reached maturity yet. The function:
 * 
 * - Only applies to coinbase transactions
 * - Requires the transaction to be in the main chain
 * - Only counts transactions that still have blocks to maturity
 * - Uses caching to improve performance when requested
 * 
 * Returns 0 for non-coinbase transactions, transactions not in the main
 * chain, or mature coinbase transactions. This represents funds that
 * will become spendable once the maturity period expires.
 */
CAmount CWalletTx::GetImmatureCredit(bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;
        nImmatureCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
        fImmatureCreditCached = true;
        return nImmatureCreditCached;
    }

    return 0;
}

/**
 * @brief Calculate the available credit amount for this wallet transaction
 * @param fUseCache If true, use cached value when available
 * @return The available (spendable) credit amount for this transaction
 * 
 * Calculates the credit from this transaction that is currently available
 * for spending. The function:
 * 
 * - Returns 0 if wallet instance is not available
 * - Waits for coinbase transactions to mature before valuing them
 * - Only counts outputs that haven't been spent yet
 * - Uses caching to improve performance when requested
 * - Validates amounts are within the valid range
 * 
 * This represents the actual spendable balance from this transaction,
 * excluding outputs that have already been spent in other transactions.
 * Used for accurate balance calculations and coin selection.
 */
CAmount CWalletTx::GetAvailableCredit(bool fUseCache) const
{
    if (pwallet == 0)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableCreditCached)
        return nAvailableCreditCached;

    CAmount nCredit = 0;
    uint256 hashTx = GetHash();
    for (unsigned int i = 0; i < vout.size(); i++)
    {
        if (!pwallet->IsSpent(hashTx, i))
        {
            nCredit += pwallet->GetCredit(*this, i, ISMINE_SPENDABLE);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
        }
    }

    nAvailableCreditCached = nCredit;
    fAvailableCreditCached = true;
    return nCredit;
}

/**
 * @brief Calculate the immature watch-only credit amount for this wallet transaction
 * @param fUseCache If true, use cached value when available
 * @return The immature watch-only credit amount for this transaction
 * 
 * Calculates the credit from immature coinbase transactions for watch-only
 * addresses. The function:
 * 
 * - Only applies to coinbase transactions
 * - Requires the transaction to be in the main chain
 * - Only counts transactions that still have blocks to maturity
 * - Only considers watch-only outputs (addresses without spending keys)
 * - Uses caching to improve performance when requested
 * 
 * Returns 0 for non-coinbase transactions, transactions not in the main
 * chain, or mature coinbase transactions. This represents watch-only funds
 * that will become visible once the maturity period expires.
 */
CAmount CWalletTx::GetImmatureWatchOnlyCredit(const bool& fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        nImmatureWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
        fImmatureWatchCreditCached = true;
        return nImmatureWatchCreditCached;
    }

    return 0;
}

/**
 * @brief Calculate the available watch-only credit amount for this wallet transaction
 * @param fUseCache If true, use cached value when available
 * @return The available watch-only credit amount for this transaction
 * 
 * Calculates the credit from this transaction that is currently available
 * from watch-only addresses. The function:
 * 
 * - Returns 0 if wallet instance is not available
 * - Waits for coinbase transactions to mature before valuing them
 * - Only counts watch-only outputs that haven't been spent yet
 * - Uses caching to improve performance when requested
 * - Validates amounts are within the valid range
 * 
 * This represents watch-only balance from this transaction, excluding
 * outputs that have already been spent. Used for tracking funds in
 * addresses where the wallet can observe but not spend.
 */
CAmount CWalletTx::GetAvailableWatchOnlyCredit(const bool& fUseCache) const
{
    if (pwallet == 0)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableWatchCreditCached)
        return nAvailableWatchCreditCached;

    CAmount nCredit = 0;
    for (unsigned int i = 0; i < vout.size(); i++)
    {
        if (!pwallet->IsSpent(GetHash(), i))
        {
            nCredit += pwallet->GetCredit(*this, i, ISMINE_WATCH_ONLY);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
        }
    }

    nAvailableWatchCreditCached = nCredit;
    fAvailableWatchCreditCached = true;
    return nCredit;
}

/**
 * @brief Calculate the change amount for this wallet transaction
 * @return The total value of change outputs in this transaction
 * 
 * Calculates the amount of change (outputs returning to this wallet)
 * in this transaction. The function:
 * 
 * - Uses caching to avoid repeated expensive calculations
 * - Delegates to the wallet's change detection heuristic
 * - Considers outputs that belong to the wallet but aren't in the address book
 * 
 * Used to distinguish between payments sent to others vs change returning
 * to the wallet. This is important for accurate transaction display and
 * fee calculations.
 */
CAmount CWalletTx::GetChange() const
{
    if (fChangeCached)
        return nChangeCached;
    nChangeCached = pwallet->GetChange(*this);
    fChangeCached = true;
    return nChangeCached;
}

/**
 * @brief Check if this transaction is currently in the memory pool
 * @return true if the transaction is in the mempool, false otherwise
 * 
 * Determines whether this transaction is currently waiting in the memory
 * pool to be mined into a block. The function acquires the mempool lock
 * and checks for the transaction's presence by hash.
 * 
 * Used to determine transaction status and for display purposes in the
 * wallet interface to show pending/unconfirmed transactions.
 */
bool CWalletTx::InMempool() const
{
    LOCK(mempool.cs);
    return mempool.exists(GetHash());
}

/**
 * @brief Determine if this transaction can be trusted for spending
 * @return true if the transaction is trusted, false otherwise
 * 
 * Determines whether this transaction can be trusted as a source of funds
 * for creating new transactions. The function considers a transaction trusted if:
 * 
 * - The transaction passes final validation checks
 * - It has at least 1 confirmation (is in the main chain)
 * - For unconfirmed transactions, additional criteria may apply
 * 
 * This is used in coin selection to determine which transaction outputs
 * are safe to spend. Untrusted transactions (like unconfirmed change)
 * may be excluded from spending calculations to avoid issues with
 * chain reorganizations.
 */
bool CWalletTx::IsTrusted() const
{
    // Quick answer in most cases
    if (!CheckFinalTx(*this))
        return false;
    int nDepth = GetDepthInMainChain();
    if (nDepth >= 1)
        return true;
    if (nDepth < 0)
        return false;
    if (!bSpendZeroConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
        return false;

    // Trusted if all inputs are from us and are in the mempool:
    BOOST_FOREACH(const CTxIn& txin, vin)
    {
        // Transactions not sent by us: not trusted
        const CWalletTx* parent = pwallet->GetWalletTx(txin.prevout.hash);
        if (parent == NULL)
            return false;
        const CTxOut& parentOut = parent->vout[txin.prevout.n];
        if (pwallet->IsMine(parentOut) != ISMINE_SPENDABLE)
            return false;
    }
    return true;
}

/**
 * @brief Resend wallet transactions that were received before a specified time
 * @param nTime The timestamp cutoff - only resend transactions received before this time
 * @return Vector of transaction hashes that were resent
 * 
 * Attempts to rebroadcast wallet transactions that were received before the
 * specified timestamp. This is used to ensure important transactions remain
 * propagated across the network. The function:
 * 
 * - Sorts transactions chronologically by received time
 * - Skips transactions newer than the specified time
 * - Skips transactions with expired lock times
 * - Only resends transactions that are eligible for relay
 * - Collects and returns the hashes of successfully resent transactions
 * 
 * Used during wallet maintenance and network reconnection to ensure
 * transaction propagation. Requires cs_wallet lock for thread safety.
 */
std::vector<uint256> CWallet::ResendWalletTransactionsBefore(int64_t nTime)
{
    std::vector<uint256> result;

    LOCK(cs_wallet);
    // Sort them in chronological order
    multimap<unsigned int, CWalletTx*> mapSorted;
    uint32_t now = (uint32_t)time(NULL);
    std::vector<uint256> vwtxh;
    BOOST_FOREACH(PAIRTYPE(const uint256, CWalletTx)& item, mapWallet)
    {
        CWalletTx& wtx = item.second;
        // Don't rebroadcast if newer than nTime:
        if (wtx.nTimeReceived > nTime)
            continue;

        if ( (wtx.nLockTime >= LOCKTIME_THRESHOLD && wtx.nLockTime < now-KOMODO_MAXMEMPOOLTIME) )
        {
            //LogPrintf("skip Relaying wtx %s nLockTime %u vs now.%u\n", wtx.GetHash().ToString(),(uint32_t)wtx.nLockTime,now);
            //vwtxh.push_back(wtx.GetHash());
            continue;
        }
        mapSorted.insert(make_pair(wtx.nTimeReceived, &wtx));
    }
    BOOST_FOREACH(PAIRTYPE(const unsigned int, CWalletTx*)& item, mapSorted)
    {
        if ( item.second != 0 )
        {
            CWalletTx &wtx = *item.second;
            if (wtx.RelayWalletTransaction())
                result.push_back(wtx.GetHash());
        }
    }
    for (auto hash : vwtxh)
    {
        EraseFromWallets(hash);
    }
    return result;
}

/**
 * @brief Periodically resend wallet transactions to maintain network propagation
 * @param nBestBlockTime Timestamp of the best (most recent) block
 * 
 * Implements a periodic transaction rebroadcasting mechanism to ensure wallet
 * transactions remain propagated across the network. The function:
 * 
 * - Uses randomized timing to avoid revealing transaction ownership patterns
 * - Only operates if broadcasting is enabled and sufficient time has passed
 * - Skips the first call to establish baseline timing
 * - Only resends when new blocks have been found since last resend
 * - Targets unconfirmed transactions older than 5 minutes before the last block
 * - Logs the number of transactions rebroadcast for monitoring
 * 
 * Called periodically by the wallet maintenance system to ensure transaction
 * propagation, particularly important for maintaining mempool presence during
 * network partitions or high transaction volume periods.
 */
void CWallet::ResendWalletTransactions(int64_t nBestBlockTime)
{
    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (GetTime() < nNextResend || !fBroadcastTransactions)
        return;
    bool fFirst = (nNextResend == 0);
    nNextResend = GetTime() + GetRand(30 * 60);
    if (fFirst)
        return;

    // Only do it if there's been a new block since last time
    if (nBestBlockTime < nLastResend)
        return;
    nLastResend = GetTime();

    // Rebroadcast unconfirmed txes older than 5 minutes before the last
    // block was found:
    std::vector<uint256> relayed = ResendWalletTransactionsBefore(nBestBlockTime-5*60);
    if (!relayed.empty())
        LogPrint("sensitive", "%s: rebroadcast %u unconfirmed transactions\n", __func__, relayed.size());
}

/** @} */ // end of mapWallet




/** @defgroup Actions
 *
 * @{
 */

/**
 * @section Balance Calculation Functions
 * 
 * Functions for calculating various types of wallet balances including
 * confirmed, unconfirmed, immature, and watch-only balances.
 */

/**
 * @brief Get the confirmed spendable balance of the wallet
 * @return The total confirmed balance in satoshis
 * 
 * Calculates the total confirmed and spendable balance by summing all
 * trusted transactions that have available credit. Only includes mature
 * transactions that can be spent. Thread-safe with wallet and chain locks.
 */
CAmount CWallet::GetBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableCredit();
        }
    }

    return nTotal;
}

/**
 * @brief Get the unconfirmed balance of the wallet
 * @return The total unconfirmed balance in satoshis
 * 
 * Calculates the balance from unconfirmed transactions. These are funds
 * that have been received but not yet confirmed by the network. This
 * balance cannot be spent until confirmation.
 */
CAmount CWallet::GetUnconfirmedBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!CheckFinalTx(*pcoin) || (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0))
                nTotal += pcoin->GetAvailableCredit();
        }
    }
    return nTotal;
}

/**
 * @brief Get the immature balance of the wallet
 * @return The total immature balance in satoshis
 * 
 * Calculates the balance from immature transactions, typically coinbase
 * rewards that haven't reached maturity yet. These funds cannot be spent
 * until they mature (usually after 100 confirmations for coinbase).
 */
CAmount CWallet::GetImmatureBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            nTotal += pcoin->GetImmatureCredit();
        }
    }
    return nTotal;
}

/**
 * @brief Get the watch-only balance of the wallet
 * @return The total watch-only balance in satoshis
 * 
 * Calculates the balance from watch-only addresses. These are addresses
 * for which the wallet can track incoming transactions but cannot spend
 * the funds since it doesn't have the private keys.
 */
CAmount CWallet::GetWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }

    return nTotal;
}

/**
 * @brief Get the unconfirmed watch-only balance of the wallet
 * @return The total unconfirmed watch-only balance in satoshis
 * 
 * Calculates the balance from unconfirmed watch-only transactions. These are funds
 * in watch-only addresses that have been received but not yet confirmed by the network.
 * The function:
 * 
 * - Only includes transactions that are not final or are untrusted with zero depth
 * - Only counts watch-only outputs (addresses without spending keys)
 * - Uses thread-safe wallet and chain locks
 * 
 * This balance represents funds that can be observed but not spent, and are
 * not yet confirmed by the network. Used for watch-only wallet balance display.
 */
CAmount CWallet::GetUnconfirmedWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!CheckFinalTx(*pcoin) || (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0))
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }
    return nTotal;
}

/**
 * @brief Get the immature watch-only balance of the wallet
 * @return The total immature watch-only balance in satoshis
 * 
 * Calculates the balance from immature watch-only transactions, typically coinbase
 * rewards in watch-only addresses that haven't reached maturity yet. The function:
 * 
 * - Only counts watch-only outputs from coinbase transactions
 * - Only includes transactions that are still immature
 * - Uses thread-safe wallet and chain locks
 * 
 * This represents watch-only funds from coinbase rewards that cannot be spent
 * until they mature (usually after 100 confirmations). Used for displaying
 * pending coinbase rewards in watch-only addresses.
 */
CAmount CWallet::GetImmatureWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            nTotal += pcoin->GetImmatureWatchOnlyCredit();
        }
    }
    return nTotal;
}

/**
 * @brief Get the available balance considering coin control constraints
 * @param coinControl Optional coin control settings to filter available coins
 * @return The total available balance considering the constraints
 * 
 * Calculates the balance from coins that are available for spending, respecting
 * any coin control constraints specified. The function:
 * 
 * - Uses AvailableCoins to get all spendable outputs
 * - Includes confirmed transactions, zero-value outputs, and coinbase outputs
 * - Only counts outputs marked as spendable
 * - Applies coin control filters if specified
 * 
 * This represents the actual spendable balance that can be used for transactions,
 * taking into account any user-specified coin selection constraints. Used for
 * accurate balance display in transaction creation interfaces.
 */
CAmount CWallet::GetAvailableBalance(const CCoinControl *coinControl) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true, coinControl, true, true);
    for (const COutput &out : vCoins)
    {
        if (out.fSpendable)
        {
            balance += out.tx->vout[out.i].nValue;
        }
    }
    return balance;
}

/**
 * @brief Populate vector with available coin outputs for spending
 * @param vCoins[out] Vector to populate with available COutput objects
 * @param fOnlyConfirmed If true, only include confirmed transactions
 * @param coinControl Optional coin control settings to filter outputs
 * @param fIncludeZeroValue If true, include zero-value outputs
 * @param fIncludeCoinBase If true, include coinbase outputs
 * 
 * Scans the wallet's transactions to build a list of unspent transaction outputs
 * that are available for spending. The function:
 * 
 * - Examines all wallet transactions and their outputs
 * - Filters based on confirmation status, coin control settings, and value
 * - Excludes outputs that are already spent
 * - Excludes immature coinbase outputs unless specifically requested
 * - Respects coin control filters for transaction and output selection
 * - Calculates depth and interest for each output
 * 
 * This is the primary function for coin selection, providing the raw material
 * for transaction creation and balance calculations. Thread-safe with wallet locks.
 */
void CWallet::AvailableCoins(vector<COutput>& vCoins, bool fOnlyConfirmed, const CCoinControl *coinControl, bool fIncludeZeroValue, bool fIncludeCoinBase) const
{
    uint64_t interest,*ptr;
    vCoins.clear();

    {
        LOCK2(cs_main, cs_wallet);
        for (map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const uint256& wtxid = it->first;
            const CWalletTx* pcoin = &(*it).second;

            if (!CheckFinalTx(*pcoin))
                continue;

            if (fOnlyConfirmed && !pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && !fIncludeCoinBase)
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < 0)
                continue;

            for (int i = 0; i < pcoin->vout.size(); i++)
            {
                isminetype mine = IsMine(pcoin->vout[i]);
                if (!(IsSpent(wtxid, i)) && mine != ISMINE_NO &&
                    !IsLockedCoin((*it).first, i) && (pcoin->vout[i].nValue > 0 || fIncludeZeroValue) &&
                    (!coinControl || !coinControl->HasSelected() || coinControl->IsSelected((*it).first, i)))
                {
                    if ( !IS_MODE_EXCHANGEWALLET )
                    {
                        uint32_t locktime; int32_t txheight; CBlockIndex *tipindex;
                        if ( chainName.isKMD() && chainActive.Tip() != 0 && chainActive.Tip()->nHeight >= 60000 )
                        {
                            if ( pcoin->vout[i].nValue >= 10*COIN )
                            {
                                if ( (tipindex= chainActive.Tip()) != 0 )
                                {
                                    komodo_accrued_interest(&txheight,&locktime,wtxid,i,0,pcoin->vout[i].nValue,(int32_t)tipindex->nHeight);
                                    interest = komodo_interestnew(txheight,pcoin->vout[i].nValue,locktime,tipindex->nTime);
                                }
                                else
                                    interest = 0;
                                if ( interest != 0 )
                                {
                                    ptr = (uint64_t *)&pcoin->vout[i].interest;
                                    (*ptr) = interest;
                                }
                                else
                                {
                                    ptr = (uint64_t *)&pcoin->vout[i].interest;
                                    (*ptr) = 0;
                                }
                            }
                            else
                            {
                                ptr = (uint64_t *)&pcoin->vout[i].interest;
                                (*ptr) = 0;
                            }
                        }
                        else
                        {
                            ptr = (uint64_t *)&pcoin->vout[i].interest;
                            (*ptr) = 0;
                        }
                    }
                    vCoins.push_back(COutput(pcoin, i, nDepth, (mine & ISMINE_SPENDABLE) != ISMINE_NO));
                }
            }
        }
    }
}

/**
 * @brief List all coins grouped by destination address
 * @return Map of destination addresses to vectors of available outputs
 * 
 * Creates a comprehensive list of all available coins in the wallet, organized
 * by their destination addresses. The function:
 * 
 * - Groups available coins by their destination addresses
 * - Includes both confirmed and unconfirmed coins
 * - Includes zero-value outputs and coinbase outputs
 * - Marks locked coins as non-spendable
 * - Handles various address types (P2PKH, P2SH, etc.)
 * 
 * This function is primarily used by wallet interfaces to display coin
 * organization and for manual coin control features. The returned pointers
 * to CWalletTx objects require the caller to hold cs_wallet lock for safety.
 * 
 * @note TODO: Caller should acquire cs_wallet lock before calling this function
 */
std::map<CTxDestination, std::vector<COutput>> CWallet::ListCoins() const
{
    // TODO: Add AssertLockHeld(cs_wallet) here.
    //
    // Because the return value from this function contains pointers to
    // CWalletTx objects, callers to this function really should acquire the
    // cs_wallet lock before calling it. However, the current caller doesn't
    // acquire this lock yet. There was an attempt to add the missing lock in
    // https://github.com/bitcoin/bitcoin/pull/10340, but that change has been
    // postponed until after https://github.com/bitcoin/bitcoin/pull/10244 to
    // avoid adding some extra complexity to the Qt code.

    std::map<CTxDestination, std::vector<COutput>> result;

    std::vector<COutput> availableCoins;
    AvailableCoins(availableCoins, false, NULL, true, true);

    LOCK2(cs_main, cs_wallet);
    for (auto &coin : availableCoins)
    {
        CTxDestination address;
        if (coin.fSpendable &&
            ExtractDestination(FindNonChangeParentOutput(*coin.tx, coin.i).scriptPubKey, address))
        {
            result[address].emplace_back(std::move(coin));
        }
    }

    std::vector<COutPoint> lockedCoins;
    ListLockedCoins(lockedCoins);
    for (const auto &output : lockedCoins)
    {
        auto it = mapWallet.find(output.hash);
        if (it != mapWallet.end())
        {
            int depth = it->second.GetDepthInMainChain();
            if (depth >= 0 && output.n < it->second.vout.size() &&
                IsMine(it->second.vout[output.n]) == ISMINE_SPENDABLE)
            {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(it->second, output.n).scriptPubKey, address))
                {
                    result[address].emplace_back(
                        &it->second, output.n, depth, true /* spendable */);
                }
            }
        }
    }

    return result;
}

/**
 * @brief Find the non-change parent output by tracing back through change outputs
 * @param tx The wallet transaction to start from
 * @param output The output index to start tracing from
 * @return Reference to the first non-change output found in the chain
 * 
 * Traces backwards through a chain of transactions to find the original non-change
 * output that led to the current output. The function:
 * 
 * - Starts from the specified output in the given transaction
 * - If the output is change, traces back to the first input's parent transaction
 * - Continues this process until a non-change output is found
 * - Stops if the parent transaction is not in the wallet or not owned
 * 
 * This is useful for determining the original source of funds and for
 * displaying transaction history in wallet interfaces. Used to understand
 * the flow of funds through change outputs back to their original source.
 */
const CTxOut &CWallet::FindNonChangeParentOutput(const CWalletTx &tx, int output) const
{
    const CWalletTx *ptx = &tx;
    int n = output;
    while (IsChange(ptx->vout[n]) && ptx->vin.size() > 0)
    {
        const COutPoint &prevout = ptx->vin[0].prevout;
        auto it = mapWallet.find(prevout.hash);
        if (it == mapWallet.end() || it->second.vout.size() <= prevout.n ||
            !IsMine(it->second.vout[prevout.n]))
        {
            break;
        }
        //        ptx = it->second.get();
        ptx = &it->second;
        n = prevout.n;
    }
    return ptx->vout[n];
}

/**
 * @brief Find approximate best subset of coins using randomized algorithm
 * @param vValue Vector of (value, coin) pairs sorted by value
 * @param nTotalLower Sum of all coin values in vValue
 * @param nTargetValue The target amount to reach
 * @param vfBest[out] Boolean vector indicating best subset selection
 * @param nBest[out] Total value of best subset found
 * @param iterations Number of random iterations to perform (default 1000)
 * 
 * Uses a randomized approximation algorithm to find a good subset of coins
 * that gets as close as possible to the target value without going under.
 * The algorithm runs multiple iterations with random coin selection to
 * explore different combinations and find the optimal solution.
 * 
 * This is used as a fallback when exact coin selection algorithms fail,
 * providing a reasonable approximation for complex coin selection scenarios.
 * The algorithm prefers solutions that exactly match the target value.
 */
static void ApproximateBestSubset(vector<pair<CAmount, pair<const CWalletTx*,unsigned int> > >vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    seed_insecure_rand();

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand()&1 : !vfIncluded[i])
                {
                    nTotal += vValue[i].first;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].first;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

/**
 * @brief Select coins with minimum confirmation requirements
 * @param nTargetValue The target amount to select
 * @param nConfMine Minimum confirmations required for own transactions
 * @param nConfTheirs Minimum confirmations required for others' transactions
 * @param vCoins Vector of available coins to select from
 * @param setCoinsRet[out] Set of selected coins (transaction pointer, output index pairs)
 * @param nValueRet[out] Total value of selected coins
 * @return true if target value was reached, false otherwise
 * 
 * Implements a coin selection algorithm that attempts to find the optimal
 * subset of coins to meet a target value while respecting confirmation
 * requirements. The algorithm:
 * 
 * - Filters coins by confirmation requirements (different thresholds for own vs others' transactions)
 * - Prefers selecting a single coin that exactly matches or slightly exceeds the target
 * - Falls back to subset selection if no single coin is suitable
 * - Uses approximation algorithms for complex selection scenarios
 * - Aims to minimize the number of coins selected to reduce transaction size
 * 
 * This is the core coin selection function used in transaction creation,
 * balancing the need to meet value targets while minimizing fees and
 * respecting confirmation requirements for transaction safety.
 */
bool CWallet::SelectCoinsMinConf(const CAmount& nTargetValue, int nConfMine, int nConfTheirs, vector<COutput> vCoins,set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, CAmount& nValueRet) const
{
    int32_t count = 0; //uint64_t lowest_interest = 0;
    setCoinsRet.clear();
    //memset(interests,0,sizeof(interests));
    nValueRet = 0;
    // List of values less than target
    pair<CAmount, pair<const CWalletTx*,unsigned int> > coinLowestLarger;
    coinLowestLarger.first = std::numeric_limits<CAmount>::max();
    coinLowestLarger.second.first = NULL;
    vector<pair<CAmount, pair<const CWalletTx*,unsigned int> > > vValue;
    CAmount nTotalLower = 0;

    std:mt19937 g(std::time(nullptr));
    std::shuffle(vCoins.begin(), vCoins.end(), g);

    BOOST_FOREACH(const COutput &output, vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        int i = output.i;
        CAmount n = pcoin->vout[i].nValue;

        pair<CAmount,pair<const CWalletTx*,unsigned int> > coin = make_pair(n,make_pair(pcoin, i));

        if (n == nTargetValue)
        {
            setCoinsRet.insert(coin.second);
            nValueRet += coin.first;
            return true;
        }
        else if (n < nTargetValue + CENT)
        {
            vValue.push_back(coin);
            nTotalLower += n;
            if ( nTotalLower > 4*nTargetValue + CENT )
            {
                break;
            }
        }
        else if (n < coinLowestLarger.first)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (unsigned int i = 0; i < vValue.size(); ++i)
        {
            setCoinsRet.insert(vValue[i].second);
            nValueRet += vValue[i].first;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (coinLowestLarger.second.first == NULL)
            return false;
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first;
        return true;
    }

    // Solve subset sum by stochastic approximation
    sort(vValue.rbegin(), vValue.rend(), CompareValueOnly());
    vector<char> vfBest;
    CAmount nBest;

    ApproximateBestSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest, 1000);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + CENT)
        ApproximateBestSubset(vValue, nTotalLower, nTargetValue + CENT, vfBest, nBest, 1000);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger.second.first &&
        ((nBest != nTargetValue && nBest < nTargetValue + CENT) || coinLowestLarger.first <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first;
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i].second);
                nValueRet += vValue[i].first;
            }

        LogPrintPrivate("selectcoins", "SelectCoins() best subset: ");
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
                LogPrintPrivate("selectcoins", "%s", FormatMoney(vValue[i].first));
        LogPrintPrivate("selectcoins", "total %s\n", FormatMoney(nBest));
    }

    return true;
}

/**
 * @brief Select coins for spending to meet a target value
 * @param nTargetValue The amount of value needed to be selected
 * @param setCoinsRet[out] Set of selected coin outpoints 
 * @param nValueRet[out] Total value of selected coins
 * @param fOnlyCoinbaseCoinsRet[out] True if only coinbase coins are available
 * @param fNeedCoinbaseCoinsRet[out] True if coinbase coins are needed to meet target
 * @param coinControl Optional coin control parameters for selection constraints
 * @return true if sufficient coins were selected, false otherwise
 * 
 * Selects the optimal set of unspent transaction outputs (UTXOs) to spend
 * in order to meet the target value requirement. The function implements
 * a sophisticated coin selection algorithm that:
 * 
 * - Prefers higher confirmation depth for security
 * - Handles coinbase protection rules (coinbase -> shielded only)
 * - Supports manual coin control for specific UTXO selection
 * - Tries multiple confirmation thresholds (6, 1, 0 confirmations)
 * - Considers interest earnings in exchange wallet mode
 * 
 * The selection process follows this priority order:
 * 1. Coins with 6+ confirmations
 * 2. Coins with 1+ confirmations 
 * 3. Unconfirmed change outputs (if enabled)
 * 
 * This function is critical for transaction creation and fee calculation.
 */
bool CWallet::SelectCoins(const CAmount& nTargetValue, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet,
        CAmount& nValueRet,  bool& fOnlyCoinbaseCoinsRet, bool& fNeedCoinbaseCoinsRet,
        const CCoinControl* coinControl) const
{
    // Output parameter fOnlyCoinbaseCoinsRet is set to true when the only available coins are coinbase utxos.
    uint64_t tmp; int32_t retval;
    vector<COutput> vCoinsNoCoinbase, vCoinsWithCoinbase;
    AvailableCoins(vCoinsNoCoinbase, true, coinControl, false, false);
    AvailableCoins(vCoinsWithCoinbase, true, coinControl, false, true);
    fOnlyCoinbaseCoinsRet = vCoinsNoCoinbase.size() == 0 && vCoinsWithCoinbase.size() > 0;

    // If coinbase utxos can only be sent to zaddrs, exclude any coinbase utxos from coin selection.
    bool fProtectCoinbase = Params().GetConsensus().fCoinbaseMustBeProtected;
    vector<COutput> vCoins = (fProtectCoinbase) ? vCoinsNoCoinbase : vCoinsWithCoinbase;

    // Output parameter fNeedCoinbaseCoinsRet is set to true if coinbase utxos need to be spent to meet target amount
    if (fProtectCoinbase && vCoinsWithCoinbase.size() > vCoinsNoCoinbase.size()) {
        CAmount value = 0;
        for (const COutput& out : vCoinsNoCoinbase) {
            if (!out.fSpendable) {
                continue;
            }
            value += out.tx->vout[out.i].nValue;
            if ( !IS_MODE_EXCHANGEWALLET )
                value += out.tx->vout[out.i].interest;
        }
        if (value <= nTargetValue) {
            CAmount valueWithCoinbase = 0;
            for (const COutput& out : vCoinsWithCoinbase) {
                if (!out.fSpendable) {
                    continue;
                }
                valueWithCoinbase += out.tx->vout[out.i].nValue;
                if ( !IS_MODE_EXCHANGEWALLET )
                    valueWithCoinbase += out.tx->vout[out.i].interest;
            }
            fNeedCoinbaseCoinsRet = (valueWithCoinbase >= nTargetValue);
        }
    }
    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs)
    {
        BOOST_FOREACH(const COutput& out, vCoins)
        {
            if (!out.fSpendable)
                 continue;
            nValueRet += out.tx->vout[out.i].nValue;
            setCoinsRet.insert(make_pair(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }
    // calculate value from preset inputs and store them
    set<pair<const CWalletTx*, uint32_t> > setPresetCoins;
    CAmount nValueFromPresetInputs = 0;

    std::vector<COutPoint> vPresetInputs;
    if (coinControl)
        coinControl->ListSelected(vPresetInputs);
    BOOST_FOREACH(const COutPoint& outpoint, vPresetInputs)
    {
        map<uint256, CWalletTx>::const_iterator it = mapWallet.find(outpoint.hash);
        if (it != mapWallet.end())
        {
            const CWalletTx* pcoin = &it->second;
            // Clearly invalid input, fail
            if (pcoin->vout.size() <= outpoint.n)
                return false;
            nValueFromPresetInputs += pcoin->vout[outpoint.n].nValue;
            if ( !IS_MODE_EXCHANGEWALLET )
                nValueFromPresetInputs += pcoin->vout[outpoint.n].interest;
            setPresetCoins.insert(make_pair(pcoin, outpoint.n));
        } else
            return false; // TODO: Allow non-wallet inputs
    }

    // remove preset inputs from vCoins
    for (vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coinControl && coinControl->HasSelected();)
    {
        if (setPresetCoins.count(make_pair(it->tx, it->i)))
            it = vCoins.erase(it);
        else
            ++it;
    }
    retval = false;
    if ( nTargetValue <= nValueFromPresetInputs )
        retval = true;
    else if ( SelectCoinsMinConf(nTargetValue, 1, 6, vCoins, setCoinsRet, nValueRet) != 0 )
        retval = true;
    else if ( SelectCoinsMinConf(nTargetValue, 1, 1, vCoins, setCoinsRet, nValueRet) != 0 )
        retval = true;
    else if ( bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue, 0, 1, vCoins, setCoinsRet, nValueRet) != 0 )
        retval = true;
    // because SelectCoinsMinConf clears the setCoinsRet, we now add the possible inputs to the coinset
    setCoinsRet.insert(setPresetCoins.begin(), setPresetCoins.end());
    // add preset inputs to the total value selected
    nValueRet += nValueFromPresetInputs;
    return retval;
}

/**
 * @brief Add inputs to fund an existing transaction
 * @param tx[in,out] The mutable transaction to add inputs to
 * @param nFeeRet[out] The calculated transaction fee
 * @param nChangePosRet[out] Position of change output (-1 if no change)
 * @param strFailReason[out] Error message if funding fails
 * @return true if transaction was successfully funded, false otherwise
 * 
 * Takes a partially constructed transaction (with outputs already set) and
 * adds the necessary inputs to fund it. The function:
 * 
 * - Converts existing outputs to recipient list for fee calculation
 * - Uses coin control to allow additional inputs beyond those already selected
 * - Selects coins to cover the output values plus fees
 * - May add a change output if needed
 * - Preserves any inputs that were already in the transaction
 * 
 * This is commonly used for funding transactions that have been partially
 * constructed by external processes or when specific outputs are required
 * but input selection should be automatic.
 */
bool CWallet::FundTransaction(CMutableTransaction& tx, CAmount &nFeeRet, int& nChangePosRet,
        std::string& strFailReason)
{
    vector<CRecipient> vecSend;

    // Turn the txout set into a CRecipient vector
    BOOST_FOREACH(const CTxOut& txOut, tx.vout)
    {
        CRecipient recipient = {txOut.scriptPubKey, txOut.nValue, false};
        vecSend.push_back(recipient);
    }

    CCoinControl coinControl;
    coinControl.fAllowOtherInputs = true;
    BOOST_FOREACH(const CTxIn& txin, tx.vin)
        coinControl.Select(txin.prevout);

    CReserveKey reservekey(this);
    CWalletTx wtx;

    CAmount nMinFeeOverride = 0;
    if (!CreateTransaction(vecSend, wtx, reservekey, nFeeRet, nChangePosRet, strFailReason, nMinFeeOverride, &coinControl, false))
        return false;

    if (nChangePosRet != -1)
        tx.vout.insert(tx.vout.begin() + nChangePosRet, wtx.vout[nChangePosRet]);

    // Add new txins (keeping original txin scriptSig/order)
    BOOST_FOREACH(const CTxIn& txin, wtx.vin)
    {
        bool found = false;
        BOOST_FOREACH(const CTxIn& origTxIn, tx.vin)
        {
            if (txin.prevout.hash == origTxIn.prevout.hash && txin.prevout.n == origTxIn.prevout.n)
            {
                found = true;
                break;
            }
        }
        if (!found)
            tx.vin.push_back(txin);
    }

    return true;
}

/**
 * @brief Create a new transparent transaction
 * @param vecSend Vector of recipients and amounts to send to
 * @param wtxNew[out] The created wallet transaction
 * @param reservekey Reserve key to use for change output
 * @param nFeeRet[out] The calculated transaction fee
 * @param nChangePosRet[out] Position of change output (-1 if no change)
 * @param strFailReason[out] Error message if transaction creation fails
 * @param nMinFeeOverride Minimum fee to override automatic calculation
 * @param coinControl Optional coin control settings for input selection
 * @param sign Whether to sign the transaction inputs (default true)
 * @return true if transaction was successfully created
 * 
 * Creates a new transparent Bitcoin-style transaction with the specified outputs.
 * The function handles:
 * - Input selection and coin control
 * - Fee calculation and adjustment
 * - Change output creation
 * - Transaction signing (if requested)
 * - Validation of amounts and recipients
 * 
 * The created transaction is not committed to the wallet or broadcasted.
 * Use CommitTransaction() to finalize and send the transaction.
 */
bool CWallet::CreateTransaction(const vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey,
        CAmount& nFeeRet, int& nChangePosRet, std::string& strFailReason, CAmount& nMinFeeOverride, const CCoinControl* coinControl,
        bool sign)
{
    uint64_t interest2 = 0; CAmount nValue = 0; unsigned int nSubtractFeeFromAmount = 0;
    BOOST_FOREACH (const CRecipient& recipient, vecSend)
    {
        if (nValue < 0 || recipient.nAmount < 0)
        {
            strFailReason = _("Transaction amounts must be positive");
            return false;
        }
        nValue += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount)
            nSubtractFeeFromAmount++;
    }
    if (vecSend.empty() || nValue < 0)
    {
        strFailReason = _("Transaction amounts must be positive");
        return false;
    }

    wtxNew.fTimeReceivedIsTxTime = true;
    wtxNew.BindWallet(this);
    int nextBlockHeight = chainActive.Height() + 1;
    CMutableTransaction txNew = CreateNewContextualCMutableTransaction(Params().GetConsensus(), nextBlockHeight);

    if (IS_MODE_EXCHANGEWALLET && chainName.isKMD())
        txNew.nLockTime = 0;
    else
    {
        if ( !komodo_hardfork_active((uint32_t)chainActive.Tip()->nTime) )
            txNew.nLockTime = (uint32_t)chainActive.Tip()->nTime + 1; // set to a time close to now
        else
            txNew.nLockTime = (uint32_t)chainActive.Tip()->GetMedianTimePast();
    }

    // Activates after Overwinter network upgrade
    if (NetworkUpgradeActive(nextBlockHeight, Params().GetConsensus(), Consensus::UPGRADE_OVERWINTER)) {
        if (txNew.nExpiryHeight >= TX_EXPIRY_HEIGHT_THRESHOLD){
            strFailReason = _("nExpiryHeight must be less than TX_EXPIRY_HEIGHT_THRESHOLD.");
            return false;
        }
    }

    unsigned int max_tx_size = MAX_TX_SIZE_AFTER_SAPLING;
    if (!NetworkUpgradeActive(nextBlockHeight, Params().GetConsensus(), Consensus::UPGRADE_SAPLING)) {
        max_tx_size = MAX_TX_SIZE_BEFORE_SAPLING;
    }
/*
    // Discourage fee sniping.
    //
    // However because of a off-by-one-error in previous versions we need to
    // neuter it by setting nLockTime to at least one less than nBestHeight.
    // Secondly currently propagation of transactions created for block heights
    // corresponding to blocks that were just mined may be iffy - transactions
    // aren't re-accepted into the mempool - we additionally neuter the code by
    // going ten blocks back. Doesn't yet do anything for sniping, but does act
    // to shake out wallet bugs like not showing nLockTime'd transactions at
    // all.
    txNew.nLockTime = std::max(0, chainActive.Height() - 10);

    // Secondly occasionally randomly pick a nLockTime even further back, so
    // that transactions that are delayed after signing for whatever reason,
    // e.g. high-latency mix networks and some CoinJoin implementations, have
    // better privacy.
    if (GetRandInt(10) == 0)
        txNew.nLockTime = std::max(0, (int)txNew.nLockTime - GetRandInt(100));

    assert(txNew.nLockTime <= (unsigned int)chainActive.Height());
    assert(txNew.nLockTime < LOCKTIME_THRESHOLD);*/

    {
        FeeCalculation feeCalc;

        LOCK2(cs_main, cs_wallet);
        {
            nFeeRet = 0;
            while (true)
            {
                //interest = 0;
                txNew.vin.clear();
                txNew.vout.clear();
                wtxNew.fFromMe = true;
                nChangePosRet = -1;
                bool fFirst = true;

                CAmount nTotalValue = nValue;
                if (nSubtractFeeFromAmount == 0)
                    nTotalValue += nFeeRet;
                double dPriority = 0;
                // vouts to the payees
                BOOST_FOREACH (const CRecipient& recipient, vecSend)
                {
                    CTxOut txout(recipient.nAmount, recipient.scriptPubKey);

                    if (recipient.fSubtractFeeFromAmount)
                    {
                        txout.nValue -= nFeeRet / nSubtractFeeFromAmount; // Subtract fee equally from each selected recipient

                        if (fFirst) // first receiver pays the remainder not divisible by output count
                        {
                            fFirst = false;
                            txout.nValue -= nFeeRet % nSubtractFeeFromAmount;
                        }
                    }

                    if (txout.IsDust(::minRelayTxFee))
                    {
                        if (recipient.fSubtractFeeFromAmount && nFeeRet > 0)
                        {
                            if (txout.nValue < 0)
                                strFailReason = _("The transaction amount is too small to pay the fee");
                            else
                                strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                        }
                        else
                            strFailReason = _("Transaction amount too small");
                        return false;
                    }
                    txNew.vout.push_back(txout);
                }

                // Choose coins to use
                set<pair<const CWalletTx*,unsigned int> > setCoins;
                CAmount nValueIn = 0;
                bool fOnlyCoinbaseCoins = false;
                bool fNeedCoinbaseCoins = false;
                interest2 = 0;
                if (!SelectCoins(nTotalValue, setCoins, nValueIn, fOnlyCoinbaseCoins, fNeedCoinbaseCoins, coinControl))
                {
                    if (fOnlyCoinbaseCoins && Params().GetConsensus().fCoinbaseMustBeProtected) {
                        strFailReason = _("Coinbase funds can only be sent to a zaddr");
                    } else if (fNeedCoinbaseCoins) {
                        strFailReason = _("Insufficient funds, coinbase funds can only be spent after they have been sent to a zaddr");
                    } else {
                        strFailReason = _("Insufficient funds");
                    }
                    return false;
                }
                BOOST_FOREACH(PAIRTYPE(const CWalletTx*, unsigned int) pcoin, setCoins)
                {
                    CAmount nCredit = pcoin.first->vout[pcoin.second].nValue;
                    //The coin age after the next block (depth+1) is used instead of the current,
                    //reflecting an assumption the user would accept a bit more delay for
                    //a chance at a free transaction.
                    //But mempool inputs might still be in the mempool, so their age stays 0
                    //fprintf(stderr,"nCredit %.8f interest %.8f\n",(double)nCredit/COIN,(double)pcoin.first->vout[pcoin.second].interest/COIN);
                    if ( !IS_MODE_EXCHANGEWALLET && chainName.isKMD() )
                    {
                        interest2 += pcoin.first->vout[pcoin.second].interest;
                        //fprintf(stderr,"%.8f ",(double)pcoin.first->vout[pcoin.second].interest/COIN);
                    }
                    int age = pcoin.first->GetDepthInMainChain();
                    if (age != 0)
                        age += 1;
                    dPriority += (double)nCredit * age;
                }
                if ( chainName.isKMD() && DONATION_PUBKEY.size() == 66 && interest2 > 5000 )
                {
                    CScript scriptDonation = CScript() << ParseHex(DONATION_PUBKEY) << OP_CHECKSIG;
                    CTxOut newTxOut(interest2,scriptDonation);
                    int32_t nDonationPosRet = txNew.vout.size() - 1; // dont change first or last
                    vector<CTxOut>::iterator position = txNew.vout.begin()+nDonationPosRet;
                    txNew.vout.insert(position, newTxOut);
                    interest2 = 0;
                }
                CAmount nChange = (nValueIn - nValue + interest2);
//fprintf(stderr,"wallet change %.8f (%.8f - %.8f) interest2 %.8f total %.8f\n",(double)nChange/COIN,(double)nValueIn/COIN,(double)nValue/COIN,(double)interest2/COIN,(double)nTotalValue/COIN);
                if (nSubtractFeeFromAmount == 0)
                    nChange -= nFeeRet;

                if (nChange > 0)
                {
                    // Fill a vout to ourself
                    // TODO: pass in scriptChange instead of reservekey so
                    // change transaction isn't always pay-to-bitcoin-address
                    CScript scriptChange;

                    // coin control: send change to custom address
                    if (coinControl && !std::get_if<CNoDestination>(&coinControl->destChange))
                        scriptChange = GetScriptForDestination(coinControl->destChange);

                    // no coin control: send change to newly generated address
                    else
                    {
                        // Note: We use a new key here to keep it from being obvious which side is the change.
                        //  The drawback is that by not reusing a previous key, the change may be lost if a
                        //  backup is restored, if the backup doesn't have the new private key for the change.
                        //  If we reused the old key, it would be possible to add code to look for and
                        //  rediscover unknown transactions that were written with keys of ours to recover
                        //  post-backup change.

                        // Reserve a new key pair from key pool
                        CPubKey vchPubKey;
                        if ( USE_EXTERNAL_PUBKEY == 0 )
                        {
                            bool ret;
                            ret = reservekey.GetReservedKey(vchPubKey);
                            assert(ret); // should never fail, as we just unlocked
                            scriptChange = GetScriptForDestination(vchPubKey.GetID());
                        }
                        else
                        {
                            //fprintf(stderr,"use notary pubkey\n");
                            scriptChange = CScript() << ParseHex(NOTARY_PUBKEY) << OP_CHECKSIG;
                        }
                    }

                    CTxOut newTxOut(nChange, scriptChange);

                    // We do not move dust-change to fees, because the sender would end up paying more than requested.
                    // This would be against the purpose of the all-inclusive feature.
                    // So instead we raise the change and deduct from the recipient.
                    if (nSubtractFeeFromAmount > 0 && newTxOut.IsDust(::minRelayTxFee))
                    {
                        CAmount nDust = newTxOut.GetDustThreshold(::minRelayTxFee) - newTxOut.nValue;
                        newTxOut.nValue += nDust; // raise change until no more dust
                        for (unsigned int i = 0; i < vecSend.size(); i++) // subtract from first recipient
                        {
                            if (vecSend[i].fSubtractFeeFromAmount)
                            {
                                txNew.vout[i].nValue -= nDust;
                                if (txNew.vout[i].IsDust(::minRelayTxFee))
                                {
                                    strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                                    return false;
                                }
                                break;
                            }
                        }
                    }

                    // Never create dust outputs; if we would, just
                    // add the dust to the fee.
                    if (newTxOut.IsDust(::minRelayTxFee))
                    {
                        nFeeRet += nChange;
                        reservekey.ReturnKey();
                    }
                    else
                    {
                        nChangePosRet = txNew.vout.size() - 1; // dont change first or last
                        vector<CTxOut>::iterator position = txNew.vout.begin()+nChangePosRet;
                        txNew.vout.insert(position, newTxOut);
                    }
                } else reservekey.ReturnKey();

                // Fill vin
                //
                // Note how the sequence number is set to max()-1 so that the
                // nLockTime set above actually works.
                BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
                    txNew.vin.push_back(CTxIn(coin.first->GetHash(),coin.second,CScript(),
                                              std::numeric_limits<unsigned int>::max()-1));

                // Check mempooltxinputlimit to avoid creating a transaction which the local mempool rejects
                size_t limit = (size_t)GetArg("-mempooltxinputlimit", 0);
                {
                    if (NetworkUpgradeActive(chainActive.Height() + 1, Params().GetConsensus(), Consensus::UPGRADE_OVERWINTER)) {
                        limit = 0;
                    }
                }
                if (limit > 0) {
                    size_t n = txNew.vin.size();
                    if (n > limit) {
                        strFailReason = _(strprintf("Too many transparent inputs %zu > limit %zu", n, limit).c_str());
                        return false;
                    }
                }

                // Grab the current consensus branch ID
                auto consensusBranchId = CurrentEpochBranchId(chainActive.Height() + 1, Params().GetConsensus());

                // Sign
                int nIn = 0;
                CTransaction txNewConst(txNew);
                CCoinsViewCache view(pcoinsTip);
                std::vector<CTxOut> allPrevOutputs;
                for (const auto& input : txNewConst.vin) {
                    allPrevOutputs.push_back(view.GetOutputFor(input));
                }
                PrecomputedTransactionData txdata(txNewConst, allPrevOutputs);
                BOOST_FOREACH(const PAIRTYPE(const CWalletTx*,unsigned int)& coin, setCoins)
                {
                    bool signSuccess;
                    const CScript& scriptPubKey = coin.first->vout[coin.second].scriptPubKey;
                    SignatureData sigdata;
                    if (sign)
                        signSuccess = ProduceSignature(TransactionSignatureCreator(this, &txNewConst, txdata, nIn, coin.first->vout[coin.second].nValue, SIGHASH_ALL), scriptPubKey, sigdata, consensusBranchId);
                    else
                        signSuccess = ProduceSignature(DummySignatureCreator(this), scriptPubKey, sigdata, consensusBranchId);

                    if (!signSuccess)
                    {
                        strFailReason = _("Signing transaction failed");
                        return false;
                    } else {
                        UpdateTransaction(txNew, nIn, sigdata);
                    }

                    nIn++;
                }

                unsigned int nBytes = ::GetSerializeSize(txNew, SER_NETWORK, PROTOCOL_VERSION);

                // Remove scriptSigs if we used dummy signatures for fee calculation
                if (!sign) {
                    BOOST_FOREACH (CTxIn& vin, txNew.vin)
                        vin.scriptSig = CScript();
                }

                // Embed the constructed transaction data in wtxNew.
                *static_cast<CTransaction*>(&wtxNew) = CTransaction(txNew);

                // Limit size
                if (nBytes >= max_tx_size)
                {
                    strFailReason = _("Transaction too large");
                    return false;
                }

                dPriority = wtxNew.ComputePriority(dPriority, nBytes);

                // Can we complete this as a free transaction?
                if (fSendFreeTransactions && nBytes <= MAX_FREE_TRANSACTION_CREATE_SIZE)
                {
                    // Not enough fee: enough priority?
                    double dPriorityNeeded = mempool.estimatePriority(nTxConfirmTarget);
                    // Not enough mempool history to estimate: use hard-coded AllowFree.
                    if (dPriorityNeeded <= 0 && AllowFree(dPriority))
                        break;

                    // Small enough, and priority high enough, to send for free
                    if (dPriorityNeeded > 0 && dPriority >= dPriorityNeeded)
                        break;
                }

                CAmount nFeeNeeded = GetMinimumFee(nBytes, coinControl, ::mempool, ::feeEstimator, &feeCalc);

                if ( nFeeNeeded < nMinFeeOverride )
                    nFeeNeeded = nMinFeeOverride;

                // If we made it here and we aren't even able to meet the relay fee on the next pass, give up
                // because we must be at the maximum allowed fee.
                if (nFeeNeeded < ::minRelayTxFee.GetFee(nBytes))
                {
                    strFailReason = _("Transaction too large for fee policy");
                    return false;
                }

                if (nFeeRet >= nFeeNeeded)
                    break; // Done, enough fee included.

                // Include more fee and try again.
                nFeeRet = nFeeNeeded;
                continue;
            }
        }
    }

    return true;
}

/**
 * @brief Commit a created transaction to the wallet and broadcast it to the network
 * @param wtxNew The wallet transaction to commit and broadcast
 * @param reservekey The reserve key used in transaction creation
 * @return true if transaction was successfully committed and broadcasted
 * 
 * This function should be called after CreateTransaction to finalize and send
 * the transaction. It performs the following operations:
 * - Removes the reserve key from the key pool (KeepKey)
 * - Adds the transaction to the wallet for record-keeping
 * - Marks spent coins as used to prevent double-spending
 * - Broadcasts the transaction to the network via RelayWalletTransaction
 * - Updates wallet state and notifies UI components
 * 
 * If broadcasting fails, the transaction is still recorded in the wallet.
 * The transaction will be rebroadcast automatically during wallet operations.
 */
bool CWallet::CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey)
{
    {
        LOCK2(cs_main, cs_wallet);
        LogPrint("sensitive", "CommitTransaction:\n%s", wtxNew.ToString());
        {
            // This is only to keep the database open to defeat the auto-flush for the
            // duration of this scope.  This is the only place where this optimization
            // maybe makes sense; please don't do it anywhere else.
            CWalletDB* pwalletdb = fFileBacked ? new CWalletDB(strWalletFile,"r+") : NULL;

            // Take key pair from key pool so it won't be used again
            reservekey.KeepKey();

            // Add tx to wallet, because if it has change it's also ours,
            // otherwise just for transaction history.
            AddToWallet(wtxNew, false, pwalletdb, chainActive.Tip()->nHeight);

            // Notify that old coins are spent
            set<CWalletTx*> setCoins;
            BOOST_FOREACH(const CTxIn& txin, wtxNew.vin)
            {
                CWalletTx &coin = mapWallet[txin.prevout.hash];
                coin.BindWallet(this);
                NotifyTransactionChanged(this, coin.GetHash(), CT_UPDATED);
                NotifyBalanceChanged();
            }

            if (fFileBacked)
                delete pwalletdb;
        }

        if (fBroadcastTransactions)
        {
            // Broadcast
            if (!wtxNew.AcceptToMemoryPool(false))
            {
                fprintf(stdout,"commit failed\n");
                // This must not fail. The transaction has already been signed and recorded.
                LogPrintf("CommitTransaction(): Error: Transaction not valid\n");
                return false;
            }
            wtxNew.RelayWalletTransaction();
        }
    }
    return true;
}

/**
 * @brief Initialize loading of crypted wallet data
 * @return DB_LOAD_OK on success, appropriate DBErrors code on failure
 * 
 * Creates a wallet database connection and initializes the loading
 * of encrypted wallet data. This is typically called during wallet
 * startup when the wallet has cryptographic protection enabled.
 */
DBErrors CWallet::InitalizeCryptedLoad()
{
    return CWalletDB(strWalletFile,"cr+").InitalizeCryptedLoad(this);
}

/**
 * @brief Load encrypted HD seed from database
 * @return DB_LOAD_OK on success, appropriate DBErrors code on failure
 * 
 * Loads the encrypted hierarchical deterministic (HD) seed from the wallet
 * database. This function is used for encrypted wallets to restore the
 * master seed required for key derivation.
 */
DBErrors CWallet::LoadCryptedSeedFromDB()
{
    return CWalletDB(strWalletFile,"cr+").LoadCryptedSeedFromDB(this);
}

/**
 * @brief Load wallet data from the database file
 * @param fFirstRunRet Set to true if this is the first wallet run (no existing data)
 * @return DB_LOAD_OK on success, appropriate DBErrors code on failure
 * 
 * Loads all wallet data from the wallet database file, including keys, transactions,
 * metadata, and settings. If database needs rewriting due to corruption or format
 * changes, performs the rewrite operation. Sets fFirstRunRet to indicate whether
 * this is a fresh wallet installation.
 */
DBErrors CWallet::LoadWallet(bool& fFirstRunRet)
{
    if (!fFileBacked)
        return DB_LOAD_OK;
    fFirstRunRet = false;
    DBErrors nLoadWalletRet = CWalletDB(strWalletFile,"cr+").LoadWallet(this);
    if (nLoadWalletRet == DB_NEED_REWRITE)
    {
        if (CDB::Rewrite(strWalletFile, "\x04pool"))
        {
            LOCK(cs_wallet);
            setKeyPool.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nLoadWalletRet != DB_LOAD_OK)
        return nLoadWalletRet;
    fFirstRunRet = !vchDefaultKey.IsValid();

    uiInterface.LoadWallet(this);

    return DB_LOAD_OK;
}

/**
 * @brief Read the client version from the wallet database
 * @return DB_LOAD_OK on success, appropriate DBErrors code on failure
 * 
 * Reads the client version information stored in the wallet database.
 * This is used to determine wallet format compatibility and whether
 * upgrade operations are needed.
 */
DBErrors CWallet::ReadClientVersion()
{
    if (!fFileBacked)
        return DB_LOAD_OK;

    return CWalletDB(strWalletFile,"cr+").ReadClientVersion();
}

/**
 * @brief Remove all wallet transactions from database
 * @param vWtx Vector to store the removed transactions
 * @return DB_LOAD_OK on success, appropriate DBErrors code on failure
 * 
 * Removes (zaps) all wallet transactions from the database while preserving
 * keys and other wallet data. The removed transactions are stored in vWtx.
 * This operation may trigger a database rewrite if needed for consistency.
 * Clears the keypool which will require regeneration on next use.
 */
DBErrors CWallet::ZapWalletTx(std::vector<CWalletTx>& vWtx)
{
    if (!fFileBacked)
        return DB_LOAD_OK;
    DBErrors nZapWalletTxRet = CWalletDB(strWalletFile,"cr+").ZapWalletTx(this, vWtx);
    if (nZapWalletTxRet == DB_NEED_REWRITE)
    {
        if (CDB::Rewrite(strWalletFile, "\x04pool"))
        {
            LOCK(cs_wallet);
            setKeyPool.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapWalletTxRet != DB_LOAD_OK)
        return nZapWalletTxRet;

    return DB_LOAD_OK;
}

/**
 * @brief Remove old/deprecated records from wallet database
 * @return DB_LOAD_OK on success, appropriate DBErrors code on failure
 * 
 * Removes outdated or deprecated records from the wallet database.
 * This is used for database cleanup and migration operations to
 * remove legacy data that is no longer needed or supported.
 */
DBErrors CWallet::ZapOldRecords()
{
    if (!fFileBacked)
        return DB_LOAD_OK;
    return CWalletDB(strWalletFile,"cr+").ZapOldRecords(this);
}

/**
 * @brief Set address book entry for a destination
 * @param address The destination address (transparent or shielded)
 * @param strName The human-readable name for this address
 * @param strPurpose The purpose/category for this address (e.g., "send", "receive")
 * @return true if successfully set, false on error
 * 
 * Adds or updates an entry in the wallet's address book. For encrypted wallets,
 * the address book data is encrypted before storage. The address book is used
 * to store user-friendly names and categorization for addresses.
 * 
 * Triggers UI notification of address book changes for wallet synchronization.
 */
bool CWallet::SetAddressBook(const CTxDestination& address, const string& strName, const string& strPurpose)
{
    bool fUpdated = false;

    if (IsWalletDataLocked()) {
        return false;
    }

    {
        LOCK(cs_wallet); // mapAddressBook
        std::map<CTxDestination, CAddressBookData>::iterator mi = mapAddressBook.find(address);
        fUpdated = mi != mapAddressBook.end();
        mapAddressBook[address].name = strName;
        if (!strPurpose.empty()) /* update purpose only if requested */
            mapAddressBook[address].purpose = strPurpose;
    }
    NotifyAddressBookChanged(this, address, strName, ::IsMine(*this, address) != ISMINE_NO,
                             strPurpose, (fUpdated ? CT_UPDATED : CT_NEW) );
    if (!fFileBacked)
        return false;

    if (!IsCrypted()) {
        if (!strPurpose.empty() && !CWalletDB(strWalletFile).WritePurpose(EncodeDestination(address), strPurpose))
            return false;
        return CWalletDB(strWalletFile).WriteName(EncodeDestination(address), strName);
    } else {

        const string strAddress = EncodeDestination(address);
        uint256 chash = HashWithFP(strAddress);
        string strPurposeIn = strPurpose;
        if (strPurposeIn.empty())
            strPurposeIn = "None";

        CKeyingMaterial vchSecretPurpose = SerializeForEncryptionInput(strAddress, strPurposeIn);
        std::vector<unsigned char> vchCryptedSecretPurpose;

        if (!EncryptWalletDataSecret("cpurpose", vchSecretPurpose, chash, vchCryptedSecretPurpose)) {
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedPurpose(strAddress, chash, vchCryptedSecretPurpose)) {
            return false;
        }

        string strNameIn = strName;
        if (strNameIn.empty())
            strNameIn = "None";

        CKeyingMaterial vchSecretName = SerializeForEncryptionInput(strAddress, strNameIn);
        std::vector<unsigned char> vchCryptedSecretName;

        if (!EncryptWalletDataSecret("cname", vchSecretName, chash, vchCryptedSecretName)) {
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedName(strAddress, chash, vchCryptedSecretName)) {
            return false;
        }
    }
    return true;
}

/**
 * @brief Decrypt an address book entry from encrypted storage
 * @param strRecordType The record's type: cname, cpurpose, czname or czpurpose
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted address book data
 * @param address[out] The decrypted address string
 * @param entry[out] The decrypted entry data (name or purpose)
 * @return true if successfully decrypted and hash matches
 * 
 * Decrypts previously encrypted address book entries from wallet storage.
 * Used to recover address book information when the wallet is unlocked.
 * Returns false if wallet is locked or decryption fails.
 */
bool CWallet::DecryptAddressBookEntry(const std::string& strRecordType, const uint256 chash, std::vector<unsigned char> vchCryptedSecret, string& address, string& entry)
{

    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret(strRecordType, vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    DeserializeFromDecryptionOutput(vchSecret, address, entry);
    return HashWithFP(address) == chash;
}

/**
 * @brief Set shielded address book entry for a payment address
 * @param address The shielded payment address (Sprout, Sapling, or Ironwood)
 * @param strName The human-readable name for this address
 * @param strPurpose The purpose/category for this address
 * @param fInTransaction True if this address was found in a transaction
 * @return true if successfully set, false on error
 * 
 * Adds or updates an entry in the wallet's shielded address book (mapZAddressBook).
 * For encrypted wallets, the address book data is encrypted before storage.
 * If fInTransaction is true and the address already exists, no update is performed.
 * 
 * Triggers UI notification of shielded address book changes for wallet synchronization.
 */
bool CWallet::SetZAddressBook(const libzcash::PaymentAddress &address, const string &strName, const string &strPurpose, bool fInTransaction)
{
    bool fUpdated = false;
    {
        LOCK(cs_wallet); // mapZAddressBook
        std::map<libzcash::PaymentAddress, CAddressBookData>::iterator mi = mapZAddressBook.find(address);

        //Address found in a transaction is already present in the address book, no need to go further.
        if (fInTransaction && mi != mapZAddressBook.end())
            return true;

        fUpdated = mi != mapZAddressBook.end();
        mapZAddressBook[address].name = strName;
        if (!strPurpose.empty()) /* update purpose only if requested */
            mapZAddressBook[address].purpose = strPurpose;
    }
    NotifyZAddressBookChanged(this, address, strName, std::visit(HaveSpendingKeyForPaymentAddress(this), address),
                              strPurpose, (fUpdated ? CT_UPDATED : CT_NEW));
    if (!fFileBacked)
        return false;

    if (!IsCrypted()) {
        if (!strPurpose.empty() && !CWalletDB(strWalletFile).WriteShieldedPurpose(EncodePaymentAddress(address), strPurpose))
            return false;
        return CWalletDB(strWalletFile).WriteShieldedName(EncodePaymentAddress(address), strName);
    } else {

        const string strAddress = EncodePaymentAddress(address);
        uint256 chash = HashWithFP(strAddress);
        string strPurposeIn = strPurpose;
        if (strPurposeIn.empty())
            strPurposeIn = "None";

        CKeyingMaterial vchSecretPurpose = SerializeForEncryptionInput(strAddress, strPurposeIn);
        std::vector<unsigned char> vchCryptedSecretPurpose;

        if (!EncryptWalletDataSecret("czpurpose", vchSecretPurpose, chash, vchCryptedSecretPurpose)) {
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedShieldedPurpose(strAddress, chash, vchCryptedSecretPurpose)) {
            return false;
        }

        string strNameIn = strName;
        if (strNameIn.empty())
            strNameIn = "None";

        CKeyingMaterial vchSecretName = SerializeForEncryptionInput(strAddress, strNameIn);
        std::vector<unsigned char> vchCryptedSecretName;

        if (!EncryptWalletDataSecret("czname", vchSecretName, chash, vchCryptedSecretName)) {
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedShieldedName(strAddress, chash, vchCryptedSecretName)) {
            return false;
        }
    }

    return true;
}

/**
 * @brief Delete an address book entry for a transparent destination
 * @param address The destination address to remove from address book
 * @return true if successfully deleted, false on error
 * 
 * Removes an entry from the wallet's transparent address book. Also removes
 * associated destination data and sends deletion notifications to the UI.
 * For encrypted wallets, removes both encrypted name and purpose entries.
 */
bool CWallet::DelAddressBook(const CTxDestination& address)
{
    {
        LOCK(cs_wallet); // mapAddressBook

        if (IsWalletDataLocked()) {
          return false;
        }

        if(fFileBacked)
        {
            // Delete destdata tuples associated with address, in whichever
            // form they are stored.
            std::string strAddress = EncodeDestination(address);
            CWalletDB walletdb(strWalletFile);
            BOOST_FOREACH(const PAIRTYPE(string, string) &item, mapAddressBook[address].destdata)
            {
                if (IsCrypted()) {
                    std::pair<std::string, std::string> addrKey = std::make_pair(strAddress, item.first);
                    walletdb.EraseCryptedDestData(HashWithFP(addrKey));
                }
                walletdb.EraseDestData(strAddress, item.first);
            }
        }
        mapAddressBook.erase(address);
    }

    NotifyAddressBookChanged(this, address, "", ::IsMine(*this, address) != ISMINE_NO, "", CT_DELETED);

    if (!fFileBacked)
        return false;

    if (!IsCrypted()) {
        if (!CWalletDB(strWalletFile).ErasePurpose(EncodeDestination(address)))
            return false;
        return CWalletDB(strWalletFile).EraseName(EncodeDestination(address));
    } else {

        // Stored under the same secret-salted hash SetAddressBook writes with.
        const string strAddress = EncodeDestination(address);
        uint256 chash = HashWithFP(strAddress);

        if (!CWalletDB(strWalletFile).EraseCryptedPurpose(chash))
            return false;
        return CWalletDB(strWalletFile).EraseCryptedName(chash);
    }
    return true;
}

/**
 * @brief Delete a shielded address book entry
 * @param address The shielded payment address to remove from address book
 * @return true if successfully deleted, false on error
 * 
 * Removes an entry from the wallet's shielded address book (mapZAddressBook).
 * Sends deletion notifications to the UI for wallet synchronization.
 * Note: Destination data deletion is currently disabled for z-addresses.
 */
bool CWallet::DelZAddressBook(const libzcash::PaymentAddress &address)
{
    {
        LOCK(cs_wallet); // mapZAddressBook

        if (fFileBacked)
        {
            // Delete destdata tuples associated with address
            std::string strAddress = EncodePaymentAddress(address);
            //!!!!! we don't delete data for z-addresses for now
            //            BOOST_FOREACH(const PAIRTYPE(string, string) &item, mapZAddressBook[address].destdata)
            //            {
            //                CWalletDB(strWalletFile).EraseDestData(strAddress, item.first);
            //            }
        }
        mapZAddressBook.erase(address);
    }

    NotifyZAddressBookChanged(this, address, "", std::visit(HaveSpendingKeyForPaymentAddress(this), address), "", CT_DELETED);

    if (!fFileBacked)
        return false;
    //!!!!! we don't delete data for z-addresses for now
    //    CWalletDB(strWalletFile).ErasePurpose(CBitcoinAddress(address).ToString());
    //    return CWalletDB(strWalletFile).EraseName(CBitcoinAddress(address).ToString());
    return true;
}

/**
 * @brief Set the default key for the wallet
 * @param vchPubKey The public key to set as default
 * @return true if successfully set, false on error
 * 
 * Sets the wallet's default public key used for receiving transparent payments.
 * For encrypted wallets, the key is encrypted before storage. The default key
 * is used when no specific key is requested for transparent operations.
 */
bool CWallet::SetDefaultKey(const CPubKey &vchPubKey)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    if (!fFileBacked) {
        return false;
    }

    if (!IsCrypted()) {
        if (!CWalletDB(strWalletFile).WriteDefaultKey(vchPubKey))
            return false;
    } else {

        uint256 chash = HashWithFP(vchPubKey);
        CKeyingMaterial vchSecret = SerializeForEncryptionInput(vchPubKey);
        std::vector<unsigned char> vchCryptedSecret;

        if (!EncryptWalletDataSecret("cdefaultkey", vchSecret, chash, vchCryptedSecret)) {
            return false;
        }

        if (!CWalletDB(strWalletFile).WriteCryptedDefaultKey(chash, vchCryptedSecret)) {
            return false;
        }

    }

    vchDefaultKey = vchPubKey;
    return true;
}

/**
 * @brief Decrypt the default key from encrypted storage
 * @param chash Hash fingerprint of the encrypted data
 * @param vchCryptedSecret The encrypted default key data
 * @param vchPubKey[out] The decrypted public key
 * @return true if successfully decrypted and hash matches
 * 
 * Decrypts the wallet's default public key from encrypted storage.
 * Used to recover the default key when the wallet is unlocked.
 * Returns false if wallet is locked or decryption fails.
 */
bool CWallet::DecryptDefaultKey(const uint256 &chash, std::vector<unsigned char> &vchCryptedSecret, CPubKey &vchPubKey)
{
    if (IsWalletDataLocked()) {
        return false;
    }

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cdefaultkey", vchCryptedSecret, chash, vchSecret)) {
        return false;
    }

    DeserializeFromDecryptionOutput(vchSecret, vchPubKey);
    return HashWithFP(vchPubKey) == chash;
}

/**
 * Mark old keypool keys as used,
 * and generate all new keys
 */
bool CWallet::NewKeyPool()
{
    {
        LOCK(cs_wallet);

        if (IsCrypted() && IsLocked()) {
            return false;
        }

        CWalletDB walletdb(strWalletFile);
        BOOST_FOREACH(int64_t nIndex, setKeyPool)
            walletdb.ErasePool(nIndex);
        setKeyPool.clear();

        int64_t nKeys = max(GetArg("-keypool", 100), (int64_t)0);
        for (int i = 0; i < nKeys; i++)
        {
            int64_t nIndex = i+1;
            if (!IsCrypted()) {
                if(!walletdb.WritePool(nIndex, CKeyPool(GenerateNewKey()))){
                  LogPrintf("NewKeyPool(): writing generated key failed");
                  return false;
                }
            } else {
              auto keypool = CKeyPool(GenerateNewKey());

              CKeyingMaterial vchSecret = SerializeForEncryptionInput(keypool);
              uint256 chash = HashWithFP(keypool);

              std::vector<unsigned char> vchCryptedSecret;
              if (!EncryptWalletDataSecret("cpool", vchSecret, chash, vchCryptedSecret)) {
                  LogPrintf("NewKeyPool(): encrypting generated key pool failed");
                  return false;
              }

              if (!walletdb.WriteCryptedPool(nIndex, chash, vchCryptedSecret)) {
                  LogPrintf("NewKeyPool(): writing generated key failed");
                  return false;
              }
            }

            setKeyPool.insert(nIndex);
        }
        LogPrintf("CWallet::NewKeyPool wrote %d new keys\n", nKeys);
    }
    return true;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    {
        LOCK(cs_wallet);

        if (IsCrypted() && IsLocked()) {
            return false;
        }

        CWalletDB walletdb(strWalletFile);

        // Top up key pool
        unsigned int nTargetSize;
        if (kpSize > 0)
            nTargetSize = kpSize;
        else
            nTargetSize = max(GetArg("-keypool", 100), (int64_t) 0);

        while (setKeyPool.size() < (nTargetSize + 1))
        {
            int64_t nEnd = 1;
            if (!setKeyPool.empty())
                nEnd = *(--setKeyPool.end()) + 1;
            if (!IsCrypted()) {
                if (!walletdb.WritePool(nEnd, CKeyPool(GenerateNewKey())))
                    throw runtime_error("TopUpKeyPool(): writing generated key failed");
            } else {
                auto keypool = CKeyPool(GenerateNewKey());

                CKeyingMaterial vchSecret = SerializeForEncryptionInput(keypool);
                uint256 chash = HashWithFP(keypool);

                std::vector<unsigned char> vchCryptedSecret;
                if (!EncryptWalletDataSecret("cpool", vchSecret, chash, vchCryptedSecret)) {
                    LogPrintf("NewKeyPool(): encrypting generated key pool failed");
                    return false;
                }

                if (!walletdb.WriteCryptedPool(nEnd, chash, vchCryptedSecret))
                    throw runtime_error("TopUpKeyPool(): writing generated key failed");
            }
            setKeyPool.insert(nEnd);
            LogPrint("sensitive", "keypool added key %d, size=%u\n", nEnd, setKeyPool.size());
        }
    }
    return true;
}

/**
 * @brief Reserve a key from the key pool for use
 * @param nIndex[out] The index of the reserved key (-1 if none available)
 * @param keypool[out] The reserved key pool entry
 * 
 * Reserves a key from the wallet's key pool by removing it from the available
 * set. The key can later be returned to the pool if not used. For encrypted
 * wallets, the key is decrypted before returning. Sets nIndex to -1 if no
 * keys are available or wallet is locked.
 */
void CWallet::ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        // Handing out a key creates an address, which only the wallet's
        // owner does: an encrypted wallet must be unlocked.
        if (IsCrypted() && IsLocked()) {
            return;
        }

        TopUpKeyPool();

        // Get the oldest key
        if(setKeyPool.empty())
            return;

        CWalletDB walletdb(strWalletFile);

        nIndex = *(setKeyPool.begin());
        setKeyPool.erase(setKeyPool.begin());

        if (!IsCrypted()) {
            if (!walletdb.ReadPool(nIndex, keypool)) {
                throw runtime_error("ReserveKeyFromKeyPool(): read failed");
            }
        } else {

            std::pair<uint256, std::vector<unsigned char>> vchCryptedSecretPair;
            if (!walletdb.ReadCryptedPool(nIndex, vchCryptedSecretPair)) {
                throw runtime_error("ReserveKeyFromKeyPool(): read failed");
            }

            CKeyingMaterial vchSecret;
            if (!DecryptWalletDataSecret("cpool", vchCryptedSecretPair.second, vchCryptedSecretPair.first, vchSecret)) {
                throw runtime_error("ReserveKeyFromKeyPool(): DecryptKeyPool failed");
            }

            DeserializeFromDecryptionOutput(vchSecret, keypool);
            if (HashWithFP(keypool) != vchCryptedSecretPair.first) {
                throw runtime_error("ReserveKeyFromKeyPool(): deserialize failed");
            }
        }


        if (!HaveKey(keypool.vchPubKey.GetID()))
            throw runtime_error("ReserveKeyFromKeyPool(): unknown key in key pool");
        assert(keypool.vchPubKey.IsValid());
        //LogPrintf("keypool reserve %d\n", nIndex);
    }
}

/**
 * @brief Permanently remove a key from the key pool
 * @param nIndex The index of the key to remove permanently
 * 
 * Removes a key from the key pool database, indicating it has been used
 * and should not be returned to the pool. This is called when a key
 * from the pool is actually used in a transaction.
 */
void CWallet::KeepKey(int64_t nIndex)
{
    // Remove from key pool
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        walletdb.ErasePool(nIndex);
    }
    LogPrint("sensitive", "keypool keep %d\n", nIndex);
}

/**
 * @brief Return a key to the key pool
 * @param nIndex The index of the key to return to the pool
 * 
 * Returns a previously reserved key back to the available key pool.
 * This is called when a key was reserved but ultimately not used,
 * making it available for future use.
 */
void CWallet::ReturnKey(int64_t nIndex)
{
    // Return to key pool
    {
        LOCK(cs_wallet);
        setKeyPool.insert(nIndex);
    }
    //LogPrintf("keypool return %d\n", nIndex);
}

/**
 * @brief Get a key from the key pool
 * @param result[out] The public key retrieved from the pool
 * @return true if a key was successfully retrieved, false on error
 * 
 * Retrieves a public key from the wallet's key pool for use in transactions.
 * If the pool is empty and wallet is unlocked, generates a new key.
 * Returns false if pool is empty and wallet is locked.
 */
bool CWallet::GetKeyFromPool(CPubKey& result)
{
    int64_t nIndex = 0;
    CKeyPool keypool;
    {
        LOCK(cs_wallet);
        ReserveKeyFromKeyPool(nIndex, keypool);
        if (nIndex == -1)
        {
            if (IsLocked()) return false;
            result = GenerateNewKey();
            return true;
        }
        KeepKey(nIndex);
        result = keypool.vchPubKey;
    }
    return true;
}

int64_t CWallet::GetOldestKeyPoolTime()
{
    int64_t nIndex = 0;
    CKeyPool keypool;
    ReserveKeyFromKeyPool(nIndex, keypool);
    if (nIndex == -1)
        return GetTime();
    ReturnKey(nIndex);
    return keypool.nTime;
}

std::map<CTxDestination, CAmount> CWallet::GetAddressBalances()
{
    map<CTxDestination, CAmount> balances;

    {
        LOCK(cs_wallet);
        BOOST_FOREACH(PAIRTYPE(uint256, CWalletTx) walletEntry, mapWallet)
        {
            CWalletTx *pcoin = &walletEntry.second;

            if (!CheckFinalTx(*pcoin) || !pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            {
                CTxDestination addr;
                if (!IsMine(pcoin->vout[i]))
                    continue;
                if(!ExtractDestination(pcoin->vout[i].scriptPubKey, addr))
                    continue;

                CAmount n = IsSpent(walletEntry.first, i) ? 0 : pcoin->vout[i].nValue;

                if (!balances.count(addr))
                    balances[addr] = 0;
                balances[addr] += n;
            }
        }
    }

    return balances;
}

set< set<CTxDestination> > CWallet::GetAddressGroupings()
{
    AssertLockHeld(cs_wallet); // mapWallet
    set< set<CTxDestination> > groupings;
    set<CTxDestination> grouping;

    BOOST_FOREACH(PAIRTYPE(uint256, CWalletTx) walletEntry, mapWallet)
    {
        CWalletTx *pcoin = &walletEntry.second;

        if (pcoin->vin.size() > 0)
        {
            bool any_mine = false;
            // group all input addresses with each other
            BOOST_FOREACH(CTxIn txin, pcoin->vin)
            {
                CTxDestination address;
                if(!IsMine(txin)) /* If this input isn't mine, ignore it */
                    continue;
                if(mapWallet.count(txin.prevout.hash) == 0)
                    continue;
                if(!ExtractDestination(mapWallet[txin.prevout.hash].vout[txin.prevout.n].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine)
            {
               BOOST_FOREACH(CTxOut txout, pcoin->vout)
                   if (IsChange(txout))
                   {
                       CTxDestination txoutAddr;
                       if(!ExtractDestination(txout.scriptPubKey, txoutAddr))
                           continue;
                       grouping.insert(txoutAddr);
                   }
            }
            if (grouping.size() > 0)
            {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            if (IsMine(pcoin->vout[i]))
            {
                CTxDestination address;
                if(!ExtractDestination(pcoin->vout[i].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    set< set<CTxDestination>* > uniqueGroupings; // a set of pointers to groups of addresses
    map< CTxDestination, set<CTxDestination>* > setmap;  // map addresses to the unique group containing it
    BOOST_FOREACH(set<CTxDestination> grouping, groupings)
    {
        // make a set of all the groups hit by this new group
        set< set<CTxDestination>* > hits;
        map< CTxDestination, set<CTxDestination>* >::iterator it;
        BOOST_FOREACH(CTxDestination address, grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        set<CTxDestination>* merged = new set<CTxDestination>(grouping);
        BOOST_FOREACH(set<CTxDestination>* hit, hits)
        {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        BOOST_FOREACH(CTxDestination element, *merged)
            setmap[element] = merged;
    }

    set< set<CTxDestination> > ret;
    BOOST_FOREACH(set<CTxDestination>* uniqueGrouping, uniqueGroupings)
    {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}

std::set<CTxDestination> CWallet::GetAccountAddresses(const std::string& strAccount) const
{
    LOCK(cs_wallet);
    set<CTxDestination> result;
    BOOST_FOREACH(const PAIRTYPE(CTxDestination, CAddressBookData)& item, mapAddressBook)
    {
        const CTxDestination& address = item.first;
        const string& strName = item.second.name;
        if (strName == strAccount)
            result.insert(address);
    }
    return result;
}

bool CReserveKey::GetReservedKey(CPubKey& pubkey)
{
    if (nIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveKeyFromKeyPool(nIndex, keypool);
        if (nIndex != -1)
            vchPubKey = keypool.vchPubKey;
        else {
            return false;
        }
    }
    assert(vchPubKey.IsValid());
    pubkey = vchPubKey;
    return true;
}

void CReserveKey::KeepKey()
{
    if (nIndex != -1)
        pwallet->KeepKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CReserveKey::ReturnKey()
{
    if (nIndex != -1)
        pwallet->ReturnKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CWallet::GetAllReserveKeys(set<CKeyID>& setAddress)
{
    setAddress.clear();

    if (IsWalletDataLocked()) {
        return;
    }

    CWalletDB walletdb(strWalletFile);

    LOCK2(cs_main, cs_wallet);
    BOOST_FOREACH(const int64_t& id, setKeyPool)
    {
        CKeyPool keypool;
        if (!IsCrypted()) {
            if (!walletdb.ReadPool(id, keypool))
                throw runtime_error("GetAllReserveKeyHashes(): read failed");
        } else {
            std::pair<uint256, std::vector<unsigned char>> vchCryptedSecretPair;
            if (!walletdb.ReadCryptedPool(id, vchCryptedSecretPair)) {
                throw runtime_error("ReserveKeyFromKeyPool(): read failed");
            }

            CKeyingMaterial vchSecret;
            if (!DecryptWalletDataSecret("cpool", vchCryptedSecretPair.second, vchCryptedSecretPair.first, vchSecret)) {
                // Still under the master key, which a locked wallet does not hold.
                if (IsLocked()) {
                    continue;
                }
                throw runtime_error("ReserveKeyFromKeyPool(): DecryptKeyPool failed");
            }

            DeserializeFromDecryptionOutput(vchSecret, keypool);
            if (HashWithFP(keypool) != vchCryptedSecretPair.first) {
                throw runtime_error("ReserveKeyFromKeyPool(): deserialize failed");
            }
        }
        assert(keypool.vchPubKey.IsValid());
        CKeyID keyID = keypool.vchPubKey.GetID();
        if (!HaveKey(keyID))
            throw runtime_error("GetAllReserveKeyHashes(): unknown key in key pool");
        setAddress.insert(keyID);
    }
}

void CWallet::UpdatedTransaction(const uint256 &hashTx)
{
    {
        LOCK(cs_wallet);
        // Only notify UI if this transaction is in this wallet
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(hashTx);
        if (mi != mapWallet.end()) {
            NotifyTransactionChanged(this, hashTx, CT_UPDATED);
            NotifyBalanceChanged();
        }
    }
}

void CWallet::LockCoin(COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.insert(output);
}

void CWallet::UnlockCoin(COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.erase(output);
}

void CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.clear();
}

bool CWallet::IsLockedCoin(uint256 hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    COutPoint outpt(hash, n);

    return (setLockedCoins.count(outpt) > 0);
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}


// Note Locking Operations

void CWallet::LockNote(const JSOutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    setLockedSproutNotes.insert(output);
}

void CWallet::UnlockNote(const JSOutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    setLockedSproutNotes.erase(output);
}

void CWallet::UnlockAllSproutNotes()
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    setLockedSproutNotes.clear();
}

bool CWallet::IsLockedNote(const JSOutPoint& outpt) const
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes

    return (setLockedSproutNotes.count(outpt) > 0);
}

std::vector<JSOutPoint> CWallet::ListLockedSproutNotes()
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    std::vector<JSOutPoint> vOutpts(setLockedSproutNotes.begin(), setLockedSproutNotes.end());
    return vOutpts;
}

void CWallet::LockNote(const SaplingOutPoint& output)
{
    AssertLockHeld(cs_wallet);
    setLockedSaplingNotes.insert(output);
}

void CWallet::UnlockNote(const SaplingOutPoint& output)
{
    AssertLockHeld(cs_wallet);
    setLockedSaplingNotes.erase(output);
}

void CWallet::UnlockAllSaplingNotes()
{
    AssertLockHeld(cs_wallet);
    setLockedSaplingNotes.clear();
}

bool CWallet::IsLockedNote(const SaplingOutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return (setLockedSaplingNotes.count(output) > 0);
}

std::vector<SaplingOutPoint> CWallet::ListLockedSaplingNotes()
{
    AssertLockHeld(cs_wallet);
    std::vector<SaplingOutPoint> vOutputs(setLockedSaplingNotes.begin(), setLockedSaplingNotes.end());
    return vOutputs;
}

void CWallet::LockNote(const IronwoodOutPoint& output)
{
    AssertLockHeld(cs_wallet);
    setLockedIronwoodNotes.insert(output);
}

void CWallet::UnlockNote(const IronwoodOutPoint& output)
{
    AssertLockHeld(cs_wallet);
    setLockedIronwoodNotes.erase(output);
}

void CWallet::UnlockAllIronwoodNotes()
{
    AssertLockHeld(cs_wallet);
    setLockedIronwoodNotes.clear();
}

// A note another operation already holds is left alone and not recorded, so
// Release() only ever unlocks the notes this guard locked itself.
void CNoteLockGuard::Lock(const SaplingOutPoint& op)
{
    if (pwallet->IsLockedNote(op))
        return;
    pwallet->LockNote(op);
    saplingLocked.push_back(op);
}

void CNoteLockGuard::Lock(const IronwoodOutPoint& op)
{
    if (pwallet->IsLockedNote(op))
        return;
    pwallet->LockNote(op);
    ironwoodLocked.push_back(op);
}

void CNoteLockGuard::Release()
{
    if (saplingLocked.empty() && ironwoodLocked.empty())
        return;
    LOCK2(cs_main, pwallet->cs_wallet);
    for (const auto& op : saplingLocked)
        pwallet->UnlockNote(op);
    for (const auto& op : ironwoodLocked)
        pwallet->UnlockNote(op);
    saplingLocked.clear();
    ironwoodLocked.clear();
}

bool CWallet::IsLockedNote(const IronwoodOutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return (setLockedIronwoodNotes.count(output) > 0);
}

std::vector<IronwoodOutPoint> CWallet::ListLockedIronwoodNotes()
{
    AssertLockHeld(cs_wallet);
    std::vector<IronwoodOutPoint> vOutputs(setLockedIronwoodNotes.begin(), setLockedIronwoodNotes.end());
    return vOutputs;
}

/** @} */ // end of Actions

class CAffectedKeysVisitor
{
private:
    const CKeyStore &keystore;
    std::vector<CKeyID> &vKeys;

public:
    CAffectedKeysVisitor(const CKeyStore &keystoreIn, std::vector<CKeyID> &vKeysIn) : keystore(keystoreIn), vKeys(vKeysIn) {}

    void Process(const CScript &script) {
        txnouttype type;
        std::vector<CTxDestination> vDest;
        int nRequired;
        if (ExtractDestinations(script, type, vDest, nRequired)) {
            BOOST_FOREACH(const CTxDestination &dest, vDest)
                std::visit(*this, dest);
        }
    }

    void operator()(const CKeyID &keyId) {
        if (keystore.HaveKey(keyId))
            vKeys.push_back(keyId);
    }

    void operator()(const CPubKey &key) {
        CKeyID keyId = key.GetID();
        if (keystore.HaveKey(keyId))
            vKeys.push_back(keyId);
    }

    void operator()(const CScriptID &scriptId) {
        CScript script;
        if (keystore.GetCScript(scriptId, script))
            Process(script);
    }

    void operator()(const CNoDestination &none) {}
};

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t> &mapKeyBirth) const {
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    mapKeyBirth.clear();

    // get birth times for keys with metadata
    for (std::map<CKeyID, CKeyMetadata>::const_iterator it = mapKeyMetadata.begin(); it != mapKeyMetadata.end(); it++)
        if (it->second.nCreateTime)
            mapKeyBirth[it->first] = it->second.nCreateTime;

    // map in which we'll infer heights of other keys
    CBlockIndex *pindexMax = chainActive[std::max(0, chainActive.Height() - 144)]; // the tip can be reorganised; use a 144-block safety margin
    std::map<CKeyID, CBlockIndex*> mapKeyFirstBlock;
    std::set<CKeyID> setKeys;
    GetKeys(setKeys);
    if (!pindexMax) {
        // No blockchain is loaded (offline mode), so there is no block to date
        // the remaining keys from. Give them the earliest time instead of
        // leaving them out, so a backup still includes them and a rescan from
        // that time covers the whole chain.
        BOOST_FOREACH(const CKeyID &keyid, setKeys) {
            if (mapKeyBirth.count(keyid) == 0)
                mapKeyBirth[keyid] = 1;
        }
        return;
    }
    BOOST_FOREACH(const CKeyID &keyid, setKeys) {
        if (mapKeyBirth.count(keyid) == 0)
            mapKeyFirstBlock[keyid] = pindexMax;
    }
    setKeys.clear();

    // if there are no such keys, we're done
    if (mapKeyFirstBlock.empty())
        return;

    // find first block that affects those keys, if there are any left
    std::vector<CKeyID> vAffected;
    for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); it++) {
        // iterate over all wallet transactions...
        const CWalletTx &wtx = (*it).second;
        BlockMap::const_iterator blit = mapBlockIndex.find(wtx.hashBlock);
        if (blit != mapBlockIndex.end() && chainActive.Contains(blit->second)) {
            // ... which are already in a block
            int nHeight = blit->second->nHeight;
            BOOST_FOREACH(const CTxOut &txout, wtx.vout) {
                // iterate over all their outputs
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                BOOST_FOREACH(const CKeyID &keyid, vAffected) {
                    // ... and all their affected keys
                    std::map<CKeyID, CBlockIndex*>::iterator rit = mapKeyFirstBlock.find(keyid);
                    if (rit != mapKeyFirstBlock.end() && nHeight < rit->second->nHeight)
                        rit->second = blit->second;
                }
                vAffected.clear();
            }
        }
    }

    // Extract block timestamps for those keys
    for (std::map<CKeyID, CBlockIndex*>::const_iterator it = mapKeyFirstBlock.begin(); it != mapKeyFirstBlock.end(); it++)
        mapKeyBirth[it->first] = it->second->GetBlockTime() - 7200; // block times can be 2h off
}

bool CWallet::AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    if (std::get_if<CNoDestination>(&dest))
        return false;

    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    if (!fFileBacked)
        return true;
    return WriteDestDataToDisk(dest, key, value);
}

bool CWallet::EraseDestData(const CTxDestination &dest, const std::string &key)
{
    if (!mapAddressBook[dest].destdata.erase(key))
        return false;
    if (!fFileBacked)
        return true;

    const std::string strAddress = EncodeDestination(dest);
    CWalletDB walletdb(strWalletFile);
    if (IsCrypted()) {
        // The encrypted form is stored under a secret-salted hash of (address, key);
        // recompute it to remove the matching cdestdata record.
        std::pair<std::string, std::string> addrKey = std::make_pair(strAddress, key);
        uint256 chash = HashWithFP(addrKey);
        walletdb.EraseCryptedDestData(chash);
    }
    // Also remove any plaintext form that may still be present (unencrypted wallets,
    // or records not yet migrated).
    return walletdb.EraseDestData(strAddress, key);
}

/**
 * @brief Persist a destination-data tuple, encrypting it on disk when the wallet is encrypted.
 *
 * Mirrors the crypted-with-erase pattern used for the HD chain and other records. On an encrypted
 * wallet the (address, key, value) triple is serialized, encrypted under the operational key with
 * a secret-salted IV, written as `cdestdata` keyed by HashWithFP(address, key), and the plaintext
 * `destdata` record is erased so the transparent address no longer sits in the DB key. The in-memory
 * copy in mapAddressBook stays plaintext.
 */
bool CWallet::WriteDestDataToDisk(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    if (!fFileBacked)
        return true;

    std::string strAddress = EncodeDestination(dest);

    if (!IsCrypted())
        return CWalletDB(strWalletFile).WriteDestData(strAddress, key, value);

    // Encrypted wallet: the record goes under the operational key.
    if (IsWalletDataLocked())
        return false;

    std::pair<std::string, std::string> addrKey = std::make_pair(strAddress, key);
    uint256 chash = HashWithFP(addrKey);
    std::string strAddressCopy = strAddress;
    std::string strKeyCopy = key;
    std::string strValueCopy = value;
    CKeyingMaterial vchSecret = SerializeForEncryptionInput(strAddressCopy, strKeyCopy, strValueCopy);
    std::vector<unsigned char> vchCryptedSecret;
    if (!EncryptWalletDataSecret("cdestdata", vchSecret, chash, vchCryptedSecret)) {
        LogPrintf("Encrypting dest data failed!!!\n");
        return false;
    }
    return CWalletDB(strWalletFile).WriteCryptedDestData(strAddress, key, chash, vchCryptedSecret);
}

/**
 * @brief Decrypt an on-disk `cdestdata` record back into its (address, key, value) triple.
 * @param chash Secret-salted IV/fingerprint stored with the record.
 * @param vchCryptedSecret Encrypted blob.
 * @param address,key,value[out] Decrypted destination-data triple.
 * @return true if decryption succeeds and the (address, key) fingerprint matches.
 */
bool CWallet::DecryptDestData(const uint256& chash, std::vector<unsigned char>& vchCryptedSecret,
                              std::string& address, std::string& key, std::string& value)
{
    if (IsWalletDataLocked())
        return false;

    CKeyingMaterial vchSecret;
    if (!DecryptWalletDataSecret("cdestdata", vchCryptedSecret, chash, vchSecret)) {
        LogPrintf("Decrypting dest data failed!!!\n");
        return false;
    }
    DeserializeFromDecryptionOutput(vchSecret, address, key, value);
    std::pair<std::string, std::string> addrKey = std::make_pair(address, key);
    return HashWithFP(addrKey) == chash;
}

/**
 * @brief Re-persist every in-memory destination-data tuple in encrypted form.
 *
 * Used at startup to migrate wallets that were encrypted before destdata gained an
 * encrypted-on-disk form. Each WriteDestDataToDisk call encrypts the tuple and erases
 * the matching plaintext record. No-op (returns true) unless the wallet is encrypted
 * and unlocked. Once migrated the plaintext records no longer exist.
 */
bool CWallet::MigrateDestDataToEncrypted()
{
    if (!fFileBacked || !IsCrypted() || IsWalletDataLocked())
        return true;

    LOCK(cs_wallet);
    for (std::map<CTxDestination, CAddressBookData>::iterator it = mapAddressBook.begin(); it != mapAddressBook.end(); ++it) {
        for (CAddressBookData::StringMap::iterator dit = it->second.destdata.begin(); dit != it->second.destdata.end(); ++dit) {
            if (!WriteDestDataToDisk(it->first, dit->first, dit->second))
                return false;
        }
    }
    return true;
}

/**
 * Writes the address book entries of an encrypted wallet that loaded from
 * plaintext records again, encrypted, which erases the plaintext records, then
 * rewrites the file so the plaintext is not left in its free space. Wallets
 * encrypted by earlier versions kept their shielded address book in plaintext.
 */
bool CWallet::MigrateAddressBookToEncrypted()
{
    if (!fFileBacked || !IsCrypted() || IsWalletDataLocked())
        return true;

    {
        LOCK(cs_wallet);
        if (setPlaintextAddressBook.empty() && setPlaintextZAddressBook.empty())
            return true;

        for (const CTxDestination& dest : setPlaintextAddressBook) {
            auto it = mapAddressBook.find(dest);
            if (it == mapAddressBook.end())
                continue;
            const std::string strName = it->second.name;
            const std::string strPurpose = it->second.purpose;
            if (!SetAddressBook(dest, strName, strPurpose))
                return false;
        }
        for (const libzcash::PaymentAddress& address : setPlaintextZAddressBook) {
            auto it = mapZAddressBook.find(address);
            if (it == mapZAddressBook.end())
                continue;
            const std::string strName = it->second.name;
            const std::string strPurpose = it->second.purpose;
            if (!SetZAddressBook(address, strName, strPurpose, false))
                return false;
        }
        LogPrint("sensitive", "Encrypted %u address book and %u shielded address book entries stored in plaintext\n",
            (unsigned int)setPlaintextAddressBook.size(), (unsigned int)setPlaintextZAddressBook.size());
        setPlaintextAddressBook.clear();
        setPlaintextZAddressBook.clear();
    }

    return CDB::Rewrite(strWalletFile);
}

bool CWallet::LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return true;
}

bool CWallet::GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const
{
    std::map<CTxDestination, CAddressBookData>::const_iterator i = mapAddressBook.find(dest);
    if(i != mapAddressBook.end())
    {
        CAddressBookData::StringMap::const_iterator j = i->second.destdata.find(key);
        if(j != i->second.destdata.end())
        {
            if(value)
                *value = j->second;
            return true;
        }
    }
    return false;
}

std::vector<std::string> CWallet::GetDestValues(const std::string &prefix) const
{
    LOCK(cs_wallet);
    std::vector<std::string> values;
    for (const auto &address : mapAddressBook)
    {
        for (const auto &data : address.second.destdata)
        {
            if (!data.first.compare(0, prefix.size(), prefix))
            {
                values.emplace_back(data.second);
            }
        }
    }
    return values;
}

/**
 * @brief Default constructor for CKeyPool
 * 
 * Initializes a new key pool entry with the current time as creation timestamp.
 * The public key is left uninitialized and must be set separately.
 */
CKeyPool::CKeyPool()
{
    nTime = GetTime();
}

/**
 * @brief Constructor for CKeyPool with public key
 * @param vchPubKeyIn The public key to store in this key pool entry
 * 
 * Initializes a new key pool entry with the specified public key and
 * sets the creation time to the current timestamp.
 */
CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
}

/**
 * @brief Constructor for CWalletKey with expiration time
 * @param nExpires The expiration time for this wallet key (0 for no expiration)
 * 
 * Creates a new wallet key with the specified expiration time. If nExpires is 0,
 * the key is created with no expiration (nTimeCreated = 0). Otherwise, the creation
 * time is set to the current time and expiration is set as specified.
 */
CWalletKey::CWalletKey(int64_t nExpires)
{
    nTimeCreated = (nExpires ? GetTime() : 0);
    nTimeExpires = nExpires;
}

/**
 * @brief Set the Merkle branch for this transaction within a block
 * @param block The block containing this transaction
 * 
 * Updates the transaction's block hash and calculates its Merkle branch within
 * the block. This establishes proof that the transaction is included in the
 * specified block. The function:
 * - Sets hashBlock to the block's hash
 * - Finds the transaction's position within the block
 * - Generates the Merkle branch proof for the transaction
 * 
 * If the transaction is not found in the block, the Merkle branch is cleared
 * and nIndex is set to -1, indicating an error condition.
 */
void CMerkleTx::SetMerkleBranch(const CBlock& block)
{
    CBlock blockTmp;

    // Update the tx's hashBlock
    hashBlock = block.GetHash();

    // Locate the transaction
    for (nIndex = 0; nIndex < (int)block.vtx.size(); nIndex++)
        if (block.vtx[nIndex] == *(CTransaction*)this)
            break;
    if (nIndex == (int)block.vtx.size())
    {
        vMerkleBranch.clear();
        nIndex = -1;
        LogPrintf("ERROR: SetMerkleBranch(): couldn't find tx in block\n");
    }

    // Fill in merkle branch
    vMerkleBranch = block.GetMerkleBranch(nIndex);
}

/**
 * @brief Internal function to get confirmation depth in main chain
 * @param pindexRet[out] Pointer to the block index if transaction is found
 * @return Number of confirmations (0 if not in main chain)
 * 
 * Internal implementation for checking transaction depth in the main blockchain.
 * This function locates the block containing the transaction and calculates
 * the number of confirmations based on current chain height.
 * 
 * Returns 0 if the transaction's block is not found or if the block is not
 * part of the main chain. The pindexRet parameter is set to point to the
 * block index if found.
 */
int CMerkleTx::GetDepthInMainChainINTERNAL(const CBlockIndex* &pindexRet) const
{
    if (hashBlock.IsNull() || nIndex == -1)
        return 0;
    AssertLockHeld(cs_main);

    // Find the block it claims to be in
    BlockMap::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !chainActive.Contains(pindex))
        return 0;

    // Make sure the merkle branch connects to this block
    if (!fMerkleVerified)
    {
        if (CBlock::CheckMerkleBranch(GetHash(), vMerkleBranch, nIndex) != pindex->hashMerkleRoot)
            return 0;
        fMerkleVerified = true;
    }

    pindexRet = pindex;
    return chainActive.Height() - pindex->nHeight + 1;
}

/**
 * @brief Get confirmation depth in main chain with mempool check
 * @param pindexRet[out] Pointer to the block index if transaction is found
 * @return Number of confirmations (-1 if conflicted, 0+ if confirmed/mempool)
 * 
 * Returns the number of confirmations for this transaction in the main chain.
 * This function extends GetDepthInMainChainINTERNAL by checking the mempool
 * for unconfirmed transactions.
 * 
 * Return values:
 * - Positive number: Transaction is confirmed with that many confirmations
 * - 0: Transaction is unconfirmed but in mempool
 * - -1: Transaction conflicts with blockchain (not in chain or mempool)
 */
int CMerkleTx::GetDepthInMainChain(const CBlockIndex* &pindexRet) const
{
    AssertLockHeld(cs_main);
    int nResult = GetDepthInMainChainINTERNAL(pindexRet);
    if (nResult == 0 && !mempool.exists(GetHash()))
        return -1; // Not in chain, not in mempool

    return nResult;
}

/**
 * @brief Get number of blocks until coinbase transaction matures
 * @return Number of blocks remaining until maturity (0 if not coinbase or already mature)
 * 
 * For coinbase transactions, calculates the number of blocks remaining until
 * the transaction can be spent. Takes into account both the standard coinbase
 * maturity period and any additional lock time specified in the transaction.
 * 
 * The function returns the maximum of:
 * - Remaining blocks until coinbase maturity (typically 100 blocks)
 * - Remaining blocks until unlock time (if specified)
 * 
 * Returns 0 for non-coinbase transactions or already mature coinbase transactions.
 */
int CMerkleTx::GetBlocksToMaturity() const
{
    if (!IsCoinBase())
        return 0;
    int32_t depth = GetDepthInMainChain();
    int32_t ut = UnlockTime(0);
    int32_t toMaturity = (ut - chainActive.Height()) < 0 ? 0 : ut - chainActive.Height();
    //printf("depth.%i, unlockTime.%i, toMaturity.%i\n", depth, ut, toMaturity);
    ut = (Params().CoinbaseMaturity() - depth) < 0 ? 0 : Params().CoinbaseMaturity() - depth;
    return(ut < toMaturity ? toMaturity : ut);
}

/**
 * @brief Attempt to add transaction to memory pool
 * @param fLimitFree Whether to apply free transaction limits
 * @param fRejectAbsurdFee Whether to reject transactions with absurdly high fees
 * @return true if successfully added to mempool, false otherwise
 * 
 * Attempts to add this transaction to the memory pool for network propagation.
 * The transaction goes through all standard validation checks including:
 * - Transaction format and signature validation
 * - Input availability and value checks
 * - Fee calculation and limits
 * - Script execution and consensus rule compliance
 * 
 * This function is typically used for newly created transactions before
 * broadcasting them to the network.
 */
bool CMerkleTx::AcceptToMemoryPool(bool fLimitFree, bool fRejectAbsurdFee)
{
    CValidationState state;
    return ::AcceptToMemoryPool(mempool, state, *this, fLimitFree, NULL, fRejectAbsurdFee);
}

/**
 * @brief Get address balances for the wallet GUI
 * @param balances[out] Map to store address balances (PaymentAddress -> CAmount)
 * @param minDepth Minimum confirmation depth required for notes
 * @param requireSpendingKey Whether to only include notes with spending keys
 * 
 * Calculates the balance for each shielded address in the wallet by examining
 * all confirmed transactions. This function:
 * - Filters transactions by finality, maturity, and confirmation depth
 * - Processes both Sapling and Ironwood notes
 * - Excludes spent notes from balance calculations
 * - Optionally filters by spending key availability
 * 
 * The resulting balance map is used by the GUI to display per-address balances
 * and is essential for the wallet's balance display functionality.
 * Only confirmed balances meeting the minimum depth requirement are included.
 */
//Get Address balances for the GUI
void CWallet::getZAddressBalances(std::map<libzcash::PaymentAddress, CAmount> &balances, int minDepth, bool requireSpendingKey)
{

    LOCK2(cs_main, cs_wallet);

    for (auto & item : mapWallet) {
        const CWalletTx& wtx = item.second;

        // Filter the transactions before checking for notes
        if (!CheckFinalTx(wtx) || wtx.GetBlocksToMaturity() > 0)
            continue;

        //Confirmed Balance Only
        if (wtx.GetDepthInMainChain() < minDepth)
            continue;

        for (auto & pair : wtx.mapSaplingNoteData) {
            SaplingOutPoint op = pair.first;
            const SaplingNoteData& nd = pair.second;

            if (nd.nullifier && IsSaplingSpent(*nd.nullifier)) {
                continue;
            }

            // skip notes which cannot be spent
            if (requireSpendingKey) {
                libzcash::SaplingExtendedFullViewingKey extfvk;
                if (!(GetSaplingFullViewingKey(nd.ivk, extfvk) &&
                    HaveSaplingSpendingKey(extfvk))) {
                    continue;
                }
            }

            if (!balances.count(nd.address))
                balances[nd.address] = 0;
            balances[nd.address] += CAmount(nd.value);
        }

        for (auto & pair : wtx.mapIronwoodNoteData) {
            IronwoodOutPoint op = pair.first;
            const IronwoodNoteData& nd = pair.second;

            if (nd.nullifier && IsIronwoodSpent(*nd.nullifier)) {
                continue;
            }

            // skip notes which cannot be spent
            if (requireSpendingKey) {
                libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;
                if (!(GetIronwoodFullViewingKey(nd.ivk, extfvk) &&
                    HaveIronwoodSpendingKey(extfvk))) {
                    continue;
                }
            }

            if (!balances.count(nd.address))
                balances[nd.address] = 0;
            balances[nd.address] += CAmount(nd.value);
        }
    }
}


/**
 * @brief Get Merkle path for a Sapling note
 * @param txid Transaction ID containing the note
 * @param outidx Output index of the note within the transaction
 * @param merklePath[out] The Merkle path to the note's commitment
 * @return true if Merkle path was successfully retrieved
 * 
 * Retrieves the Merkle path from a Sapling note's commitment to the Sapling
 * commitment tree root. This path is required to prove the note's inclusion
 * in the blockchain when spending it.
 */
bool CWallet::SaplingWalletGetMerklePathOfNote(const uint256 txid, int outidx, libzcash::MerklePath &merklePath) {
    return saplingWallet.GetMerklePathOfNote(txid, outidx, merklePath);
}

/**
 * @brief Calculate anchor from Merkle path and commitment
 * @param merklePath The Merkle path to validate
 * @param cmu The note commitment to verify
 * @param anchor[out] The calculated anchor (tree root)
 * @return true if anchor calculation was successful
 * 
 * Computes the Sapling tree root (anchor) by applying the provided Merkle path
 * to the given note commitment. This verifies that the commitment is properly
 * included in the tree and provides the anchor needed for spending proofs.
 */
bool CWallet::SaplingWalletGetPathRootWithCMU(libzcash::MerklePath &merklePath, uint256 cmu, uint256 &anchor) {
   return saplingWallet.GetPathRootWithCMU(merklePath, cmu, anchor);
}

/**
 * @brief Reset the Sapling wallet to initial state
 * @return true if reset was successful and written to database
 * 
 * Resets the Sapling wallet's internal state, clearing all note commitments
 * and witness information. This is typically used during wallet rebuilding
 * operations. The reset state is persisted to the database.
 */
bool CWallet::SaplingWalletReset() {
   saplingWallet.Reset();
   return CWalletDB(strWalletFile).WriteSaplingWitnesses(saplingWallet);
}

/**
 * @brief Load encrypted Sapling wallet note commitment tree from decrypted data
 * @param vchSecret The decrypted keying material containing the serialized tree data
 * @return true if tree was successfully deserialized and loaded, false on error
 * 
 * Loads the Sapling note commitment tree from previously decrypted wallet data.
 * This function is called during encrypted wallet loading to restore the Sapling
 * witness tree state. The function:
 * - Deserializes the decrypted data into the proper format
 * - Loads the tree structure using the Sapling note commitment tree loader
 * - Handles deserialization errors gracefully by returning false
 * 
 * This is used when reading encrypted wallet databases to restore the full
 * Sapling wallet state including all note witnesses and commitment tree data.
 */
bool CWallet::LoadCryptedSaplingWallet(const CKeyingMaterial& vchSecret) {

    try {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss.write((const char*)vchSecret.data(), vchSecret.size());
        ss.Rewind(vchSecret.size());
        
        auto loader = GetSaplingNoteCommitmentTreeLoader();
        ss >> loader;

    } catch (const std::exception&) {
        return false;
    }
    return true;
}

/**
 * @brief Get Merkle path for an Ironwood note
 * @param txid Transaction ID containing the note
 * @param outidx Output index of the note within the transaction
 * @param merklePath[out] The Merkle path to the note's commitment
 * @return true if Merkle path was successfully retrieved
 * 
 * Retrieves the Merkle path from an Ironwood note's commitment to the Ironwood
 * commitment tree root. This path is required to prove the note's inclusion
 * in the blockchain when spending it.
 */
bool CWallet::IronwoodWalletGetMerklePathOfNote(const uint256 txid, int outidx, libzcash::MerklePath &merklePath) {
    return ironwoodWallet.GetMerklePathOfNote(txid, outidx, merklePath);
}

/**
 * @brief Calculate anchor from Ironwood Merkle path and commitment
 * @param merklePath The Merkle path to validate
 * @param cmu The note commitment to verify
 * @param anchor[out] The calculated anchor (tree root)
 * @return true if anchor calculation was successful
 * 
 * Computes the Ironwood tree root (anchor) by applying the provided Merkle path
 * to the given note commitment. This verifies that the commitment is properly
 * included in the tree and provides the anchor needed for spending proofs.
 */
bool CWallet::IronwoodWalletGetPathRootWithCMU(libzcash::MerklePath &merklePath, uint256 cmu, uint256 &anchor) {
   return ironwoodWallet.GetPathRootWithCMU(merklePath, cmu, anchor);
}

/**
 * @brief Reset the Ironwood wallet to initial state
 * @return true if reset was successful and written to database
 * 
 * Resets the Ironwood wallet's internal state, clearing all note commitments
 * and witness information. This is typically used during wallet rebuilding
 * operations. The reset state is persisted to the database.
 */
bool CWallet::IronwoodWalletReset() {
   ironwoodWallet.Reset();
   return CWalletDB(strWalletFile).WriteIronwoodWitnesses(ironwoodWallet);
}

/**
 * @brief Load encrypted Ironwood wallet note commitment tree from decrypted data
 * @param vchSecret The decrypted keying material containing the serialized tree data
 * @return true if tree was successfully deserialized and loaded, false on error
 * 
 * Loads the Ironwood note commitment tree from previously decrypted wallet data.
 * This function is called during encrypted wallet loading to restore the Ironwood
 * witness tree state. The function:
 * - Deserializes the decrypted data into the proper format
 * - Loads the tree structure using the Ironwood note commitment tree loader
 * - Handles deserialization errors gracefully by returning false
 * 
 * This is used when reading encrypted wallet databases to restore the full
 * Ironwood wallet state including all note witnesses and commitment tree data.
 */
bool CWallet::LoadCryptedIronwoodWallet(const CKeyingMaterial& vchSecret) {

    try {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss.write((const char*)vchSecret.data(), vchSecret.size());
        ss.Rewind(vchSecret.size());
        
        auto loader = GetIronwoodNoteCommitmentTreeLoader();
        ss >> loader;

    } catch (const std::exception&) {
        return false;
    }
    return true;
}

/**
 * @brief Height of a wallet transaction's confirming block, looked up by txid
 */
int CWallet::GetTxHeightInMainChain(const uint256& hash) const {
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return 0;

    const CBlockIndex* pindexRet = nullptr;
    it->second.GetDepthInMainChain(pindexRet);
    return pindexRet ? pindexRet->nHeight : 0;
}

/**
 * @brief Find unspent notes in the wallet filtered by payment address and minimum depth
 * @param saplingEntries[out] Vector to store found Sapling note entries
 * @param ironwoodEntries[out] Vector to store found Ironwood note entries
 * @param address Payment address to filter by (empty string for all addresses)
 * @param minDepth Minimum confirmation depth required for notes
 * @param ignoreSpent Whether to exclude spent notes from results
 * @param requireSpendingKey Whether to only include notes for which we have the spending key
 * 
 * This is a convenience wrapper around the more detailed GetFilteredNotes function.
 * It handles address decoding and sets default values for ignoreLocked (false) parameters.
 */
void CWallet::GetFilteredNotes(
    std::vector<SaplingNoteEntry>& saplingEntries,
    std::vector<IronwoodNoteEntry>& ironwoodEntries,
    std::string address,
    int minDepth,
    bool ignoreSpent,
    bool requireSpendingKey,
    bool includeMemo)
{
    std::set<PaymentAddress> filterAddresses;

    if (address.length() > 0) {
        filterAddresses.insert(DecodePaymentAddress(address));
    }

    GetFilteredNotes(saplingEntries, ironwoodEntries, filterAddresses, minDepth, INT_MAX, ignoreSpent, requireSpendingKey, true, 0, 0, includeMemo);
}

/**
 * Find notes in the wallet filtered by payment addresses, min depth,
 * if the note is spent, if a spending key is required, and if the notes are locked.
 *
 * When maxNotes > 0 the function uses a streaming dual-heap selection algorithm.
 * The two heaps are strictly disjoint — every qualifying note is owned by at most
 * one heap:
 *
 *   smallestHeap  max-heap of up to (maxNotes/2) entries
 *                 Retains the N notes with the smallest values seen so far.
 *                 top() = largest-of-smallest; evicted when a cheaper note arrives.
 *
 *   largestHeap   min-heap of up to (maxNotes/2) entries
 *                 Retains the N notes with the largest values seen so far.
 *                 top() = smallest-of-largest; evicted when a pricier note arrives.
 *
 * Routing (applied in order for each qualifying note):
 *   1. smallestHeap has room               → insert into smallestHeap.
 *   2. note.value < smallestHeap.top:      → replace top in smallestHeap;
 *                                             cascade evicted top → try largestHeap.
 *   3. otherwise                           → try largestHeap directly.
 *
 * Because the heaps are disjoint, a single aggregateValue counter tracks the
 * combined total of both heaps exactly.
 *
 * Early exit: the scan stops as soon as BOTH heaps are full AND
 * aggregateValue >= minAggregateValue.  This minimises lock-hold time while
 * guaranteeing the caller's minimum value requirement is met by the working set.
 * Pass minAggregateValue=0 to disable early exit.
 */
void CWallet::GetFilteredNotes(
    std::vector<SaplingNoteEntry>& saplingEntries,
    std::vector<IronwoodNoteEntry>& ironwoodEntries,
    std::set<PaymentAddress>& filterAddresses,
    int minDepth,
    int maxDepth,
    bool ignoreSpent,
    bool requireSpendingKey,
    bool ignoreLocked,
    int maxNotes,
    CAmount minAggregateValue,
    bool includeMemo)
{
    LOCK2(cs_main, cs_wallet);

    // When maxNotes > 0 use bounded streaming selection; otherwise fall through
    // to the original unbounded path (behaviour unchanged for existing callers).
    const bool bounded = (maxNotes > 0);
    const int halfNotes = bounded ? std::max(1, maxNotes / 2) : 0;

    // ── Protocol detection ───────────────────────────────────────────────────
    // If filterAddresses is non-empty, inspect which protocols are represented
    // so we can skip entire protocol note loops when no matching address type
    // is present. When filterAddresses is empty all protocols are searched.
    bool searchSapling = true;
    bool searchIronwood = true;
    if (!filterAddresses.empty()) {
        searchSapling = false;
        searchIronwood = false;
        for (const auto& addr : filterAddresses) {
            if (std::get_if<libzcash::SaplingPaymentAddress>(&addr) != nullptr)
                searchSapling = true;
            else if (std::get_if<libzcash::IronwoodPaymentAddress>(&addr) != nullptr)
                searchIronwood = true;
            if (searchSapling && searchIronwood)
                break; // both already needed, no point checking further
        }
    }

    // ── Sapling heaps ────────────────────────────────────────────────────────
    // smallestHeap: max-heap — top() is the largest-of-the-smallest candidates.
    auto sapCmpMax = [](const SaplingNoteEntry& a, const SaplingNoteEntry& b) {
        return a.note.value() < b.note.value();
    };
    // largestHeap: min-heap — top() is the smallest-of-the-largest candidates.
    auto sapCmpMin = [](const SaplingNoteEntry& a, const SaplingNoteEntry& b) {
        return a.note.value() > b.note.value();
    };
    std::priority_queue<SaplingNoteEntry,
                        std::vector<SaplingNoteEntry>,
                        decltype(sapCmpMax)> sapSmallestHeap(sapCmpMax);
    std::priority_queue<SaplingNoteEntry,
                        std::vector<SaplingNoteEntry>,
                        decltype(sapCmpMin)> sapLargestHeap(sapCmpMin);

    // ── Ironwood heaps ────────────────────────────────────────────────────────
    auto ironCmpMax = [](const IronwoodNoteEntry& a, const IronwoodNoteEntry& b) {
        return a.note.value() < b.note.value();
    };
    auto ironCmpMin = [](const IronwoodNoteEntry& a, const IronwoodNoteEntry& b) {
        return a.note.value() > b.note.value();
    };
    std::priority_queue<IronwoodNoteEntry,
                        std::vector<IronwoodNoteEntry>,
                        decltype(ironCmpMax)> ironSmallestHeap(ironCmpMax);
    std::priority_queue<IronwoodNoteEntry,
                        std::vector<IronwoodNoteEntry>,
                        decltype(ironCmpMin)> ironLargestHeap(ironCmpMin);

    // Single aggregate tracks the combined total across all four heaps.
    CAmount aggregateValue = 0;
    // earlyExit is set when a single protocol's heaps are full AND value is met.
    // The outer mapWallet loop checks this on each iteration; the per-note inner
    // loops break out themselves once the flag is set.
    bool earlyExit = false;

    for (auto & p : mapWallet) {
        if (earlyExit) break;

        // Every use of wtx below only reads it - no copy needed. mapWallet is
        // std::map, so this reference stays valid for the rest of the iteration
        // even if something nested inserts elsewhere in the map (std::map never
        // invalidates references to elements other than the one erased).
        const CWalletTx& wtx = p.second;

        // Skip transactions that are not final or still maturing
        if (!CheckFinalTx(wtx) || wtx.GetBlocksToMaturity() > 0)
            continue;

        const CBlockIndex* pindexTxRet = nullptr;
        const int chainDepth = wtx.GetDepthInMainChain(pindexTxRet);
        const int nDepth = fUseDpowConfs
            ? komodo_dpowconfs(pindexTxRet ? pindexTxRet->nHeight : 0, chainDepth)
            : chainDepth;
        if (nDepth < minDepth || nDepth > maxDepth)
            continue;

        // ── Sapling notes ────────────────────────────────────────────────────
        if (searchSapling && !wtx.mapSaplingNoteData.empty()) {
            // rust::Vec<sapling::Output> wraps a non-copyable opaque type, so it can't
            // be held in a std::optional for a lazy fetch - fetched once per
            // transaction that has any wallet-owned Sapling note, same as before.
            // Only consumed below for a note whose cache was never populated.
            auto vOutputs = wtx.GetSaplingOutputs();

            for (auto & pair : wtx.mapSaplingNoteData) {
                if (earlyExit) break;

                SaplingOutPoint op = pair.first;
                const SaplingNoteData& nd = pair.second;

                // The wallet already knows everything needed to reconstruct this note
                // once it has been seen (set at note-discovery time, or by the
                // post-load re-derivation pass - see initalizeArcTx): address, value,
                // and (via rseed/zip212Enabled) the SaplingNote itself. Every filter
                // runs on that cached data, and a note that passes all of them is
                // built straight from the cache - no decryption at all. If that cache
                // was somehow never populated, falls back to the old behavior:
                // decrypt first, then derive the address and build the note from the
                // decrypted plaintext.
                bool haveCachedNote = nd.fNoteDataInitialized;
                SaplingPaymentAddress pa;
                if (haveCachedNote) {
                    pa = nd.address;
                    if (!(filterAddresses.empty() || filterAddresses.count(pa)))
                        continue;
                }
                if (ignoreSpent && nd.nullifier && IsSaplingSpent(*nd.nullifier))
                    continue;
                if (requireSpendingKey) {
                    libzcash::SaplingExtendedFullViewingKey extfvk;
                    if (!(GetSaplingFullViewingKey(nd.ivk, extfvk) &&
                          HaveSaplingSpendingKey(extfvk)))
                        continue;
                }
                if (ignoreLocked && IsLockedNote(op))
                    continue;

                libzcash::SaplingNote note = haveCachedNote
                    ? libzcash::SaplingNote(pa.d, pa.pk_d, nd.value, nd.rseed, nd.zip212Enabled)
                    : libzcash::SaplingNote(libzcash::diversifier_t(), uint256(), 0, uint256(), libzcash::Zip212Enabled::AfterZip212);
                if (haveCachedNote) {
                    // rcm()/cmu() only ever return whatever was cached on the note
                    // object at construction time - see the comment on
                    // SaplingNoteData::rcm - so a note built from the constructor
                    // alone would report rcm()==0 and cmu()==nullopt, silently
                    // breaking any spend built from it. Restore both from the cache.
                    note.set_cached_rcm(nd.rcm);
                    note.set_cached_cmu(nd.cmu);
                }
                std::array<unsigned char, ZC_MEMO_SIZE> memo{};

                if (!haveCachedNote) {
                    // Only a note whose cache was never populated reaches the trial
                    // decryption unconditionally - needed here for the actual Note
                    // object and address, neither of which is cached; the memo comes
                    // along for free from the same decryption.
                    auto optPlaintext = libzcash::SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[op.n], nd.ivk);
                    assert(optPlaintext != std::nullopt);
                    auto notePt = optPlaintext.value();

                    assert(nd.ivk.DeriveAddress(&pa, notePt.d));
                    if (!(filterAddresses.empty() || filterAddresses.count(pa)))
                        continue;

                    note = notePt.note(nd.ivk).value();
                    memo = notePt.memo();
                } else if (includeMemo) {
                    // The memo is the one thing not cached on the note (see
                    // SaplingNoteData) - this note has already passed every filter,
                    // so this decryption is paid at most once per note actually
                    // returned, not once per note the wallet holds.
                    auto optPlaintext = libzcash::SaplingNotePlaintext::AttemptDecryptSaplingOutput(vOutputs[op.n], nd.ivk);
                    assert(optPlaintext != std::nullopt);
                    memo = optPlaintext.value().memo();
                }

                SaplingNoteEntry entry { op, pa, note, memo, chainDepth };

                if (!bounded) {
                    saplingEntries.push_back(entry);
                    continue;
                }

                // === Streaming bounded selection (disjoint heaps) ===
                CAmount v = CAmount(note.value());

                if ((int)sapSmallestHeap.size() < halfNotes) {
                    sapSmallestHeap.push(entry);
                    aggregateValue += v;
                } else if (v < CAmount(sapSmallestHeap.top().note.value())) {
                    SaplingNoteEntry evicted = sapSmallestHeap.top();
                    CAmount evictedVal = CAmount(evicted.note.value());
                    aggregateValue -= evictedVal;
                    sapSmallestHeap.pop();
                    sapSmallestHeap.push(entry);
                    aggregateValue += v;
                    if ((int)sapLargestHeap.size() < halfNotes) {
                        sapLargestHeap.push(evicted);
                        aggregateValue += evictedVal;
                    } else if (evictedVal > CAmount(sapLargestHeap.top().note.value())) {
                        aggregateValue -= CAmount(sapLargestHeap.top().note.value());
                        sapLargestHeap.pop();
                        sapLargestHeap.push(evicted);
                        aggregateValue += evictedVal;
                    }
                } else {
                    if ((int)sapLargestHeap.size() < halfNotes) {
                        sapLargestHeap.push(entry);
                        aggregateValue += v;
                    } else if (v > CAmount(sapLargestHeap.top().note.value())) {
                        aggregateValue -= CAmount(sapLargestHeap.top().note.value());
                        sapLargestHeap.pop();
                        sapLargestHeap.push(entry);
                        aggregateValue += v;
                    }
                }

                // Early exit: Sapling heaps full AND combined aggregate satisfies requirement.
                if (minAggregateValue > 0 &&
                    (int)sapSmallestHeap.size() >= halfNotes &&
                    (int)sapLargestHeap.size() >= halfNotes &&
                    aggregateValue >= minAggregateValue) {
                    earlyExit = true;
                    break;
                }
            } // end Sapling loop
        } // end if (searchSapling)

        if (earlyExit) break;

        // ── Ironwood notes ────────────────────────────────────────────────────
        if (searchIronwood && !wtx.mapIronwoodNoteData.empty()) {
            // Same non-copyable-opaque-type constraint as vOutputs above - fetched
            // once per transaction, only consumed for an uncached note.
            auto vActions = wtx.GetIronwoodActions();

            for (auto & pair : wtx.mapIronwoodNoteData) {
                if (earlyExit) break;

                IronwoodOutPoint op = pair.first;
                const IronwoodNoteData& nd = pair.second;

                // Same cached-note fast path as the Sapling loop above: address,
                // value, and (via rho/rseed/cmx) the IronwoodNote itself are all
                // cached, so a note that passes every filter is built straight from
                // that cache with no decryption at all.
                bool haveCachedNote = nd.fNoteDataInitialized;
                libzcash::IronwoodPaymentAddress pa;
                if (haveCachedNote) {
                    pa = nd.address;
                    if (!(filterAddresses.empty() || filterAddresses.count(pa)))
                        continue;
                }
                if (ignoreSpent && nd.nullifier && IsIronwoodSpent(*nd.nullifier))
                    continue;
                if (requireSpendingKey) {
                    libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;
                    if (!(GetIronwoodFullViewingKey(nd.ivk, extfvk) &&
                          HaveIronwoodSpendingKey(extfvk)))
                        continue;
                }
                if (ignoreLocked && IsLockedNote(op))
                    continue;

                libzcash::IronwoodNote note = haveCachedNote
                    ? libzcash::IronwoodNote(pa, nd.value, nd.rho, nd.rseed, nd.cmx)
                    : libzcash::IronwoodNote(libzcash::IronwoodPaymentAddress(), 0, uint256(), uint256(), uint256());
                std::array<unsigned char, ZC_MEMO_SIZE> memo{};

                if (!haveCachedNote) {
                    // Only a note whose cache was never populated reaches the trial
                    // decryption unconditionally - needed here for the actual Note
                    // object and address, neither of which is cached; the memo comes
                    // along for free from the same decryption.
                    auto optDeserialized = IronwoodNotePlaintext::AttemptDecryptIronwoodAction(&vActions[op.n], nd.ivk);
                    assert(optDeserialized != std::nullopt);
                    auto notePt = optDeserialized.value();

                    pa = notePt.GetAddress();
                    if (!(filterAddresses.empty() || filterAddresses.count(pa)))
                        continue;

                    memo = notePt.memo();
                    note = notePt.note().value();
                } else if (includeMemo) {
                    // The memo is the one thing not cached on the note (see
                    // IronwoodNoteData) - this note has already passed every filter,
                    // so this decryption is paid at most once per note actually
                    // returned, not once per note the wallet holds.
                    auto optDeserialized = IronwoodNotePlaintext::AttemptDecryptIronwoodAction(&vActions[op.n], nd.ivk);
                    assert(optDeserialized != std::nullopt);
                    memo = optDeserialized.value().memo();
                }

                IronwoodNoteEntry entry { op, pa, note, memo, chainDepth };

                if (!bounded) {
                    ironwoodEntries.push_back(entry);
                    continue;
                }

                // === Streaming bounded selection (disjoint heaps) ===
                CAmount v = CAmount(note.value());

                if ((int)ironSmallestHeap.size() < halfNotes) {
                    ironSmallestHeap.push(entry);
                    aggregateValue += v;
                } else if (v < CAmount(ironSmallestHeap.top().note.value())) {
                    IronwoodNoteEntry evicted = ironSmallestHeap.top();
                    CAmount evictedVal = CAmount(evicted.note.value());
                    aggregateValue -= evictedVal;
                    ironSmallestHeap.pop();
                    ironSmallestHeap.push(entry);
                    aggregateValue += v;
                    if ((int)ironLargestHeap.size() < halfNotes) {
                        ironLargestHeap.push(evicted);
                        aggregateValue += evictedVal;
                    } else if (evictedVal > CAmount(ironLargestHeap.top().note.value())) {
                        aggregateValue -= CAmount(ironLargestHeap.top().note.value());
                        ironLargestHeap.pop();
                        ironLargestHeap.push(evicted);
                        aggregateValue += evictedVal;
                    }
                } else {
                    if ((int)ironLargestHeap.size() < halfNotes) {
                        ironLargestHeap.push(entry);
                        aggregateValue += v;
                    } else if (v > CAmount(ironLargestHeap.top().note.value())) {
                        aggregateValue -= CAmount(ironLargestHeap.top().note.value());
                        ironLargestHeap.pop();
                        ironLargestHeap.push(entry);
                        aggregateValue += v;
                    }
                }

                // Early exit: Ironwood heaps full AND combined aggregate satisfies requirement.
                if (minAggregateValue > 0 &&
                    (int)ironSmallestHeap.size() >= halfNotes &&
                    (int)ironLargestHeap.size() >= halfNotes &&
                    aggregateValue >= minAggregateValue) {
                    earlyExit = true;
                    break;
                }
            } // end Ironwood loop
        } // end if (searchIronwood)
    } // end mapWallet loop

    // Drain heaps into result vectors (bounded path only).
    if (bounded) {
        while (!sapSmallestHeap.empty()) { saplingEntries.push_back(sapSmallestHeap.top()); sapSmallestHeap.pop(); }
        while (!sapLargestHeap.empty())  { saplingEntries.push_back(sapLargestHeap.top());  sapLargestHeap.pop();  }
        while (!ironSmallestHeap.empty()) { ironwoodEntries.push_back(ironSmallestHeap.top()); ironSmallestHeap.pop(); }
        while (!ironLargestHeap.empty())  { ironwoodEntries.push_back(ironLargestHeap.top());  ironLargestHeap.pop();  }
    }
}


/**
 * @section Shielded Key and Address Generalizations
 * 
 * The following functions provide a unified interface for working with different
 * types of shielded addresses (Sprout, Sapling, Ironwood) through visitor pattern
 * implementations. This allows generic handling of address operations across
 * all shielded protocols supported by the wallet.
 */

/**
 * @brief Check if an incoming viewing key belongs to this wallet (Sprout addresses)
 * @param zaddr The Sprout payment address to check
 * @return true if the wallet has the corresponding viewing key
 */
bool IncomingViewingKeyBelongsToWallet::operator()(const libzcash::SproutPaymentAddress &zaddr) const
{
    return m_wallet->HaveSproutViewingKey(zaddr);
}

/**
 * @brief Check if an incoming viewing key belongs to this wallet (Sapling addresses)
 * @param zaddr The Sapling payment address to check
 * @return true if the wallet has the corresponding incoming viewing key
 */
bool IncomingViewingKeyBelongsToWallet::operator()(const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingIncomingViewingKey ivk;
    return m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk);
}

/**
 * @brief Check if an incoming viewing key belongs to this wallet (Ironwood addresses)
 * @param zaddr The Ironwood payment address to check  
 * @return true if the wallet has the corresponding incoming viewing key
 */
bool IncomingViewingKeyBelongsToWallet::operator()(const libzcash::IronwoodPaymentAddress &zaddr) const
{
    libzcash::IronwoodIncomingViewingKey ivk;
    return m_wallet->GetIronwoodIncomingViewingKey(zaddr, ivk);
}

/**
 * @brief Handle invalid address encodings
 * @param no Invalid encoding object (not used)
 * @return false (invalid encodings never belong to wallet)
 */
bool IncomingViewingKeyBelongsToWallet::operator()(const libzcash::InvalidEncoding& no) const
{
    return false;
}

/**
 * @brief Check if a payment address belongs to this wallet (Sprout addresses)
 * @param zaddr The Sprout payment address to check
 * @return true if the wallet has the spending key or viewing key for this address
 */
bool PaymentAddressBelongsToWallet::operator()(const libzcash::SproutPaymentAddress &zaddr) const
{
    return m_wallet->HaveSproutSpendingKey(zaddr) || m_wallet->HaveSproutViewingKey(zaddr);
}

/**
 * @brief Check if a payment address belongs to this wallet (Sapling addresses)
 * @param zaddr The Sapling payment address to check
 * @return true if the wallet has both the incoming viewing key and full viewing key
 */
bool PaymentAddressBelongsToWallet::operator()(const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingIncomingViewingKey ivk;

    // If we have a SaplingExtendedSpendingKey in the wallet, then we will
    // also have the corresponding SaplingFullViewingKey.
    return m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk) &&
        m_wallet->HaveSaplingFullViewingKey(ivk);
}

/**
 * @brief Check if a payment address belongs to this wallet (Ironwood addresses)
 * @param zaddr The Ironwood payment address to check
 * @return true if the wallet has both the incoming viewing key and full viewing key
 */
bool PaymentAddressBelongsToWallet::operator()(const libzcash::IronwoodPaymentAddress &zaddr) const
{
    libzcash::IronwoodIncomingViewingKey ivk;

    // If we have a IronwoodExtendedSpendingKey in the wallet, then we will
    // also have the corresponding IronwoodFullViewingKey.
    return m_wallet->GetIronwoodIncomingViewingKey(zaddr, ivk) &&
        m_wallet->HaveIronwoodFullViewingKey(ivk);
}

/**
 * @brief Handle invalid encoding for payment address ownership check
 * @param no The invalid encoding object
 * @return false (invalid encodings never belong to wallet)
 */
bool PaymentAddressBelongsToWallet::operator()(const libzcash::InvalidEncoding& no) const
{
    return false;
}

/**
 * @brief Get viewing key for Sprout payment address
 * @param zaddr The Sprout payment address
 * @return Optional ViewingKey if found, nullopt otherwise
 * 
 * Attempts to retrieve the viewing key for a Sprout address by first checking
 * for a stored viewing key, then falling back to deriving it from the spending
 * key if available.
 */
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::SproutPaymentAddress &zaddr) const
{
    libzcash::SproutViewingKey vk;
    if (!m_wallet->GetSproutViewingKey(zaddr, vk)) {
        libzcash::SproutSpendingKey k;
        if (!m_wallet->GetSproutSpendingKey(zaddr, k)) {
            return std::nullopt;
        }
        vk = k.viewing_key();
    }
    return libzcash::ViewingKey(vk);
}

/**
 * @brief Get viewing key for Sapling payment address
 * @param zaddr The Sapling payment address
 * @return Optional ViewingKey if found, nullopt otherwise
 * 
 * Retrieves the Sapling extended full viewing key for the given payment address
 * by looking up the incoming viewing key and corresponding full viewing key.
 */
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingIncomingViewingKey ivk;
    libzcash::SaplingExtendedFullViewingKey extfvk;

    if (m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk) &&
        m_wallet->GetSaplingFullViewingKey(ivk, extfvk))
    {
        return libzcash::ViewingKey(extfvk);
    } else {
        return std::nullopt;
    }
}

/**
 * @brief Get viewing key for Ironwood payment address
 * @param zaddr The Ironwood payment address
 * @return Optional ViewingKey if found, nullopt otherwise
 * 
 * Retrieves the Ironwood extended full viewing key for the given payment address
 * by looking up the incoming viewing key and corresponding full viewing key.
 */
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::IronwoodPaymentAddress &zaddr) const
{
    libzcash::IronwoodIncomingViewingKey ivk;
    libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;

    if (m_wallet->GetIronwoodIncomingViewingKey(zaddr, ivk) &&
        m_wallet->GetIronwoodFullViewingKey(ivk, extfvk))
    {
        return libzcash::ViewingKey(extfvk);
    } else {
        return std::nullopt;
    }
}

/**
 * @brief Handle invalid encoding for viewing key lookup
 * @param no The invalid encoding object
 * @return Default ViewingKey (InvalidEncoding)
 */
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::InvalidEncoding& no) const
{
    // Defaults to InvalidEncoding
    return libzcash::ViewingKey();
}

/**
 * @brief Check if wallet has spending key for Sprout address
 * @param zaddr The Sprout payment address to check
 * @return true if spending key exists in wallet
 */
bool HaveSpendingKeyForPaymentAddress::operator()(const libzcash::SproutPaymentAddress &zaddr) const
{
    return m_wallet->HaveSproutSpendingKey(zaddr);
}

/**
 * @brief Check if wallet has spending key for Sapling address
 * @param zaddr The Sapling payment address to check
 * @return true if wallet has corresponding spending key (via full viewing key)
 * 
 * Verifies that the wallet has both the incoming viewing key and full viewing key
 * for the address, which indicates a spending key exists.
 */
bool HaveSpendingKeyForPaymentAddress::operator()(const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingIncomingViewingKey ivk;
    libzcash::SaplingExtendedFullViewingKey extfvk;

    return m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk) &&
        m_wallet->GetSaplingFullViewingKey(ivk, extfvk) &&
        m_wallet->HaveSaplingSpendingKey(extfvk);
}

/**
 * @brief Check if wallet has spending key for Ironwood address
 * @param zaddr The Ironwood payment address to check
 * @return true if wallet has corresponding spending key (via full viewing key)
 * 
 * Verifies that the wallet has both the incoming viewing key and full viewing key
 * for the address, which indicates a spending key exists.
 */
bool HaveSpendingKeyForPaymentAddress::operator()(const libzcash::IronwoodPaymentAddress &zaddr) const
{
    libzcash::IronwoodIncomingViewingKey ivk;
    libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;

    return m_wallet->GetIronwoodIncomingViewingKey(zaddr, ivk) &&
        m_wallet->GetIronwoodFullViewingKey(ivk, extfvk) &&
        m_wallet->HaveIronwoodSpendingKey(extfvk);
}

/**
 * @brief Handle invalid encoding for spending key check
 * @param no The invalid encoding object
 * @return false (no spending key for invalid encoding)
 */
bool HaveSpendingKeyForPaymentAddress::operator()(const libzcash::InvalidEncoding& no) const
{
    return false;
}

/**
 * @brief Get spending key for Sprout payment address
 * @param zaddr The Sprout payment address
 * @return Optional SpendingKey if found, nullopt otherwise
 */
std::optional<libzcash::SpendingKey> GetSpendingKeyForPaymentAddress::operator()(
    const libzcash::SproutPaymentAddress &zaddr) const
{
    libzcash::SproutSpendingKey k;
    if (m_wallet->GetSproutSpendingKey(zaddr, k)) {
        return libzcash::SpendingKey(k);
    } else {
        return std::nullopt;
    }
}

/**
 * @brief Get spending key for Sapling payment address
 * @param zaddr The Sapling payment address
 * @return Optional SpendingKey if found, nullopt otherwise
 */
std::optional<libzcash::SpendingKey> GetSpendingKeyForPaymentAddress::operator()(
    const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingExtendedSpendingKey extsk;
    if (m_wallet->GetSaplingExtendedSpendingKey(zaddr, extsk)) {
        return libzcash::SpendingKey(extsk);
    } else {
        return std::nullopt;
    }
}

/**
 * @brief Get spending key for Ironwood payment address
 * @param zaddr The Ironwood payment address
 * @return Optional SpendingKey if found, nullopt otherwise
 */
std::optional<libzcash::SpendingKey> GetSpendingKeyForPaymentAddress::operator()(
    const libzcash::IronwoodPaymentAddress &zaddr) const
{
    libzcash::IronwoodExtendedSpendingKeyPirate extsk;
    if (m_wallet->GetIronwoodExtendedSpendingKey(zaddr, extsk)) {
        return libzcash::SpendingKey(extsk);
    } else {
        return std::nullopt;
    }
}

/**
 * @brief Handle invalid encoding for spending key lookup
 * @param no The invalid encoding object
 * @return Default SpendingKey (InvalidEncoding)
 */
std::optional<libzcash::SpendingKey> GetSpendingKeyForPaymentAddress::operator()(
    const libzcash::InvalidEncoding& no) const
{
    // Defaults to InvalidEncoding
    return libzcash::SpendingKey();
}

/**
 * @brief Add Sprout viewing key to wallet
 * @param vkey The Sprout viewing key to add
 * @return KeyAddResult indicating the result of the operation
 */
KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::SproutViewingKey &vkey) const {
    auto addr = vkey.address();

    if (m_wallet->HaveSproutSpendingKey(addr)) {
        return SpendingKeyExists;
    } else if (m_wallet->HaveSproutViewingKey(addr)) {
        return KeyAlreadyExists;
    } else if (m_wallet->AddSproutViewingKey(vkey)) {
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}

/**
 * @brief Add Sapling extended full viewing key to wallet
 * @param extfvk The Sapling extended full viewing key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Adds the viewing key for watch-only functionality. If a spending key already
 * exists, returns SpendingKeyExists. Also loads watch-only data for the key.
 */
KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::SaplingExtendedFullViewingKey &extfvk) const {
    SaplingIncomingViewingKey ivk;
    extfvk.fvk.DeriveIVK(&ivk);
    if (m_wallet->HaveSaplingSpendingKey(extfvk)) {
        return SpendingKeyExists;
    } else if (m_wallet->HaveSaplingFullViewingKey(ivk)) {
        return KeyAlreadyExists;
    } else if (m_wallet->AddSaplingExtendedFullViewingKey(extfvk)) {
        m_wallet->LoadSaplingWatchOnly(extfvk);
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}

/**
 * @brief Add Ironwood extended full viewing key to wallet
 * @param extfvk The Ironwood extended full viewing key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Adds the viewing key for watch-only functionality. If a spending key already
 * exists, returns SpendingKeyExists. Also loads watch-only data for the key.
 */
KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk) const {
    IronwoodIncomingViewingKey ivk;
    if (!extfvk.fvk.DeriveIVK(&ivk)) {
       return KeyNotAdded;
    }

    if (m_wallet->HaveIronwoodSpendingKey(extfvk)) {
        return SpendingKeyExists;
    } else if (m_wallet->HaveIronwoodFullViewingKey(ivk)) {
        return KeyAlreadyExists;
    } else if (m_wallet->AddIronwoodExtendedFullViewingKey(extfvk)) {
        m_wallet->LoadIronwoodWatchOnly(extfvk);
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}

/**
 * @brief Handle invalid encoding for viewing key addition
 * @param no The invalid encoding object
 * @throws JSONRPCError with RPC_INVALID_ADDRESS_OR_KEY
 */
KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::InvalidEncoding& no) const {
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid viewing key");
}

/**
 * @brief Add Sapling diversified extended full viewing key to wallet
 * @param extdfvk The Sapling diversified extended full viewing key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Adds a diversified viewing key for watch-only functionality. The function will
 * add the base viewing key if needed and then attempt to add the specific diversified address.
 */
KeyAddResult AddDiversifiedViewingKeyToWallet::operator()(const libzcash::SaplingDiversifiedExtendedFullViewingKey &extdfvk) const {
    auto extfvk = extdfvk.extfvk;
    SaplingIncomingViewingKey ivk;
    extfvk.fvk.DeriveIVK(&ivk);
    SaplingPaymentAddress addr;
    if (!ivk.DeriveAddress(&addr, extdfvk.d)) {
        return KeyNotAdded;
    }
    KeyAddResult result = KeyNotAdded;

    if (m_wallet->HaveSaplingSpendingKey(extfvk)) {
        result = SpendingKeyExists;
    } else if (m_wallet->HaveSaplingFullViewingKey(ivk)) {
        result = KeyAlreadyExists;
    } else if (m_wallet->AddSaplingExtendedFullViewingKey(extfvk)) {
        m_wallet->LoadSaplingWatchOnly(extfvk);
        result = KeyAdded;
    } else {
        return KeyNotAdded;
    }


    if (m_wallet->AddSaplingIncomingViewingKey(ivk, addr)) {
        if (result == SpendingKeyExists || result == KeyAlreadyExists) {
            return KeyExistsAddressAdded;
        } else {
            return KeyAddedAddressAdded;
        }
    }

    if (result == SpendingKeyExists || result == KeyAlreadyExists) {
        return KeyExistsAddressNotAdded;
    }

    return KeyAddedAddressNotAdded;

}

KeyAddResult AddDiversifiedViewingKeyToWallet::operator()(const libzcash::IronwoodDiversifiedExtendedFullViewingKeyPirate &extdfvk) const {
    auto extfvk = extdfvk.extfvk;

    // A key that cannot derive its IVK or the diversified address is not added,
    // as for the other adders, so a wallet import carries on with its other keys.
    IronwoodIncomingViewingKey ivk;
    if (!extfvk.fvk.DeriveIVK(&ivk)) {
        return KeyNotAdded;
    }
    KeyAddResult result = KeyNotAdded;

    IronwoodPaymentAddress addr;
    if (!extfvk.fvk.DeriveAddress(&addr, extdfvk.d)) {
        return KeyNotAdded;
    }

    if (m_wallet->HaveIronwoodSpendingKey(extfvk)) {
        result = SpendingKeyExists;
    } else if (m_wallet->HaveIronwoodFullViewingKey(ivk)) {
        result = KeyAlreadyExists;
    } else if (m_wallet->AddIronwoodExtendedFullViewingKey(extfvk)) {
        m_wallet->LoadIronwoodWatchOnly(extfvk);
        result = KeyAdded;
    } else {
        return KeyNotAdded;
    }

    // Attempt to add the incoming viewing key for the diversified address
    if (m_wallet->AddIronwoodIncomingViewingKey(ivk, addr, KeyScope::External)) {
        if (result == SpendingKeyExists || result == KeyAlreadyExists) {
            return KeyExistsAddressAdded;
        } else {
            return KeyAddedAddressAdded;
        }
    }

    if (result == SpendingKeyExists || result == KeyAlreadyExists) {
        return KeyExistsAddressNotAdded;
    }

    return KeyAddedAddressNotAdded;
}

/**
 * @brief Handle invalid encoding for diversified viewing key addition
 * @param no The invalid encoding object
 * @throws JSONRPCError with RPC_INVALID_ADDRESS_OR_KEY
 */
KeyAddResult AddDiversifiedViewingKeyToWallet::operator()(const libzcash::InvalidEncoding& no) const {
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid diversified viewing key");
}

/**
 * @brief Add Sprout spending key to wallet
 * @param sk The Sprout spending key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Imports a Sprout spending key into the wallet. Sets the creation time metadata
 * to the specified time for proper birthday handling during wallet scans.
 */
KeyAddResult AddSpendingKeyToWallet::operator()(const libzcash::SproutSpendingKey &sk) const {
    auto addr = sk.address();
    if (log){
        LogPrintPrivate("zrpc", "Importing zaddr %s...\n", EncodePaymentAddress(addr));
    }
    if (m_wallet->HaveSproutSpendingKey(addr)) {
        return KeyAlreadyExists;
    } else if (m_wallet-> AddSproutZKey(sk)) {
        m_wallet->mapSproutZKeyMetadata[addr].nCreateTime = nTime;
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}

/**
 * @brief Add Sapling extended spending key to wallet
 * @param sk The Sapling extended spending key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Imports a Sapling spending key into the wallet. Handles creation time metadata
 * based on network upgrade status - if Sapling is always active, uses the provided
 * time, otherwise uses a safe historical time before Sapling activation.
 */
KeyAddResult AddSpendingKeyToWallet::operator()(const libzcash::SaplingExtendedSpendingKey &sk) const {
    auto extfvk = sk.ToXFVK();
    SaplingIncomingViewingKey ivk;
    extfvk.fvk.DeriveIVK(&ivk);
    auto addr = sk.DefaultAddress();
    {
        if (log){
            LogPrintPrivate("zrpc", "Importing zaddr %s...\n", EncodePaymentAddress(addr));
        }
        // Don't throw error in case a key is already there
        if (m_wallet->HaveSaplingSpendingKey(extfvk)) {
            return KeyAlreadyExists;
        } else {
            if (!m_wallet-> AddSaplingZKey(sk)) {
                return KeyNotAdded;
            }

            // Sapling addresses can't have been used in transactions prior to activation.
            if (params.vUpgrades[Consensus::UPGRADE_SAPLING].nActivationHeight == Consensus::NetworkUpgrade::ALWAYS_ACTIVE) {
                m_wallet->mapSaplingSpendingKeyMetadata[ivk].nCreateTime = nTime;
            } else {
                // 154051200 seconds from epoch is Friday, 26 October 2018 00:00:00 GMT - definitely before Sapling activates
                m_wallet->mapSaplingSpendingKeyMetadata[ivk].nCreateTime = std::max((int64_t) 154051200, nTime);
            }
            if (hdKeypath) {
                m_wallet->mapSaplingSpendingKeyMetadata[ivk].hdKeypath = hdKeypath.value();
            }
            if (seedFpStr) {
                uint256 seedFp;
                seedFp.SetHex(seedFpStr.value());
                m_wallet->mapSaplingSpendingKeyMetadata[ivk].seedFp = seedFp;
            }
            return KeyAdded;
        }
    }
}

/**
 * @brief Add Ironwood extended spending key to wallet
 * @param extsk The Ironwood extended spending key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Imports an Ironwood spending key into the wallet. Handles creation time metadata
 * based on network upgrade status - if Ironwood is always active, uses the provided
 * time, otherwise uses a safe historical time before Ironwood activation.
 * Also handles HD keypath and seed fingerprint metadata if provided.
 */
KeyAddResult AddSpendingKeyToWallet::operator()(const libzcash::IronwoodExtendedSpendingKeyPirate &extsk) const {
    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt == std::nullopt){
        return KeyNotAdded;
    }
    auto extfvk = extfvkOpt.value();

    IronwoodIncomingViewingKey ivk;
    if (!extfvk.fvk.DeriveIVK(&ivk)) {
        return KeyNotAdded;
    }

    IronwoodPaymentAddress addr;
    if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
        return KeyNotAdded;
    }

    {
        if (log){
            LogPrintPrivate("zrpc", "Importing zaddr %s...\n", EncodePaymentAddress(addr));
        }
        // Don't throw error in case a key is already there
        if (m_wallet->HaveIronwoodSpendingKey(extfvk)) {
            return KeyAlreadyExists;
        } else {
            if (!m_wallet-> AddIronwoodZKey(extsk)) {
                return KeyNotAdded;
            }

            // Ironwood addresses can't have been used in transactions prior to activation.
            if (params.vUpgrades[Consensus::UPGRADE_IRONWOOD].nActivationHeight == Consensus::NetworkUpgrade::ALWAYS_ACTIVE) {
                m_wallet->mapIronwoodSpendingKeyMetadata[ivk].nCreateTime = nTime;
            } else {
                // 154051200 seconds from epoch is Friday, 26 October 2018 00:00:00 GMT - definitely before Ironwood activates
                m_wallet->mapIronwoodSpendingKeyMetadata[ivk].nCreateTime = std::max((int64_t) 154051200, nTime);
            }
            if (hdKeypath) {
                m_wallet->mapIronwoodSpendingKeyMetadata[ivk].hdKeypath = hdKeypath.value();
            }
            if (seedFpStr) {
                uint256 seedFp;
                seedFp.SetHex(seedFpStr.value());
                m_wallet->mapIronwoodSpendingKeyMetadata[ivk].seedFp = seedFp;
            }
            return KeyAdded;
        }
    }
}

/**
 * @brief Handle invalid encoding for spending key addition
 * @param no The invalid encoding object
 * @throws JSONRPCError with RPC_INVALID_ADDRESS_OR_KEY
 */
KeyAddResult AddSpendingKeyToWallet::operator()(const libzcash::InvalidEncoding& no) const {
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid spending key");
}

/**
 * @brief Add Sapling diversified extended spending key to wallet
 * @param extdsk The Sapling diversified extended spending key to add
 * @return KeyAddResult indicating the result of the operation
 * 
 * Imports a diversified Sapling spending key and attempts to add its corresponding
 * address to the wallet. The function will add the base spending key if needed
 * and then attempt to add the specific diversified address for incoming viewing.
 */
KeyAddResult AddDiversifiedSpendingKeyToWallet::operator()(const libzcash::SaplingDiversifiedExtendedSpendingKey &extdsk) const {
    auto extfvk = extdsk.extsk.ToXFVK();
    SaplingIncomingViewingKey ivk;
    extfvk.fvk.DeriveIVK(&ivk);
    SaplingPaymentAddress addr;
    if (!ivk.DeriveAddress(&addr, extdsk.d)) {
        return KeyNotAdded;
    }
    KeyAddResult result = KeyNotAdded;


    // Don't throw error in case a key is already there
    if (m_wallet->HaveSaplingSpendingKey(extfvk)) {
        result = KeyAlreadyExists;
    } else {
        if (!m_wallet-> AddSaplingZKey(extdsk.extsk)) {
            return KeyNotAdded;
        }
        result = KeyAdded;
    }

    if (m_wallet->AddSaplingIncomingViewingKey(ivk,addr)) {
        if (result == KeyAlreadyExists) {
            return KeyExistsAddressAdded;
        } else {
            return KeyAddedAddressAdded;
        }
    }

    if (result == KeyAlreadyExists) {
        return KeyExistsAddressNotAdded;
    }

    return KeyAddedAddressNotAdded;

}

/**
 * @brief Add an Ironwood diversified extended spending key to the wallet
 * @param extdsk The Ironwood diversified extended spending key to add
 * @return KeyAddResult indicating the result of the operation
 */
KeyAddResult AddDiversifiedSpendingKeyToWallet::operator()(const libzcash::IronwoodDiversifiedExtendedSpendingKeyPirate &extdsk) const {
    auto extfvkOpt = extdsk.extsk.GetXFVK();
    if (extfvkOpt == std::nullopt) {
        return KeyNotAdded;
    }
    auto extfvk = extfvkOpt.value();

    IronwoodIncomingViewingKey ivk;
    if (!extfvk.fvk.DeriveIVK(&ivk)) {
        return KeyNotAdded;
    }

    IronwoodPaymentAddress addr;
    if (!extfvk.fvk.DeriveAddress(&addr, extdsk.d)) {
        return KeyNotAdded;
    }

    KeyAddResult result = KeyNotAdded;

    // Don't throw error in case a key is already there
    if (m_wallet->HaveIronwoodSpendingKey(extfvk)) {
        result = KeyAlreadyExists;
    } else {
        if (!m_wallet->AddIronwoodZKey(extdsk.extsk)) {
            return KeyNotAdded;
        }
        result = KeyAdded;
    }

    if (m_wallet->AddIronwoodIncomingViewingKey(ivk, addr, KeyScope::External)) {
        if (result == KeyAlreadyExists) {
            return KeyExistsAddressAdded;
        } else {
            return KeyAddedAddressAdded;
        }
    }

    if (result == KeyAlreadyExists) {
        return KeyExistsAddressNotAdded;
    }

    return KeyAddedAddressNotAdded;
}

/**
 * @brief Handle invalid encoding for diversified spending key addition
 * @param no The invalid encoding object
 * @throws JSONRPCError with RPC_INVALID_ADDRESS_OR_KEY
 */
KeyAddResult AddDiversifiedSpendingKeyToWallet::operator()(const libzcash::InvalidEncoding& no) const {
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid diversified viewing key");
}
