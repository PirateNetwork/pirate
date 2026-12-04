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

#include "wallet/walletdb.h"

#include "consensus/validation.h"
#include "keystore.h"
#include "key_io.h"
#include "main.h"
#include "protocol.h"
#include "serialize.h"
#include "sync.h"
#include "util.h"
#include "utiltime.h"
#include "wallet/wallet.h"
#include "zcash/Proof.hpp"
#include "komodo_defs.h"
#include "komodo_bitcoind.h"

#include <boost/filesystem.hpp>
#include <boost/foreach.hpp>
#include <boost/scoped_ptr.hpp>
#include <boost/thread.hpp>

using namespace std;

static uint64_t nAccountingEntryNumber = 0;
static list<uint256> deadTxns;

//
// CWalletDB
//

bool CWalletDB::WriteName(const string& strAddress, const string& strName)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(make_pair(string("name"), strAddress), strName);
}

bool CWalletDB::WriteCryptedName(const string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(make_pair(string("cname"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(make_pair(string("name"), strAddress));
    return true;
}

bool CWalletDB::EraseName(const string& strAddress)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    nWalletDBUpdated++;
    return Erase(make_pair(string("name"), strAddress));
}

bool CWalletDB::EraseCryptedName(const uint256& chash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    nWalletDBUpdated++;
    return Erase(make_pair(string("cname"), chash));
}

bool CWalletDB::WritePurpose(const string& strAddress, const string& strPurpose)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(make_pair(string("purpose"), strAddress), strPurpose);
}

bool CWalletDB::WriteCryptedPurpose(const string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(make_pair(string("cpurpose"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(make_pair(string("purpose"), strAddress));
    return true;
}

bool CWalletDB::ErasePurpose(const string& strPurpose)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(make_pair(string("purpose"), strPurpose));
}

bool CWalletDB::EraseCryptedPurpose(const uint256& chash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(make_pair(string("cpurpose"), chash));
}

//Begin Shielded Address book
bool CWalletDB::WriteShieldedName(const string& strAddress, const string& strName)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(make_pair(string("zname"), strAddress), strName);
}

bool CWalletDB::WriteCryptedShieldedName(const string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(make_pair(string("czname"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(make_pair(string("zname"), strAddress));
    return true;
}

bool CWalletDB::EraseShieldedName(const string& strAddress)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);;
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    nWalletDBUpdated++;
    return Erase(make_pair(string("zname"), strAddress));
}

bool CWalletDB::EraseCryptedShieldedName(const uint256& chash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);;
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    nWalletDBUpdated++;
    return Erase(make_pair(string("czname"), chash));
}

bool CWalletDB::WriteShieldedPurpose(const string& strAddress, const string& strPurpose)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(make_pair(string("zpurpose"), strAddress), strPurpose);
}

bool CWalletDB::WriteCryptedShieldedPurpose(const string& strAddress, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(make_pair(string("czpurpose"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(make_pair(string("zpurpose"), strAddress));
    return true;
}

bool CWalletDB::EraseShieldedPurpose(const string& strPurpose)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(make_pair(string("zpurpose"), strPurpose));
}

bool CWalletDB::EraseCryptedShieldedPurpose(const uint256& chash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(make_pair(string("czpurpose"), chash));
}

//Begin Historical Wallet Tx
bool CWalletDB::WriteArcTx(uint256 hash, ArchiveTxPoint arcTxPoint, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        return WriteTxn(std::make_pair(std::string("arctx"), hash), arcTxPoint, __FUNCTION__);
    } else {
        return Write(std::make_pair(std::string("arctx"), hash), arcTxPoint);
    }
}

bool CWalletDB::WriteCryptedArcTx(uint256 txid, uint256 chash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        if (!WriteTxn(std::make_pair(std::string("carctx"), chash), vchCryptedSecret, __FUNCTION__)) {
            return false;
        }
    } else {
        if (!Write(std::make_pair(std::string("carctx"), chash), vchCryptedSecret)) {
            return false;
        }
    }

    return Erase(std::make_pair(std::string("arctx"), txid));
}

bool CWalletDB::EraseArcTx(uint256 hash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("arctx"), hash));
}

bool CWalletDB::EraseCryptedArcTx(uint256 hash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("carctx"), hash));
}

bool CWalletDB::WriteArcSaplingOp(uint256 nullifier, SaplingOutPoint op, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        if (!WriteTxn(std::make_pair(std::string("arczsop"), nullifier), op, __FUNCTION__)) {
            return false;
        }
    } else {
        if (!Write(std::make_pair(std::string("arczsop"), nullifier), op)) {
            return false;
        }
    }
    return true;
}

bool CWalletDB::WriteCryptedArcSaplingOp(uint256 nullifier, uint256 chash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        if (!WriteTxn(std::make_pair(std::string("carczsop"), chash), vchCryptedSecret, __FUNCTION__)) {
            return false;
        }
    } else {
        if (!Write(std::make_pair(std::string("carczsop"), chash), vchCryptedSecret)) {
            return false;
        }
    }

    return Erase(std::make_pair(std::string("arczsop"), nullifier));
}

bool CWalletDB::EraseArcSaplingOp(uint256 nullifier)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("arczsop"), nullifier));
}

bool CWalletDB::EraseCryptedArcSaplingOp(uint256 chash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("carczsop"), chash));
}

bool CWalletDB::WriteArcIronwoodOp(uint256 nullifier, IronwoodOutPoint op, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        if (!WriteTxn(std::make_pair(std::string("arcironop"), nullifier), op, __FUNCTION__)) {
            return false;
        }
    } else {
        if (!Write(std::make_pair(std::string("arcironop"), nullifier), op)) {
            return false;
        }
    }
    return true;
}

bool CWalletDB::WriteCryptedArcIronwoodOp(uint256 nullifier, uint256 chash, const std::vector<unsigned char>& vchCryptedSecret, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        if (!WriteTxn(std::make_pair(std::string("carcironop"), chash), vchCryptedSecret, __FUNCTION__)) {
            return false;
        }
    } else {
        if (!Write(std::make_pair(std::string("carcironop"), chash), vchCryptedSecret)) {
            return false;
        }
    }

    return Erase(std::make_pair(std::string("arcironop"), nullifier));
}

bool CWalletDB::EraseArcIronwoodOp(uint256 nullifier)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("arcironop"), nullifier));
}

bool CWalletDB::EraseCryptedArcIronwoodOp(uint256 chash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("carcironop"), chash));
}
//End Historical Wallet Tx

bool CWalletDB::WriteTx(uint256 hash, const CWalletTx& wtx, bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        return WriteTxn(std::make_pair(std::string("tx"), hash), wtx, __FUNCTION__);
    } else {
        return Write(std::make_pair(std::string("tx"), hash), wtx);
    }
}

bool CWalletDB::WriteCryptedTx(
  uint256 txid,
  uint256 hash,
  const std::vector<unsigned char>& vchCryptedSecret,
  bool txnProtected)
{
    nWalletDBUpdated++;
    if (txnProtected) {
        if (!WriteTxn(std::make_pair(std::string("ctx"), hash), vchCryptedSecret, __FUNCTION__)) {
            return false;
        }
    } else {
        if (!Write(std::make_pair(std::string("ctx"), hash), vchCryptedSecret)) {
            return false;
        }
    }

    return Erase(std::make_pair(std::string("tx"), txid));

}

bool CWalletDB::EraseTx(uint256 hash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("tx"), hash));
}

bool CWalletDB::EraseCryptedTx(uint256 hash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("ctx"), hash));
}

bool CWalletDB::WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata& keyMeta)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("keymeta"), vchPubKey), keyMeta, false))
        return false;

    // hash pubkey/privkey to accelerate wallet load
    std::vector<unsigned char> vchKey;
    vchKey.reserve(vchPubKey.size() + vchPrivKey.size());
    vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
    vchKey.insert(vchKey.end(), vchPrivKey.begin(), vchPrivKey.end());

    return Write(std::make_pair(std::string("key"), vchPubKey), std::make_pair(vchPrivKey, Hash(vchKey.begin(), vchKey.end())), false);
}

bool CWalletDB::WriteCryptedKey(const CPubKey& vchPubKey,
                                const std::vector<unsigned char>& vchCryptedSecret,
                                const uint256 chash,
                                const std::vector<unsigned char> &vchCryptedMetaDataSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("ckeymeta"), chash), vchCryptedMetaDataSecret))
        return false;

    if (!Write(std::make_pair(std::string("ckey"), chash), vchCryptedSecret, false))
        return false;
    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("key"), vchPubKey));
        Erase(std::make_pair(std::string("wkey"), vchPubKey));
        Erase(std::make_pair(std::string("keymeta"), vchPubKey));
    }
    return true;
}

bool CWalletDB::WriteCryptedZKey(const libzcash::SproutPaymentAddress & addr,
                                 const libzcash::ReceivingKey &rk,
                                 const std::vector<unsigned char>& vchCryptedSecret,
                                 const CKeyMetadata &keyMeta)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("zkeymeta"), addr), keyMeta))
        return false;

    if (!Write(std::make_pair(std::string("czkey"), addr), std::make_pair(rk, vchCryptedSecret), false))
        return false;
    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("zkey"), addr));
    }
    return true;
}

bool CWalletDB::WriteCryptedSaplingZKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk,
    const std::vector<unsigned char>& vchCryptedSecret,
    const std::vector<unsigned char>& vchCryptedMetaDataSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdated++;
    libzcash::SaplingIncomingViewingKey ivk;
    extfvk.fvk.DeriveIVK(&ivk);
    uint256 extfvkFinger = extfvk.fvk.GetFingerprint();

    if (!WriteTxn(std::make_pair(std::string("csapzkeymeta"), extfvkFinger), vchCryptedMetaDataSecret, __FUNCTION__))
        return false;

    if (!WriteTxn(std::make_pair(std::string("csapzkey"), extfvkFinger), vchCryptedSecret, __FUNCTION__, false))
        return false;

    if (fEraseUnencryptedKey)
    {
      //Update the key to something invalid before deleting it, so any if the record ends up in the slack space it contains an invalid key
        if (!WriteTxn(std::make_pair(std::string("sapzkey"), ivk), 0, __FUNCTION__))
            return false;

        Erase(std::make_pair(std::string("sapzkey"), ivk));
        Erase(std::make_pair(std::string("sapzkeymeta"), ivk));

        //Erase the extended fullviewing key record when it's corresponding spending key is added
        Erase(std::make_pair(std::string("sapextfvk"), extfvk));
        Erase(std::make_pair(std::string("csapextfvk"), extfvkFinger));
    }
    return true;
}

bool CWalletDB::WriteCryptedSaplingExtendedFullViewingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdated++;
    uint256 extfvkFinger = extfvk.fvk.GetFingerprint();

    if (!WriteTxn(std::make_pair(std::string("csapextfvk"), extfvkFinger), vchCryptedSecret, __FUNCTION__))
      return false;

    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("sapextfvk"), extfvk));
    }
    return true;
}

bool CWalletDB::WriteCryptedPrimarySaplingSpendingKey(
    const libzcash::SaplingExtendedSpendingKey &extsk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    uint256 extfvkFinger = extsk.ToXFVK().fvk.GetFingerprint();

    if (!WriteTxn(std::string("cpspendkey"), std::make_pair(extfvkFinger, vchCryptedSecret), __FUNCTION__, true)) {
        return false;
    }

    Erase(std::string("pspendkey"));

    return true;
}

bool CWalletDB::WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return WriteTxn(std::make_pair(std::string("mkey"), nID), kMasterKey, __FUNCTION__, true);
}

bool CWalletDB::WriteZKey(const libzcash::SproutPaymentAddress& addr, const libzcash::SproutSpendingKey& key, const CKeyMetadata &keyMeta)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("zkeymeta"), addr), keyMeta))
        return false;

    // pair is: tuple_key("zkey", paymentaddress) --> secretkey
    return Write(std::make_pair(std::string("zkey"), addr), key, false);
}
bool CWalletDB::WriteSaplingZKey(const libzcash::SaplingIncomingViewingKey &ivk,
                const libzcash::SaplingExtendedSpendingKey &key,
                const CKeyMetadata &keyMeta)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("sapzkeymeta"), ivk), keyMeta))
        return false;

    return Write(std::make_pair(std::string("sapzkey"), ivk), key, false);

    //Erase the extended full viewing key record when it's corresponding spending key is added
    Erase(std::make_pair(std::string("sapextfvk"), key.ToXFVK()));
}

bool CWalletDB::WriteSaplingPaymentAddress(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const libzcash::SaplingPaymentAddress &addr)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    return Write(std::make_pair(std::string("sapzaddr"), addr), ivk);
}

bool CWalletDB::WriteCryptedSaplingPaymentAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const uint256 chash,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("csapzaddr"), chash), vchCryptedSecret)) {
        return false;
    }

    return Erase(std::make_pair(std::string("sapzaddr"), addr));
}

bool CWalletDB::WriteSaplingDiversifiedAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const libzcash::SaplingIncomingViewingKey &ivk,
    const blob88 &path)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    return Write(std::make_pair(std::string("sapzdivaddr"), addr), std::make_pair(ivk, path));
}

bool CWalletDB::WriteCryptedSaplingDiversifiedAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const uint256 chash,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("csapzdivaddr"), chash), vchCryptedSecret, false)) {
        return false;
    }

    Erase(std::make_pair(std::string("sapzdivaddr"), addr));
    return true;
}

bool CWalletDB::WriteLastSaplingDiversifierUsed(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const blob88 &path)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    return Write(std::make_pair(std::string("sapzlastdiv"), ivk), path);
}

bool CWalletDB::WriteLastCryptedSaplingDiversifierUsed(
    const uint256 chash,
    const libzcash::SaplingIncomingViewingKey &ivk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("csapzlastdiv"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(std::make_pair(std::string("sapzlastdiv"), ivk));
    return true;
}

bool CWalletDB::WritePrimarySaplingSpendingKey(
    const libzcash::SaplingExtendedSpendingKey &key)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("pspendkey"), key);
}

bool CWalletDB::WriteSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("vkey"), vk), '1');
}

bool CWalletDB::EraseSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("vkey"), vk));
}

bool CWalletDB::WriteSaplingExtendedFullViewingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("sapextfvk"), extfvk), '1');
}

bool CWalletDB::EraseSaplingExtendedFullViewingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("sapextfvk"), extfvk));
}

bool CWalletDB::WriteSaplingWitnesses(const SaplingWallet& wallet)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(
            std::string("sapling_note_commitment_tree"),
            SaplingWalletNoteCommitmentTreeWriter(wallet));
}

bool CWalletDB::WriteCryptedSaplingWitnesses(const uint256 chash, const std::vector<unsigned char>& vchCryptedSecret,
                                              const uint256 legacyChash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    // Stable singleton key; the value carries the content-bound hash (AES IV + integrity
    // tag) so the record can be verified on load and rewrites overwrite in place.
    if (!Write(std::string("csaplingwitnessenc"), std::make_pair(chash, vchCryptedSecret), true))
        return false;

    // Drop the plaintext form and any pre-upgrade encrypted record (keyed by the old
    // fixed-string IV) so only the verified record remains.
    return Erase(std::string("sapling_note_commitment_tree")) &&
        Erase(std::make_pair(std::string("csaplingwitness"), legacyChash));
}

//Ironwood

bool CWalletDB::WriteIronwoodZKey(const libzcash::IronwoodIncomingViewingKey &ivk,
                const libzcash::IronwoodExtendedSpendingKeyPirate &extsk,
                const CKeyMetadata &keyMeta)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("ironzkeymeta"), ivk), keyMeta))
        return false;

    return Write(std::make_pair(std::string("ironzkey"), ivk), extsk, false);

    //Erase the extended full viewing key record when it's corresponding spending key is added
    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt != std::nullopt) {
        Erase(std::make_pair(std::string("ironextfvk"), extfvkOpt.value()));
    }
}

bool CWalletDB::WriteCryptedIronwoodZKey(
    const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk,
    const std::vector<unsigned char>& vchCryptedSecret,
    const std::vector<unsigned char>& vchCryptedMetaDataSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdated++;

    libzcash::IronwoodIncomingViewingKey ivk;
    if (!extfvk.fvk.DeriveIVK(&ivk)) {
       return false;
    }

    uint256 fvkFinger = extfvk.fvk.GetFingerprint();

    if (!WriteTxn(std::make_pair(std::string("cironzkeymeta"), fvkFinger), vchCryptedMetaDataSecret, __FUNCTION__))
        return false;

    if (!WriteTxn(std::make_pair(std::string("cironzkey"), fvkFinger), vchCryptedSecret, __FUNCTION__, false))
        return false;

    if (fEraseUnencryptedKey)
    {
      //Update the key to something invalid before deleting it, so any if the record ends up in the slack space it contains an invalid key
        if (!WriteTxn(std::make_pair(std::string("ironzkey"), ivk), 0, __FUNCTION__))
            return false;

        Erase(std::make_pair(std::string("ironzkey"), ivk));
        Erase(std::make_pair(std::string("ironzkeymeta"), ivk));

        //Erase the extended fullviewing key record when it's corresponding spending key is added
        Erase(std::make_pair(std::string("ironextfvk"), extfvk));
        Erase(std::make_pair(std::string("cironextfvk"), fvkFinger));
    }
    return true;
}



bool CWalletDB::WriteIronwoodFullViewingKey(
    const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("ironextfvk"), extfvk), '1');
}

bool CWalletDB::EraseIronwoodFullViewingKey(
    const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("ironextfvk"), extfvk));
}

bool CWalletDB::WriteCryptedIronwoodFullViewingKey(
    const libzcash::IronwoodExtendedFullViewingKeyPirate &extfvk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdated++;
    uint256 fvkFinger = extfvk.fvk.GetFingerprint();

    if (!WriteTxn(std::make_pair(std::string("cironextfvk"), fvkFinger), vchCryptedSecret, __FUNCTION__))
      return false;

    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("ironextfvk"), extfvk));
    }
    return true;
}

bool CWalletDB::WriteIronwoodPaymentAddress(
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const libzcash::IronwoodPaymentAddress &addr,
    KeyScope scope)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    // Write both IVK and scope to database
    return Write(std::make_pair(std::string("ironzaddr"), addr), std::make_pair(ivk, static_cast<uint8_t>(scope)));
}

bool CWalletDB::WriteCryptedIronwoodPaymentAddress(
    const libzcash::IronwoodPaymentAddress &addr,
    const uint256 chash,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("cironzaddr"), chash), vchCryptedSecret)) {
        return false;
    }

    return Erase(std::make_pair(std::string("ironzaddr"), addr));
}

bool CWalletDB::WriteIronwoodDiversifiedAddress(
    const libzcash::IronwoodPaymentAddress &addr,
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const blob88 &path)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    return Write(std::make_pair(std::string("ironzdivaddr"), addr), std::make_pair(ivk, path));
}

bool CWalletDB::WriteCryptedIronwoodDiversifiedAddress(
    const libzcash::IronwoodPaymentAddress &addr,
    const uint256 chash,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("cironzdivaddr"), chash), vchCryptedSecret, false)) {
        return false;
    }

    Erase(std::make_pair(std::string("ironzdivaddr"), addr));
    return true;
}


bool CWalletDB::WriteLastIronwoodDiversifierUsed(
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const blob88 &path)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    return Write(std::make_pair(std::string("ironzlastdiv"), ivk), path);
}

bool CWalletDB::WriteLastCryptedIronwoodDiversifierUsed(
    const uint256 chash,
    const libzcash::IronwoodIncomingViewingKey &ivk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("cironzlastdiv"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(std::make_pair(std::string("ironzlastdiv"), ivk));
    return true;
}

bool CWalletDB::WritePrimaryIronwoodSpendingKey(
    const libzcash::IronwoodExtendedSpendingKeyPirate &key)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("pironspendkey"), key);
}

bool CWalletDB::WriteCryptedPrimaryIronwoodSpendingKey(
    const libzcash::IronwoodExtendedSpendingKeyPirate &extsk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt == std::nullopt) {
        return false;
    }
    auto extfvk = extfvkOpt.value();

    nWalletDBUpdated++;
    uint256 extfvkFinger = extfvk.fvk.GetFingerprint();

    if (!WriteTxn(std::string("cpironspendkey"), std::make_pair(extfvkFinger, vchCryptedSecret), __FUNCTION__, true)) {
        return false;
    }

    Erase(std::string("pironspendkey"));

    return true;
}

bool CWalletDB::WriteIronwoodWitnesses(const IronwoodWallet& wallet)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(
            std::string("ironwood_note_commitment_tree"),
            IronwoodWalletNoteCommitmentTreeWriter(wallet));
}

bool CWalletDB::WriteCryptedIronwoodWitnesses(const uint256 chash, const std::vector<unsigned char>& vchCryptedSecret,
                                              const uint256 legacyChash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    // Stable singleton key; the value carries the content-bound hash (AES IV + integrity
    // tag) so the record can be verified on load and rewrites overwrite in place.
    if (!Write(std::string("cironwoodwitnessenc"), std::make_pair(chash, vchCryptedSecret), true))
        return false;

    // Drop the plaintext form and any pre-upgrade encrypted record (keyed by the old
    // fixed-string IV) so only the verified record remains.
    return Erase(std::string("ironwood_note_commitment_tree")) &&
        Erase(std::make_pair(std::string("cironwoodwitness"), legacyChash));
}

bool CWalletDB::WriteCScript(const uint160& hash, const CScript& redeemScript)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("cscript"), hash), *(const CScriptBase*)(&redeemScript), false);
}

bool CWalletDB::WriteCryptedCScript(const uint256 chash, const uint160& hash, const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;

    if (!Write(std::make_pair(std::string("ccscript"), chash), vchCryptedSecret, false)) {
        return false;
    }

    Erase(std::make_pair(std::string("cscript"), hash));
    return true;
}

bool CWalletDB::WriteWatchOnly(const CScript &dest)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("watchs"), *(const CScriptBase*)(&dest)), '1');
}

bool CWalletDB::WriteCryptedWatchOnly(const uint256 chash, const CScript &dest, const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(std::make_pair(std::string("cwatchs"), chash), vchCryptedSecret)) {
        return false;
    }

    Erase(std::make_pair(std::string("watchs"), *(const CScriptBase*)(&dest)));
    return true;
}

bool CWalletDB::EraseWatchOnly(const CScript &dest)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("watchs"), *(const CScriptBase*)(&dest)));
}

bool CWalletDB::EraseCryptedWatchOnly(const uint256 chash)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("cwatchs"), chash));
}

bool CWalletDB::WriteIsCrypted(const bool &crypted)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("iscrypted"), crypted);
}

bool CWalletDB::WriteWalletBirthday(const int& nHeight)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("walletbirthday"), nHeight);
}

bool CWalletDB::ReadWalletBirthday(int& nHeight)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Read(std::string("walletbirthday"), nHeight);
}

bool CWalletDB::WriteWalletBip39Enabled(const bool& enabled)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("walletbip39enabled"), enabled);
}

bool CWalletDB::ReadWalletBip39Enabled(bool& enabled)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Read(std::string("walletbip39enabled"), enabled);
}

bool CWalletDB::WriteBestBlock(const CBlockLocator& locator)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("bestblock"), locator);
}

bool CWalletDB::ReadBestBlock(CBlockLocator& locator)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Read(std::string("bestblock"), locator);
}

bool CWalletDB::WriteOrderPosNext(int64_t nOrderPosNext)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("orderposnext"), nOrderPosNext);
}

bool CWalletDB::WriteDefaultKey(const CPubKey& vchPubKey)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("defaultkey"), vchPubKey);
}

bool CWalletDB::WriteCryptedDefaultKey(const uint256 chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(std::string("cdefaultkey"), make_pair(chash, vchCryptedSecret))) {
        return false;
    }
    Erase(std::string("defaultkey"));
    return true;
}

bool CWalletDB::ReadPool(int64_t nPool, CKeyPool& keypool)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Read(std::make_pair(std::string("pool"), nPool), keypool);
}

bool CWalletDB::ReadCryptedPool(int64_t nPool, std::pair<uint256, std::vector<unsigned char>> &vchCryptedSecretPair)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Read(std::make_pair(std::string("cpool"), nPool), vchCryptedSecretPair);
}

bool CWalletDB::WritePool(int64_t nPool, const CKeyPool& keypool)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("pool"), nPool), keypool);
}

bool CWalletDB::WriteCryptedPool(int64_t nPool, const uint256 chash, const std::vector<unsigned char> &vchCryptedSecret)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Write(std::make_pair(std::string("cpool"), nPool), std::make_pair(chash, vchCryptedSecret))) {
        return false;
    }

    Erase(std::make_pair(std::string("pool"), nPool));
    return true;
}

bool CWalletDB::ErasePool(int64_t nPool)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    if (!Erase(std::make_pair(std::string("pool"), nPool))) {
        return false;
    }
    if (!Erase(std::make_pair(std::string("cpool"), nPool))) {
        return false;
    }
    return true;
}

bool CWalletDB::WriteMinVersion(int nVersion)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Write(std::string("minversion"), nVersion);
}

bool CWalletDB::ReadOperationalKeyMigrated()
{
    bool fMoved = false;
    return Read(std::string("operationalkeymigrated"), fMoved) && fMoved;
}

bool CWalletDB::WriteOperationalKeyMigrated()
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    nWalletDBUpdated++;
    return Write(std::string("operationalkeymigrated"), true);
}

bool CWalletDB::ListEncryptedRecords(
    const std::set<std::string>& setHashKeyedTypes,
    const std::set<std::string>& setSingleTypes,
    std::vector<std::pair<std::string, uint256>>& vHashKeyed,
    std::vector<std::string>& vSingle,
    std::vector<int64_t>& vPool)
{
    Dbc* pcursor = GetCursor();
    if (!pcursor) {
        LogPrintf("%s: error getting wallet database cursor\n", __func__);
        return false;
    }
    try {
        while (true) {
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND) {
                break;
            } else if (ret != 0) {
                pcursor->close();
                LogPrintf("%s: error reading next record from wallet database\n", __func__);
                return false;
            }

            std::string strType;
            ssKey >> strType;
            if (setHashKeyedTypes.count(strType)) {
                uint256 chash;
                ssKey >> chash;
                vHashKeyed.emplace_back(strType, chash);
            } else if (setSingleTypes.count(strType)) {
                vSingle.push_back(strType);
            } else if (strType == "cpool") {
                int64_t nIndex;
                ssKey >> nIndex;
                vPool.push_back(nIndex);
            }
        }
        pcursor->close();
    } catch (const std::exception& e) {
        pcursor->close();
        LogPrintf("%s: %s\n", __func__, e.what());
        return false;
    }
    return true;
}

bool CWalletDB::ReadEncryptedRecord(const std::string& strType, const uint256& chash, std::vector<unsigned char>& vchCryptedSecret)
{
    return Read(std::make_pair(strType, chash), vchCryptedSecret);
}

bool CWalletDB::WriteEncryptedRecord(const std::string& strType, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    nWalletDBUpdated++;
    return Write(std::make_pair(strType, chash), vchCryptedSecret);
}

bool CWalletDB::ReadEncryptedRecord(const std::string& strType, std::pair<uint256, std::vector<unsigned char>>& value)
{
    return Read(strType, value);
}

bool CWalletDB::WriteEncryptedRecord(const std::string& strType, const std::pair<uint256, std::vector<unsigned char>>& value)
{
    nWalletDBUpdated++;
    return Write(strType, value);
}

bool CWalletDB::ReadAccount(const string& strAccount, CAccount& account)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    account.SetNull();
    return Read(make_pair(string("acc"), strAccount), account);
}

bool CWalletDB::WriteAccount(const string& strAccount, const CAccount& account)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Write(make_pair(string("acc"), strAccount), account);
}

bool CWalletDB::WriteAccountingEntry(const uint64_t nAccEntryNum, const CAccountingEntry& acentry)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return Write(std::make_pair(std::string("acentry"), std::make_pair(acentry.strAccount, nAccEntryNum)), acentry);
}

bool CWalletDB::WriteAccountingEntry(const CAccountingEntry& acentry)
{
    LogPrint("sensitive", "Updating db %s\n", __func__);
    return WriteAccountingEntry(++nAccountingEntryNumber, acentry);
}

CAmount CWalletDB::GetAccountCreditDebit(const string& strAccount)
{
    list<CAccountingEntry> entries;
    ListAccountCreditDebit(strAccount, entries);

    CAmount nCreditDebit = 0;
    BOOST_FOREACH (const CAccountingEntry& entry, entries)
        nCreditDebit += entry.nCreditDebit;

    return nCreditDebit;
}

void CWalletDB::ListAccountCreditDebit(const string& strAccount, list<CAccountingEntry>& entries)
{
    return;
}


bool
ReadKeyValue(CWallet* pwallet, CDataStream& ssKey, CDataStream& ssValue,
             CWalletScanState &wss, string& strType, string& strErr)
{
    try {
        // Unserialize
        // Taking advantage of the fact that pair serialization
        // is just the two items serialized one after the other
        ssKey >> strType;

        LogPrintPrivate("walletdb", "Loading type %s\n", strType);

        //General Wallet Info
        if (strType == "hdseed") // encypted type is chdseed
        {
            uint256 seedFp;
            RawHDSeed rawSeed;
            ssKey >> seedFp;
            ssValue >> rawSeed;
            HDSeed seed(rawSeed);

            if (seed.Fingerprint() != seedFp)
            {
                strErr = "Error reading wallet database: HDSeed corrupt";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            if (!pwallet->LoadHDSeed(seed))
            {
                strErr = "Error reading wallet database: LoadHDSeed failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "hdchain") //plaintext for non-encrypted wallets
        {
            CHDChain chain;
            ssValue >> chain;
            pwallet->SetHDChain(chain, true);
        }
        else if (strType == "chdchain") //encrypted hdchain (in-memory copy is plaintext)
        {
            uint256 chash;
            ssValue >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            CHDChain chain;
            if (!pwallet->DecryptHDChain(chash, vchCryptedSecret, chain)) {
                strErr = "Error reading wallet database: DecryptHDChain failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            pwallet->SetHDChain(chain, true);
        }
        else if (strType == "destdata") //plaintext for non-encrypted wallets (migrated to cdestdata once encrypted)
        {
            std::string strAddress, strKey, strValue;
            ssKey >> strAddress;
            ssKey >> strKey;
            ssValue >> strValue;
            if (!pwallet->LoadDestData(DecodeDestination(strAddress), strKey, strValue))
            {
                strErr = "Error reading wallet database: LoadDestData failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "cdestdata") //encrypted destination data (in-memory copy is plaintext)
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            std::string strAddress, strKey, strValue;
            if (!pwallet->DecryptDestData(chash, vchCryptedSecret, strAddress, strKey, strValue)) {
                strErr = "Error reading wallet database: DecryptDestData failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            if (!pwallet->LoadDestData(DecodeDestination(strAddress), strKey, strValue))
            {
                strErr = "Error reading wallet database: LoadDestData failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "version") //no need to encrypt
        {
            ssValue >> wss.nFileVersion;
            if (wss.nFileVersion == 10300)
                wss.nFileVersion = 300;
        }
        //End general wallet data records

        //Begin Transaction Data records
        else if (strType == "orderposnext") //no need to encrypt
        {
            ssValue >> pwallet->nOrderPosNext;
        }

        else if (strType == "tx" || strType == "ctx") //ctx is encrypted tx
        {

            if (nMaxConnections > 0) {
                try
                {
                uint256 hash;
                CWalletTx wtx;

                // Record what the stored record holds, so a save rewrites the
                // transaction only once it changes. Hash it as this version would
                // write it: the note data records the writer's version, which
                // reading ignores, so the stored bytes differ after every upgrade.
                if (strType == "tx") {
                    ssKey >> hash;
                    ssValue >> wtx;
                    wtx.hashSavedRecord = CWallet::SavedRecordHash(wtx, false);
                    if (pwallet->IsCrypted()) {
                        wss.vPlaintextTxs.push_back(hash);
                    }
                    LogPrintPrivate("walletdb", "Deserializing TX %s\n", hash.ToString());
                } else {
                    uint256 chash;
                    ssKey >> chash;
                    vector<unsigned char> vchCryptedSecret;
                    ssValue >> vchCryptedSecret;

                    if (!pwallet->DecryptWalletTransaction(chash, vchCryptedSecret, hash, wtx))
                    {
                        strErr = "Error reading wallet database: DecryptWalletTransaction failed";
                        LogPrintf("Loading Error %s - %s\n", strType, strErr);
                        return false;
                    }
                    wtx.hashSavedRecord = CWallet::SavedRecordHash(wtx, true);
                }

                CValidationState state;
                auto verifier = ProofVerifier::Strict();
                // ac_public chains set at height like KMD and ZEX, will force a rescan if we dont ignore this error: bad-txns-acpublic-chain
                // there cannot be any ztx in the wallet on ac_public chains that started from block 1, so this wont affect those.
                // PIRATE fails this check for notary nodes, need exception. Triggers full rescan without it.
                if ( !(CheckTransaction(0,wtx, state, verifier, 0, 0) && (wtx.GetHash() == hash) && state.IsValid()) && (state.GetRejectReason() != "bad-txns-acpublic-chain" && state.GetRejectReason() != "bad-txns-acprivacy-chain" && state.GetRejectReason() != "bad-txns-stakingtx") )
                {
                    //fprintf(stderr, "tx failed: %s rejectreason.%s\n", wtx.GetHash().GetHex().c_str(), state.GetRejectReason().c_str());
                    // vin-empty on staking chains is error relating to a failed staking tx, that for some unknown reason did not fully erase. save them here to erase and re-add later on.
                    if ( ASSETCHAINS_STAKED != 0 && state.GetRejectReason() == "bad-txns-no-source-of-funds" )
                        deadTxns.push_back(hash);
                    return false;
                }
                // Undo serialize changes in 31600
                if (31404 <= wtx.fTimeReceivedIsTxTime && wtx.fTimeReceivedIsTxTime <= 31703)
                {
                    if (!ssValue.empty())
                    {
                        char fTmp;
                        char fUnused;
                        ssValue >> fTmp >> fUnused >> wtx.strFromAccount;
                        strErr = strprintf("LoadWallet() upgrading tx ver=%d %d '%s' %s",
                                           wtx.fTimeReceivedIsTxTime, fTmp, wtx.strFromAccount, hash.ToString());
                        LogPrintf("Loading Error %s - %s\n", strType, strErr);
                        wtx.fTimeReceivedIsTxTime = fTmp;
                    }
                    else
                    {
                        strErr = strprintf("LoadWallet() repairing tx ver=%d %s", wtx.fTimeReceivedIsTxTime, hash.ToString());
                        LogPrintf("Loading Error %s - %s\n", strType, strErr);
                        wtx.fTimeReceivedIsTxTime = 0;
                    }
                    wss.vWalletUpgrade.push_back(hash);
                }

                if (wtx.nOrderPos == -1)
                    wss.fAnyUnordered = true;

                wss.nWalletTx++;
                pwallet->AddToWallet(wtx, true, NULL, 0);
                } catch (...) {
                    strErr = strprintf("Error deserializing %s record - wallet will be rescanned", strType);
                    LogPrintf("Loading Error %s - %s\n", strType, strErr);
                    return false;
                }
            }
        }
        else if (strType == "arctx" || strType == "carctx") //carctx is encrypted arctx
        {
            //The ArchiveTxPoint structure was changed. An older version will fail
            //to deserialize and not be added to the mapArcTx, triggering a full
            //ZapWalletTxes and Rescan.
            if (nMaxConnections > 0) {
                try
                {
                    uint256 txid;
                    ArchiveTxPoint arcTxPt;
                    if (strType == "arctx") {
                        ssKey >> txid;
                        ssValue >> arcTxPt;
                        arcTxPt.hashSavedRecord = CWallet::SavedRecordHash(arcTxPt, false);
                        if (pwallet->IsCrypted()) {
                            wss.vPlaintextArcTxs.push_back(txid);
                        }
                    } else {
                        uint256 chash;
                        ssKey >> chash;
                        vector<unsigned char> vchCryptedSecret;
                        ssValue >> vchCryptedSecret;

                        if (!pwallet->DecryptWalletArchiveTransaction(chash, vchCryptedSecret, txid, arcTxPt))
                        {
                            strErr = "Error reading wallet database: DecryptWalletArchiveTransaction failed";
                            LogPrintf("Loading Error %s - %s\n", strType, strErr);
                            return false;
                        }
                        arcTxPt.hashSavedRecord = CWallet::SavedRecordHash(arcTxPt, true);
                    }

                    wss.nArcTx++;
                    pwallet->LoadArcTxs(txid, arcTxPt);
                }
                catch (...) {
                    LogPrintf("Error deserializing arctx/carctx record - will zap all transactions and rescan\n");
                    wss.fNeedZapAndRescan = true;
                }
            }

        }
        else if (strType == "arczsop" || strType == "carczsop") //carczsop is encrypted arczsop
        {
            if (nMaxConnections > 0) {
                try
                {
                    uint256 nullifier;
                    SaplingOutPoint op;
                    if (strType == "arczsop") {
                        ssKey >> nullifier;
                        ssValue >> op;
                    } else {
                        uint256 chash;
                        ssKey >> chash;
                        vector<unsigned char> vchCryptedSecret;
                        ssValue >> vchCryptedSecret;

                        if (!pwallet->DecryptArchivedSaplingOutpoint(chash, vchCryptedSecret, nullifier, op))
                        {
                            strErr = "Error reading wallet database: DecryptArchivedSaplingOutpoint failed";
                            LogPrintf("Loading Error %s - %s\n", strType, strErr);
                            return false;
                        }
                    }

                    // Record what the stored record holds, in the form it is stored in.
                    pwallet->mapArcSaplingOutPointsSaved[nullifier] = CWallet::SavedRecordHash(op, strType == "carczsop");
                    if (strType == "arczsop" && pwallet->IsCrypted()) {
                        wss.vPlaintextArcSaplingOps.push_back(nullifier);
                    }
                    pwallet->AddToArcSaplingOutPoints(nullifier, op);
                }
                catch (...) {
                    LogPrintf("Error deserializing %s record - will zap all transactions and rescan\n", strType);
                    wss.fNeedZapAndRescan = true;
                }
            }
        }
        else if (strType == "arcironop" || strType == "carcironop") //carcironop is encrypted arcironop
        {
            if (nMaxConnections > 0) {
                try
                {
                    uint256 nullifier;
                    IronwoodOutPoint op;
                    if (strType == "arcironop") {
                        ssKey >> nullifier;
                        ssValue >> op;
                    } else {
                        uint256 chash;
                        ssKey >> chash;
                        vector<unsigned char> vchCryptedSecret;
                        ssValue >> vchCryptedSecret;

                        if (!pwallet->DecryptArchivedIronwoodOutpoint(chash, vchCryptedSecret, nullifier, op))
                        {
                            strErr = "Error reading wallet database: DecryptArchivedIronwoodOutpoint failed";
                            LogPrintf("Loading Error %s - %s\n", strType, strErr);
                            return false;
                        }
                    }

                    pwallet->mapArcIronwoodOutPointsSaved[nullifier] = CWallet::SavedRecordHash(op, strType == "carcironop");
                    if (strType == "arcironop" && pwallet->IsCrypted()) {
                        wss.vPlaintextArcIronwoodOps.push_back(nullifier);
                    }
                    pwallet->AddToArcIronwoodOutPoints(nullifier, op);
                }
                catch (...) {
                    LogPrintf("Error deserializing %s record - will zap all transactions and rescan\n", strType);
                    wss.fNeedZapAndRescan = true;
                }
            }
        }
        //End transaction data records

        //Begin t-address data records
        else if (strType == "name")
        {
            string strAddress;
            ssKey >> strAddress;
            const CTxDestination dest = DecodeDestination(strAddress);
            ssValue >> pwallet->mapAddressBook[dest].name;
            if (pwallet->IsCrypted() && IsValidDestination(dest)) {
                pwallet->setPlaintextAddressBook.insert(dest);
            }
        }
        else if (strType =="cname")
        {
            string strAddress;
            string strName;
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->DecryptAddressBookEntry(strType, chash, vchCryptedSecret, strAddress, strName)) {
                strErr = "Error reading wallet database: DecryptAddressBookEntry failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            if (strName == "None")
                strName = "";

            pwallet->mapAddressBook[DecodeDestination(strAddress)].name = strName;
        }
        else if (strType == "purpose")
        {
            string strAddress;
            ssKey >> strAddress;
            const CTxDestination dest = DecodeDestination(strAddress);
            ssValue >> pwallet->mapAddressBook[dest].purpose;
            if (pwallet->IsCrypted() && IsValidDestination(dest)) {
                pwallet->setPlaintextAddressBook.insert(dest);
            }
        }
        else if (strType =="cpurpose")
        {
          string strAddress;
          string strPurpose;
          uint256 chash;
          ssKey >> chash;
          vector<unsigned char> vchCryptedSecret;
          ssValue >> vchCryptedSecret;

          if (!pwallet->DecryptAddressBookEntry(strType, chash, vchCryptedSecret, strAddress, strPurpose)) {
              strErr = "Error reading wallet database: DecryptAddressBookEntry failed";
              LogPrintf("Loading Error %s - %s\n", strType, strErr);
              return false;
          }
          if (strPurpose == "None")
              strPurpose = "";

          pwallet->mapAddressBook[DecodeDestination(strAddress)].purpose = strPurpose;
        }
        else if (strType == "watchs")
        {
            CScript script;
            ssKey >> *(CScriptBase*)(&script);
            char fYes;
            ssValue >> fYes;
            if (fYes == '1')
                pwallet->LoadWatchOnly(script);

            // Watch-only addresses have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "cwatchs")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadCryptedWatchOnly(chash, vchCryptedSecret)) {
                strErr = "Error reading wallet database: LoadCryptedWatchOnly failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            // Watch-only addresses have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "cscript")
        {
            uint160 hash;
            ssKey >> hash;
            CScript script;
            ssValue >> *(CScriptBase*)(&script);

            if (!pwallet->LoadCScript(script))
            {
                strErr = "Error reading wallet database: LoadCScript failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "ccscript")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadCryptedCScript(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedCScript failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "key" || strType == "wkey") //encrypt type of key is ckey
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            if (!vchPubKey.IsValid())
            {
                strErr = "Error reading wallet database: CPubKey corrupt";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            CKey key;
            CPrivKey pkey;
            uint256 hash;

            if (strType == "key")
            {
                wss.nKeys++;
                ssValue >> pkey;
            } else {
                CWalletKey wkey;
                ssValue >> wkey;
                pkey = wkey.vchPrivKey;
            }

            // Old wallets store keys as "key" [pubkey] => [privkey]
            // ... which was slow for wallets with lots of keys, because the public key is re-derived from the private key
            // using EC operations as a checksum.
            // Newer wallets store keys as "key"[pubkey] => [privkey][hash(pubkey,privkey)], which is much faster while
            // remaining backwards-compatible.
            try
            {
                ssValue >> hash;
            }
            catch (...) {}

            bool fSkipCheck = false;

            if (!hash.IsNull())
            {
                // hash pubkey/privkey to accelerate wallet load
                std::vector<unsigned char> vchKey;
                vchKey.reserve(vchPubKey.size() + pkey.size());
                vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
                vchKey.insert(vchKey.end(), pkey.begin(), pkey.end());

                if (Hash(vchKey.begin(), vchKey.end()) != hash)
                {
                    strErr = "Error reading wallet database: CPubKey/CPrivKey corrupt";
                    LogPrintf("Loading Error %s - %s\n", strType, strErr);
                    return false;
                }

                fSkipCheck = true;
            }

            if (!key.Load(pkey, vchPubKey, fSkipCheck))
            {
                strErr = "Error reading wallet database: CPrivKey corrupt";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            if (!pwallet->LoadKey(key, vchPubKey))
            {
                strErr = "Error reading wallet database: LoadKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "ckey") //ckey is encrypt key (transparent)
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            wss.nCKeys++;

            if (!pwallet->LoadCryptedKey(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "keymeta")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;
            wss.nKeyMeta++;

            pwallet->LoadKeyMetadata(vchPubKey, keyMeta);

            // find earliest key creation time, as wallet birthday
            if (!pwallet->nTimeFirstKey ||
                (keyMeta.nCreateTime < pwallet->nTimeFirstKey))
                pwallet->nTimeFirstKey = keyMeta.nCreateTime;
        }

        else if (strType == "ckeymeta")
        {
            CKeyMetadata keyMeta;
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            wss.nKeyMeta++;

            pwallet->LoadCryptedKeyMetadata(chash, vchCryptedSecret, keyMeta);

            // find earliest key creation time, as wallet birthday
            if (!pwallet->nTimeFirstKey ||
                (keyMeta.nCreateTime < pwallet->nTimeFirstKey))
                pwallet->nTimeFirstKey = keyMeta.nCreateTime;
        }

        else if (strType == "defaultkey")
        {
            ssValue >> pwallet->vchDefaultKey;
        }
        else if (strType == "cdefaultkey")
        {
            CPubKey vchPubKey;
            uint256 chash;
            ssValue >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->DecryptDefaultKey(chash, vchCryptedSecret, vchPubKey)) {
              strErr = "Error reading wallet database: DecryptDefaultKey failed";
              LogPrintf("Loading Error %s - %s\n", strType, strErr);
              return false;
            }

            pwallet->vchDefaultKey = vchPubKey;
        }
        else if (strType == "pool")
        {
            int64_t nIndex;
            ssKey >> nIndex;
            CKeyPool keypool;
            ssValue >> keypool;
            pwallet->setKeyPool.insert(nIndex);

            // If no metadata exists yet, create a default with the pool key's
            // creation time. Note that this may be overwritten by actually
            // stored metadata for that key later, which is fine.
            CKeyID keyid = keypool.vchPubKey.GetID();
            if (pwallet->mapKeyMetadata.count(keyid) == 0)
                pwallet->mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);
        }
        //End transparent data records


        //Sapling Address data
        else if (strType == "zname")
        {
            string strAddress;
            ssKey >> strAddress;
            const libzcash::PaymentAddress address = DecodePaymentAddress(strAddress);
            ssValue >> pwallet->mapZAddressBook[address].name;
            if (pwallet->IsCrypted() && IsValidPaymentAddress(address)) {
                pwallet->setPlaintextZAddressBook.insert(address);
            }
        }
        else if (strType =="czname")
        {
            string strAddress;
            string strName;
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->DecryptAddressBookEntry(strType, chash, vchCryptedSecret, strAddress, strName)) {
                strErr = "Error reading wallet database: DecryptAddressBookEntry failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            if (strName == "None")
                strName = "";

            pwallet->mapZAddressBook[DecodePaymentAddress(strAddress)].name = strName;
        }
        else if (strType == "zpurpose")
        {
            string strAddress;
            ssKey >> strAddress;
            const libzcash::PaymentAddress address = DecodePaymentAddress(strAddress);
            ssValue >> pwallet->mapZAddressBook[address].purpose;
            if (pwallet->IsCrypted() && IsValidPaymentAddress(address)) {
                pwallet->setPlaintextZAddressBook.insert(address);
            }
        }
        else if (strType =="czpurpose")
        {
          string strAddress;
          string strPurpose;
          uint256 chash;
          ssKey >> chash;
          vector<unsigned char> vchCryptedSecret;
          ssValue >> vchCryptedSecret;

          if (!pwallet->DecryptAddressBookEntry(strType, chash, vchCryptedSecret, strAddress, strPurpose)) {
              strErr = "Error reading wallet database: DecryptAddressBookEntry failed";
              LogPrintf("Loading Error %s - %s\n", strType, strErr);
              return false;
          }
          if (strPurpose == "None")
              strPurpose = "";

          pwallet->mapZAddressBook[DecodePaymentAddress(strAddress)].purpose = strPurpose;
        }
        else if (strType == "sapzkey")
        {
            libzcash::SaplingIncomingViewingKey ivk;
            ssKey >> ivk;
            libzcash::SaplingExtendedSpendingKey key;
            ssValue >> key;

            if (!pwallet->LoadSaplingZKey(key))
            {
                strErr = "Error reading wallet database: LoadSaplingZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(key.DefaultAddress());
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[key.DefaultAddress()].name = "Sapling";
                pwallet->mapZAddressBook[key.DefaultAddress()].purpose = "unknown";
            }

            // Also register the internal (change) address in the address book so
            // the Qt model can display it with scope "Change" on startup.
            libzcash::SaplingPaymentAddress internalAddr;
            if (key.ToXFVK().DefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Sapling";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            //add checks for integrity
            wss.nSaplingKeys++;
        }
        else if (strType == "csapzkey")
        {
            uint256 extfvkFinger;
            ssKey >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            libzcash::SaplingExtendedFullViewingKey extfvk;
            wss.nCSaplingKeys++;

            if (!pwallet->LoadCryptedSaplingZKey(extfvkFinger, vchCryptedSecret, extfvk))
            {
                strErr = "Error reading wallet database: LoadCryptedSaplingZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(extfvk.DefaultAddress());
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[extfvk.DefaultAddress()].name = "Sapling";
                pwallet->mapZAddressBook[extfvk.DefaultAddress()].purpose = "unknown";
            }

            // Also register the internal (change) address.
            libzcash::SaplingPaymentAddress internalAddr;
            if (extfvk.DefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Sapling";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            wss.fIsEncrypted = true;
        }
        else if (strType == "sapextfvk")
        {
            libzcash::SaplingExtendedFullViewingKey extfvk;
            ssKey >> extfvk;
            char fYes;
            ssValue >> fYes;
            if (fYes == '1') {
                if(!pwallet->LoadSaplingFullViewingKey(extfvk))
                {
                    strErr = "Error reading wallet database: LoadSaplingFullViewingKey failed";
                    LogPrintf("Loading Error %s - %s\n", strType, strErr);
                    return false;
                }
                if(!pwallet->LoadSaplingWatchOnly(extfvk))
                {
                    strErr = "Error reading wallet database: LoadSaplingWatchOnly failed";
                    LogPrintf("Loading Error %s - %s\n", strType, strErr);
                    return false;
                }
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(extfvk.DefaultAddress());
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[extfvk.DefaultAddress()].name = "Sapling";
                pwallet->mapZAddressBook[extfvk.DefaultAddress()].purpose = "unknown";
            }

            // Also register the internal (change) address.
            libzcash::SaplingPaymentAddress internalAddr;
            if (extfvk.DefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Sapling";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            // Viewing keys have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "csapextfvk")
        {
            uint256 extfvkFinger;
            ssKey >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            libzcash::SaplingExtendedFullViewingKey extfvk;
            if (!pwallet->LoadCryptedSaplingExtendedFullViewingKey(extfvkFinger, vchCryptedSecret, extfvk))
            {
                strErr = "Error reading wallet database: LoadCryptedSaplingExtendedFullViewingKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            pwallet->LoadSaplingWatchOnly(extfvk);

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(extfvk.DefaultAddress());
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[extfvk.DefaultAddress()].name = "Sapling";
                pwallet->mapZAddressBook[extfvk.DefaultAddress()].purpose = "unknown";
            }

            // Also register the internal (change) address.
            libzcash::SaplingPaymentAddress internalAddr;
            if (extfvk.DefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Sapling";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            // Viewing keys have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "sapzkeymeta")
        {
            libzcash::SaplingIncomingViewingKey ivk;
            ssKey >> ivk;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;

            wss.nSaplingKeyMeta++;

            pwallet->LoadSaplingZKeyMetadata(ivk, keyMeta);
        }
        else if (strType == "csapzkeymeta")
        {
            uint256 extfvkFinger;
            ssKey >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            wss.nCSaplingKeyMeta++;

            pwallet->mapTempHoldCryptedSaplingMetadata[extfvkFinger] = vchCryptedSecret;
        }
        else if (strType == "sapzaddr")
        {
            libzcash::SaplingPaymentAddress addr;
            ssKey >> addr;
            libzcash::SaplingIncomingViewingKey ivk;
            ssValue >> ivk;

            wss.nSaplingAddrs++;

            if (!pwallet->LoadSaplingPaymentAddress(addr, ivk))
            {
                strErr = "Error reading wallet database: LoadSaplingPaymentAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Sapling";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }
        }
        else if (strType == "csapzaddr")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            libzcash::SaplingPaymentAddress addr;

            wss.nCSaplingAddrs++;

            if (!pwallet->LoadCryptedSaplingPaymentAddress(chash, vchCryptedSecret, addr))
            {
                strErr = "Error reading wallet database: LoadCryptedSaplingPaymentAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Sapling";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }
        }
        else if (strType == "sapzdivaddr")
        {
            libzcash::SaplingPaymentAddress addr;
            ssKey >> addr;
            SaplingDiversifierPath dPath;
            ssValue >> dPath;

            if (!pwallet->LoadSaplingDiversifiedAddress(addr, dPath.first, dPath.second))
            {
                strErr = "Error reading wallet database: LoadSaplingDiversifiedAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "csapzdivaddr")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadCryptedSaplingDiversifiedAddress(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedSaplingDiversifiedAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "pspendkey")
        {
            libzcash::SaplingExtendedSpendingKey key;
            ssValue >> key;

            pwallet->primarySaplingSpendingKey = key;
        }
        else if (strType == "cpspendkey")
        {
            uint256 extfvkFinger;
            ssValue >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadCryptedPrimarySaplingSpendingKey(extfvkFinger, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedPrimarySaplingSpendingKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }

        else if (strType == "sapzlastdiv")
        {
            libzcash::SaplingIncomingViewingKey ivk;
            ssKey >> ivk;
            blob88 path;
            ssValue >> path;

            if (!pwallet->LoadLastSaplingDiversifierUsed(ivk, path))
            {
                strErr = "Error reading wallet database: LoadLastSaplingDiversifierUsed failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "csapzlastdiv")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadLastCryptedSaplingDiversifierUsed(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadLastSaplingDiversifierUsed failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "sapling_note_commitment_tree")
        {
            auto loader = pwallet->GetSaplingNoteCommitmentTreeLoader();
            ssValue >> loader;
        }
        else if (strType == "csaplingwitness") //legacy pre-integrity-check format (migrates to csaplingwitnessenc on next SetBestChain)
        {
            uint256 chash;
            ssKey >> chash;
            std::vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            
            CKeyingMaterial vchSecret;
            if (!pwallet->DecryptWalletDataSecret(strType, vchCryptedSecret, chash, vchSecret)) {
                strErr = "Error reading wallet database: Failed to decrypt Sapling witness tree";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            
            if (!pwallet->LoadCryptedSaplingWallet(vchSecret)) {
                strErr = "Error reading wallet database: LoadCryptedSaplingWalletWitness failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "csaplingwitnessenc") //content-verified format: value = (chash, ciphertext)
        {
            std::pair<uint256, std::vector<unsigned char>> value;
            ssValue >> value;
            const uint256& chash = value.first;
            const std::vector<unsigned char>& vchCryptedSecret = value.second;
            
            CKeyingMaterial vchSecret;
            if (!pwallet->DecryptSaplingWitnessTree(chash, vchCryptedSecret, vchSecret)) {
                strErr = "Error reading wallet database: Failed to decrypt or verify Sapling witness tree";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            
            if (!pwallet->LoadCryptedSaplingWallet(vchSecret)) {
                strErr = "Error reading wallet database: LoadCryptedSaplingWalletWitness failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }

        else if (strType == "ironzkey")
        {
            libzcash::IronwoodIncomingViewingKey ivk;
            ssKey >> ivk;
            libzcash::IronwoodExtendedSpendingKeyPirate key;
            ssValue >> key;

            if (!pwallet->LoadIronwoodZKey(key))
            {
                strErr = "Error reading wallet database: LoadIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }


            auto extfvkOpt = key.GetXFVK();
            if (extfvkOpt == std::nullopt) {
                strErr = "Error reading wallet database: LoadIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            auto extfvk = extfvkOpt.value();

            libzcash::IronwoodPaymentAddress addr;
            if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
                strErr = "Error reading wallet database: LoadIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }


            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Ironwood";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }

            // Also register the internal (change) address in the address book so
            // the Qt model can display it with scope "Change" on startup.
            libzcash::IronwoodPaymentAddress internalAddr;
            if (extfvk.fvk.DeriveDefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Ironwood";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            //add checks for integrity
            wss.nIronwoodKeys++;
        }
        else if (strType == "cironzkey")
        {
            uint256 extfvkFinger;
            ssKey >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;
            wss.nCIronwoodKeys++;

            if (!pwallet->LoadCryptedIronwoodZKey(extfvkFinger, vchCryptedSecret, extfvk))
            {
                strErr = "Error reading wallet database: LoadCryptedIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            libzcash::IronwoodPaymentAddress addr;
            if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
                strErr = "Error reading wallet database: LoadIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Ironwood";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }

            // Also register the internal (change) address.
            libzcash::IronwoodPaymentAddress internalAddr;
            if (extfvk.fvk.DeriveDefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Ironwood";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            wss.fIsEncrypted = true;
        }
        else if (strType == "ironextfvk")
        {
            libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;
            ssKey >> extfvk;
            char fYes;
            ssValue >> fYes;
            if (fYes == '1') {
                if(!pwallet->LoadIronwoodFullViewingKey(extfvk))
                {
                    strErr = "Error reading wallet database: LoadIronwoodFullViewingKey failed";
                    LogPrintf("Loading Error %s - %s\n", strType, strErr);
                    return false;
                }
                if(!pwallet->LoadIronwoodWatchOnly(extfvk))
                {
                    strErr = "Error reading wallet database: LoadIronwoodWatchOnly failed";
                    LogPrintf("Loading Error %s - %s\n", strType, strErr);
                    return false;
                }
            }

            libzcash::IronwoodPaymentAddress addr;
            if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
                strErr = "Error reading wallet database: LoadIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Ironwood";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }

            // Also register the internal (change) address.
            libzcash::IronwoodPaymentAddress internalAddr;
            if (extfvk.fvk.DeriveDefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Ironwood";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            // Viewing keys have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "cironextfvk")
        {
            uint256 extfvkFinger;
            ssKey >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            libzcash::IronwoodExtendedFullViewingKeyPirate extfvk;
            if (!pwallet->LoadCryptedIronwoodExtendedFullViewingKey(extfvkFinger, vchCryptedSecret, extfvk))
            {
                strErr = "Error reading wallet database: LoadCryptedIronwoodExtendedFullViewingKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            libzcash::IronwoodPaymentAddress addr;
            if (!extfvk.fvk.DeriveDefaultAddress(&addr)) {
                strErr = "Error reading wallet database: LoadIronwoodZKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            pwallet->LoadIronwoodWatchOnly(extfvk);

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Ironwood";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }

            // Also register the internal (change) address.
            libzcash::IronwoodPaymentAddress internalAddr;
            if (extfvk.fvk.DeriveDefaultAddressInternal(&internalAddr)) {
                auto ri = pwallet->mapZAddressBook.find(internalAddr);
                if (ri == pwallet->mapZAddressBook.end()) {
                    pwallet->mapZAddressBook[internalAddr].name = "Ironwood";
                    pwallet->mapZAddressBook[internalAddr].purpose = "unknown";
                }
            }

            // Viewing keys have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "ironzkeymeta")
        {
            libzcash::IronwoodIncomingViewingKey ivk;
            ssKey >> ivk;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;

            wss.nIronwoodKeyMeta++;

            pwallet->LoadIronwoodZKeyMetadata(ivk, keyMeta);
        }
        else if (strType == "cironzkeymeta")
        {
            uint256 extfvkFinger;
            ssKey >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            wss.nCIronwoodKeyMeta++;

            pwallet->mapTempHoldCryptedIronwoodMetadata[extfvkFinger] = vchCryptedSecret;
        }
        else if (strType == "ironzaddr")
        {
            libzcash::IronwoodPaymentAddress addr;
            ssKey >> addr;
            libzcash::IronwoodIncomingViewingKey ivk;
            KeyScope scope = KeyScope::External;
            
            // Save original value data before attempting to read
            CDataStream ssValueCopy(ssValue);
            
            // Try to read new format (pair<ivk, scope>)
            bool readSuccess = false;
            try {
                std::pair<libzcash::IronwoodIncomingViewingKey, uint8_t> ivkWithScope;
                ssValue >> ivkWithScope;
                ivk = ivkWithScope.first;
                scope = static_cast<KeyScope>(ivkWithScope.second);
                readSuccess = true;
            } catch (...) {
                // Fall back to old format (just ivk) - use the copy
                readSuccess = false;
            }
            
            if (!readSuccess) {
                ssValueCopy >> ivk;
                scope = KeyScope::External;
                // Mark that we need to rederive scopes for all addresses
                wss.fNeedIronwoodScopeRederivation = true;
                LogPrint("sensitive", "Ironwood address loaded with old format (no scope) - will rederive scopes after load\n");
            }

            wss.nIronwoodAddrs++;

            if (!pwallet->LoadIronwoodPaymentAddress(addr, ivk, scope))
            {
                strErr = "Error reading wallet database: LoadIronwoodPaymentAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Ironwood";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }
        }
        else if (strType == "cironzaddr")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            libzcash::IronwoodPaymentAddress addr;

            wss.nCIronwoodAddrs++;

            if (!pwallet->LoadCryptedIronwoodPaymentAddress(chash, vchCryptedSecret, addr))
            {
                strErr = "Error reading wallet database: LoadCryptedIronwoodPaymentAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }

            //Insert if not found, don't overwrite if found
            auto r = pwallet->mapZAddressBook.find(addr);
            if (r == pwallet->mapZAddressBook.end()) {
                pwallet->mapZAddressBook[addr].name = "Ironwood";
                pwallet->mapZAddressBook[addr].purpose = "unknown";
            }
        }
        else if (strType == "ironzdivaddr")
        {
            libzcash::IronwoodPaymentAddress addr;
            ssKey >> addr;
            IronwoodDiversifierPath dPath;
            ssValue >> dPath;

            if (!pwallet->LoadIronwoodDiversifiedAddress(addr, dPath.first, dPath.second))
            {
                strErr = "Error reading wallet database: LoadIronwoodDiversifiedAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "cironzdivaddr")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadCryptedIronwoodDiversifiedAddress(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedIronwoodDiversifiedAddress failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "pironspendkey")
        {
            libzcash::IronwoodExtendedSpendingKeyPirate key;
            ssValue >> key;

            pwallet->primaryIronwoodSpendingKey = key;
        }
        else if (strType == "cpironspendkey")
        {
            uint256 extfvkFinger;
            ssValue >> extfvkFinger;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadCryptedPrimaryIronwoodSpendingKey(extfvkFinger, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedPrimaryIronwoodSpendingKey failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }

        else if (strType == "ironzlastdiv")
        {
            libzcash::IronwoodIncomingViewingKey ivk;
            ssKey >> ivk;
            blob88 path;
            ssValue >> path;

            if (!pwallet->LoadLastIronwoodDiversifierUsed(ivk, path))
            {
                strErr = "Error reading wallet database: LoadLastIronwoodDiversifierUsed failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "cironzlastdiv")
        {
            uint256 chash;
            ssKey >> chash;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;

            if (!pwallet->LoadLastCryptedIronwoodDiversifierUsed(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadLastIronwoodDiversifierUsed failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "ironwood_note_commitment_tree")
        {
            auto loader = pwallet->GetIronwoodNoteCommitmentTreeLoader();
            ssValue >> loader;
        }
        else if (strType == "cironwoodwitness") //legacy pre-integrity-check format (migrates to cironwoodwitnessenc on next SetBestChain)
        {
            uint256 chash;
            ssKey >> chash;
            std::vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            
            CKeyingMaterial vchSecret;
            if (!pwallet->DecryptWalletDataSecret(strType, vchCryptedSecret, chash, vchSecret)) {
                strErr = "Error reading wallet database: Failed to decrypt Ironwood witness tree";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            
            if (!pwallet->LoadCryptedIronwoodWallet(vchSecret)) {
                strErr = "Error reading wallet database: LoadCryptedIronwoodWalletWitness failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "cironwoodwitnessenc") //content-verified format: value = (chash, ciphertext)
        {
            std::pair<uint256, std::vector<unsigned char>> value;
            ssValue >> value;
            const uint256& chash = value.first;
            const std::vector<unsigned char>& vchCryptedSecret = value.second;
            
            CKeyingMaterial vchSecret;
            if (!pwallet->DecryptIronwoodWitnessTree(chash, vchCryptedSecret, vchSecret)) {
                strErr = "Error reading wallet database: Failed to decrypt or verify Ironwood witness tree";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
            
            if (!pwallet->LoadCryptedIronwoodWallet(vchSecret)) {
                strErr = "Error reading wallet database: LoadCryptedIronwoodWalletWitness failed";
                LogPrintf("Loading Error %s - %s\n", strType, strErr);
                return false;
            }
        }
        else if (strType == "mkey" || strType == "chdseed" ||
                 strType == "zkey" || strType == "czkey" || strType == "zkeymeta" ||
                 strType == "vkey" || strType == "cpool" ||
                 strType == "acentry" || strType == "arczcop" ||
                 strType == "bestblock" || strType == "iscrypted" ||
                 strType == "minversion" || strType == "walletbirthday" ||
                 strType == "witnesscachesize" || strType == "walletbip39enabled" ||
                 strType == "operationalkeymigrated")
        {
            // Known record type that this main LoadWallet pass intentionally
            // does not act on: either consumed earlier via a dedicated reader
            // (ReadCryptedSeedValue/LoadCryptedSeedFromDB for mkey/chdseed, a
            // direct Read() for simple scalars like bestblock/minversion/
            // walletbip39enabled), only ever touched by the legacy sprout zap
            // path (zkey/czkey/vkey/zkeymeta/arczcop), or otherwise inert here
            // (cpool/acentry/witnesscachesize). Nothing to do.
        }
        else
        {
            // Unrecognized record type - most likely written by a newer
            // wallet version than this binary understands. There is no safe
            // way from here to know whether it holds key material, so
            // IsKeyType() (checked by the caller) correctly can't classify
            // it as a key type either; it's treated as a non-critical,
            // recoverable condition (DB_NONCRITICAL_ERROR) rather than
            // corruption, so the wallet keeps loading with the rest of its
            // data intact and this one record simply left alone on disk.
            strErr = strprintf("Unrecognized wallet.dat record type '%s' - possibly written by a newer wallet version. Skipping this record.", strType);
            LogPrintf("Loading Warning %s - %s\n", strType, strErr);
            return false;
        }

    } catch (const std::exception& e)
    {
        strErr = strprintf("Error reading wallet database: Exception caught while loading key type '%s': %s", strType, e.what());
        LogPrintf("Loading Error - %s\n", strErr);
        return false;
    } catch (...)
    {
        strErr = strprintf("Error reading wallet database: Unknown exception caught while loading key type '%s'", strType);
        LogPrintf("Loading Error - %s\n", strErr);
        return false;
    }
    return true;
}

static bool IsKeyType(string strType)
{
    return (strType == "key" || strType == "wkey" ||
            strType == "hdseed" || strType == "chdseed" ||
            strType == "zkey" || strType == "czkey" ||
            strType == "sapextfvk" || strType == "csapextfvk" ||
            strType == "sapzkey" || strType == "csapzkey" ||
            strType == "pspendkey" || strType == "cpspendkey" ||
            strType == "ironextfvk" || strType == "cironextfvk" ||
            strType == "ironzkey" || strType == "cironzkey" ||
            strType == "pironspendkey" || strType == "cpironspendkey" ||
            strType == "vkey" ||
            strType == "mkey" || strType == "ckey");
}

bool ReadCryptedSeedValue(CWallet* pwallet, CDataStream& ssKey, CDataStream& ssValue,
             CWalletScanState &wss, string& strType, string& strErr)
{
    try {
        // Unserialize
        // Taking advantage of the fact that pair serialization
        // is just the two items serialized one after the other
        ssKey >> strType;
        if (strType == "chdseed")
        {
            uint256 chash;
            vector<unsigned char> vchCryptedSecret;
            ssKey >> chash;
            ssValue >> vchCryptedSecret;
            if (!pwallet->LoadCryptedHDSeed(chash, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedHDSeed failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "mkey")
        {
            unsigned int nID;
            ssKey >> nID;
            CMasterKey kMasterKey;
            ssValue >> kMasterKey;
            if(pwallet->mapMasterKeys.count(nID) != 0)
            {
                strErr = strprintf("Error reading wallet database: duplicate CMasterKey id %u", nID);
                return false;
            }
            pwallet->mapMasterKeys[nID] = kMasterKey;
            if (pwallet->nMasterKeyMaxID < nID)
                pwallet->nMasterKeyMaxID = nID;
        }
    } catch (...)
    {
        return false;
    }
    return true;
}

DBErrors CWalletDB::InitalizeCryptedLoad(CWallet* pwallet) {
    LOCK(pwallet->cs_wallet);
    bool isCrypted = false;

    if (Read((string)"iscrypted", isCrypted)) {
        return DB_LOAD_CRYPTED;
    }
    return DB_LOAD_OK;
}

DBErrors CWalletDB::LoadCryptedSeedFromDB(CWallet* pwallet) {
    LOCK(pwallet->cs_wallet);
    CWalletScanState wss;

    // Get cursor
    Dbc* pcursor = GetCursor();
    if (!pcursor)
    {
        LogPrintf("Error getting wallet database cursor\n");
        return DB_CORRUPT;
    }


    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = ReadAtCursor(pcursor, ssKey, ssValue);
        if (ret == DB_NOTFOUND)
            break;
        else if (ret != 0)
        {
            LogPrintf("Error reading next record from wallet database\n");
            return DB_CORRUPT;
        }


        string strType, strErr;
        if (!ReadCryptedSeedValue(pwallet, ssKey, ssValue, wss, strType, strErr))
        {
            LogPrintf("DB_Corrupt reading crypted seed\n");
            return DB_CORRUPT;
        }

    }
    pcursor->close();
    return DB_LOAD_OK;
}

DBErrors CWalletDB::ReadClientVersion() {
    int nVersion = 0;
    try
    {
      if (Read(std::string("version"), nVersion)) {
          if (nVersion < MIN_WALLET_TX_VERSION) {
              return DB_CLEAR_TX;
          } else {
              return DB_VERSION_OK;
          }
      }
    }
    catch (...) {
        printf("DB corrupt/doesn't exist yet\n");
        return DB_CORRUPT;
    }

    return DB_VERSION_NOT_FOUND;
}

DBErrors CWalletDB::LoadWallet(CWallet* pwallet)
{
    LOCK(pwallet->cs_wallet);
    pwallet->vchDefaultKey = CPubKey();
    CWalletScanState wss;
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    try {
        int nMinVersion = 0;
        if (Read((string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
            pwallet->LoadMinVersion(nMinVersion);
        }

        // From here on an encrypted wallet's records are written under the
        // operational key, which older versions cannot read, so they must
        // refuse the wallet before any such record is written.
        if (pwallet->IsCrypted() && nMinVersion < FEATURE_WALLETDATAKEY) {
            if (!WriteMinVersion(FEATURE_WALLETDATAKEY)) {
                LogPrintf("Error writing the wallet's minimum version\n");
                return DB_LOAD_FAIL;
            }
            pwallet->LoadMinVersion(FEATURE_WALLETDATAKEY);
        }

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            LogPrintf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            // Try to be tolerant of single corrupt records:
            string strType, strErr;
            if (!ReadKeyValue(pwallet, ssKey, ssValue, wss, strType, strErr))
            {
                // losing keys is considered a catastrophic error, anything else
                // we assume the user can live with:
                if (IsKeyType(strType))
                    result = DB_CORRUPT;
                else
                {
                    // Leave other errors alone, if we try to fix them we might make things worse.
                    fNoncriticalErrors = true; // ... but do warn the user there is something wrong.
                    // On tx/ctx/outpoint deserialization failure, zap all tx records and rescan.
                    if ( deadTxns.empty() && (strType == "tx" || strType == "ctx" ||
                         strType == "arczsop" || strType == "carczsop" ||
                         strType == "arcironop" || strType == "carcironop")) {
                        LogPrintf("Error deserializing %s record - will zap all transactions and rescan\n", strType);
                        wss.fNeedZapAndRescan = true;
                    }
                }
            }
            if (!strErr.empty())
                LogPrintf("%s\n", strErr);
        }
        pcursor->close();
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    if(!pwallet->LoadTempHeldCryptedData()) {
        LogPrintf("Loading Temp Held crypted data failed!!!\n");
    }

    // If any tx or arctx record failed to deserialize (e.g. version 5.x -> 6.0 format change),
    // zap ALL transaction and archive transaction records from the DB so a clean rescan can rebuild them.
    if (wss.fNeedZapAndRescan) {
        LogPrintf("Transaction deserialization errors detected (possible version upgrade from 5.x to 6.0). "
                  "Zapping all wallet transaction records and scheduling full rescan.\n");
        vector<CWalletTx> vWtx;
        DBErrors zapErr = ZapWalletTx(pwallet, vWtx);
        if (zapErr != DB_LOAD_OK)
            LogPrintf("Warning: ZapWalletTx returned error %d during deserialization recovery\n", (int)zapErr);
        SoftSetBoolArg("-rescan", true);
        fNoncriticalErrors = false; // treat as recoverable; rescan will rebuild
        // Drop what was loaded as well; the rescan rebuilds all of it.
        pwallet->ClearWalletTransactions();
        wss.vWalletUpgrade.clear();
    } else if (pwallet->IsCrypted()) {
        // Plaintext records left in an encrypted wallet are written again,
        // encrypted, which erases the plaintext records. One can sit beside the
        // encrypted record of the same transaction, which loads after it.
        for (const uint256& hash : wss.vPlaintextTxs) {
            auto it = pwallet->mapWallet.find(hash);
            if (it != pwallet->mapWallet.end()) {
                it->second.hashSavedRecord.SetNull();
                ++pwallet->nPendingWalletWrites;
            }
        }
        for (const uint256& txid : wss.vPlaintextArcTxs) {
            auto it = pwallet->mapArcTxs.find(txid);
            if (it != pwallet->mapArcTxs.end()) {
                it->second.hashSavedRecord.SetNull();
                ++pwallet->nPendingWalletWrites;
            }
        }
        for (const uint256& nullifier : wss.vPlaintextArcSaplingOps) {
            if (pwallet->mapArcSaplingOutPointsSaved.erase(nullifier) > 0) {
                ++pwallet->nPendingWalletWrites;
            }
        }
        for (const uint256& nullifier : wss.vPlaintextArcIronwoodOps) {
            if (pwallet->mapArcIronwoodOutPointsSaved.erase(nullifier) > 0) {
                ++pwallet->nPendingWalletWrites;
            }
        }
    }

    // Offline (cold storage) mode loads no block database to re-add the real
    // transactions from, so leave them all until the node runs online.
    if ( !deadTxns.empty() && pblocktree != nullptr )
    {
        // staking chains with vin-empty error is a failed staking tx.
        // we remove then re add the tx here to stop needing a full rescan, which does not actually fix the problem.
        int32_t reAdded = 0;
        BOOST_FOREACH (uint256& hash, deadTxns)
        {
            LogPrint("sensitive", "Removing possible orphaned staking transaction from wallet.%s\n", hash.ToString());
            if (!pwallet->EraseFromWallet(hash))
                LogPrint("sensitive", "could not delete tx.%s\n", hash.ToString());
            uint256 blockhash; CTransaction tx; CBlockIndex* pindex;
            if ( GetTransaction(hash,tx,blockhash,false) && (pindex= komodo_blockindex(blockhash)) != 0 && chainActive.Contains(pindex) )
            {
                CWalletTx wtx(pwallet,tx);
                pwallet->AddToWallet(wtx, true, NULL, 0);
                reAdded++;
            }
        }
        fprintf(stderr, "Cleared %li orphaned staking transactions from wallet. Readded %i real transactions.\n",deadTxns.size(),reAdded);
        fNoncriticalErrors = false;
        deadTxns.clear();
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    // Any wallet corruption at all: skip any rewriting or
    // upgrading, we don't want to make it worse.
    if (result != DB_LOAD_OK)
        return result;

    LogPrintf("nFileVersion = %d\n", wss.nFileVersion);

    LogPrint("sensitive", "Keys: %u plaintext, %u encrypted, %u w/ metadata, %u total\n",
           wss.nKeys, wss.nCKeys, wss.nKeyMeta, wss.nKeys + wss.nCKeys);

    LogPrint("sensitive", "SaplingKeys: %u plaintext, %u w/metadata\n",
           wss.nSaplingKeys, wss.nSaplingKeyMeta);

    LogPrint("sensitive", "SaplingKeys: %u encrypted, %u w/encrypted metadata\n",
           wss.nCSaplingKeys, wss.nCSaplingKeyMeta);

    LogPrint("sensitive", "Sapling Addresses: %u \n",wss.nSaplingAddrs);
    LogPrint("sensitive", "Encrypted Sapling Addresses: %u \n",wss.nCSaplingAddrs);

    LogPrint("sensitive", "IronwoodKeys: %u plaintext, %u w/metadata\n",
           wss.nIronwoodKeys, wss.nIronwoodKeyMeta);

    LogPrint("sensitive", "IronwoodKeys: %u encrypted, %u w/encrypted metadata\n",
           wss.nCIronwoodKeys, wss.nCIronwoodKeyMeta);

    LogPrint("sensitive", "Ironwood Addresses: %u \n",wss.nIronwoodAddrs);
    LogPrint("sensitive", "Encrypted Ironwood Addresses: %u \n",wss.nCIronwoodAddrs);

    LogPrint("sensitive", "Transactions: %u wallet transactions, %u archived transactions\n", wss.nWalletTx, wss.nArcTx);

    // nTimeFirstKey is only reliable if all keys have metadata
    if ((wss.nKeys + wss.nCKeys) != wss.nKeyMeta)
        pwallet->nTimeFirstKey = 1; // 0 would be considered 'no value'

    BOOST_FOREACH(uint256 hash, wss.vWalletUpgrade)
        WriteTx(hash, pwallet->mapWallet[hash], true);

    // Rewrite encrypted wallets of versions 0.4.0 and 0.5.0rc:
    if (wss.fIsEncrypted && (wss.nFileVersion == 40000 || wss.nFileVersion == 50000))
        return DB_NEED_REWRITE;

    if (wss.nFileVersion < CLIENT_VERSION) // Update
        WriteVersion(CLIENT_VERSION);

    // Rederive Ironwood address scopes if we detected old format addresses
    if (wss.fNeedIronwoodScopeRederivation) {
        LogPrintf("Rederiving Ironwood address scopes for wallet upgrade...\n");
        if (!pwallet->RederiveIronwoodAddressScopes()) {
            LogPrintf("Warning: Some Ironwood address scopes could not be rederived\n");
        } else {
            LogPrintf("Successfully rederived all Ironwood address scopes\n");
        }
    }

    return result;
}

DBErrors CWalletDB::FindWalletTxToZap(
  CWallet* pwallet, vector<uint256>& vTxHash,
  vector<CWalletTx>& vWtx, vector<uint256>& vCTxHash,
  vector<uint256>& vArcHash, vector<uint256>& vCArcHash,
  vector<uint256>& vArcSaplingNullifier,
  vector<uint256>& vCArcSaplingNullifier,
  vector<uint256>& vArcIronwoodNullifier,
  vector<uint256>& vCArcIronwoodNullifier)
{
    pwallet->vchDefaultKey = CPubKey();
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    try {
        LOCK(pwallet->cs_wallet);
        int nMinVersion = 0;
        if (Read((string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
            pwallet->LoadMinVersion(nMinVersion);
        }

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            LogPrintf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            string strType;
            ssKey >> strType;
            if (strType == "tx") {
                uint256 hash;
                ssKey >> hash;
                vTxHash.push_back(hash);
            } if (strType == "ctx") {
                uint256 hash;
                ssKey >> hash;
                vCTxHash.push_back(hash);
            } if (strType == "arctx") {
                uint256 hash;
                ssKey >> hash;
                vArcHash.push_back(hash);
            } if (strType == "carctx") {
                uint256 hash;
                ssKey >> hash;
                vCArcHash.push_back(hash);
            } if (strType == "arczsop") {
                uint256 nullifier;
                ssKey >> nullifier;
                vArcSaplingNullifier.push_back(nullifier);
            } if (strType == "carczsop") {
                uint256 hash;
                ssKey >> hash;
                vCArcSaplingNullifier.push_back(hash);
            } if (strType == "arcironop") {
                uint256 nullifier;
                ssKey >> nullifier;
                vArcIronwoodNullifier.push_back(nullifier);
            } if (strType == "carcironop") {
                uint256 hash;
                ssKey >> hash;
                vCArcIronwoodNullifier.push_back(hash);
            }
        }
        pcursor->close();
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    return result;
}

DBErrors CWalletDB::ZapWalletTx(CWallet* pwallet, vector<CWalletTx>& vWtx)
{
    // build list of wallet TXs
    vector<uint256> vTxHash;
    vector<uint256> vCTxHash;
    vector<uint256> vArcTxHash;
    vector<uint256> vCArcTxHash;
    vector<uint256> vArcSaplingNullifier;
    vector<uint256> vCArcSaplingNullifier;
    vector<uint256> vArcIronwoodNullifier;
    vector<uint256> vCArcIronwoodNullifier;
    DBErrors err = FindWalletTxToZap(pwallet, vTxHash, vWtx, vCTxHash, vArcTxHash, vCArcTxHash, vArcSaplingNullifier, vCArcSaplingNullifier, vArcIronwoodNullifier, vCArcIronwoodNullifier);
    if (err != DB_LOAD_OK)
        return err;

    // erase each wallet TX
    BOOST_FOREACH (uint256& hash, vTxHash) {
        if (!EraseTx(hash))
            return DB_CORRUPT;
    }

    // erase each crypted wallet TX
    BOOST_FOREACH (uint256& hash, vCTxHash) {
        if (!EraseCryptedTx(hash))
            return DB_CORRUPT;
    }

    // erase each archive TX
    BOOST_FOREACH (uint256& arcHash, vArcTxHash) {
        if (!EraseArcTx(arcHash))
            return DB_CORRUPT;
    }

    // erase each crypted archive TX
    BOOST_FOREACH (uint256& arcHash, vCArcTxHash) {
        if (!EraseCryptedArcTx(arcHash))
            return DB_CORRUPT;
    }
    // erase each archive Nullier SaplingOutput set
    BOOST_FOREACH (uint256& arcNullifier, vArcSaplingNullifier) {
        if (!EraseArcSaplingOp(arcNullifier))
            return DB_CORRUPT;
    }

    // erase each crypted archive Nullier SaplingOutput set
    BOOST_FOREACH (uint256& arcNullifier, vCArcSaplingNullifier) {
        if (!EraseCryptedArcSaplingOp(arcNullifier))
            return DB_CORRUPT;
    }
    // erase each archive Nullier IronwoodOutput set
    BOOST_FOREACH (uint256& arcNullifier, vArcIronwoodNullifier) {
        if (!EraseArcIronwoodOp(arcNullifier))
            return DB_CORRUPT;
    }

    // erase each crypted archive Nullier IronwoodOutput set
    BOOST_FOREACH (uint256& arcNullifier, vCArcIronwoodNullifier) {
        if (!EraseCryptedArcIronwoodOp(arcNullifier))
            return DB_CORRUPT;
    }

    // With the transactions gone, the wallet has to be rebuilt by a rescan.
    // An empty saved position makes the next start rescan from the start, even
    // if this one stops before its own rescan has saved a position.
    if (!WriteBestBlock(CBlockLocator()))
        return DB_CORRUPT;
    return DB_LOAD_OK;
}

DBErrors CWalletDB::FindOldRecordsToZap(
  CWallet* pwallet,
  vector<uint256>& vArcSproutNullifier,
  vector<libzcash::SproutViewingKey>& vSproutViewingKeys,
  vector<libzcash::SproutPaymentAddress>& vSproutPaymentAddresses,
  vector<libzcash::SproutPaymentAddress>& vCSproutPaymentAddresses,
  vector<libzcash::SproutPaymentAddress>& vSproutMetaData)
{

    DBErrors result = DB_LOAD_OK;

    try {
        LOCK(pwallet->cs_wallet);

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            LogPrintf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            string strType;
            ssKey >> strType;
            if (strType == "arczcop") {
                uint256 nullifier;
                ssKey >> nullifier;
                vArcSproutNullifier.push_back(nullifier);
            } else if (strType == "vkey") {
                libzcash::SproutViewingKey vk;
                ssKey >> vk;
                vSproutViewingKeys.push_back(vk);
            } else if (strType == "zkey") {
                libzcash::SproutPaymentAddress addr;
                ssKey >> addr;
                vSproutPaymentAddresses.push_back(addr);
            } else if (strType == "czkey") {
                libzcash::SproutPaymentAddress addr;
                ssKey >> addr;
                vCSproutPaymentAddresses.push_back(addr);
            } else if (strType == "zkeymeta") {
                libzcash::SproutPaymentAddress addr;
                ssKey >> addr;
                vSproutMetaData.push_back(addr);
            }


        }
        pcursor->close();
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    return result;
}

DBErrors CWalletDB::ZapOldRecords(CWallet* pwallet)
{
    // build list of obsolete records
    vector<uint256> vArcSproutNullifier;
    vector<libzcash::SproutViewingKey> vSproutViewingKeys;
    vector<libzcash::SproutPaymentAddress> vSproutPaymentAddresses;
    vector<libzcash::SproutPaymentAddress> vCSproutPaymentAddresses;
    vector<libzcash::SproutPaymentAddress> vSproutMetaData;


    LOCK(pwallet->cs_wallet);

    DBErrors err = FindOldRecordsToZap(pwallet
                                    , vArcSproutNullifier
                                    , vSproutViewingKeys
                                    , vSproutPaymentAddresses
                                    , vCSproutPaymentAddresses
                                    , vSproutMetaData);
    if (err != DB_LOAD_OK)
        return err;


    // erase each archive Nullier Sprout Output set
    BOOST_FOREACH (uint256& arcNullifier, vArcSproutNullifier) {
        if (!Erase(std::make_pair(std::string("arczcop"), arcNullifier))) {
            return DB_CORRUPT;
        }
    }

    // erase each sprout viewing key
    BOOST_FOREACH (libzcash::SproutViewingKey& sproutViewingKey, vSproutViewingKeys) {
        if (!Erase(std::make_pair(std::string("vkey"), sproutViewingKey))) {
            return DB_CORRUPT;
        }
    }

    // erase each sprout spending key
    BOOST_FOREACH (libzcash::SproutPaymentAddress& sproutPaymentAddress, vSproutPaymentAddresses) {
        if (!Erase(std::make_pair(std::string("zkey"), sproutPaymentAddress))) {
            return DB_CORRUPT;
        }
    }

    // erase each crypted sprout spending key
    BOOST_FOREACH (libzcash::SproutPaymentAddress& sproutPaymentAddress, vCSproutPaymentAddresses) {
        if (!Erase(std::make_pair(std::string("czkey"), sproutPaymentAddress))) {
            return DB_CORRUPT;
        }
    }

    // erase each sprout spending key metadata
    BOOST_FOREACH (libzcash::SproutPaymentAddress& sproutPaymentAddress, vSproutMetaData) {
        if (!Erase(std::make_pair(std::string("zkeymeta"), sproutPaymentAddress))) {
            return DB_CORRUPT;
        }
    }

    if(!Erase(std::string("witnesscachesize"))) {
        return DB_CORRUPT;
    }

    return DB_LOAD_OK;
}

void ThreadFlushWalletDB(const string& strFile)
{
    // Make this thread recognisable as the wallet flushing thread
    RenameThread("zcash-wallet");

    static bool fOneThread;
    if (fOneThread)
        return;
    fOneThread = true;
    if (!GetBoolArg("-flushwallet", true))
        return;

    unsigned int nLastSeen = nWalletDBUpdated;
    unsigned int nLastFlushed = nWalletDBUpdated;
    int64_t nLastWalletUpdate = GetTime();
    while (true)
    {
        MilliSleep(500);

        int* aborted = 0;
        int ret = bitdb->dbenv->lock_detect(0, DB_LOCK_EXPIRE, aborted);
        if (ret != 0) {
            LogPrintf("DB Lock detection, %d\n", ret);
        }

        if (nLastSeen != nWalletDBUpdated)
        {
            nLastSeen = nWalletDBUpdated;
            nLastWalletUpdate = GetTime();
        }

        if (nLastFlushed != nWalletDBUpdated && GetTime() - nLastWalletUpdate >= 2)
        {
            TRY_LOCK(bitdb->cs_db,lockDb);
            if (lockDb)
            {
                // Don't do this if any databases are in use
                int nRefCount = 0;
                map<string, int>::iterator mi = bitdb->mapFileUseCount.begin();
                while (mi != bitdb->mapFileUseCount.end())
                {
                    nRefCount += (*mi).second;
                    mi++;
                }

                if (nRefCount == 0)
                {
                    boost::this_thread::interruption_point();
                    map<string, int>::iterator mi = bitdb->mapFileUseCount.find(strFile);
                    if (mi != bitdb->mapFileUseCount.end())
                    {
                        LogPrint("db", "Flushing wallet.dat\n");
                        nLastFlushed = nWalletDBUpdated;
                        int64_t nStart = GetTimeMillis();

                        // Flush wallet.dat so it's self contained
                        bitdb->CloseDb(strFile);
                        bitdb->CheckpointLSN(strFile);

                        bitdb->mapFileUseCount.erase(mi++);
                        LogPrint("db", "Flushed wallet.dat %dms\n", GetTimeMillis() - nStart);
                    }
                }
            }
        }
    }
}

bool BackupWallet(const CWallet& wallet, const string& strDest)
{
    if (!wallet.fFileBacked)
        return false;

    boost::filesystem::path pathDest(strDest);
    if (boost::filesystem::is_directory(pathDest))
        pathDest /= wallet.strWalletFile;
    return bitdb->BackupFile(wallet.strWalletFile, pathDest);
}

bool CWalletDB::Compact(CDBEnv& dbenv, const std::string& strFile)
{
  bool fSuccess = dbenv.Compact(strFile);
  return fSuccess;
}
//
// Try to (very carefully!) recover wallet.dat if there is a problem.
//
bool CWalletDB::Recover(CDBEnv& dbenv, const std::string& filename, bool fOnlyKeys)
{
    // Recovery procedure:
    // move wallet.dat to wallet.timestamp.bak
    // Call Salvage with fAggressive=true to
    // get as much data as possible.
    // Rewrite salvaged data to wallet.dat
    // Set -rescan so any missing transactions will be
    // found.
    int64_t now = GetTime();
    std::string newFilename = strprintf("wallet.%d.bak", now);

    int result = dbenv.dbenv->dbrename(NULL, filename.c_str(), NULL,
                                       newFilename.c_str(), DB_AUTO_COMMIT);
    if (result == 0)
        LogPrintf("Renamed %s to %s\n", filename, newFilename);
    else
    {
        LogPrintf("Failed to rename %s to %s\n", filename, newFilename);
        return false;
    }

    std::vector<CDBEnv::KeyValPair> salvagedData;
    bool fSuccess = dbenv.Salvage(newFilename, true, salvagedData);
    if (salvagedData.empty())
    {
        LogPrintf("Salvage(aggressive) found no records in %s.\n", newFilename);
        return false;
    }
    LogPrintf("Salvage(aggressive) found %u records\n", salvagedData.size());

    boost::scoped_ptr<Db> pdbCopy(new Db(dbenv.dbenv, 0));
    int ret = pdbCopy->open(NULL,               // Txn pointer
                            filename.c_str(),   // Filename
                            "main",             // Logical db name
                            DB_BTREE,           // Database type
                            DB_CREATE,          // Flags
                            0);
    if (ret > 0)
    {
        LogPrintf("Cannot create database file %s\n", filename);
        return false;
    }
    CWallet dummyWallet;
    CWalletScanState wss;

    DbTxn* ptxn = dbenv.TxnBegin();
    BOOST_FOREACH(CDBEnv::KeyValPair& row, salvagedData)
    {
        if (fOnlyKeys)
        {
            CDataStream ssKey(row.first, SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(row.second, SER_DISK, CLIENT_VERSION);
            string strType, strErr;
            bool fReadOK = ReadKeyValue(&dummyWallet, ssKey, ssValue,
                                        wss, strType, strErr);
            if (!IsKeyType(strType))
                continue;
            if (!fReadOK)
            {
                LogPrintf("WARNING: CWalletDB::Recover skipping %s: %s\n", strType, strErr);
                continue;
            }
        }
        Dbt datKey(row.first.data(), row.first.size());
        Dbt datValue(row.second.data(), row.second.size());
        int ret2 = pdbCopy->put(ptxn, &datKey, &datValue, DB_NOOVERWRITE);
        if (ret2 > 0)
            fSuccess = false;
    }
    ptxn->commit(0);
    pdbCopy->close(0);

    return fSuccess;
}

bool CWalletDB::Recover(CDBEnv& dbenv, const std::string& filename)
{
    return CWalletDB::Recover(dbenv, filename, false);
}

bool CWalletDB::WriteDestData(const std::string &address, const std::string &key, const std::string &value)
{
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("destdata"), std::make_pair(address, key)), value);
}

bool CWalletDB::WriteCryptedDestData(const std::string &address, const std::string &key, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    nWalletDBUpdated++;
    if (!Write(std::make_pair(std::string("cdestdata"), chash), vchCryptedSecret)) {
        return false;
    }
    // Drop any plaintext form of this (address, key) so the transparent address
    // no longer sits in the DB key.
    Erase(std::make_pair(std::string("destdata"), std::make_pair(address, key)));
    return true;
}

bool CWalletDB::EraseDestData(const std::string &address, const std::string &key)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("destdata"), std::make_pair(address, key)));
}

bool CWalletDB::EraseCryptedDestData(const uint256& chash)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("cdestdata"), chash));
}


bool CWalletDB::WriteHDSeed(const HDSeed& seed)
{
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("hdseed"), seed.Fingerprint()), seed.RawSeed());
}

bool CWalletDB::WriteCryptedHDSeed(const uint256& seedFp, const uint256& chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    nWalletDBUpdated++;
    if (!WriteTxn(std::make_pair(std::string("chdseed"), chash), vchCryptedSecret, __FUNCTION__)) {
        return false;
    }

    Erase(std::make_pair(std::string("hdseed"), seedFp));

    return true;
}

bool CWalletDB::WriteHDChain(const CHDChain& chain)
{
    nWalletDBUpdated++;
    return Write(std::string("hdchain"), chain);
}

bool CWalletDB::WriteCryptedHDChain(const uint256 chash, const std::vector<unsigned char>& vchCryptedSecret)
{
    nWalletDBUpdated++;
    if (!Write(std::string("chdchain"), std::make_pair(chash, vchCryptedSecret))) {
        return false;
    }
    Erase(std::string("hdchain"));
    return true;
}
