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

#include "crypter.h"

#include "crypto/hmac_sha256.h"
#include "random.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "util.h"
#include "util/strencodings.h"

#include <boost/foreach.hpp>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <string>
#include <vector>

using namespace libzcash;

// Fixed scrypt parameters for nDerivationMethod == WALLET_DERIVATION_METHOD_SCRYPT.
// N (the cost parameter) is stored per-wallet in CMasterKey::nDeriveIterations and
// must be a power of two within [2^MIN_LOGN, 2^MAX_LOGN]. r and p are fixed.
// Memory use is ~128 * N * r bytes; the bounds below cap that so a crafted wallet
// file cannot force an unbounded allocation (denial of service) at unlock time.
static const uint64_t WALLET_SCRYPT_R = 8;
static const uint64_t WALLET_SCRYPT_P = 1;
static const unsigned int WALLET_SCRYPT_MIN_LOGN = 14; // N >= 16384  (~16 MiB)
static const unsigned int WALLET_SCRYPT_MAX_LOGN = 20; // N <= 1048576 (~1 GiB)

static inline bool IsPowerOfTwo(uint64_t n)
{
    return n != 0 && (n & (n - 1)) == 0;
}

bool CCrypter::SetKeyFromPassphrase(const SecureString& strKeyData, const std::vector<unsigned char>& chSalt, const unsigned int nRounds, const unsigned int nDerivationMethod)
{
    if (nRounds < 1 || chSalt.size() != WALLET_CRYPTO_SALT_SIZE)
        return false;

    if (nDerivationMethod == WALLET_DERIVATION_METHOD_SHA512)
    {
        int i = EVP_BytesToKey(EVP_aes_256_cbc(), EVP_sha512(), &chSalt[0],
                               (unsigned char*)&strKeyData[0], strKeyData.size(), nRounds, chKey, chIV);
        if (i != (int)WALLET_CRYPTO_KEY_SIZE) {
            memory_cleanse(chKey, sizeof(chKey));
            memory_cleanse(chIV, sizeof(chIV));
            return false;
        }
        fKeySet = true;
        return true;
    }
    else if (nDerivationMethod == WALLET_DERIVATION_METHOD_SCRYPT)
    {
        // nRounds carries the scrypt cost parameter N. Validate it is a power of two
        // within the permitted range before deriving, to bound memory use.
        const uint64_t N = nRounds;
        if (!IsPowerOfTwo(N) ||
            N < ((uint64_t)1 << WALLET_SCRYPT_MIN_LOGN) ||
            N > ((uint64_t)1 << WALLET_SCRYPT_MAX_LOGN)) {
            return false;
        }
        // Allow scrypt's working set plus headroom; anything beyond is rejected by OpenSSL.
        const uint64_t maxmem = (uint64_t)128 * N * WALLET_SCRYPT_R * 2;

        // Derive 64 bytes and split into key||IV, mirroring EVP_BytesToKey's output.
        unsigned char buf[WALLET_CRYPTO_KEY_SIZE * 2];
        int ok = EVP_PBE_scrypt((const char*)&strKeyData[0], strKeyData.size(),
                                &chSalt[0], chSalt.size(),
                                N, WALLET_SCRYPT_R, WALLET_SCRYPT_P, maxmem,
                                buf, sizeof(buf));
        if (ok != 1) {
            memory_cleanse(buf, sizeof(buf));
            memory_cleanse(chKey, sizeof(chKey));
            memory_cleanse(chIV, sizeof(chIV));
            return false;
        }
        memcpy(chKey, buf, WALLET_CRYPTO_KEY_SIZE);
        memcpy(chIV, buf + WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_KEY_SIZE);
        memory_cleanse(buf, sizeof(buf));
        fKeySet = true;
        return true;
    }

    // Unknown derivation method.
    return false;
}

bool CCrypter::SetKey(const CKeyingMaterial& chNewKey, const std::vector<unsigned char>& chNewIV)
{
    if (chNewKey.size() != WALLET_CRYPTO_KEY_SIZE || chNewIV.size() != WALLET_CRYPTO_KEY_SIZE)
        return false;

    memcpy(&chKey[0], &chNewKey[0], sizeof chKey);
    memcpy(&chIV[0], &chNewIV[0], sizeof chIV);

    fKeySet = true;
    return true;
}

bool CCrypter::Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char>& vchCiphertext)
{
    if (!fKeySet)
        return false;

    // max ciphertext len for a n bytes of plaintext is
    // n + AES_BLOCK_SIZE - 1 bytes
    int nLen = vchPlaintext.size();
    int nCLen = nLen + AES_BLOCK_SIZE, nFLen = 0;
    vchCiphertext = std::vector<unsigned char>(nCLen);

    bool fOk = true;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    assert(ctx);
    if (fOk)
        fOk = EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, chKey, chIV) != 0;
    if (fOk)
        fOk = EVP_EncryptUpdate(ctx, &vchCiphertext[0], &nCLen, &vchPlaintext[0], nLen) != 0;
    if (fOk)
        fOk = EVP_EncryptFinal_ex(ctx, (&vchCiphertext[0]) + nCLen, &nFLen) != 0;
    EVP_CIPHER_CTX_free(ctx);

    if (!fOk)
        return false;

    vchCiphertext.resize(nCLen + nFLen);
    return true;
}

bool CCrypter::Decrypt(const std::vector<unsigned char>& vchCiphertext, CKeyingMaterial& vchPlaintext)
{
    if (!fKeySet)
        return false;

    // plaintext will always be equal to or lesser than length of ciphertext
    int nLen = vchCiphertext.size();
    int nPLen = nLen, nFLen = 0;

    vchPlaintext = CKeyingMaterial(nPLen);

    bool fOk = true;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    assert(ctx);
    if (fOk)
        fOk = EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, chKey, chIV) != 0;
    if (fOk)
        fOk = EVP_DecryptUpdate(ctx, &vchPlaintext[0], &nPLen, &vchCiphertext[0], nLen) != 0;
    if (fOk)
        fOk = EVP_DecryptFinal_ex(ctx, (&vchPlaintext[0]) + nPLen, &nFLen) != 0;
    EVP_CIPHER_CTX_free(ctx);

    if (!fOk)
        return false;

    vchPlaintext.resize(nPLen + nFLen);
    return true;
}


static bool EncryptSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial& vchPlaintext, const uint256& nIV, std::vector<unsigned char>& vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_KEY_SIZE);
    memcpy(&chIV[0], &nIV, WALLET_CRYPTO_KEY_SIZE);
    if (!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt(*((const CKeyingMaterial*)&vchPlaintext), vchCiphertext);
}

static bool DecryptSecret(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCiphertext, const uint256& nIV, CKeyingMaterial& vchPlaintext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_KEY_SIZE);
    memcpy(&chIV[0], &nIV, WALLET_CRYPTO_KEY_SIZE);
    if (!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Decrypt(vchCiphertext, *((CKeyingMaterial*)&vchPlaintext));
}

// A record under the operational key is stored as a random IV, the AES-256-CBC
// ciphertext, then an HMAC-SHA256 tag over the format version, the record's type
// and hash, the IV and the ciphertext. Checking the tag tells such a record apart
// from one still under the master key, which has no tag, and rejects a record
// that was altered or copied from another entry, of the same type or another.
static const size_t WALLET_DATA_IV_SIZE = AES_BLOCK_SIZE;
static const size_t WALLET_DATA_TAG_SIZE = CHMAC_SHA256::OUTPUT_SIZE;
static const unsigned char WALLET_DATA_FORMAT_VERSION = 1;

static void DeriveLabeledKey(const unsigned char* key, size_t nKeyLen, const std::string& label, CKeyingMaterial& keyOut)
{
    CHMAC_SHA256 hmac(key, nKeyLen);
    hmac.Write((const unsigned char*)label.data(), label.size());
    keyOut.resize(CHMAC_SHA256::OUTPUT_SIZE);
    hmac.Finalize(keyOut.data());
}

static std::vector<unsigned char> WalletDataTag(
    const CKeyingMaterial& vMacKey,
    const std::string& strRecordType,
    const uint256& chash,
    const unsigned char* pIV,
    const unsigned char* pCiphertext,
    size_t nCiphertextLen)
{
    // Record types are short names; the length keeps type and hash apart.
    assert(strRecordType.size() <= 0xff);
    const unsigned char nTypeLen = (unsigned char)strRecordType.size();

    std::vector<unsigned char> vchTag(WALLET_DATA_TAG_SIZE);
    CHMAC_SHA256 hmac(vMacKey.data(), vMacKey.size());
    hmac.Write(&WALLET_DATA_FORMAT_VERSION, 1);
    hmac.Write(&nTypeLen, 1);
    hmac.Write((const unsigned char*)strRecordType.data(), strRecordType.size());
    hmac.Write(chash.begin(), chash.size());
    hmac.Write(pIV, WALLET_DATA_IV_SIZE);
    hmac.Write(pCiphertext, nCiphertextLen);
    hmac.Finalize(vchTag.data());
    return vchTag;
}

static bool DecryptHDSeed(
    const CKeyingMaterial& vMasterKey,
    const std::vector<unsigned char>& vchCryptedSecret,
    const uint256& seedFp,
    HDSeed& seed)
{
    CKeyingMaterial vchSecret;

    // Use seed's fingerprint as IV
    // TODO: Handle IV properly when we make encryption a supported feature
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, seedFp, vchSecret))
        return false;

    seed = HDSeed(vchSecret);
    return seed.Fingerprint() == seedFp;
}

static bool DecryptKey(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCryptedSecret, const CPubKey& vchPubKey, CKey& key)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, vchPubKey.GetHash(), vchSecret))
        return false;

    if (vchSecret.size() != 32)
        return false;

    key.Set(vchSecret.begin(), vchSecret.end(), vchPubKey.IsCompressed());
    return key.VerifyPubKey(vchPubKey);
}

static bool DecryptSproutSpendingKey(const CKeyingMaterial& vMasterKey,
                                     const std::vector<unsigned char>& vchCryptedSecret,
                                     const libzcash::SproutPaymentAddress& address,
                                     libzcash::SproutSpendingKey& sk)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, address.GetHash(), vchSecret))
        return false;

    if (vchSecret.size() != libzcash::SerializedSproutSpendingKeySize)
        return false;

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> sk;
    return sk.address() == address;
}

static bool DecryptSaplingSpendingKey(const CKeyingMaterial& vMasterKey,
                                      const std::vector<unsigned char>& vchCryptedSecret,
                                      const uint256& extfvkFinger,
                                      libzcash::SaplingExtendedSpendingKey& sk)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, extfvkFinger, vchSecret))
        return false;

    if (vchSecret.size() != SAPLING_ZIP32_XSK_SIZE)
        return false;

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> sk;
    return sk.ToXFVK().fvk.GetFingerprint() == extfvkFinger;
}

static bool DecryptIronwoodSpendingKey(const CKeyingMaterial& vMasterKey,
                                      const std::vector<unsigned char>& vchCryptedSecret,
                                      const uint256& fvkFinger,
                                      libzcash::IronwoodExtendedSpendingKeyPirate& extsk)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, fvkFinger, vchSecret))
        return false;

    if (vchSecret.size() != libzcash::SerializedIronwoodExtendedSpendingKeySize)
        return false;

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> extsk;

    auto extfvkOpt = extsk.GetXFVK();
    if (extfvkOpt == std::nullopt) {
        return false;
    }
    auto extfvk = extfvkOpt.value();

    return extfvk.fvk.GetFingerprint() == fvkFinger;
}

bool CCryptoKeyStore::SetCrypted()
{
    LOCK(cs_KeyStore);
    if (fUseCrypto)
        return true;
    if (!(mapKeys.empty() && mapSproutSpendingKeys.empty() && mapSaplingSpendingKeys.empty()))
        return false;
    fUseCrypto = true;
    return true;
}

bool CCryptoKeyStore::Lock()
{
    if (!SetCrypted())
        return false;

    {
        LOCK(cs_KeyStore);
        vMasterKey.clear();
    }

    NotifyStatusChanged(this);
    return true;
}

// Unlock the wallet without check for initial wallet encryption
bool CCryptoKeyStore::UnlockUnchecked(const CKeyingMaterial& vMasterKeyIn)
{
    LOCK(cs_KeyStore);

    vMasterKey = vMasterKeyIn;
    NotifyStatusChanged(this);
    return true;
}

bool CCryptoKeyStore::OpenWallet(const CKeyingMaterial& vMasterKeyIn)
{
    LOCK(cs_KeyStore);

    // Decrypt Double encrypted Seed to encrypted seed
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKeyIn, cryptedHDSeed.second, cryptedHDSeed.first, vchSecret)) {
        LogPrintf("Initial HDSeed decryption failed!!!\n");
        return false;
    }

    // Deserialize to encrypted seed. A damaged record can decrypt to bytes too
    // short or malformed to read, which is a failure to open, not an error.
    uint256 seedFp;
    std::vector<unsigned char> vchCryptedSecret;
    try {
        CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
        ss >> seedFp;
        ss >> vchCryptedSecret;
    } catch (const std::exception& e) {
        LogPrintf("Initial HDSeed record is malformed: %s\n", e.what());
        return false;
    }

    // Attempt decryption to HDSeed
    HDSeed seed;
    if (!DecryptHDSeed(vMasterKeyIn, vchCryptedSecret, seedFp, seed)) {
        LogPrintf("Final HDSeed decryption failed!!!\n");
        return false;
    }

    // Verify check hash
    CDataStream ds1(SER_NETWORK, PROTOCOL_VERSION);
    ds1 << seedFp;

    CDataStream ds2(SER_NETWORK, PROTOCOL_VERSION);
    ds2 << seed.EncryptionFingerprint();

    uint256 checkHash = Hash(ds1.begin(), ds1.end(), ds2.begin(), ds2.end());
    if (checkHash != cryptedHDSeed.first) {
        return false;
    }

    SetOperationalKey(seed);

    // Set the single encrypted seed in memory
    cryptedHDSeed = std::make_pair(seedFp, vchCryptedSecret);

    // Clear unencrypted seed
    hdSeed = HDSeed();

    // Set the masterpassword
    vMasterKey = vMasterKeyIn;
    NotifyStatusChanged(this);
    return true;
}

bool CCryptoKeyStore::Unlock(const CKeyingMaterial& vMasterKeyIn)
{
    {
        LOCK(cs_KeyStore);
        if (!SetCrypted())
            return false;

        bool keyPass = false;
        bool keyFail = false;
        HDSeed seed;
        if (!cryptedHDSeed.first.IsNull()) {
            if (!DecryptHDSeed(vMasterKeyIn, cryptedHDSeed.second, cryptedHDSeed.first, seed)) {
                keyFail = true;
            } else {
                keyPass = true;
            }
        }
        CryptedKeyMap::const_iterator mi = mapCryptedKeys.begin();
        for (; mi != mapCryptedKeys.end(); ++mi) {
            const CPubKey& vchPubKey = (*mi).second.first;
            const std::vector<unsigned char>& vchCryptedSecret = (*mi).second.second;
            CKey key;
            if (!DecryptKey(vMasterKeyIn, vchCryptedSecret, vchPubKey, key)) {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        CryptedSproutSpendingKeyMap::const_iterator miSprout = mapCryptedSproutSpendingKeys.begin();
        for (; miSprout != mapCryptedSproutSpendingKeys.end(); ++miSprout) {
            const libzcash::SproutPaymentAddress& address = (*miSprout).first;
            const std::vector<unsigned char>& vchCryptedSecret = (*miSprout).second;
            libzcash::SproutSpendingKey sk;
            if (!DecryptSproutSpendingKey(vMasterKeyIn, vchCryptedSecret, address, sk)) {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        CryptedSaplingSpendingKeyMap::const_iterator miSapling = mapCryptedSaplingSpendingKeys.begin();
        for (; miSapling != mapCryptedSaplingSpendingKeys.end(); ++miSapling) {
            const libzcash::SaplingExtendedFullViewingKey& extfvk = (*miSapling).first;
            const std::vector<unsigned char>& vchCryptedSecret = (*miSapling).second;
            libzcash::SaplingExtendedSpendingKey sk;
            if (!DecryptSaplingSpendingKey(vMasterKeyIn, vchCryptedSecret, extfvk.fvk.GetFingerprint(), sk)) {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        CryptedIronwoodSpendingKeyMap::const_iterator miIronwood = mapCryptedIronwoodSpendingKeys.begin();
        for (; miIronwood != mapCryptedIronwoodSpendingKeys.end(); ++miIronwood) {
            const libzcash::IronwoodExtendedFullViewingKeyPirate& extfvk = (*miIronwood).first;
            const std::vector<unsigned char>& vchCryptedSecret = (*miIronwood).second;
            libzcash::IronwoodExtendedSpendingKeyPirate extsk;
            if (!DecryptIronwoodSpendingKey(vMasterKeyIn, vchCryptedSecret, extfvk.fvk.GetFingerprint(), extsk)) {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        if (keyPass && keyFail) {
            LogPrintf("The wallet is probably corrupted: Some keys decrypt but not all.\n");
            assert(false);
        }
        if (keyFail || !keyPass)
            return false;
        vMasterKey = vMasterKeyIn;
        fDecryptionThoroughlyChecked = true;
        if (!seed.IsNull()) {
            SetOperationalKey(seed);
        }
    }
    NotifyStatusChanged(this);
    return true;
}

bool CCryptoKeyStore::SetHDSeed(const HDSeed& seed)
{
    LOCK(cs_KeyStore);
    if (IsCrypted()) {
        return false;
    }

    return CBasicKeyStore::SetHDSeed(seed);
}

bool CCryptoKeyStore::SetCryptedHDSeed(
    const uint256& seedFp,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted()) {
            return false;
        }

        if (!cryptedHDSeed.first.IsNull()) {
            // Don't allow an existing seed to be changed. We can maybe relax this
            // restriction later once we have worked out the UX implications.
            return false;
        }

        cryptedHDSeed = std::make_pair(seedFp, vchCryptedSecret);

        // Clear unencrypted seed
        hdSeed = HDSeed();
    }
    return true;
}

bool CCryptoKeyStore::HaveHDSeed() const
{
    LOCK(cs_KeyStore);
    if (!IsCrypted())
        return CBasicKeyStore::HaveHDSeed();

    return !cryptedHDSeed.second.empty();
}

bool CCryptoKeyStore::GetHDSeed(HDSeed& seedOut) const
{
    LOCK(cs_KeyStore);
    if (!IsCrypted())
        return CBasicKeyStore::GetHDSeed(seedOut);

    if (cryptedHDSeed.second.empty())
        return false;

    return DecryptHDSeed(vMasterKey, cryptedHDSeed.second, cryptedHDSeed.first, seedOut);
}

bool CCryptoKeyStore::GetSeedPhrase(std::string& phraseOut) const
{
    LOCK(cs_KeyStore);
    if (!IsCrypted())
        return CBasicKeyStore::GetSeedPhrase(phraseOut);

    if (cryptedHDSeed.second.empty())
        return false;

    HDSeed seedOut;
    DecryptHDSeed(vMasterKey, cryptedHDSeed.second, cryptedHDSeed.first, seedOut);

    seedOut.GetPhrase(phraseOut);
    return true;
}

bool CCryptoKeyStore::GetSeedPhrase(std::string& phraseOut, uint32_t langCode) const
{
    LOCK(cs_KeyStore);
    if (!IsCrypted())
        return CBasicKeyStore::GetSeedPhrase(phraseOut, langCode);

    if (cryptedHDSeed.second.empty())
        return false;

    HDSeed seedOut;
    DecryptHDSeed(vMasterKey, cryptedHDSeed.second, cryptedHDSeed.first, seedOut);

    seedOut.GetPhrase(phraseOut, langCode);
    return true;
}

bool CCryptoKeyStore::AddCryptedKey(const CPubKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret)
{
    {
        LOCK(cs_KeyStore);
        mapCryptedKeys[vchPubKey.GetID()] = make_pair(vchPubKey, vchCryptedSecret);
    }
    return true;
}

bool CCryptoKeyStore::GetKey(const CKeyID& address, CKey& keyOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::GetKey(address, keyOut);

        CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
        if (mi != mapCryptedKeys.end()) {
            const CPubKey& vchPubKey = (*mi).second.first;
            const std::vector<unsigned char>& vchCryptedSecret = (*mi).second.second;
            return DecryptKey(vMasterKey, vchCryptedSecret, vchPubKey, keyOut);
        }
    }
    return false;
}

bool CCryptoKeyStore::GetPubKey(const CKeyID& address, CPubKey& vchPubKeyOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CKeyStore::GetPubKey(address, vchPubKeyOut);

        CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
        if (mi != mapCryptedKeys.end()) {
            vchPubKeyOut = (*mi).second.first;
            return true;
        }
    }
    return false;
}

bool CCryptoKeyStore::AddSproutSpendingKey(const libzcash::SproutSpendingKey& sk)
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::AddSproutSpendingKey(sk);

        if (IsLocked())
            return false;

        std::vector<unsigned char> vchCryptedSecret;
        CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << sk;
        CKeyingMaterial vchSecret(ss.begin(), ss.end());
        auto address = sk.address();
        if (!EncryptSecret(vMasterKey, vchSecret, address.GetHash(), vchCryptedSecret))
            return false;

        if (!AddCryptedSproutSpendingKey(address, sk.receiving_key(), vchCryptedSecret))
            return false;
    }
    return true;
}

bool CCryptoKeyStore::AddCryptedSproutSpendingKey(
    const libzcash::SproutPaymentAddress& address,
    const libzcash::ReceivingKey& rk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    {
        LOCK(cs_KeyStore);
        if (!SetCrypted())
            return false;

        mapCryptedSproutSpendingKeys[address] = vchCryptedSecret;
        mapNoteDecryptors.insert(std::make_pair(address, ZCNoteDecryption(rk)));
    }
    return true;
}

// Generalized Encryption/Decryption of serialized objects
bool CCryptoKeyStore::EncryptSerializedSecret(
    const CKeyingMaterial& vchSecret,
    const uint256 chash,
    std::vector<unsigned char>& vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!IsCrypted()) {
        return false;
    }
    if (IsLocked()) {
        return false;
    }
    return EncryptSecret(vMasterKey, vchSecret, chash, vchCryptedSecret);
}

bool CCryptoKeyStore::DecryptSerializedSecret(
    const std::vector<unsigned char>& vchCryptedSecret,
    const uint256 chash,
    CKeyingMaterial& vchSecret)
{
    LOCK(cs_KeyStore);
    if (!IsCrypted()) {
        return false;
    }

    if (IsLocked()) {
        return false;
    }

    return DecryptSecret(vMasterKey, vchCryptedSecret, chash, vchSecret);
}

void CCryptoKeyStore::SetOperationalKey(const HDSeed& seed)
{
    RawHDSeed rawSeed = seed.RawSeed();
    CKeyingMaterial vOperationalKey;
    DeriveLabeledKey(rawSeed.data(), rawSeed.size(), "pirate-wallet-operational-key", vOperationalKey);

    LOCK(cs_KeyStore);
    DeriveLabeledKey(vOperationalKey.data(), vOperationalKey.size(), "pirate-wallet-record-encryption", vOperationalEncKey);
    DeriveLabeledKey(vOperationalKey.data(), vOperationalKey.size(), "pirate-wallet-record-authentication", vOperationalMacKey);
}

bool CCryptoKeyStore::EncryptWalletDataSecret(
    const std::string& strRecordType,
    const CKeyingMaterial& vchSecret,
    const uint256 chash,
    std::vector<unsigned char>& vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!IsCrypted() || vOperationalEncKey.empty()) {
        return false;
    }

    std::vector<unsigned char> vchIV(WALLET_CRYPTO_KEY_SIZE, 0);
    GetRandBytes(vchIV.data(), WALLET_DATA_IV_SIZE);

    CCrypter crypter;
    std::vector<unsigned char> vchCiphertext;
    if (!crypter.SetKey(vOperationalEncKey, vchIV) || !crypter.Encrypt(vchSecret, vchCiphertext)) {
        return false;
    }

    std::vector<unsigned char> vchTag = WalletDataTag(vOperationalMacKey, strRecordType, chash, vchIV.data(), vchCiphertext.data(), vchCiphertext.size());

    vchCryptedSecret.clear();
    vchCryptedSecret.reserve(WALLET_DATA_IV_SIZE + vchCiphertext.size() + WALLET_DATA_TAG_SIZE);
    vchCryptedSecret.insert(vchCryptedSecret.end(), vchIV.begin(), vchIV.begin() + WALLET_DATA_IV_SIZE);
    vchCryptedSecret.insert(vchCryptedSecret.end(), vchCiphertext.begin(), vchCiphertext.end());
    vchCryptedSecret.insert(vchCryptedSecret.end(), vchTag.begin(), vchTag.end());
    return true;
}

bool CCryptoKeyStore::DecryptWalletDataSecret(
    const std::string& strRecordType,
    const std::vector<unsigned char>& vchCryptedSecret,
    const uint256 chash,
    CKeyingMaterial& vchSecret)
{
    LOCK(cs_KeyStore);
    if (!IsCrypted()) {
        return false;
    }

    if (!vOperationalEncKey.empty() &&
        vchCryptedSecret.size() >= WALLET_DATA_IV_SIZE + AES_BLOCK_SIZE + WALLET_DATA_TAG_SIZE) {
        const unsigned char* pIV = vchCryptedSecret.data();
        const unsigned char* pCiphertext = pIV + WALLET_DATA_IV_SIZE;
        size_t nCiphertextLen = vchCryptedSecret.size() - WALLET_DATA_IV_SIZE - WALLET_DATA_TAG_SIZE;

        std::vector<unsigned char> vchTag = WalletDataTag(vOperationalMacKey, strRecordType, chash, pIV, pCiphertext, nCiphertextLen);
        std::vector<unsigned char> vchStoredTag(pCiphertext + nCiphertextLen, pCiphertext + nCiphertextLen + WALLET_DATA_TAG_SIZE);
        if (TimingResistantEqual(vchTag, vchStoredTag)) {
            std::vector<unsigned char> vchIV(WALLET_CRYPTO_KEY_SIZE, 0);
            std::copy(pIV, pIV + WALLET_DATA_IV_SIZE, vchIV.begin());
            std::vector<unsigned char> vchCiphertext(pCiphertext, pCiphertext + nCiphertextLen);

            CCrypter crypter;
            return crypter.SetKey(vOperationalEncKey, vchIV) && crypter.Decrypt(vchCiphertext, vchSecret);
        }
    }

    // A record written before the operational key existed is still under the
    // master key, which is only held while the wallet is unlocked.
    if (vMasterKey.empty()) {
        return false;
    }
    return DecryptSecret(vMasterKey, vchCryptedSecret, chash, vchSecret);
}

bool CCryptoKeyStore::AddCryptedSaplingSpendingKey(
    const libzcash::SaplingExtendedFullViewingKey& extfvk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    {
        LOCK(cs_KeyStore);
        // if SaplingFullViewingKey is not in SaplingFullViewingKeyMap, add it
        if (!CBasicKeyStore::AddSaplingExtendedFullViewingKey(extfvk)) {
            return false;
        }

        mapCryptedSaplingSpendingKeys[extfvk] = vchCryptedSecret;
    }
    return true;
}

bool CCryptoKeyStore::AddCryptedIronwoodSpendingKey(
    const libzcash::IronwoodExtendedFullViewingKeyPirate& extfvk,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    {
        LOCK(cs_KeyStore);
        // if SaplingFullViewingKey is not in SaplingFullViewingKeyMap, add it
        if (!CBasicKeyStore::AddIronwoodExtendedFullViewingKey(extfvk)) {
            return false;
        }

        mapCryptedIronwoodSpendingKeys[extfvk] = vchCryptedSecret;
    }
    return true;
}


bool CCryptoKeyStore::GetSproutSpendingKey(const libzcash::SproutPaymentAddress& address, libzcash::SproutSpendingKey& skOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::GetSproutSpendingKey(address, skOut);

        CryptedSproutSpendingKeyMap::const_iterator mi = mapCryptedSproutSpendingKeys.find(address);
        if (mi != mapCryptedSproutSpendingKeys.end()) {
            const std::vector<unsigned char>& vchCryptedSecret = (*mi).second;
            return DecryptSproutSpendingKey(vMasterKey, vchCryptedSecret, address, skOut);
        }
    }
    return false;
}

bool CCryptoKeyStore::GetSaplingSpendingKey(const libzcash::SaplingExtendedFullViewingKey& extfvk, libzcash::SaplingExtendedSpendingKey& skOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::GetSaplingSpendingKey(extfvk, skOut);

        for (auto entry : mapCryptedSaplingSpendingKeys) {
            if (entry.first == extfvk) {
                const std::vector<unsigned char>& vchCryptedSecret = entry.second;
                return DecryptSaplingSpendingKey(vMasterKey, vchCryptedSecret, entry.first.fvk.GetFingerprint(), skOut);
            }
        }
    }
    return false;
}

bool CCryptoKeyStore::GetIronwoodSpendingKey(const libzcash::IronwoodExtendedFullViewingKeyPirate& extfvk, libzcash::IronwoodExtendedSpendingKeyPirate& extskOut) const
{
    {
        LOCK(cs_KeyStore);
        if (!IsCrypted())
            return CBasicKeyStore::GetIronwoodSpendingKey(extfvk, extskOut);

        for (auto entry : mapCryptedIronwoodSpendingKeys) {
            if (entry.first == extfvk) {
                const std::vector<unsigned char>& vchCryptedSecret = entry.second;
                return DecryptIronwoodSpendingKey(vMasterKey, vchCryptedSecret, entry.first.fvk.GetFingerprint(), extskOut);
            }
        }
    }
    return false;
}
