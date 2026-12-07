// Copyright (c) 2011-2016 The Bitcoin Core developers
// Copyright (c) 2026 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef KOMODO_QT_WALLETMODEL_H
#define KOMODO_QT_WALLETMODEL_H

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#ifdef ENABLE_BIP70
#include "paymentrequestplus.h"
#endif
#include "walletmodeltransaction.h"
#include "walletmodelztransaction.h"

#include "support/allocators/secure.h"

#include <atomic>
#include <map>
#include <vector>

#include <QObject>

class AddressTableModel;
class ZAddressTableModel;
class OptionsModel;
class PlatformStyle;
class RecentRequestsTableModel;
class TransactionTableModel;
class WalletModelTransaction;
class WalletModelZTransaction;
class OpenSKDialog;

class CCoinControl;
class CKeyID;
class COutPoint;
class COutput;
class CPubKey;
class CWallet;
class uint256;

QT_BEGIN_NAMESPACE
class QTimer;
QT_END_NAMESPACE

class SendCoinsRecipient
{
public:
    explicit SendCoinsRecipient() : amount(0), fSubtractFeeFromAmount(false), nVersion(SendCoinsRecipient::CURRENT_VERSION) { }
    explicit SendCoinsRecipient(const QString &addr, const QString &_label, const CAmount& _amount, const QString &_memo, const QString &_message):
        address(addr), label(_label), amount(_amount), memo(_memo), message(_message), fSubtractFeeFromAmount(false), nVersion(SendCoinsRecipient::CURRENT_VERSION) {}

    // If from an unauthenticated payment request, this is used for storing
    // the addresses, e.g. address-A<br />address-B<br />address-C.
    // Info: As we don't need to process addresses in here when using
    // payment requests, we can abuse it for displaying an address list.
    // Todo: This is a hack, should be replaced with a cleaner solution!
    QString address;
    QString label;
    CAmount amount;
    QString memo;
    // If from a payment request, this is used for storing the memo
    QString message;

    #ifdef ENABLE_BIP70
    // If from a payment request, paymentRequest.IsInitialized() will be true
    PaymentRequestPlus paymentRequest;
    #else
    // If building with BIP70 is disabled, keep the payment request around as
    // serialized string to ensure load/store is lossless
    std::string sPaymentRequest;
    #endif

    // Empty if no authentication or invalid signature/cert/etc.
    QString authenticatedMerchant;

    bool fSubtractFeeFromAmount; // memory only

    static const int CURRENT_VERSION = 1;
    int nVersion;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        std::string sAddress = address.toStdString();
        std::string sLabel = label.toStdString();
        std::string sMessage = message.toStdString();
        std::string sMemo = memo.toStdString();
        #ifdef ENABLE_BIP70
        std::string sPaymentRequest;
        if (!ser_action.ForRead() && paymentRequest.IsInitialized())
            paymentRequest.SerializeToString(&sPaymentRequest);
        #endif
        std::string sAuthenticatedMerchant = authenticatedMerchant.toStdString();

        READWRITE(this->nVersion);
        READWRITE(sAddress);
        READWRITE(sLabel);
        READWRITE(amount);
        READWRITE(sMemo);
        READWRITE(sMessage);
        READWRITE(sPaymentRequest);
        READWRITE(sAuthenticatedMerchant);

        if (ser_action.ForRead())
        {
            address = QString::fromStdString(sAddress);
            label = QString::fromStdString(sLabel);
            message = QString::fromStdString(sMessage);
            #ifdef ENABLE_BIP70
            if (!sPaymentRequest.empty())
                paymentRequest.parse(QByteArray::fromRawData(sPaymentRequest.data(), (int)(sPaymentRequest.size())));
            #endif
            authenticatedMerchant = QString::fromStdString(sAuthenticatedMerchant);
        }
    }
};

/** Interface to Komodo wallet from Qt view code. */
class WalletModel : public QObject
{
    Q_OBJECT

public:
    explicit WalletModel(const PlatformStyle *platformStyle, CWallet *wallet, OptionsModel *optionsModel, QObject *parent = 0);
    ~WalletModel();

    enum StatusCode // Returned by sendCoins
    {
        OK,
        InvalidAmount,
        InvalidFromAddress,
        HaveNotSpendingKey,
        SendingBothSproutAndSapling,
        SproutUsageExpired,
        SproutUsageWillExpireSoon,
        SendBetweenSproutAndSapling,
        InvalidAddress,
        TooManyZaddrs,
        SaplingHasNotActivated,
        LargeTransactionSize,
        TooLargeFeeForSmallTrans,
        TooLargeFee,
        AmountExceedsBalance,
        AmountWithFeeExceedsBalance,
        DuplicateAddress,
        TransactionCreationFailed, // Error returned when wallet is still locked
        TransactionCommitFailed,
        AbsurdFee,
        PaymentRequestExpired
    };

    enum EncryptionStatus
    {
        Unencrypted,  // !wallet->IsCrypted()
        Locked,       // wallet->IsCrypted() && wallet->IsLocked()
        Unlocked,     // wallet->IsCrypted() && !wallet->IsLocked()
        Busy
    };

    OptionsModel *getOptionsModel();
    AddressTableModel *getAddressTableModel();
    ZAddressTableModel *getZAddressTableModel();
    TransactionTableModel *getTransactionTableModel();
    RecentRequestsTableModel *getRecentRequestsTableModel();

    CAmount getBalance(const CCoinControl *coinControl = nullptr) const;
    CAmount getUnconfirmedBalance() const;
    CAmount getImmatureBalance() const;
    bool haveWatchOnly() const;
    CAmount getWatchBalance() const;
    CAmount getWatchUnconfirmedBalance() const;
    CAmount getWatchImmatureBalance() const;
    CAmount getPrivateBalance() const;
    CAmount getPrivateWatchBalance() const;
    CAmount getInterestBalance() const;
    EncryptionStatus getEncryptionStatus() const;

    // Check address for validity
    bool validateAddress(const QString &address, bool allowZAddresses=false);

    //check memo validity
    bool validateMemo(const QString &memo);

    // Return status record for SendCoins, contains error id + information
    struct SendCoinsReturn
    {
        SendCoinsReturn(StatusCode _status = OK, QString _reasonCommitFailed = "")
            : status(_status),
              reasonCommitFailed(_reasonCommitFailed)
        {
        }
        StatusCode status;
        QString reasonCommitFailed;
    };

    // prepare transaction for getting txfee before sending coins
    //SendCoinsReturn prepareTransaction(WalletModelTransaction &transaction, const CCoinControl& coinControl);

    // prepare z-transaction for getting txfee before sending coins
    SendCoinsReturn prepareZTransaction(WalletModelZTransaction &transaction, const CCoinControl& coinControl);

    // Send coins to a list of recipients
    SendCoinsReturn sendCoins(WalletModelTransaction &transaction);

    // Z-Send coins to a list of recipients
    SendCoinsReturn zsendCoins(WalletModelZTransaction &transaction);

    // Wallet encryption
    bool setWalletEncrypted(bool encrypted, const SecureString &passphrase);
    // True once encryption failed partway and the unencrypted wallet file was
    // put back; only a restart loads it again.
    bool hasFailedEncryption() const;
    // When the unencrypted wallet could not be put back either, the copy to
    // put back by hand before the next start; otherwise empty.
    QString keptEncryptionBackup() const;
    // True once nothing more of the wallet is saved to its file until a
    // restart.
    bool walletFileDetached() const;
    // The wallet file's name in the data folder.
    QString walletFileName() const;
    // Passphrase only needed when unlocking
    // On failure, *failReason is left empty for a wrong passphrase and
    // describes any other failure.
    bool setWalletLocked(bool locked, const SecureString &passPhrase=SecureString(), QString *failReason=nullptr);
    bool changePassphrase(const SecureString &oldPass, const SecureString &newPass, QString *failReason=nullptr);
    // Wallet backup
    bool backupWallet(const QString &filename);

    // RAI object for unlocking wallet, returned by requestUnlock()
    class UnlockContext
    {
    public:
        UnlockContext(WalletModel *wallet, bool valid, bool relock);
        ~UnlockContext();

        bool isValid() const { return valid; }

        // Copy operator and constructor transfer the context
        UnlockContext(const UnlockContext& obj) { CopyFrom(obj); }
        UnlockContext& operator=(const UnlockContext& rhs) { CopyFrom(rhs); return *this; }
    private:
        WalletModel *wallet;
        bool valid;
        mutable bool relock; // mutable, as it can be set to false by copying

        void CopyFrom(const UnlockContext& rhs);
    };

    UnlockContext requestUnlock();

    bool getPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const;
    bool IsSpendable(const CTxDestination& dest) const;
    bool getPrivKey(const CKeyID &address, CKey& vchPrivKeyOut) const;
    bool getSeedPhrase(std::string &phrase) const;
    bool getSeedPhrase(std::string &phrase, int langCode) const;
    void rescan();
    void getOutputs(const std::vector<COutPoint>& vOutpoints, std::vector<COutput>& vOutputs);
    bool isSpent(const COutPoint& outpoint) const;
    void listCoins(std::map<QString, std::vector<COutput> >& mapCoins) const;

    bool isLockedCoin(uint256 hash, unsigned int n) const;
    void lockCoin(COutPoint& output);
    void unlockCoin(COutPoint& output);
    void listLockedCoins(std::vector<COutPoint>& vOutpts);

    void loadReceiveRequests(std::vector<std::string>& vReceiveRequests);
    bool saveReceiveRequest(const std::string &sAddress, const int64_t nId, const std::string &sRequest);

    static bool isWalletEnabled();

    bool hdEnabled() const;

    int getDefaultConfirmTarget() const;

    bool getDefaultWalletRbf() const;
    std::map<CTxDestination, CAmount> getTAddressBalances();
    std::map<libzcash::PaymentAddress, CAmount> getZAddressBalances(int minDepth, bool requireSpendingKey);
    CAmount getBalanceZaddr(std::string sAddress, int minDepth, bool requireSpendingKey) const;
    CAmount getAddressBalance(const std::string &sAddress);


    ZAddressTableModel *zaddressTableModel;
    int64_t relockTime = 0;
    // Set from the core thread's rescan signals and read on the GUI thread.
    std::atomic<bool> startedRescan{false};
private:
    /**
     * Lock the wallet now if it is free, otherwise as soon as it is; see the
     * definition. Returns false only if locking now was attempted and failed.
     */
    bool lockWalletWhenFree();

    // Set when a lock request had to wait. setLockedLater locks whenever it is
    // set, so activity that pushes relockTime forward cannot cancel the request.
    bool fLockRequested = false;

    CWallet *wallet;
    bool fHaveWatchOnly;
    bool fForceCheckBalanceChanged;

    // Wallet has an options model for wallet-specific options
    // (transaction fee, for example)
    OptionsModel *optionsModel;

    AddressTableModel *addressTableModel;

    TransactionTableModel *transactionTableModel;
    RecentRequestsTableModel *recentRequestsTableModel;

    // Cache some values to be able to detect changes
    CAmount cachedBalance;
    CAmount cachedUnconfirmedBalance;
    CAmount cachedImmatureBalance;
    CAmount cachedWatchOnlyBalance;
    CAmount cachedWatchUnconfBalance;
    CAmount cachedWatchImmatureBalance;
    CAmount cachedWatchPrivateBalance;
    CAmount cachedPrivateBalance;
    CAmount cachedInterestBalance;
    EncryptionStatus cachedEncryptionStatus;
    int cachedNumBlocks;

    QTimer *pollTimer;

    void subscribeToCoreSignals();
    void unsubscribeFromCoreSignals();
    void checkBalanceChanged();

Q_SIGNALS:
    // Signal that balance in wallet changed
    void balanceChanged(const CAmount& balance, const CAmount& unconfirmedBalance, const CAmount& immatureBalance,
                        const CAmount& watchOnlyBalance, const CAmount& watchUnconfBalance, const CAmount& watchImmatureBalance,
                        const CAmount& watchPrivateBalance, const CAmount& privateBalance, const CAmount& interestBalance);

    // Encryption status of wallet changed
    void encryptionStatusChanged(int status);

    // Signal emitted when wallet needs to be unlocked
    // It is valid behaviour for listeners to keep the wallet locked after this signal;
    // this means that the unlocking failed or was cancelled.
    void requireUnlock();

    // Fired when a message should be reported to the user
    void message(const QString &title, const QString &message, unsigned int style);

    // Coins sent: from wallet, to recipient, in (serialized) transaction:
    void coinsSent(CWallet* wallet, SendCoinsRecipient recipient, QByteArray transaction);

    // Coins sent: from wallet, to recipient, in (serialized) transaction:
    void coinsZSent(AsyncRPCOperationId operationId);

    // Watch-only address added
    void notifyWatchonlyChanged(bool fHaveWatchonly);

public Q_SLOTS:
    //Get the current wallet and chain heights
    void getWalletChainHeights(int &walletHeight, int &chainHeight);
    //Lock wallet immediately
    void lockWallet();
    //Check if wallet needs to be locked;
    void setLockedLater();
    /*Export spending key */
    QString getSpendingKey(QString strAddress);
    /*Import spending key */
    void importSpendingKey(QString strKey);
    /*Export spending key */
    QString getViewingKey(QString strAddress);
    /* Import Viewing Key */
    void importViewingKey(QString strKey);
    /* Wallet status might have changed */
    void updateStatus();
    /* New transaction, or transaction changed status */
    void updateTransaction();
    /* New, updated or removed address book entry */
    void updateAddressBook(const QString &address, const QString &label, bool isMine, const QString &purpose, int status);
    /* New, updated or removed address book entry */
    void updateZAddressBook(const QString &address, const QString &label, bool isMine, const QString &purpose, int status);
    /* Watch-only added */
    void updateWatchOnlyFlag(bool fHaveWatchonly);
    /* Current, immature or unconfirmed balance might have changed - emit 'balanceChanged' if so */
    void pollBalanceChanged();
};

#endif // KOMODO_QT_WALLETMODEL_H
