// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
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

#ifndef BITCOIN_WALLET_DB_H
#define BITCOIN_WALLET_DB_H

#include "clientversion.h"
#include "serialize.h"
#include "streams.h"
#include "sync.h"
#include "version.h"

#include <map>
#include <set>
#include <string>
#include <vector>

#include <boost/filesystem/path.hpp>

#ifdef BUILD_ROGUE
    #ifdef __APPLE__
        #include "../depends/x86_64-apple-darwin18.6.0/include/db_cxx.h"
    #elif defined(_WIN32)
        #include "../depends/x86_64-w64-mingw32/include/db_cxx.h"
    #else
        #include "../depends/x86_64-unknown-linux-gnu/include/db_cxx.h"
    #endif
#else
    #include <db_cxx.h>
#endif

extern unsigned int nWalletDBUpdated;

class CDBEnv
{
private:
    bool fDbEnvInit;
    bool fMockDb;
    // Don't change into boost::filesystem::path, as that can result in
    // shutdown problems/crashes caused by a static initialized internal pointer.
    std::string strPath;
    // Where the environment writes its errors; closed with the environment.
    FILE* pErrorFile = nullptr;

    void EnvShutdown();
    void CloseErrorFile();
    // Reset without taking cs_db, for the constructor, which may run before
    // the lock-order checks are set up.
    void ResetUnlocked();

public:
    mutable CCriticalSection cs_db;
    DbEnv *dbenv = nullptr;
    std::map<std::string, int> mapFileUseCount;
    std::map<std::string, Db*> mapDb;
    // Files no handle may open again this run. Opening one yields a handle
    // with no database, on which every read and write fails.
    std::set<std::string> setDetachedFiles;
    // Tests only: the next rewrite removes the file but does not rename its
    // copy into place, as when the rename fails.
    bool fFailNextRewriteRename = false;
    // Files not rewritten again this run: a failed copy of one could not be
    // removed through the environment, so pages of it may still be cached
    // under the copy's name, and would be written into a new copy there.
    std::set<std::string> setRewriteRefused;
    // Tests only, set while no other thread uses the environment: the next
    // reset of this file's log positions fails, as when its log is gone.
    std::string strFailNextCheckpointLSN;
    // Tests only: removing the next rewrite's failed copy through the
    // environment fails.
    bool fFailNextRewriteCopyRemove = false;
    // Tests only: the next rewrite fails once its records are copied.
    bool fFailNextRewriteCopy = false;

    CDBEnv();
    ~CDBEnv();
    void Reset();

    void MakeMock();
    bool IsMock() { return fMockDb; }

    /**
     * Verify that database file strFile is OK. If it is not,
     * call the callback to try to recover.
     * This must be called BEFORE strFile is opened.
     * Returns true if strFile is OK.
     */
    enum VerifyResult { VERIFY_OK,
                        RECOVER_OK,
                        RECOVER_FAIL };
    VerifyResult Verify(const std::string& strFile, bool (*recoverFunc)(CDBEnv& dbenv, const std::string& strFile));
    /**
     * Salvage data from a file that Verify says is bad.
     * fAggressive sets the DB_AGGRESSIVE flag (see berkeley DB->verify() method documentation).
     * Appends binary key/value pairs to vResult, returns true if successful.
     * NOTE: reads the entire database into memory, so cannot be used
     * for huge databases.
     */
    bool Compact(const std::string& strFile);
    typedef std::pair<std::vector<unsigned char>, std::vector<unsigned char> > KeyValPair;
    bool Salvage(const std::string& strFile, bool fAggressive, std::vector<KeyValPair>& vResult);

    bool Open(const boost::filesystem::path& path);
    void Close();
    void Flush(bool fShutdown);
    /** Checkpoints the log and resets strFile's log positions, so the file
     *  opens without the log; false when they could not be reset. */
    bool CheckpointLSN(const std::string& strFile);

    void CloseDb(const std::string& strFile);
    bool RemoveDb(const std::string& strFile);

    /** Flushes a file, and the directory entry naming it, to disk. */
    static bool SyncFile(const boost::filesystem::path& path);
    /** Sets fExists to whether path exists (a link counts, whether or not its
     *  target does); false when that cannot be told. */
    static bool CheckFileExists(const boost::filesystem::path& path, bool& fExists);
    /** Where strFile lives: the environment's own directory. */
    boost::filesystem::path FilePath(const std::string& strFile) const;
    /** Whether strFile has been detached this run. */
    bool IsDetached(const std::string& strFile) const;
    /** Closes strFile once no handle has it open and detaches it. */
    void DetachFile(const std::string& strFile);
    /** Copies strFile to pathDest once no handle has it open. A detached
     *  file is refused: checkpointing it could write cached pages over it. */
    bool BackupFile(const std::string& strFile, const boost::filesystem::path& pathDest);
    /**
     * Replaces strFile with pathSource once no handle has it open, then
     * detaches strFile so nothing writes to it again this run. It is detached
     * even when the copy fails. The copy is synced to disk and given a new
     * file id, so no page cached from the file it replaced can match it.
     */
    bool RestoreFileAndDetach(const std::string& strFile, const boost::filesystem::path& pathSource);

    DbTxn* TxnBegin(int flags = DB_TXN_SYNC)
    {
        DbTxn* ptxn = NULL;
        int ret = dbenv->txn_begin(NULL, &ptxn, flags);
        if (!ptxn || ret != 0)
            return NULL;
        return ptxn;
    }
};

extern std::shared_ptr<CDBEnv> bitdb;


/** RAII class that provides access to a Berkeley database */
class CDB
{
protected:
    Db* pdb;
    std::string strFile;
    DbTxn* activeTxn;
    bool fReadOnly;
    bool fFlushOnClose;

    explicit CDB(const std::string& strFilename, const char* pszMode = "r+", bool fFlushOnCloseIn=true);
    ~CDB() { Close(); }

public:
    void Flush();
    void Close();

private:
    CDB(const CDB&);
    void operator=(const CDB&);

protected:
    template <typename K, typename T>
    bool Read(const K& key, T& value)
    {
        LOCK(bitdb->cs_db);
        if (!pdb)
            return false;

        // Key
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(1000);
        ssKey << key;
        Dbt datKey(&ssKey[0], ssKey.size());

        // Read
        Dbt datValue;
        datValue.set_flags(DB_DBT_MALLOC);
        int ret = pdb->get(activeTxn, &datKey, &datValue, 0);
        memset(datKey.get_data(), 0, datKey.get_size());
        if (datValue.get_data() == NULL)
            return false;

        // Unserialize value
        try {
            CDataStream ssValue((char*)datValue.get_data(), (char*)datValue.get_data() + datValue.get_size(), SER_DISK, CLIENT_VERSION);
            ssValue >> value;
        } catch (const std::exception&) {
            return false;
        }

        // Clear and free memory
        memset(datValue.get_data(), 0, datValue.get_size());
        free(datValue.get_data());
        return (ret == 0);
    }

    template <typename K, typename T>
    bool Write(const K& key, const T& value, bool fOverwrite = true)
    {
        LOCK(bitdb->cs_db);
        if (!pdb)
            return false;
        if (fReadOnly)
            assert(!"Write called on database in read-only mode");

        // Key
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(1000);
        ssKey << key;
        Dbt datKey(&ssKey[0], ssKey.size());

        // Value
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        ssValue.reserve(10000);
        ssValue << value;
        Dbt datValue(&ssValue[0], ssValue.size());

        // Write
        int ret = pdb->put(activeTxn, &datKey, &datValue, (fOverwrite ? 0 : DB_NOOVERWRITE));

        // Clear memory in case it was a private key
        memset(datKey.get_data(), 0, datKey.get_size());
        memset(datValue.get_data(), 0, datValue.get_size());
        return (ret == 0);
    }

    template <typename K>
    bool Erase(const K& key)
    {
        LOCK(bitdb->cs_db);
        if (!pdb)
            return false;
        if (fReadOnly)
            assert(!"Erase called on database in read-only mode");

        // Key
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(1000);
        ssKey << key;
        Dbt datKey(&ssKey[0], ssKey.size());

        // Erase
        int ret = pdb->del(activeTxn, &datKey, 0);

        // Clear memory
        memset(datKey.get_data(), 0, datKey.get_size());
        return (ret == 0 || ret == DB_NOTFOUND);
    }

    template <typename K>
    bool Exists(const K& key)
    {
        LOCK(bitdb->cs_db);
        if (!pdb)
            return false;

        // Key
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(1000);
        ssKey << key;
        Dbt datKey(&ssKey[0], ssKey.size());

        // Exists
        int ret = pdb->exists(activeTxn, &datKey, 0);

        // Clear memory
        memset(datKey.get_data(), 0, datKey.get_size());
        return (ret == 0);
    }

    Dbc* GetCursor()
    {
        LOCK(bitdb->cs_db);
        if (!pdb)
            return NULL;
        Dbc* pcursor = NULL;
        int ret = pdb->cursor(NULL, &pcursor, 0);
        if (ret != 0)
            return NULL;
        return pcursor;
    }

    int ReadAtCursor(Dbc* pcursor, CDataStream& ssKey, CDataStream& ssValue, unsigned int fFlags = DB_NEXT)
    {
        LOCK(bitdb->cs_db);
        // Read at cursor
        Dbt datKey;
        if (fFlags == DB_SET || fFlags == DB_SET_RANGE || fFlags == DB_GET_BOTH || fFlags == DB_GET_BOTH_RANGE) {
            datKey.set_data(&ssKey[0]);
            datKey.set_size(ssKey.size());
        }
        Dbt datValue;
        if (fFlags == DB_GET_BOTH || fFlags == DB_GET_BOTH_RANGE) {
            datValue.set_data(&ssValue[0]);
            datValue.set_size(ssValue.size());
        }
        datKey.set_flags(DB_DBT_MALLOC);
        datValue.set_flags(DB_DBT_MALLOC);
        int ret = pcursor->get(&datKey, &datValue, fFlags);
        if (ret != 0)
            return ret;
        else if (datKey.get_data() == NULL || datValue.get_data() == NULL)
            return 99999;

        // Convert to streams
        ssKey.SetType(SER_DISK);
        ssKey.clear();
        ssKey.write((char*)datKey.get_data(), datKey.get_size());
        ssValue.SetType(SER_DISK);
        ssValue.clear();
        ssValue.write((char*)datValue.get_data(), datValue.get_size());

        // Clear and free memory
        memset(datKey.get_data(), 0, datKey.get_size());
        memset(datValue.get_data(), 0, datValue.get_size());
        free(datKey.get_data());
        free(datValue.get_data());
        return 0;
    }

public:
    bool IsOpen() const { return pdb != NULL; }
    bool HasActiveTxn() const { return activeTxn != NULL; }

    bool TxnBegin()
    {
        if (!pdb || activeTxn)
            return false;
        DbTxn* ptxn = bitdb->TxnBegin();
        if (!ptxn)
            return false;
        activeTxn = ptxn;
        return true;
    }

    bool TxnSetTimeout()
    {
        if (!pdb || !activeTxn)
            return false;
        int ret = activeTxn->set_timeout(10000, DB_SET_TXN_TIMEOUT);
        return (ret == 0);
    }

    bool TxnCommit()
    {
        if (!pdb || !activeTxn)
            return false;
        // Berkeley DB consumes the handle even when commit fails or throws.
        DbTxn* transaction = activeTxn;
        activeTxn = NULL;
        int ret = transaction->commit(0);
        return (ret == 0);
    }

    bool TxnAbort()
    {
        if (!pdb || !activeTxn)
            return false;
        // Do not retain a consumed handle if Berkeley DB reports an error.
        DbTxn* transaction = activeTxn;
        activeTxn = NULL;
        int ret = transaction->abort();
        return (ret == 0);
    }

    bool ReadVersion(int& nVersion)
    {
        nVersion = 0;
        return Read(std::string("version"), nVersion);
    }

    bool WriteVersion(int nVersion)
    {
        return Write(std::string("version"), nVersion);
    }

    bool static Rewrite(const std::string& strFile, const char* pszSkip = NULL);
};

#endif // BITCOIN_WALLET_DB_H
