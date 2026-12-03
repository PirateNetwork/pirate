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

#include "db.h"

#include "addrman.h"
#include "hash.h"
#include "protocol.h"
#include "util.h"
#include "util/strencodings.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <utility>

#ifdef _WIN32
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <boost/filesystem.hpp>
#include <boost/thread.hpp>
#include <boost/version.hpp>

using namespace std;


unsigned int nWalletDBUpdated;

// Makes the folder's entries, such as a file just added, renamed or removed,
// reach the disk.
static bool SyncDirectory(const boost::filesystem::path& pathDir)
{
#ifndef _WIN32
    int dir = open(pathDir.string().c_str(), O_RDONLY);
    if (dir < 0) {
        LogPrintf("SyncDirectory: cannot open %s: %s\n", pathDir.string(), strerror(errno));
        return false;
    }
    int ret = fsync(dir);
    if (ret != 0)
        LogPrintf("SyncDirectory: cannot sync %s: %s\n", pathDir.string(), strerror(errno));
    close(dir);
    if (ret != 0)
        return false;
#endif
    return true;
}

bool CDBEnv::SyncFile(const boost::filesystem::path& path)
{
    FILE* file = fopen(path.string().c_str(), "rb+");
    if (!file) {
        LogPrintf("SyncFile: cannot open %s: %s\n", path.string(), strerror(errno));
        return false;
    }
    bool fSynced = fflush(file) == 0;
#if defined(_WIN32)
    fSynced = fSynced && _commit(_fileno(file)) == 0;
#elif defined(__APPLE__)
    // fsync leaves the data in the drive's cache on macOS.
    fSynced = fSynced && (fcntl(fileno(file), F_FULLFSYNC, 0) == 0 || fsync(fileno(file)) == 0);
#else
    fSynced = fSynced && fsync(fileno(file)) == 0;
#endif
    if (!fSynced)
        LogPrintf("SyncFile: cannot sync %s: %s\n", path.string(), strerror(errno));
    if (fclose(file) != 0) {
        LogPrintf("SyncFile: cannot close %s: %s\n", path.string(), strerror(errno));
        fSynced = false;
    }
    if (!fSynced)
        return false;
    return SyncDirectory(path.parent_path());
}


//
// CDB
//

// A singleton for all wallets in this process
// Making this a static variable causes problems with testing, so
// switching to a shared_ptr
std::shared_ptr<CDBEnv> bitdb(new CDBEnv());

void CDBEnv::EnvShutdown()
{
    if (!fDbEnvInit)
        return;

    fDbEnvInit = false;
    int ret = dbenv->close(0);
    if (ret != 0)
        LogPrintf("CDBEnv::EnvShutdown: Error %d shutting down database environment: %s\n", ret, DbEnv::strerror(ret));
    CloseErrorFile();
    if (!fMockDb)
        DbEnv(u_int32_t{0}).remove(strPath.c_str(), 0);
}

void CDBEnv::CloseErrorFile()
{
    if (pErrorFile) {
        fclose(pErrorFile);
        pErrorFile = nullptr;
    }
}

void CDBEnv::Reset()
{
    LOCK(cs_db);
    ResetUnlocked();
}

void CDBEnv::ResetUnlocked()
{
    // Handles left open belong to the environment being deleted.
    for (std::pair<const std::string, Db*>& entry : mapDb) {
        std::map<std::string, int>::const_iterator it = mapFileUseCount.find(entry.first);
        if (it != mapFileUseCount.end() && it->second > 0)
            LogPrintf("CDBEnv::Reset: %s is still in use\n", entry.first);
        if (entry.second) {
            entry.second->close(0);
            delete entry.second;
        }
    }
    mapDb.clear();
    mapFileUseCount.clear();
    delete dbenv;
    CloseErrorFile();
    dbenv = new DbEnv(DB_CXX_NO_EXCEPTIONS);
    fDbEnvInit = false;
    fMockDb = false;
}

CDBEnv::CDBEnv() : dbenv(NULL)
{
    ResetUnlocked();
}

CDBEnv::~CDBEnv()
{
    EnvShutdown();
    delete dbenv;
    dbenv = NULL;
}

void CDBEnv::Close()
{
    EnvShutdown();
}

bool CDBEnv::Open(const boost::filesystem::path& pathIn)
{
    if (fDbEnvInit)
        return true;

    boost::this_thread::interruption_point();

    strPath = pathIn.string();
    boost::filesystem::path pathLogDir = pathIn / "database";
    TryCreateDirectory(pathLogDir);
    boost::filesystem::path pathErrorFile = pathIn / "db.log";
    LogPrintf("CDBEnv::Open: LogDir=%s ErrorFile=%s pathIn.(%s)\n", pathLogDir.string(), pathErrorFile.string(),pathIn.string());
    //fprintf(stderr,"strPath.(%s)\n",strPath.c_str());

    unsigned int nEnvFlags = 0;
    if (GetBoolArg("-privdb", true))
        nEnvFlags |= DB_PRIVATE;

    dbenv->set_lg_dir(pathLogDir.string().c_str());
    dbenv->set_cachesize(1, 0x100000, 1); // 1 MiB should be enough for just the wallet, Increased by 1 GB
    dbenv->set_lg_bsize(0x10000);
    dbenv->set_lg_max(1048576);
    dbenv->set_lk_max_locks(40000);
    dbenv->set_lk_max_objects(40000);
    CloseErrorFile();
    pErrorFile = fopen(pathErrorFile.string().c_str(), "a");
    dbenv->set_errfile(pErrorFile); /// debug
    dbenv->set_flags(DB_AUTO_COMMIT, 1);
    // dbenv->set_flags(DB_TXN_WRITE_NOSYNC, 1);
    dbenv->log_set_config(DB_LOG_AUTO_REMOVE, 1);
    int ret = dbenv->open(strPath.c_str(),
                         DB_CREATE |
                             DB_INIT_LOCK |
                             DB_INIT_LOG |
                             DB_INIT_MPOOL |
                             DB_INIT_TXN |
                             DB_THREAD |
                             DB_RECOVER |
                             nEnvFlags,
                         S_IRUSR | S_IWUSR);
    if (ret != 0) {
        dbenv->set_errfile(NULL);
        CloseErrorFile();
        return error("CDBEnv::Open: Error %d opening database environment: %s\n", ret, DbEnv::strerror(ret));
    }

    fDbEnvInit = true;
    fMockDb = false;
    return true;
}

void CDBEnv::MakeMock()
{
    if (fDbEnvInit)
        throw runtime_error("CDBEnv::MakeMock: Already initialized");

    boost::this_thread::interruption_point();

    LogPrint("db", "CDBEnv::MakeMock\n");

    dbenv->set_cachesize(1, 0, 1);
    dbenv->set_lg_bsize(10485760 * 4);
    dbenv->set_lg_max(10485760);
    dbenv->set_lk_max_locks(10000);
    dbenv->set_lk_max_objects(10000);
    dbenv->set_flags(DB_AUTO_COMMIT, 1);
    dbenv->log_set_config(DB_LOG_IN_MEMORY, 1);
    int ret = dbenv->open(NULL,
                         DB_CREATE |
                             DB_INIT_LOCK |
                             DB_INIT_LOG |
                             DB_INIT_MPOOL |
                             DB_INIT_TXN |
                             DB_THREAD |
                             DB_PRIVATE,
                         S_IRUSR | S_IWUSR);
    if (ret > 0)
        throw runtime_error(strprintf("CDBEnv::MakeMock: Error %d opening database environment.", ret));

    fDbEnvInit = true;
    fMockDb = true;
}

CDBEnv::VerifyResult CDBEnv::Verify(const std::string& strFile, bool (*recoverFunc)(CDBEnv& dbenv, const std::string& strFile))
{
    LOCK(cs_db);
    assert(mapFileUseCount.count(strFile) == 0);

    Db db(dbenv, 0);
    int result = db.verify(strFile.c_str(), NULL, NULL, 0);
    if (result == 0)
        return VERIFY_OK;
    else if (recoverFunc == NULL)
        return RECOVER_FAIL;

    // Try to recover:
    bool fRecovered = (*recoverFunc)(*this, strFile);
    return (fRecovered ? RECOVER_OK : RECOVER_FAIL);
}

bool CDBEnv::Compact(const std::string& strFile)
{
    LOCK(cs_db);

    DB_COMPACT dbcompact;
    dbcompact.compact_fillpercent = 80;
    dbcompact.compact_pages = DB_MAX_PAGES;
    dbcompact.compact_timeout = 0;

    DB_COMPACT *pdbcompact;
    pdbcompact = &dbcompact;

    int result = 1;
    if (mapDb[strFile] != NULL) {
        Db* pdb = mapDb[strFile];
        result = pdb->compact(NULL, NULL, NULL, pdbcompact, DB_FREE_SPACE, NULL);
        delete pdb;
        mapDb[strFile] = NULL;

      switch (result)
      {
        case DB_LOCK_DEADLOCK:
          LogPrint("db","Deadlock %i\n", result);
          break;
        case DB_LOCK_NOTGRANTED:
          LogPrint("db","Lock Not Granted %i\n", result);
          break;
        case DB_REP_HANDLE_DEAD:
          LogPrint("db","Handle Dead %i\n", result);
          break;
        case DB_REP_LOCKOUT:
          LogPrint("db","Rep Lockout %i\n", result);
          break;
        case EACCES:
          LogPrint("db","Eacces %i\n", result);
          break;
        case EINVAL:
          LogPrint("db","Error Invalid %i\n", result);
          break;
        case 0:
          LogPrint("db","Wallet Compact Sucessful\n");
          break;
        default:
          LogPrint("db","Compact result int %i\n", result);
      }
    }
    return (result == 0);
}

bool CDBEnv::Salvage(const std::string& strFile, bool fAggressive, std::vector<CDBEnv::KeyValPair>& vResult)
{
    LOCK(cs_db);
    assert(mapFileUseCount.count(strFile) == 0);
    if (IsDetached(strFile))
        return false;

    u_int32_t flags = DB_SALVAGE;
    if (fAggressive)
        flags |= DB_AGGRESSIVE;

    stringstream strDump;

    Db db(dbenv, 0);
    int result = db.verify(strFile.c_str(), NULL, &strDump, flags);
    if (result == DB_VERIFY_BAD) {
        LogPrintf("CDBEnv::Salvage: Database salvage found errors, all data may not be recoverable.\n");
        if (!fAggressive) {
            LogPrintf("CDBEnv::Salvage: Rerun with aggressive mode to ignore errors and continue.\n");
            return false;
        }
    }
    if (result != 0 && result != DB_VERIFY_BAD) {
        LogPrintf("CDBEnv::Salvage: Database salvage failed with result %d.\n", result);
        return false;
    }

    // Format of bdb dump is ascii lines:
    // header lines...
    // HEADER=END
    // hexadecimal key
    // hexadecimal value
    // ... repeated
    // DATA=END

    string strLine;
    while (!strDump.eof() && strLine != "HEADER=END")
        getline(strDump, strLine); // Skip past header

    const std::string strDataEnd = "DATA=END";
    std::string keyHex, valueHex;
    while (!strDump.eof() && keyHex != strDataEnd) {
        getline(strDump, keyHex);
        if (keyHex != strDataEnd) {
            if (strDump.eof() || !getline(strDump, valueHex))
                break;
            if (valueHex == strDataEnd) {
                LogPrintf("CDBEnv::Salvage: a key in %s has no value\n", strFile);
                break;
            }
            vResult.push_back(make_pair(ParseHex(keyHex), ParseHex(valueHex)));
        }
    }
    if (keyHex != strDataEnd) {
        LogPrintf("CDBEnv::Salvage: the salvaged records of %s end early\n", strFile);
        return false;
    }

    return (result == 0);
}


bool CDBEnv::CheckpointLSN(const std::string& strFile)
{
    dbenv->txn_checkpoint(0, 0, 0);
    if (!strFailNextCheckpointLSN.empty() && strFailNextCheckpointLSN == strFile) {
        strFailNextCheckpointLSN.clear();
        LogPrintf("CDBEnv::CheckpointLSN: resetting the log positions of %s failed: as tests ask\n", strFile);
        return false;
    }
    if (fMockDb)
        return true;
    int ret = dbenv->lsn_reset(strFile.c_str(), 0);
    if (ret != 0) {
        LogPrintf("CDBEnv::CheckpointLSN: resetting the log positions of %s failed: %s\n", strFile, DbEnv::strerror(ret));
        return false;
    }
    return true;
}


CDB::CDB(const std::string& strFilename, const char* pszMode, bool fFlushOnCloseIn) : pdb(NULL), activeTxn(NULL)
{
    int ret;
    fReadOnly = (!strchr(pszMode, '+') && !strchr(pszMode, 'w'));
    fFlushOnClose = fFlushOnCloseIn;
    if (strFilename.empty())
        return;

    bool fCreate = strchr(pszMode, 'c') != NULL;
    unsigned int nFlags = DB_THREAD;
    if (fCreate)
        nFlags |= DB_CREATE;

    {
        LOCK(bitdb->cs_db);
        if (!bitdb->Open(GetDataDir()))
            throw runtime_error("CDB: Failed to open database environment.");

        // A detached file stays closed; this handle has no database.
        if (bitdb->setDetachedFiles.count(strFilename))
            return;

        strFile = strFilename;
        ++bitdb->mapFileUseCount[strFile];
        pdb = bitdb->mapDb[strFile];
        if (pdb == NULL) {
            pdb = new Db(bitdb->dbenv, 0);

            bool fMockDb = bitdb->IsMock();
            if (fMockDb) {
                DbMpoolFile* mpf = pdb->get_mpf();
                ret = mpf->set_flags(DB_MPOOL_NOFILE, 1);
                if (ret != 0)
                    throw runtime_error(strprintf("CDB: Failed to configure for no temp file backing for database %s", strFile));
            }

            ret = pdb->open(NULL,                               // Txn pointer
                            fMockDb ? NULL : strFile.c_str(),   // Filename
                            fMockDb ? strFile.c_str() : "main", // Logical db name
                            DB_BTREE,                           // Database type
                            nFlags,                             // Flags
                            0);

            if (ret != 0) {
                delete pdb;
                pdb = NULL;
                --bitdb->mapFileUseCount[strFile];
                strFile = "";
                throw runtime_error(strprintf("CDB: Error %d, can't open database %s", ret, strFile));
            }

            if (fCreate && !Exists(string("version"))) {
                bool fTmp = fReadOnly;
                fReadOnly = false;
                WriteVersion(CLIENT_VERSION);
                fReadOnly = fTmp;
            }

            bitdb->mapDb[strFile] = pdb;
        }
    }
}

void CDB::Flush()
{
    if (activeTxn)
        return;

    // Flush database activity from memory pool to disk log
    unsigned int nMinutes = 0;
    if (fReadOnly)
        nMinutes = 1;

    bitdb->dbenv->txn_checkpoint(nMinutes ? GetArg("-dblogsize", 100) * 1024 : 0, nMinutes, 0);
}

void CDB::Close()
{
    if (!pdb)
        return;
    if (activeTxn)
        activeTxn->abort();
    activeTxn = NULL;
    pdb = NULL;

    if (fFlushOnClose)
        Flush();

    {
        LOCK(bitdb->cs_db);
        --bitdb->mapFileUseCount[strFile];
    }
}

void CDBEnv::CloseDb(const string& strFile)
{
    {
        LOCK(cs_db);
        if (mapDb[strFile] != NULL) {
            // Close the database handle
            Db* pdb = mapDb[strFile];
            pdb->close(0);
            delete pdb;
            mapDb[strFile] = NULL;
        }
    }
}

bool CDBEnv::RemoveDb(const string& strFile)
{
    if (IsDetached(strFile))
        return false;
    this->CloseDb(strFile);

    LOCK(cs_db);
    int rc = dbenv->dbremove(NULL, strFile.c_str(), NULL, DB_AUTO_COMMIT);
    return (rc == 0);
}

bool CDBEnv::CheckFileExists(const boost::filesystem::path& path, bool& fExists)
{
    // A missing file is an answer, though it also comes with an error code.
    // A link counts as there even when what it points to is not, so nothing
    // is moved over it.
    boost::system::error_code ec;
    const boost::filesystem::file_status status = boost::filesystem::symlink_status(path, ec);
    if (status.type() == boost::filesystem::file_not_found) {
        fExists = false;
        return true;
    }
    if (ec)
        return false;
    fExists = boost::filesystem::exists(status);
    return true;
}

boost::filesystem::path CDBEnv::FilePath(const std::string& strFile) const
{
    return boost::filesystem::path(strPath) / strFile;
}

bool CDBEnv::IsDetached(const std::string& strFile) const
{
    LOCK(cs_db);
    return setDetachedFiles.count(strFile) > 0;
}

bool CDBEnv::BackupFile(const std::string& strFile, const boost::filesystem::path& pathDest)
{
    // An in-memory environment has no file to copy.
    if (fMockDb)
        return false;

    while (true) {
        {
            LOCK(cs_db);
            if (IsDetached(strFile)) {
                LogPrintf("not copying %s: it is detached\n", strFile);
                return false;
            }
            if (!mapFileUseCount.count(strFile) || mapFileUseCount[strFile] == 0) {
                // Move the log data into the file before copying it. A copy
                // whose log positions could not be reset may not open once
                // the log is gone.
                CloseDb(strFile);
                const bool fReset = CheckpointLSN(strFile);
                mapFileUseCount.erase(strFile);
                if (!fReset) {
                    LogPrintf("not copying %s: its log positions could not be reset\n", strFile);
                    return false;
                }

                try {
                    boost::filesystem::copy_file(FilePath(strFile), pathDest, boost::filesystem::copy_options::overwrite_existing);
                    LogPrintf("copied %s to %s\n", strFile, pathDest.string());
                    return true;
                } catch (const boost::filesystem::filesystem_error& e) {
                    LogPrintf("error copying %s to %s - %s\n", strFile, pathDest.string(), e.what());
                    return false;
                }
            }
        }
        MilliSleep(100);
    }
}

// Removes the copy a restore writes beside the wallet file; it holds the
// unencrypted wallet, so a copy that cannot be removed is named in the log.
static void RemoveRestoreCopy(const boost::filesystem::path& pathTemp)
{
    boost::system::error_code ec;
    boost::filesystem::remove(pathTemp, ec);
    if (ec)
        LogPrintf("error removing the unencrypted copy %s - %s\n", pathTemp.string(), ec.message());
}

bool CDBEnv::RestoreFileAndDetach(const std::string& strFile, const boost::filesystem::path& pathSource)
{
    if (fMockDb) {
        DetachFile(strFile);
        return false;
    }

    while (true) {
        {
            LOCK(cs_db);
            if (!mapFileUseCount.count(strFile) || mapFileUseCount[strFile] == 0) {
                // The log is checkpointed past every write to the file being
                // replaced, so none of them is replayed onto the copy.
                CloseDb(strFile);
                CheckpointLSN(strFile);
                mapFileUseCount.erase(strFile);
                setDetachedFiles.insert(strFile);

                // Copy beside the file and rename the copy over it, so a crash
                // at any point leaves one whole file or the other.
                const boost::filesystem::path pathFile = FilePath(strFile);
                const boost::filesystem::path pathTemp = FilePath(strFile + ".restore");
                boost::system::error_code ec;
                try {
                    boost::filesystem::copy_file(pathSource, pathTemp, boost::filesystem::copy_options::overwrite_existing);
                } catch (const boost::filesystem::filesystem_error& e) {
                    LogPrintf("error restoring %s from %s - %s\n", strFile, pathSource.string(), e.what());
                    RemoveRestoreCopy(pathTemp);
                    return false;
                }
                if (!SyncFile(pathTemp)) {
                    LogPrintf("error syncing the copy restoring %s\n", strFile);
                    RemoveRestoreCopy(pathTemp);
                    return false;
                }
                boost::filesystem::rename(pathTemp, pathFile, ec);
                if (ec) {
                    LogPrintf("error restoring %s from %s - %s\n", strFile, pathSource.string(), ec.message());
                    RemoveRestoreCopy(pathTemp);
                    return false;
                }
                // The caller may delete pathSource next, so the rename must
                // reach the disk first.
                if (!SyncFile(pathFile)) {
                    LogPrintf("error syncing restored %s\n", strFile);
                    return false;
                }
                // The copy carries the replaced file's id, under which the
                // cache may still hold that file's pages.
                int ret = dbenv->fileid_reset(strFile.c_str(), 0);
                if (ret != 0)
                    LogPrintf("error resetting the file id of restored %s: %s\n", strFile, DbEnv::strerror(ret));
                LogPrintf("restored %s from %s\n", strFile, pathSource.string());
                return true;
            }
        }
        MilliSleep(100);
    }
}

void CDBEnv::DetachFile(const std::string& strFile)
{
    while (true) {
        {
            LOCK(cs_db);
            if (!mapFileUseCount.count(strFile) || mapFileUseCount[strFile] == 0) {
                CloseDb(strFile);
                CheckpointLSN(strFile);
                mapFileUseCount.erase(strFile);
                setDetachedFiles.insert(strFile);
                return;
            }
        }
        MilliSleep(100);
    }
}

// Moves a copy an earlier rewrite left aside, under a name nothing else
// writes to. It may be an earlier copy of the wallet, so it is kept; the next
// start names it.
static bool MoveEarlierRewriteAside(const std::string& strFile)
{
    const boost::filesystem::path pathCopy = bitdb->FilePath(strFile + ".rewrite");
    const int64_t nNow = GetTime();
    for (int n = 0; n < 100; n++) {
        const std::string strAside = n == 0 ? strprintf("%s.rewrite-%d", strFile, nNow)
                                            : strprintf("%s.rewrite-%d-%d", strFile, nNow, n);
        const boost::filesystem::path pathAside = bitdb->FilePath(strAside);
        bool fTaken = true;
        if (!CDBEnv::CheckFileExists(pathAside, fTaken))
            return false;
        if (fTaken)
            continue;
        boost::system::error_code ec;
        boost::filesystem::rename(pathCopy, pathAside, ec);
        if (ec) {
            LogPrintf("CDB::Rewrite: Can't move the earlier copy %s aside: %s\n", pathCopy.string(), ec.message());
            return false;
        }
        // If the move is lost, the copy is found again.
        if (!CDBEnv::SyncFile(pathAside))
            LogPrintf("CDB::Rewrite: Can't sync %s after moving it aside\n", pathAside.string());
        LogPrintf("CDB::Rewrite: Moved the earlier copy %s aside to %s\n", pathCopy.string(), pathAside.string());
        return true;
    }
    LogPrintf("CDB::Rewrite: No free name to move the earlier copy %s aside to\n", pathCopy.string());
    return false;
}

bool CDB::Rewrite(const string& strFile, const char* pszSkip)
{
    while (true) {
        {
            LOCK(bitdb->cs_db);
            // A detached file opens with no database, which would rewrite it
            // empty.
            if (bitdb->IsDetached(strFile) || bitdb->setRewriteRefused.count(strFile))
                return false;
            if (!bitdb->mapFileUseCount.count(strFile) || bitdb->mapFileUseCount[strFile] == 0) {
                // Flush log data to the dat file
                bitdb->CloseDb(strFile);
                bitdb->CheckpointLSN(strFile);
                bitdb->mapFileUseCount.erase(strFile);

                bool fSuccess = true;
                LogPrintf("CDB::Rewrite: Rewriting %s...\n", strFile);
                string strFileRes = strFile + ".rewrite";
                // If the file itself is gone, an earlier rewrite stopped after
                // removing it, and its copy is all there is of the wallet:
                // leave it. A link to a file that is not there would open as a
                // new, empty one.
                boost::system::error_code ec;
                if (!bitdb->IsMock() && !boost::filesystem::is_regular_file(bitdb->FilePath(strFile), ec)) {
                    LogPrintf("CDB::Rewrite: %s is missing or not a regular file; not rewriting it\n", strFile);
                    return false;
                }
                // A copy left by an earlier rewrite that failed or was cut
                // short would have its records merged into this one, the
                // unencrypted ones included.
                bool fCopyExists = true;
                if (!CDBEnv::CheckFileExists(bitdb->FilePath(strFileRes), fCopyExists)) {
                    LogPrintf("CDB::Rewrite: Can't check for an earlier copy %s\n", strFileRes);
                    return false;
                }
                if (fCopyExists && !MoveEarlierRewriteAside(strFile))
                    return false;
                { // surround usage of db with extra {}
                    CDB db(strFile.c_str(), "r");
                    Db* pdbCopy = new Db(bitdb->dbenv, 0);

                    int ret = pdbCopy->open(NULL,               // Txn pointer
                                            strFileRes.c_str(), // Filename
                                            "main",             // Logical db name
                                            DB_BTREE,           // Database type
                                            DB_CREATE | DB_EXCL, // Flags
                                            0);
                    // Nothing of a failed create is left; whatever is at that
                    // name then is not this rewrite's to remove.
                    const bool fCreated = ret == 0;
                    if (!fCreated) {
                        LogPrintf("CDB::Rewrite: Can't create database file %s\n", strFileRes);
                        fSuccess = false;
                    }

                    // Without a cursor nothing is copied, and the empty copy
                    // would take the file's place.
                    Dbc* pcursor = fSuccess ? db.GetCursor() : NULL;
                    if (fSuccess && !pcursor) {
                        LogPrintf("CDB::Rewrite: Can't read %s\n", strFile);
                        fSuccess = false;
                    }
                    if (pcursor)
                        while (fSuccess) {
                            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
                            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
                            int ret = db.ReadAtCursor(pcursor, ssKey, ssValue, DB_NEXT);
                            if (ret == DB_NOTFOUND) {
                                pcursor->close();
                                break;
                            } else if (ret != 0) {
                                pcursor->close();
                                fSuccess = false;
                                break;
                            }
                            // Only a key that starts with all of pszSkip is
                            // skipped; a shorter one is copied.
                            if (pszSkip && ssKey.size() >= strlen(pszSkip) &&
                                memcmp(&ssKey[0], pszSkip, strlen(pszSkip)) == 0)
                                continue;
                            if (ssKey.size() >= 8 && memcmp(&ssKey[0], "\x07version", 8) == 0) {
                                // Update version:
                                ssValue.clear();
                                ssValue << CLIENT_VERSION;
                            }
                            // Either may be empty.
                            Dbt datKey(ssKey.data(), ssKey.size());
                            Dbt datValue(ssValue.data(), ssValue.size());
                            int ret2 = pdbCopy->put(NULL, &datKey, &datValue, DB_NOOVERWRITE);
                            if (ret2 != 0) {
                                pcursor->close();
                                fSuccess = false;
                            }
                        }
                    if (std::exchange(bitdb->fFailNextRewriteCopy, false) && fSuccess) {
                        LogPrintf("CDB::Rewrite: copying %s failed: as tests ask\n", strFile);
                        fSuccess = false;
                    }
                    if (fSuccess) {
                        db.Close();
                        bitdb->CloseDb(strFile);
                        if (pdbCopy->close(0))
                            fSuccess = false;
                    } else {
                        pdbCopy->close(0);
                    }
                    delete pdbCopy;
                    // A copy left behind by a rewrite that stops before it
                    // takes the file's place may be opened after the log it
                    // was written under is gone, which only a copy with its
                    // log positions reset allows. They may not reset then, so
                    // a copy whose positions could not be reset now is not
                    // put in the file's place.
                    if (fSuccess && !bitdb->CheckpointLSN(strFileRes))
                        fSuccess = false;
                    // A partial copy would be merged into the next rewrite.
                    // Removed through the environment, none of its pages
                    // still cached are written into a later copy of the same
                    // name. Removed any other way, some may be, so no later
                    // copy is made there this run.
                    if (!fSuccess && fCreated &&
                        (std::exchange(bitdb->fFailNextRewriteCopyRemove, false) ||
                         bitdb->dbenv->dbremove(NULL, strFileRes.c_str(), NULL, DB_AUTO_COMMIT) != 0)) {
                        bitdb->setRewriteRefused.insert(strFile);
                        LogPrintf("CDB::Rewrite: %s is not rewritten again until a restart\n", strFile);
                        // Recovery after a crash replays the log from the last
                        // checkpoint, and would create the copy again from an
                        // earlier one. The checkpoint is taken while the copy
                        // is still there: with its file gone, flushing the
                        // cache would fail on it. It is forced, since nothing
                        // may have been logged since the last one.
                        int retCheckpoint = bitdb->dbenv->txn_checkpoint(0, 0, DB_FORCE);
                        if (retCheckpoint != 0)
                            LogPrintf("CDB::Rewrite: Can't checkpoint the log before removing the partial copy %s: %s\n", strFileRes, DbEnv::strerror(retCheckpoint));
                        boost::filesystem::remove(bitdb->FilePath(strFileRes), ec);
                        if (ec)
                            LogPrintf("CDB::Rewrite: Can't remove the partial copy %s: %s\n", strFileRes, ec.message());
                        else
                            SyncDirectory(bitdb->FilePath(strFileRes).parent_path());
                    }
                }
                if (fSuccess) {
                    Db dbA(bitdb->dbenv, 0);
                    const bool fRemoved = dbA.remove(strFile.c_str(), NULL, 0) == 0;
                    Db dbB(bitdb->dbenv, 0);
                    const bool fRenamed = !std::exchange(bitdb->fFailNextRewriteRename, false) &&
                                          dbB.rename(strFileRes.c_str(), NULL, strFile.c_str(), 0) == 0;
                    fSuccess = fRemoved && fRenamed;
                    // The copy is now all there is of the wallet. Opening the
                    // missing file would create a new, empty one; the next
                    // start puts the copy back.
                    if (fRemoved && !fRenamed) {
                        bitdb->setDetachedFiles.insert(strFile);
                        LogPrintf("CDB::Rewrite: %s was removed but %s could not take its place; nothing more is written to it\n", strFile, strFileRes);
                    }
                }
                if (!fSuccess)
                    LogPrintf("CDB::Rewrite: Failed to rewrite database file %s\n", strFileRes);
                return fSuccess;
            }
        }
        MilliSleep(100);
    }
    return false;
}


void CDBEnv::Flush(bool fShutdown)
{
    int64_t nStart = GetTimeMillis();
    // Flush log data to the actual data file on all files that are not in use
    LogPrint("db", "CDBEnv::Flush: Flush(%s)%s\n", fShutdown ? "true" : "false", fDbEnvInit ? "" : " database not started");
    if (!fDbEnvInit)
        return;
    {
        LOCK(cs_db);
        map<string, int>::iterator mi = mapFileUseCount.begin();
        while (mi != mapFileUseCount.end()) {
            string strFile = (*mi).first;
            int nRefCount = (*mi).second;
            LogPrint("db", "CDBEnv::Flush: Flushing %s (refcount = %d)...\n", strFile, nRefCount);
            if (nRefCount == 0) {
                // Move log data to the dat file
                CloseDb(strFile);
                LogPrint("db", "CDBEnv::Flush: %s checkpoint\n", strFile);
                dbenv->txn_checkpoint(0, 0, 0);
                LogPrint("db", "CDBEnv::Flush: %s detach\n", strFile);
                if (!fMockDb)
                    dbenv->lsn_reset(strFile.c_str(), 0);
                LogPrint("db", "CDBEnv::Flush: %s closed\n", strFile);
                mapFileUseCount.erase(mi++);
            } else
                mi++;
        }
        LogPrint("db", "CDBEnv::Flush: Flush(%s)%s took %15dms\n", fShutdown ? "true" : "false", fDbEnvInit ? "" : " database not started", GetTimeMillis() - nStart);
        if (fShutdown) {
            char** listp;
            if (mapFileUseCount.empty()) {
                dbenv->log_archive(&listp, DB_ARCH_REMOVE);
                Close();
                if (!fMockDb)
                    boost::filesystem::remove_all(boost::filesystem::path(strPath) / "database");
            }
        }
    }
}
