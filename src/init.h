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

#ifndef BITCOIN_INIT_H
#define BITCOIN_INIT_H

#include <string>
#include <vector>

#include "zcash/JoinSplit.hpp"

class CScheduler;
class CWallet;

namespace boost
{
class thread_group;
} // namespace boost

extern CWallet* pwalletMain;
extern ZCJoinSplit* pzcashParams;

void StartShutdown();
bool ShutdownRequested();
/** Who asked for the shutdown. The first request decides it. */
enum ShutdownReason {
    SHUTDOWN_NONE = 0,
    SHUTDOWN_USER = 1,  //!< stop, SIGTERM or SIGINT, quitting the GUI, -stopafterblockimport
    SHUTDOWN_OTHER = 2, //!< anything else, mostly failures
};
/** Requests a shutdown the user asked for. StartShutdown() requests any other. */
void StartUserShutdown();
/** Withdraws a shutdown request, so startup can carry on. */
void CancelShutdown();
/** Whether the user asked for the shutdown before anything else did. */
bool UserRequestedShutdown();
/** Whether the process exits successfully, given whether startup succeeded.
 *  Startup that ends because the user asked to stop counts as success. */
bool StartupEndedCleanly(bool fInitSucceeded);
/** Whether the answer to the failed-bootstrap dialog stops the node, given
 *  the button pressed. */
bool BootstrapFailureAnswerStops(int nButton);
/** Interrupt threads */
void Interrupt(boost::thread_group& threadGroup);
void Shutdown();

//Delete Komodo State files
bool DeleteStateFiles();

/***
 * Initialize everything and fire up the services
 * @pre Parameters should be parsed and config file should be read
 * @param threadGroup
 * @param scheduler
 * @returns true on success
 */
bool AppInit2(boost::thread_group& threadGroup, CScheduler& scheduler);

/**
 * Returns the -walletnotify, -blocknotify and -alertnotify options that are
 * set to a command this build cannot run. Without ENABLE_SYSTEM_COMMAND no
 * command can run, so the node refuses to start with any of them set. An
 * empty value or a -no<option> runs nothing and is allowed.
 */
std::vector<std::string> GetUnrunnableNotifyOptions();

/**
 * Opens an encrypted wallet that startup had to load a second time, using the
 * passphrase that opened it the first time, and frees that passphrase. Returns
 * false with strError set, naming the cause, when the wallet can't be opened.
 */
bool ReopenReloadedWallet(CWallet* pwallet, std::string& strError);

/** The help message mode determines what help message to show */
enum HelpMessageMode {
    HMM_BITCOIND,
    HMM_BITCOIN_QT
};

/** Help for options shared between UI and daemon (for -help) */
std::string HelpMessage(HelpMessageMode mode);

#endif // BITCOIN_INIT_H
