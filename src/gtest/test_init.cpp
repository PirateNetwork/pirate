// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include <gtest/gtest.h>

#include "init.h"
#include "net.h"
#include "ui_interface.h"
#include "util.h"
#include "wallet/wallet.h"

#include <cctype>
#include <csignal>
#include <map>
#include <string>
#include <vector>

// Regression test for a crash-on-exit reported with -disablewallet on Linux:
// StartShutdown() (init.cpp) unconditionally locked pwalletMain->cs_wallet to
// flush the wallet once the node had finished loading, without checking
// whether pwalletMain was actually set. With -disablewallet, pwalletMain
// stays NULL for the life of the process, so calling `stop` (or any other
// path that reaches StartShutdown() post-load) dereferenced a null pointer.
// SIGTERM-driven shutdown didn't hit this, since it takes a different path
// that happened not to call StartShutdown() the same way - only the RPC
// `stop` command did, which is why the crash was reported specifically on
// exit rather than on every shutdown.

extern bool loadComplete;
extern std::atomic<bool> fRequestShutdown;
extern std::atomic<int> nShutdownReason;
extern CWallet* pwalletMain;
void HandleSIGTERM(int);

TEST(init_tests, StartShutdownDoesNotCrashWithWalletDisabled)
{
    bool savedLoadComplete = loadComplete;
    int savedMaxConnections = nMaxConnections;
    CWallet* savedWallet = pwalletMain;
    bool savedShutdown = fRequestShutdown;
    int savedShutdownReason = nShutdownReason;

    loadComplete = true;
    nMaxConnections = 8;
    pwalletMain = nullptr;
    CancelShutdown();

    EXPECT_NO_THROW(StartShutdown());
    EXPECT_TRUE(fRequestShutdown.load());

    loadComplete = savedLoadComplete;
    nMaxConnections = savedMaxConnections;
    pwalletMain = savedWallet;
    fRequestShutdown = savedShutdown;
    nShutdownReason = savedShutdownReason;
}

// A startup interrupted by a shutdown the user asked for, through stop or
// SIGTERM, exits successfully. One requested on a failure still exits with
// a failure, even when the user's request follows it, as when the GUI closes
// its splash screen once a failure has started the shutdown.
TEST(init_tests, UserShutdownEndsStartupCleanly)
{
    struct RestoreShutdown {
        bool fSaved = fRequestShutdown;
        int nSavedReason = nShutdownReason;
        ~RestoreShutdown()
        {
            fRequestShutdown = fSaved;
            nShutdownReason = nSavedReason;
        }
    } restoreShutdown;
    CancelShutdown();

    EXPECT_FALSE(ShutdownRequested());
    EXPECT_TRUE(StartupEndedCleanly(true));
    EXPECT_FALSE(StartupEndedCleanly(false));

    StartShutdown();
    EXPECT_TRUE(ShutdownRequested());
    EXPECT_FALSE(UserRequestedShutdown());
    EXPECT_FALSE(StartupEndedCleanly(false));

    StartUserShutdown();
    EXPECT_FALSE(UserRequestedShutdown());
    EXPECT_FALSE(StartupEndedCleanly(false));
    HandleSIGTERM(SIGTERM);
    EXPECT_FALSE(UserRequestedShutdown());
    EXPECT_FALSE(StartupEndedCleanly(false));

    CancelShutdown();
    EXPECT_FALSE(ShutdownRequested());
    EXPECT_FALSE(UserRequestedShutdown());

    StartUserShutdown();
    EXPECT_TRUE(ShutdownRequested());
    EXPECT_TRUE(UserRequestedShutdown());
    StartShutdown();
    EXPECT_TRUE(UserRequestedShutdown());
    EXPECT_TRUE(StartupEndedCleanly(false));

    CancelShutdown();
    HandleSIGTERM(SIGTERM);
    EXPECT_TRUE(ShutdownRequested());
    EXPECT_TRUE(UserRequestedShutdown());
    EXPECT_TRUE(StartupEndedCleanly(false));
}

// The failed-bootstrap dialog says OK continues and syncs from the network,
// so only Cancel, also the answer when the dialog is dismissed, stops the node.
TEST(init_tests, BootstrapFailureOkContinues)
{
    EXPECT_FALSE(BootstrapFailureAnswerStops(CClientUIInterface::BTN_OK));
    EXPECT_TRUE(BootstrapFailureAnswerStops(CClientUIInterface::BTN_CANCEL));
}

// A build without ENABLE_SYSTEM_COMMAND can't run a notify command, so init
// refuses to start when -walletnotify, -blocknotify or -alertnotify is set to
// one. An option left empty, or turned off with -no<option> (stored as "0"),
// runs nothing and is allowed.
TEST(init_tests, NotifyOptionsNeedSystemCommandBuild)
{
    const std::vector<std::string> vOptions = {"-walletnotify", "-blocknotify", "-alertnotify"};
    struct RestoreArgs {
        std::map<std::string, std::string> mapSaved = mapArgs;
        ~RestoreArgs() { mapArgs = mapSaved; }
    } restoreArgs;
    for (const std::string& strOption : vOptions) {
        mapArgs.erase(strOption);
    }

    EXPECT_TRUE(GetUnrunnableNotifyOptions().empty());

    for (const std::string& strOption : vOptions) {
        mapArgs[strOption] = "";
    }
    EXPECT_TRUE(GetUnrunnableNotifyOptions().empty());

    for (const std::string& strOption : vOptions) {
        mapArgs[strOption] = "0";
    }
    EXPECT_TRUE(GetUnrunnableNotifyOptions().empty());

    for (size_t i = 0; i < vOptions.size(); i++) {
        SCOPED_TRACE(vOptions[i]);
        for (const std::string& strOption : vOptions) {
            mapArgs.erase(strOption);
        }
        mapArgs[vOptions[i]] = "echo %s";
#ifdef ENABLE_SYSTEM_COMMAND
        EXPECT_TRUE(GetUnrunnableNotifyOptions().empty());
#else
        EXPECT_EQ(std::vector<std::string>{vOptions[i]}, GetUnrunnableNotifyOptions());
#endif
    }

    for (const std::string& strOption : vOptions) {
        mapArgs[strOption] = "echo %s";
    }
#ifdef ENABLE_SYSTEM_COMMAND
    EXPECT_TRUE(GetUnrunnableNotifyOptions().empty());
#else
    EXPECT_EQ(vOptions, GetUnrunnableNotifyOptions());
#endif
}

TEST(init_tests, NotifyOptionHelpNamesTheBuildRequirement)
{
    const std::string strNote = "This build cannot run external commands (rebuild with --enable-system-command, an option of the zcutil build scripts and of configure), so the node will not start with this option set.";

    // -help wraps each entry across lines, so compare with whitespace collapsed.
    std::string strHelp;
    for (const char ch : HelpMessage(HMM_BITCOIND)) {
        if (isspace(static_cast<unsigned char>(ch))) {
            if (!strHelp.empty() && strHelp.back() != ' ') {
                strHelp += ' ';
            }
        } else {
            strHelp += ch;
        }
    }

    for (const char* pszOption : {"-walletnotify=<cmd>", "-blocknotify=<cmd>", "-alertnotify=<cmd>"}) {
        SCOPED_TRACE(pszOption);
        const size_t nStart = strHelp.find(std::string(" ") + pszOption + " ");
        ASSERT_NE(std::string::npos, nStart);
        // The entry runs up to the next option, " -" and a letter or digit.
        // The note's own " --enable-system-command" is not an option.
        size_t nEnd = strHelp.find(" -", nStart + 1);
        while (nEnd != std::string::npos && !isalnum(static_cast<unsigned char>(strHelp[nEnd + 2]))) {
            nEnd = strHelp.find(" -", nEnd + 1);
        }
        const std::string strEntry = strHelp.substr(nStart, nEnd - nStart);
        EXPECT_NE(std::string::npos, strEntry.find("Execute command when"));
#ifdef ENABLE_SYSTEM_COMMAND
        EXPECT_EQ(std::string::npos, strEntry.find(strNote));
#else
        EXPECT_NE(std::string::npos, strEntry.find(strNote));
#endif
    }

    // No other option carries the note.
    size_t nCount = 0;
    for (size_t nPos = strHelp.find(strNote); nPos != std::string::npos; nPos = strHelp.find(strNote, nPos + 1)) {
        nCount++;
    }
#ifdef ENABLE_SYSTEM_COMMAND
    EXPECT_EQ(0u, nCount);
#else
    EXPECT_EQ(3u, nCount);
#endif
}
