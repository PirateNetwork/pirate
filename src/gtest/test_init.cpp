// Copyright (c) 2026 Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include <gtest/gtest.h>

#include "init.h"
#include "net.h"
#include "util.h"
#include "wallet/wallet.h"

#include <cctype>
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
extern CWallet* pwalletMain;

TEST(init_tests, StartShutdownDoesNotCrashWithWalletDisabled)
{
    bool savedLoadComplete = loadComplete;
    int savedMaxConnections = nMaxConnections;
    CWallet* savedWallet = pwalletMain;
    bool savedShutdown = fRequestShutdown;

    loadComplete = true;
    nMaxConnections = 8;
    pwalletMain = nullptr;
    fRequestShutdown = false;

    EXPECT_NO_THROW(StartShutdown());
    EXPECT_TRUE(fRequestShutdown.load());

    loadComplete = savedLoadComplete;
    nMaxConnections = savedMaxConnections;
    pwalletMain = savedWallet;
    fRequestShutdown = savedShutdown;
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
