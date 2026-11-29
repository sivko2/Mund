// Firewall - blocks and unblocks the network traffic of applications and
// services with rules of the local Windows Defender Firewall (COM API
// INetFwPolicy2). Nothing is sent over the network.
//
// Rules created by Mund are named "Mund - Block <name> (in|out)" and are put
// in the rule group "Mund", so they are easy to find in "Windows Defender
// Firewall with Advanced Security".

#pragma once

#include <QSet>
#include <QString>
#include <QStringList>

// Reads and changes the block rules of the Windows firewall.
class Firewall
{
public:
    // Block rules found in the firewall, as match keys (see blockKeys()).
    using BlockedKeys = QSet<QString>;

    static BlockedKeys readBlockedKeys(bool *ok_ptr = nullptr);
    static bool isBlocked(const BlockedKeys &blocked_keys, const QString &path,
                          const QStringList &service_keys);
    static bool usesServiceRules(const QString &path, const QStringList &service_keys);
    static bool isCriticalExecutable(const QString &exe_name);

    static bool block(const QString &path, const QStringList &service_keys,
                      const QString &display_name, QString &message);
    static bool unblock(const QString &path, const QStringList &service_keys, QString &message);

    static void markChanged();
    static bool takeChanged();
};
