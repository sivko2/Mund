// ThreatDetector - flags fraudulent, covert and monitoring applications and
// services among the live processes. Used only from the scanner thread.
//
// Everything is decided offline from what the scan already collected (names,
// author, signer, path, account, parent process):
// - RED: stalkerware, criminal tooling (RATs, banking trojans, stealers),
//   impersonated remote access tools, impersonated Windows processes,
//   employee monitoring, insider threat, school and parental control apps
// - YELLOW: author or user that is not legitimate

#pragma once

#include "processinfo.h"

#include <QHash>
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

// Analyzes the processes of one scan and fills their threat level and
// findings.
class ThreatDetector
{
public:
    ThreatDetector();

    void analyze(ProcessInfoList &processes);

private:
    // Known product of one threat category, recognized by its names.
    struct Signature
    {
        // Category shown with the finding
        ThreatLevel level = ThreatLevel::None;

        // Category name in English, e.g. "Stalkerware" (translated when a
        // finding is made)
        const char *category_ptr = nullptr;

        // Product name, e.g. "Spyrix"
        QString product;

        // Case-insensitive pattern matching any name of the product
        QRegularExpression pattern;
    };

    // Remote access tool that fraudsters impersonate.
    struct RemoteTool
    {
        // Product name, e.g. "AnyDesk"
        QString product;

        // Case-insensitive pattern matching any name of the product
        QRegularExpression pattern;

        // Texts of which one must appear in the signer of a genuine copy
        QStringList vendors;

        // Executable base names (lower case) used to detect look-alike names
        QStringList exe_names;
    };

    // One finding of the threat detector.
    struct Finding
    {
        // Severity of the finding
        ThreatLevel level = ThreatLevel::None;

        // Explanation for the user
        QString text;
    };

    // List of findings for one process
    using FindingList = QList<Finding>;

    void addSignature(ThreatLevel level, const char *category_ptr, const QStringList &names);
    void addRemoteTool(const QString &product, const QStringList &names, const QStringList &vendors,
                       const QStringList &exe_names);

    const FindingList &catalogFindings(const ProcessInfo &info);
    void checkRemoteTools(const ProcessInfo &info, FindingList &findings) const;
    void checkWindowsImpersonation(const ProcessInfo &info,
                                   const QHash<quint32, const ProcessInfo *> &by_pid,
                                   const QHash<QString, int> &instance_counts,
                                   FindingList &findings) const;
    void checkLookAlikeName(const ProcessInfo &info, FindingList &findings) const;
    void checkAuthorAndUser(const ProcessInfo &info, FindingList &findings) const;

    bool isUserWritable(const QString &lower_path) const;
    bool isTrustedLocation(const QString &lower_path) const;
    bool isSystemLocation(const QString &lower_path) const;
    bool isWindowsProcess(const ProcessInfo &info) const;

    // Products of the stalkerware, criminal, monitoring and parental lists
    QList<Signature> m_signatures;

    // Remote access tools checked for impersonation
    QList<RemoteTool> m_remote_tools;

    // Catalog findings keyed by the language and the matched text of a process
    QHash<QString, FindingList> m_catalog_cache;

    // Windows folder in lower case with a trailing backslash
    QString m_windows_dir;

    // System32 and SysWOW64 folders in lower case with a trailing backslash
    QStringList m_system_dirs;

    // Program Files folders in lower case with a trailing backslash
    QStringList m_program_dirs;

    // ProgramData folder in lower case with a trailing backslash
    QString m_program_data_dir;

    // Process identifier of Mund itself (never flagged)
    quint32 m_own_pid;
};
