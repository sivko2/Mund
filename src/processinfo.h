// ProcessInfo - one row of the live process table, produced by the scanner
// thread and shown in the main window.

#pragma once

#include <QList>
#include <QMetaType>
#include <QString>

// Value used for CPU usage when Windows denies access to the process, and for
// network traffic when it cannot be measured (no administrator rights)
constexpr double PROCESS_VALUE_UNKNOWN = -1.0;

// Integrity level used when the process token cannot be read
constexpr int PROCESS_INTEGRITY_UNKNOWN = -1;

// Elevation state used when the process token cannot be read
constexpr int PROCESS_ELEVATION_UNKNOWN = -1;

// Result of verifying a process (executable signature and account).
enum class VerifyStatus : int
{
    // Windows does not reveal enough to verify the process
    Unknown = -1,

    // The process failed a check (see ProcessInfo::verifyDetail)
    NotOk = 0,

    // The executable is validly signed and all checks passed
    Ok = 1
};

// Snapshot of one live process at the time of a scan.
struct ProcessInfo
{
    // Process identifier
    quint32 pid = 0;

    // Service display name(s) or application name (file description)
    QString name;

    // Author of the executable (company name from the version resource)
    QString author;

    // Executable file name, e.g. "explorer.exe"
    QString exeName;

    // Full path of the executable (empty when not accessible)
    QString path;

    // True when the process hosts one or more Windows services
    bool isService = false;

    // CPU usage since the previous scan in percent of all logical
    // processors, or PROCESS_VALUE_UNKNOWN
    double cpuPercent = PROCESS_VALUE_UNKNOWN;

    // Account the process runs as, e.g. "NT AUTHORITY\SYSTEM" (empty when
    // the name cannot be resolved locally - userSid is shown instead)
    QString user;

    // Security identifier of the account, e.g. "S-1-5-18" (empty when unknown)
    QString userSid;

    // Mandatory integrity level (RID of the label, e.g. 0x3000 for High), or
    // PROCESS_INTEGRITY_UNKNOWN
    int integrityLevel = PROCESS_INTEGRITY_UNKNOWN;

    // True when the process runs in an AppContainer (sandbox)
    bool appContainer = false;

    // 1 when the token is elevated, 0 when not, or PROCESS_ELEVATION_UNKNOWN
    int elevated = PROCESS_ELEVATION_UNKNOWN;

    // Result of the process verification
    VerifyStatus verifyStatus = VerifyStatus::Unknown;

    // Name of the verified signer of the executable (empty when not signed)
    QString signer;

    // Explanation of the verification result
    QString verifyDetail;

    // Network data sent plus received (TCP and UDP, IPv4 and IPv6) since
    // Mund started watching the process, in KiB, or PROCESS_VALUE_UNKNOWN
    double networkKiB = PROCESS_VALUE_UNKNOWN;
};

// List of processes found by one scan
using ProcessInfoList = QList<ProcessInfo>;

Q_DECLARE_METATYPE(ProcessInfo)
Q_DECLARE_METATYPE(ProcessInfoList)
