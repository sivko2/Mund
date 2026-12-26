// ProcessInfo - one row of the live process table, produced by the scanner
// thread and shown in the main window.

#pragma once

#include <QList>
#include <QMetaType>
#include <QString>
#include <QStringList>

// Value used for CPU usage when Windows denies access to the process, and for
// network traffic when it cannot be measured (no administrator rights)
constexpr double PROCESS_VALUE_UNKNOWN = -1.0;

// Integrity level used when the process token cannot be read
constexpr int PROCESS_INTEGRITY_UNKNOWN = -1;

// Elevation state used when the process token cannot be read
constexpr int PROCESS_ELEVATION_UNKNOWN = -1;

// Firewall state used when the firewall rules cannot be read
constexpr int PROCESS_FIREWALL_UNKNOWN = -1;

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

// Threat category of a process found by the threat detector, ordered by
// severity (the table shows the icon of the most severe finding). It is also
// the trust level of the process: NORMAL, SUSPICIOUS or CRITICAL (TRUSTED,
// for processes on the trust list, is kept in ProcessInfo::trusted).
enum class ThreatLevel : int
{
    // Nothing suspicious found (trust NORMAL, no exclamation mark)
    None = 0,

    // Author or user is not legitimate (trust SUSPICIOUS, YELLOW exclamation mark)
    Suspicious = 1,

    // Stalkerware, criminal tooling, impersonation, employee monitoring,
    // insider threat, school or parental control app (trust CRITICAL, RED
    // exclamation mark)
    Malicious = 2
};

// Youth level of a process: how long ago it was run for the first time (see
// YouthTracker). Services younger than ADULT get a clock icon.
enum class YouthLevel : int
{
    // First run within 24 hours (RED clock icon for services)
    Baby = 0,

    // First run within 72 hours (YELLOW clock icon for services)
    Kid = 1,

    // First run within 168 hours (GREEN clock icon for services)
    Teen = 2,

    // First run earlier, or already there when Mund started tracking (no icon)
    Adult = 3
};

// Snapshot of one live process at the time of a scan.
struct ProcessInfo
{
    // Process identifier
    quint32 pid = 0;

    // Identifier of the process that created this one (may be reused)
    quint32 parentPid = 0;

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

    // Names (keys) of the hosted Windows services, e.g. "Dnscache"
    QStringList serviceKeys;

    // Places that start the executable at boot or logon (Run keys, Startup
    // folders, scheduled tasks), one description each; empty when none
    QStringList startupSources;

    // 1 when a Windows firewall rule blocks the application (or one of its
    // services), 0 when not, or PROCESS_FIREWALL_UNKNOWN
    int firewallBlocked = PROCESS_FIREWALL_UNKNOWN;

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

    // True when the account of the process token does not match the account
    // Windows reports for the session
    bool accountMismatch = false;

    // Trust error (HRESULT) of a failed signature check, or 0 when the
    // executable is validly signed or could not be checked
    quint32 trustError = 0;

    // True when the executable was deleted after the process started
    bool fileMissing = false;

    // Most severe finding of the threat detector (kept when the process is
    // trusted - see effectiveThreatLevel())
    ThreatLevel threatLevel = ThreatLevel::None;

    // Findings of the threat detector, one line each
    QStringList threatFindings;

    // True when the application or service is on the trust list (trust
    // TRUSTED, which overrides the threat level)
    bool trusted = false;

    // True for a Windows application or service found by the threat
    // detector: no threat finding and author "Microsoft" or "Microsoft
    // Corporation"; kernel processes count too (their author is Microsoft
    // Corporation). See isWindowsProcess() for the trust NORMAL check.
    bool windowsProcess = false;

    // Network data sent plus received (TCP and UDP, IPv4 and IPv6) since
    // Mund started watching the process, in KiB, or PROCESS_VALUE_UNKNOWN
    double networkKiB = PROCESS_VALUE_UNKNOWN;

    // Time of the first run in seconds since the epoch (UTC), or 0 when it
    // was already there before Mund started tracking first runs
    qint64 firstRunTime = 0;

    // Youth level derived from the first run time
    YouthLevel youthLevel = YouthLevel::Adult;

    /*
     * Returns the threat level that decides the exclamation mark, the
     * important count and auto-blocking: none for a trusted process,
     * otherwise the most severe finding.
     *
     * Returns: Effective threat level.
     */
    ThreatLevel effectiveThreatLevel() const
    {
        return trusted ? ThreatLevel::None : threatLevel;
    }

    /*
     * Tells whether the process is an application (not a service)
     * configured to start at boot or logon (STARTUP icon).
     *
     * Returns: True for a startup application.
     */
    bool isStartup() const
    {
        return !isService && !startupSources.isEmpty();
    }

    /*
     * Tells whether the process is a Windows application or service: trust
     * NORMAL (not trusted, no threat finding) and author Microsoft.
     *
     * Returns: True for a Windows process.
     */
    bool isWindowsProcess() const
    {
        return windowsProcess && !trusted;
    }
};

// List of processes found by one scan
using ProcessInfoList = QList<ProcessInfo>;

Q_DECLARE_METATYPE(ProcessInfo)
Q_DECLARE_METATYPE(ProcessInfoList)
