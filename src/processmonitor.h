// ProcessMonitor - collects all live processes with their name, author,
// account, integrity level, elevation, verification, CPU usage and network
// traffic. Used only from the scanner thread.

#pragma once

#include "networkmonitor.h"
#include "processinfo.h"
#include "firewall.h"
#include "processsecurity.h"
#include "startupentries.h"
#include "threatdetector.h"

#include <QElapsedTimer>
#include <QHash>
#include <QString>
#include <QStringList>

// Enumerates live processes and calculates per-process CPU usage from the
// difference to the previous call.
class ProcessMonitor
{
public:
    ProcessMonitor();

    ProcessInfoList collect();

private:
    // Strings read from the version resource of an executable.
    struct VersionStrings
    {
        // File description, e.g. "Windows Explorer"
        QString description;

        // Company name, e.g. "Microsoft Corporation"
        QString company;
    };

    // CPU time of a process measured by the previous scan.
    struct CpuSample
    {
        // Process creation time (detects a reused process identifier)
        quint64 creation_time = 0;

        // Kernel plus user time in 100 ns units
        quint64 cpu_time = 0;
    };

    // Network traffic of a process counted so far.
    struct NetworkTotal
    {
        // Process creation time (detects a reused process identifier)
        quint64 creation_time = 0;

        // Bytes sent plus received since Mund started watching the process
        quint64 bytes = 0;
    };

    const VersionStrings &versionStrings(const QString &path);
    static QHash<quint32, QStringList> serviceNamesByPid(QHash<quint32, QStringList> &service_keys);

    // Number of logical processors in the system
    int m_processor_count;

    // System time of the previous scan in 100 ns units (0 before the first scan)
    quint64 m_previous_wall_time;

    // Total idle time of all processors at the previous scan in 100 ns units
    quint64 m_previous_idle_time;

    // CPU times of the previous scan, keyed by process identifier
    QHash<quint32, CpuSample> m_previous_samples;

    // Version strings already read, keyed by executable path
    QHash<QString, VersionStrings> m_version_cache;

    // Network traffic totals of the previous scan, keyed by process identifier
    QHash<quint32, NetworkTotal> m_previous_network_totals;

    // True after the first attempt to start the network monitor
    bool m_network_start_tried;

    // Counts the network bytes of every process
    NetworkMonitor m_network_monitor;

    // Reads accounts, integrity levels and elevation, verifies executables
    ProcessSecurity m_security;

    // Flags fraudulent, covert and monitoring applications and services
    ThreatDetector m_threat_detector;

    // Block rules of the Windows firewall read by the last refresh
    Firewall::BlockedKeys m_blocked_keys;

    // True when the firewall rules could be read by the last refresh
    bool m_firewall_readable;

    // Time since the firewall rules were last read
    QElapsedTimer m_firewall_timer;

    // Applications configured to start at boot or logon
    StartupEntries m_startup_entries;

    // Time since the startup entries were last read
    QElapsedTimer m_startup_timer;

    // Language the startup entries were described in (-1 before the first read)
    int m_startup_language = -1;

    // Process identifier of Mund itself
    quint32 m_own_pid;

    // Full path of the Mund executable
    QString m_own_path;
};
