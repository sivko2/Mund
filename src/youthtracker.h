// YouthTracker - finds out when each live process was run for the first time
// and gives it a youth level (BABY, KID, TEEN or ADULT).
//
// The first run is the earliest evidence of a run that is known locally:
// - the time Mund first saw the application or service running (stored in the
//   registry under HKCU\Software\Mund\Mund\FirstRun so it survives restarts),
// - the creation time of the Windows Prefetch file of the executable (written
//   by Windows at the first run; reading it needs administrator rights).
// Applications and services that already existed when Mund started tracking
// (the first scan ever, and all services installed at that time) count as
// old, unless their Prefetch file says otherwise. A service process is as
// young as its youngest part (executable or hosted service). Used only from
// the scanner thread.

#pragma once

#include "processinfo.h"

#include <QElapsedTimer>
#include <QHash>
#include <QString>

// Assigns the first run time and youth level to scanned processes.
class YouthTracker
{
public:
    YouthTracker();

    void update(ProcessInfoList &processes);

    static YouthLevel levelForAge(qint64 age_seconds);

private:
    void load();
    void recordBaselineServices();
    void refreshPrefetch();
    qint64 prefetchTime(const QString &exe_name) const;
    static QString programKey(const ProcessInfo &info);

    // Seconds since the epoch (UTC) when Mund started tracking first runs
    qint64 m_tracking_since;

    // True until the first scan after tracking started has been recorded
    bool m_baseline_pending;

    // First time Mund saw each application running (seconds since the
    // epoch, 0 = already there when tracking started), keyed by programKey()
    QHash<QString, qint64> m_programs;

    // First time Mund saw each service running (seconds since the epoch,
    // 0 = already installed when tracking started), keyed by lower-case
    // service name
    QHash<QString, qint64> m_services;

    // Earliest creation time of a Prefetch file (seconds since the epoch),
    // keyed by the upper-case executable name as Windows writes it
    QHash<QString, qint64> m_prefetch_times;

    // Time since the Prefetch folder was last read
    QElapsedTimer m_prefetch_timer;
};
