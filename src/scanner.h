// Scanner - background functionality of Mund.
//
// Runs in its own thread and scans for abuses in a forever loop, sleeping for
// the refresh time between scans. Protection on/off, refresh time and thread
// priority come from AppSettings and are applied as soon as they change; while
// protection is off, abuse detection is on hold (no scans). With auto-blocking
// on, applications and services marked with a RED exclamation mark icon (and
// with a YELLOW one too when the auto-blocking level is High) are blocked in
// the Windows firewall unless already blocked or on the trust list; each scan
// that blocks something announces it with processesBlocked(). The loop stops
// when the application exits.

#pragma once

#include "processinfo.h"
#include "processmonitor.h"
#include "youthtracker.h"

#include <QMutex>
#include <QSet>
#include <QThread>
#include <QVariantList>
#include <QWaitCondition>

// Background thread that periodically scans for abuses.
class Scanner : public QThread
{
    Q_OBJECT

public:
    explicit Scanner(QObject *parent_ptr = nullptr);
    ~Scanner() override;

    void startScanning();
    void stopScanning();

public slots:
    void applySettings();
    void requestScan();

signals:
    // Emitted from the scanner thread after each scan with all live processes.
    void processesScanned(const ProcessInfoList &processes);

    // Emitted from the scanner thread after a scan in which auto-blocking
    // blocked processes; each entry is a map with "name", "path" and
    // "threatLevel" (1 = SUSPICIOUS, 2 = CRITICAL).
    void processesBlocked(const QVariantList &blocked);

protected:
    void run() override;

private:
    void scanForAbuses();
    QVariantList autoBlock(ProcessInfoList &processes, bool block_suspicious);

    // Protects m_stop_requested, m_scan_requested, m_protection_enabled,
    // m_auto_block_enabled, m_auto_block_high and m_refresh_time_ms
    QMutex m_mutex;

    // Wakes the sleeping thread on a stop request or a settings change
    QWaitCondition m_wake_condition;

    // True when the forever loop has to end
    bool m_stop_requested;

    // True when the next scan has to start without waiting for the refresh time
    bool m_scan_requested;

    // True when abuse detection runs; false puts it on hold
    bool m_protection_enabled;

    // True when marked applications and services are blocked automatically
    bool m_auto_block_enabled;

    // True when auto-blocking also blocks YELLOW marks (level High)
    bool m_auto_block_high;

    // Sleep time between two scans in milliseconds
    int m_refresh_time_ms;

    // Number of scans done since start-up (used by the scanner thread only)
    quint64 m_scan_count;

    // Executables (and services) auto-blocking failed for, so it is not
    // retried at every scan (used by the scanner thread only)
    QSet<QString> m_auto_block_failed;

    // Collects live processes (used by the scanner thread only)
    ProcessMonitor m_process_monitor;

    // Finds the first run time and youth level of processes (used by the
    // scanner thread only)
    YouthTracker m_youth_tracker;
};
