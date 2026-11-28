// Scanner - background functionality of Mund.
//
// Runs in its own thread and scans for abuses in a forever loop, sleeping for
// the refresh time between scans. Protection on/off, refresh time and thread
// priority come from AppSettings and are applied as soon as they change; while
// protection is off, abuse detection is on hold (no scans). The loop stops when
// the application exits.

#pragma once

#include "processinfo.h"
#include "processmonitor.h"

#include <QMutex>
#include <QThread>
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

protected:
    void run() override;

private:
    void scanForAbuses();

    // Protects m_stop_requested, m_scan_requested, m_protection_enabled and
    // m_refresh_time_ms
    QMutex m_mutex;

    // Wakes the sleeping thread on a stop request or a settings change
    QWaitCondition m_wake_condition;

    // True when the forever loop has to end
    bool m_stop_requested;

    // True when the next scan has to start without waiting for the refresh time
    bool m_scan_requested;

    // True when abuse detection runs; false puts it on hold
    bool m_protection_enabled;

    // Sleep time between two scans in milliseconds
    int m_refresh_time_ms;

    // Number of scans done since start-up (used by the scanner thread only)
    quint64 m_scan_count;

    // Collects live processes (used by the scanner thread only)
    ProcessMonitor m_process_monitor;
};
