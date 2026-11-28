#include "scanner.h"

#include "appsettings.h"

#include <QDeadlineTimer>
#include <QElapsedTimer>
#include <QLoggingCategory>
#include <QMutexLocker>

// Logging category for the background scanner
Q_LOGGING_CATEGORY(lcScanner, "mund.scanner")

/*
 * Creates the (not yet running) scanner thread.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
Scanner::Scanner(QObject *parent_ptr)
    : QThread(parent_ptr),
      m_stop_requested(false),
      m_scan_requested(false),
      m_protection_enabled(AppSettings::instance()->protectionEnabled()),
      m_refresh_time_ms(AppSettings::instance()->refreshTimeMs()),
      m_scan_count(0)
{
    setObjectName(QStringLiteral("MundScanner"));
}

/*
 * Stops the scanner thread and waits until it has finished.
 */
Scanner::~Scanner()
{
    stopScanning();
}

/*
 * Starts the forever scanning loop with the refresh time and thread priority
 * defined in settings.
 */
void Scanner::startScanning()
{
    if (isRunning())
    {
        return;
    }

    {
        QMutexLocker locker(&m_mutex);
        m_stop_requested = false;
        m_protection_enabled = AppSettings::instance()->protectionEnabled();
        m_refresh_time_ms = AppSettings::instance()->refreshTimeMs();
    }

    start(AppSettings::instance()->threadPriority());
    qCInfo(lcScanner) << "Scanner started, refresh time" << m_refresh_time_ms << "ms";
}

/*
 * Ends the forever scanning loop and waits for the thread to finish.
 */
void Scanner::stopScanning()
{
    {
        QMutexLocker locker(&m_mutex);
        m_stop_requested = true;
    }

    m_wake_condition.wakeAll();
    wait();
}

/*
 * Applies the current settings: switching protection off puts abuse detection
 * on hold, switching it on starts a scan at once; a new refresh time takes
 * effect at once (the sleeping thread is woken to recalculate its sleep); a
 * new runtime priority changes the thread priority.
 */
void Scanner::applySettings()
{
    const AppSettings *settings_ptr = AppSettings::instance();

    {
        QMutexLocker locker(&m_mutex);
        m_protection_enabled = settings_ptr->protectionEnabled();
        m_refresh_time_ms = settings_ptr->refreshTimeMs();
    }

    m_wake_condition.wakeAll();

    if (isRunning())
    {
        setPriority(settings_ptr->threadPriority());
    }

    qCInfo(lcScanner) << "Settings applied, protection" << settings_ptr->protectionEnabled()
                      << ", refresh time" << settings_ptr->refreshTimeMs()
                      << "ms, priority" << settings_ptr->threadPriority();
}

/*
 * Starts the next scan at once instead of waiting for the refresh time
 * (ignored while protection is off).
 */
void Scanner::requestScan()
{
    {
        QMutexLocker locker(&m_mutex);
        m_scan_requested = true;
    }

    m_wake_condition.wakeAll();
}

/*
 * Thread body: scans for abuses, then sleeps for the refresh time measured
 * from the start of the last scan, until a stop is requested. While
 * protection is off, it waits without scanning; switching protection on
 * starts a scan at once.
 */
void Scanner::run()
{
    QElapsedTimer since_last_scan;
    QMutexLocker locker(&m_mutex);

    while (!m_stop_requested)
    {
        if (!m_protection_enabled)
        {
            qCInfo(lcScanner) << "Protection off, abuse detection on hold";

            while (!m_stop_requested && !m_protection_enabled)
            {
                m_wake_condition.wait(&m_mutex);
            }

            m_scan_requested = false;
            continue;
        }

        locker.unlock();
        since_last_scan.start();
        scanForAbuses();
        locker.relock();

        // A settings change wakes the thread early, so the sleep is
        // recalculated with the new refresh time. A scan request ends the
        // sleep at once.
        while (!m_stop_requested && !m_scan_requested && m_protection_enabled
               && since_last_scan.elapsed() < m_refresh_time_ms)
        {
            m_wake_condition.wait(&m_mutex,
                                  QDeadlineTimer(m_refresh_time_ms - since_last_scan.elapsed()));
        }

        m_scan_requested = false;
    }

    qCInfo(lcScanner) << "Scanner stopped after" << m_scan_count << "scans";
}

/*
 * Performs one scan for abuses: checks all live processes and publishes them
 * (name, author, CPU usage, network traffic) for the main window table.
 */
void Scanner::scanForAbuses()
{
    QElapsedTimer duration;
    duration.start();

    const ProcessInfoList processes = m_process_monitor.collect();
    ++m_scan_count;
    emit processesScanned(processes);

    qCDebug(lcScanner) << "Scan" << m_scan_count << "found" << processes.size()
                       << "processes in" << duration.elapsed() << "ms";
}
