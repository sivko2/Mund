#include "scanner.h"

#include "appsettings.h"
#include "firewall.h"
#include "processsecurity.h"
#include "trustlist.h"

#include <QDeadlineTimer>
#include <QElapsedTimer>
#include <QLoggingCategory>
#include <QCoreApplication>
#include <QMutexLocker>
#include <QVariantMap>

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
      m_auto_block_enabled(AppSettings::instance()->autoBlockEnabled()),
      m_auto_block_high(AppSettings::instance()->autoBlockLevelHigh()),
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
        m_auto_block_enabled = AppSettings::instance()->autoBlockEnabled();
        m_auto_block_high = AppSettings::instance()->autoBlockLevelHigh();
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
        // Switching auto-blocking on, or raising its level to High, starts a
        // scan at once, so marked applications are blocked without waiting
        // for the refresh time.
        if (settings_ptr->autoBlockEnabled()
            && (!m_auto_block_enabled || (settings_ptr->autoBlockLevelHigh() && !m_auto_block_high)))
        {
            m_scan_requested = true;
        }

        m_protection_enabled = settings_ptr->protectionEnabled();
        m_auto_block_enabled = settings_ptr->autoBlockEnabled();
        m_auto_block_high = settings_ptr->autoBlockLevelHigh();
        m_refresh_time_ms = settings_ptr->refreshTimeMs();
    }

    m_wake_condition.wakeAll();

    if (isRunning())
    {
        setPriority(settings_ptr->threadPriority());
    }

    qCInfo(lcScanner) << "Settings applied, protection" << settings_ptr->protectionEnabled()
                      << ", auto-blocking" << settings_ptr->autoBlockEnabled()
                      << ", auto-blocking level high" << settings_ptr->autoBlockLevelHigh()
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
 * Performs one scan for abuses: checks all live processes, finds their youth
 * level, marks the ones on the trust list as trusted, blocks marked ones when
 * auto-blocking is on (announcing them with processesBlocked()), and publishes
 * them (name, author, CPU usage, network
 * traffic) for the main window table.
 */
void Scanner::scanForAbuses()
{
    QElapsedTimer duration;
    duration.start();

    ProcessInfoList processes = m_process_monitor.collect();
    ++m_scan_count;

    // Youth level: when each application and service was run for the first
    // time.
    m_youth_tracker.update(processes);

    // Trust TRUSTED (trust list) overrides the trust found by the threat
    // detector.
    for (ProcessInfo &info : processes)
    {
        info.trusted = TrustList::instance()->contains(info.path, info.serviceKeys);
    }

    bool auto_block_enabled = false;
    bool auto_block_high = false;

    {
        QMutexLocker locker(&m_mutex);
        auto_block_enabled = m_protection_enabled && m_auto_block_enabled;
        auto_block_high = m_auto_block_high;
    }

    if (auto_block_enabled)
    {
        const QVariantList blocked = autoBlock(processes, auto_block_high);

        if (!blocked.isEmpty())
        {
            emit processesBlocked(blocked);
        }
    }

    emit processesScanned(processes);

    qCDebug(lcScanner) << "Scan" << m_scan_count << "found" << processes.size()
                       << "processes in" << duration.elapsed() << "ms";
}

/*
 * Blocks the network traffic of all applications and services marked with a
 * RED exclamation mark icon (and with a YELLOW one when block_suspicious is
 * true) that the Windows firewall does not block yet. Processes on the trust
 * list, Mund itself, critical Windows processes, svchost.exe without known
 * services and processes without a known executable are skipped; a failed
 * block is not retried at later scans.
 *
 * Parameters:
 * - processes: Processes of the current scan; the firewall state and the
 *   findings of blocked processes are updated.
 * - block_suspicious: True to block YELLOW marks too (auto-blocking level
 *   High), false to block RED marks only (Low).
 *
 * Returns: Processes blocked by this call, one map each with "name", "path"
 * and "threatLevel" (empty when nothing was blocked).
 */
QVariantList Scanner::autoBlock(ProcessInfoList &processes, bool block_suspicious)
{
    QVariantList blocked;

    // Changing the firewall requires administrator rights.
    static const bool is_elevated = isCurrentProcessElevated();

    if (!is_elevated)
    {
        return blocked;
    }

    const quint32 own_pid = static_cast<quint32>(QCoreApplication::applicationPid());
    const ThreatLevel min_level = block_suspicious ? ThreatLevel::Suspicious : ThreatLevel::Malicious;

    for (ProcessInfo &info : processes)
    {
        if (static_cast<int>(info.effectiveThreatLevel()) < static_cast<int>(min_level) || info.firewallBlocked != 0
            || info.pid == own_pid
            || info.path.isEmpty() || Firewall::isCriticalExecutable(info.exeName))
        {
            continue;
        }

        // A shared service host without known services would be blocked as
        // a whole, cutting off all Windows services it may host.
        if (info.serviceKeys.isEmpty()
            && info.exeName.compare(QLatin1String("svchost.exe"), Qt::CaseInsensitive) == 0)
        {
            continue;
        }

        const QString key = info.path.toLower() + QLatin1Char('|') + info.serviceKeys.join(QLatin1Char(','));

        if (m_auto_block_failed.contains(key))
        {
            continue;
        }

        const QString name = info.name.isEmpty() ? info.exeName : info.name;
        QString message;

        if (Firewall::block(info.path, info.serviceKeys, name, message))
        {
            info.firewallBlocked = 1;
            qCInfo(lcScanner) << "Auto-blocked" << name << info.path;
            blocked.append(QVariantMap{
                {QStringLiteral("name"), name},
                {QStringLiteral("path"), info.path},
                {QStringLiteral("threatLevel"), static_cast<int>(info.effectiveThreatLevel())}});

            // Other processes of the same executable are blocked by the
            // same rules.
            for (ProcessInfo &other : processes)
            {
                if (other.firewallBlocked == 0 && other.serviceKeys == info.serviceKeys
                    && other.path.compare(info.path, Qt::CaseInsensitive) == 0)
                {
                    other.firewallBlocked = 1;
                }
            }
        }
        else
        {
            m_auto_block_failed.insert(key);
            qCWarning(lcScanner) << "Auto-blocking" << name << "failed:" << message;
        }
    }

    return blocked;
}
