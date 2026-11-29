#include "youthtracker.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QSettings>
#include <QStringList>

#include <algorithm>
#include <vector>

#include <windows.h>

// Logging category for first run tracking
Q_LOGGING_CATEGORY(lcYouth, "mund.youth")

namespace
{

// Registry value holding the time first run tracking started
constexpr char KEY_TRACKING_SINCE[] = "FirstRun/Since";

// Registry group of the first run times of applications
constexpr char GROUP_PROGRAMS[] = "FirstRun/Programs";

// Registry group of the first run times of services
constexpr char GROUP_SERVICES[] = "FirstRun/Services";

// Seconds in one hour
constexpr qint64 SECONDS_PER_HOUR = 3600;

// Age limit of youth level BABY in hours
constexpr qint64 BABY_HOURS = 24;

// Age limit of youth level KID in hours
constexpr qint64 KID_HOURS = 72;

// Age limit of youth level TEEN in hours
constexpr qint64 TEEN_HOURS = 168;

// How often the Prefetch folder is read again, in milliseconds
constexpr qint64 PREFETCH_REFRESH_MS = 60000;

// Windows keeps at most this many characters of the executable name in a
// Prefetch file name
constexpr int PREFETCH_NAME_LENGTH = 29;

/*
 * Returns the current time.
 *
 * Returns: Seconds since the epoch (UTC).
 */
qint64 nowSeconds()
{
    return QDateTime::currentSecsSinceEpoch();
}

/*
 * Converts an executable name to the form used in Prefetch file names.
 *
 * Parameters:
 * - exe_name: Executable file name, e.g. "AnyDesk.exe".
 *
 * Returns: Upper-case, truncated name, e.g. "ANYDESK.EXE".
 */
QString prefetchName(const QString &exe_name)
{
    return exe_name.left(PREFETCH_NAME_LENGTH).toUpper();
}

}  // namespace

/*
 * Creates the tracker and loads the stored first run times.
 */
YouthTracker::YouthTracker()
    : m_tracking_since(0),
      m_baseline_pending(false)
{
    load();
}

/*
 * Converts the age of a process (time since its first run) to a youth level.
 *
 * Parameters:
 * - age_seconds: Seconds since the first run (negative counts as 0).
 *
 * Returns: BABY within 24 hours, KID within 72 hours, TEEN within 168 hours,
 * otherwise ADULT.
 */
YouthLevel YouthTracker::levelForAge(qint64 age_seconds)
{
    const qint64 age = std::max<qint64>(age_seconds, 0);

    if (age < BABY_HOURS * SECONDS_PER_HOUR)
    {
        return YouthLevel::Baby;
    }

    if (age < KID_HOURS * SECONDS_PER_HOUR)
    {
        return YouthLevel::Kid;
    }

    if (age < TEEN_HOURS * SECONDS_PER_HOUR)
    {
        return YouthLevel::Teen;
    }

    return YouthLevel::Adult;
}

/*
 * Sets the first run time and youth level of every process and stores the
 * applications and services seen for the first time.
 *
 * Parameters:
 * - processes: Processes of the current scan; firstRunTime and youthLevel
 *   are set.
 */
void YouthTracker::update(ProcessInfoList &processes)
{
    if (!m_prefetch_timer.isValid() || m_prefetch_timer.elapsed() >= PREFETCH_REFRESH_MS)
    {
        refreshPrefetch();
    }

    const qint64 now = nowSeconds();
    const qint64 first_seen = m_baseline_pending ? 0 : now;
    QHash<QString, qint64> new_programs;
    QHash<QString, qint64> new_services;

    for (ProcessInfo &info : processes)
    {
        const QString key = programKey(info);
        auto program = m_programs.constFind(key);

        if (program == m_programs.cend())
        {
            program = m_programs.insert(key, first_seen);
            new_programs.insert(key, first_seen);
        }

        // Mund's own record, improved by the Prefetch file (an earlier run
        // while Mund was not running, or a new run of an old program).
        qint64 first_run = program.value();
        const qint64 prefetch = prefetchTime(info.exeName);

        if (prefetch > 0)
        {
            first_run = first_run == 0 ? prefetch : std::min(first_run, prefetch);
        }

        // A service process is as young as its youngest hosted service
        // (0 = old, so the maximum wins).
        for (const QString &service_key : info.serviceKeys)
        {
            const QString service = service_key.toLower();
            auto found = m_services.constFind(service);

            if (found == m_services.cend())
            {
                found = m_services.insert(service, first_seen);
                new_services.insert(service, first_seen);
            }

            first_run = std::max(first_run, found.value());
        }

        info.firstRunTime = first_run;
        info.youthLevel = first_run == 0 ? YouthLevel::Adult : levelForAge(now - first_run);
    }

    m_baseline_pending = false;

    if (new_programs.isEmpty() && new_services.isEmpty())
    {
        return;
    }

    QSettings settings;

    for (auto it = new_programs.cbegin(); it != new_programs.cend(); ++it)
    {
        settings.setValue(QLatin1String(GROUP_PROGRAMS) + QLatin1Char('/') + it.key(), it.value());
    }

    for (auto it = new_services.cbegin(); it != new_services.cend(); ++it)
    {
        settings.setValue(QLatin1String(GROUP_SERVICES) + QLatin1Char('/') + it.key(), it.value());
    }

    qCDebug(lcYouth) << "Recorded" << new_programs.size() << "applications and" << new_services.size()
                     << "services seen for the first time";
}

/*
 * Loads the stored first run times. On the very first start, tracking starts
 * now: the applications of the first scan and all installed services are
 * recorded as already there (old).
 */
void YouthTracker::load()
{
    QSettings settings;
    m_tracking_since = settings.value(KEY_TRACKING_SINCE, 0).toLongLong();

    settings.beginGroup(GROUP_PROGRAMS);
    const QStringList program_keys = settings.childKeys();

    for (const QString &key : program_keys)
    {
        m_programs.insert(key, settings.value(key).toLongLong());
    }

    settings.endGroup();
    settings.beginGroup(GROUP_SERVICES);
    const QStringList service_keys = settings.childKeys();

    for (const QString &key : service_keys)
    {
        m_services.insert(key.toLower(), settings.value(key).toLongLong());
    }

    settings.endGroup();

    if (m_tracking_since == 0)
    {
        m_tracking_since = nowSeconds();
        m_baseline_pending = true;
        settings.setValue(KEY_TRACKING_SINCE, m_tracking_since);
        recordBaselineServices();
        qCInfo(lcYouth) << "First run tracking started";
    }
}

/*
 * Records all services installed now (running or not) as already there, so
 * a service started on demand later is not taken for a new one.
 */
void YouthTracker::recordBaselineServices()
{
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);

    if (manager == nullptr)
    {
        return;
    }

    DWORD bytes_needed = 0;
    DWORD service_count = 0;
    DWORD resume_handle = 0;
    std::vector<BYTE> buffer;
    QSettings settings;

    // Called once to get the size, then until all services are read.
    while (true)
    {
        const BOOL done = EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                                buffer.empty() ? nullptr : buffer.data(),
                                                static_cast<DWORD>(buffer.size()), &bytes_needed,
                                                &service_count, &resume_handle, nullptr);

        if (!done && GetLastError() != ERROR_MORE_DATA)
        {
            break;
        }

        const auto *services_ptr = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW *>(buffer.data());

        for (DWORD i = 0; services_ptr != nullptr && i < service_count; ++i)
        {
            const QString service = QString::fromWCharArray(services_ptr[i].lpServiceName).toLower();

            if (!service.isEmpty() && !m_services.contains(service))
            {
                m_services.insert(service, 0);
                settings.setValue(QLatin1String(GROUP_SERVICES) + QLatin1Char('/') + service, 0);
            }
        }

        if (done)
        {
            break;
        }

        buffer.resize(std::max<size_t>(buffer.size() * 2, bytes_needed + 4096));
        service_count = 0;
    }

    CloseServiceHandle(manager);
}

/*
 * Reads the creation times of the Prefetch files (C:\Windows\Prefetch). The
 * folder can be read with administrator rights only; otherwise the Prefetch
 * evidence is just missing.
 */
void YouthTracker::refreshPrefetch()
{
    m_prefetch_timer.start();
    m_prefetch_times.clear();

    const QString windows_dir = qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows"));
    const QDir prefetch_dir(windows_dir + QStringLiteral("\\Prefetch"));
    const QFileInfoList files = prefetch_dir.entryInfoList({QStringLiteral("*.pf")}, QDir::Files);

    for (const QFileInfo &file : files)
    {
        // Name format: EXENAME-HASH.pf (one file per path / command line)
        const QString base = file.completeBaseName();
        const qsizetype dash = base.lastIndexOf(QLatin1Char('-'));
        const QDateTime born = file.birthTime();

        if (dash <= 0 || !born.isValid())
        {
            continue;
        }

        const QString name = base.left(dash).toUpper();
        const qint64 created = born.toSecsSinceEpoch();
        auto found = m_prefetch_times.find(name);

        if (found == m_prefetch_times.end())
        {
            m_prefetch_times.insert(name, created);
        }
        else if (created < found.value())
        {
            found.value() = created;
        }
    }
}

/*
 * Returns the earliest Prefetch file creation time of an executable.
 *
 * Parameters:
 * - exe_name: Executable file name, e.g. "AnyDesk.exe".
 *
 * Returns: Seconds since the epoch, or 0 when no Prefetch file is known.
 */
qint64 YouthTracker::prefetchTime(const QString &exe_name) const
{
    if (exe_name.isEmpty())
    {
        return 0;
    }

    return m_prefetch_times.value(prefetchName(exe_name), 0);
}

/*
 * Builds the registry-safe key of an application: the SHA-1 of the
 * lower-case executable path, or of the executable name when the path is
 * not known (kernel processes).
 *
 * Parameters:
 * - info: Process to build the key for.
 *
 * Returns: 40 hexadecimal digits.
 */
QString YouthTracker::programKey(const ProcessInfo &info)
{
    const QString source = info.path.isEmpty()
                               ? QStringLiteral("name:") + info.exeName.toLower()
                               : QDir::toNativeSeparators(info.path).toLower();

    return QString::fromLatin1(
        QCryptographicHash::hash(source.toUtf8(), QCryptographicHash::Sha1).toHex());
}
