#include "processmonitor.h"

#include "translation.h"

#include <windows.h>
#include <tlhelp32.h>

#include <iterator>
#include <utility>
#include <vector>

#include <QCoreApplication>

namespace
{

// Process identifier of the System Idle Process
constexpr DWORD IDLE_PROCESS_PID = 0;

// Process identifier of the Windows kernel (System)
constexpr DWORD SYSTEM_PROCESS_PID = 4;

// Longest time the firewall rules are reused before they are read again
// (they are also read again right after Mund changes them)
constexpr qint64 FIREWALL_REFRESH_MS = 5000;

// Longest time the startup entries (Run keys, Startup folders, scheduled
// tasks) are reused before they are read again
constexpr qint64 STARTUP_REFRESH_MS = 30000;

// Author shown for the kernel processes that have no executable file
constexpr char KERNEL_AUTHOR[] = "Microsoft Corporation";

// Code pages tried when an executable has no translation table
// (US English with Unicode, US English with Windows Latin-1)
constexpr DWORD FALLBACK_TRANSLATIONS[] = {0x040904B0, 0x040904E4};

// Entry of the translation table inside a version resource.
struct LangCodePage
{
    // Language identifier
    WORD language;

    // Code page
    WORD code_page;
};

/*
 * Converts a FILETIME to a 64-bit number of 100 ns units.
 *
 * Parameters:
 * - file_time: Time to convert.
 *
 * Returns: Time in 100 ns units.
 */
quint64 toUInt64(const FILETIME &file_time)
{
    ULARGE_INTEGER value;
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;

    return value.QuadPart;
}

/*
 * Returns the current system time in 100 ns units.
 *
 * Returns: Current time.
 */
quint64 currentWallTime()
{
    FILETIME now;
    GetSystemTimeAsFileTime(&now);

    return toUInt64(now);
}

/*
 * Reads one string value from a loaded version resource.
 *
 * Parameters:
 * - data_ptr: Version resource returned by GetFileVersionInfoW().
 * - translation: Language (high word) and code page (low word).
 * - key: Name of the value, e.g. "CompanyName".
 *
 * Returns: Trimmed value, or an empty string when it does not exist.
 */
QString queryVersionString(const void *data_ptr, DWORD translation, const QString &key)
{
    const QString sub_block = QStringLiteral("\\StringFileInfo\\%1\\%2")
                                  .arg(translation, 8, 16, QLatin1Char('0'))
                                  .arg(key);
    void *value_ptr = nullptr;
    UINT length = 0;

    if (!VerQueryValueW(data_ptr, reinterpret_cast<LPCWSTR>(sub_block.utf16()), &value_ptr,
                        &length) || length == 0)
    {
        return QString();
    }

    return QString::fromWCharArray(static_cast<const wchar_t *>(value_ptr)).trimmed();
}

}  // namespace

/*
 * Creates the monitor; the first collect() call has no previous sample, so it
 * reports the average CPU usage since each process started.
 */
ProcessMonitor::ProcessMonitor()
    : m_processor_count(qMax(1, static_cast<int>(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)))),
      m_previous_wall_time(0),
      m_previous_idle_time(0),
      m_network_start_tried(false),
      m_firewall_readable(false),
      m_own_pid(static_cast<quint32>(GetCurrentProcessId()))
{
    wchar_t own_path[MAX_PATH * 4];
    const DWORD length = GetModuleFileNameW(nullptr, own_path, static_cast<DWORD>(std::size(own_path)));

    if (length > 0 && length < std::size(own_path))
    {
        m_own_path = QString::fromWCharArray(own_path, static_cast<int>(length));
    }
}

/*
 * Enumerates all live processes.
 *
 * Returns: One entry per live process. Values Windows does not reveal (e.g.
 * for protected processes) are set to PROCESS_VALUE_UNKNOWN or left empty.
 */
ProcessInfoList ProcessMonitor::collect()
{
    ProcessInfoList processes;

    if (!m_network_start_tried)
    {
        m_network_start_tried = true;
        m_network_monitor.start();
    }

    const bool network_active = m_network_monitor.isActive();
    const QHash<quint32, quint64> network_bytes = m_network_monitor.takeBytes();
    QHash<quint32, QStringList> service_keys;
    const QHash<quint32, QStringList> services = serviceNamesByPid(service_keys);

    // Firewall rules change rarely; reading them takes a moment.
    if (Firewall::takeChanged() || !m_firewall_timer.isValid()
        || m_firewall_timer.elapsed() >= FIREWALL_REFRESH_MS)
    {
        m_blocked_keys = Firewall::readBlockedKeys(&m_firewall_readable);
        m_firewall_timer.start();
    }

    // Startup entries change rarely; reading the scheduled tasks takes a moment.
    // Their descriptions are translated, so a language change reads them too.
    if (!m_startup_timer.isValid() || m_startup_timer.elapsed() >= STARTUP_REFRESH_MS
        || m_startup_language != Translation::currentIndex())
    {
        m_startup_language = Translation::currentIndex();
        m_startup_entries.refresh();
        m_startup_timer.start();
    }

    m_security.beginScan();
    const quint64 wall_time = currentWallTime();
    const quint64 wall_delta = wall_time - m_previous_wall_time;
    const double cpu_capacity = static_cast<double>(m_processor_count);
    QHash<quint32, CpuSample> samples;
    QHash<quint32, NetworkTotal> network_totals;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (snapshot == INVALID_HANDLE_VALUE)
    {
        return processes;
    }

    PROCESSENTRY32W entry;
    entry.dwSize = sizeof(entry);
    BOOL has_entry = Process32FirstW(snapshot, &entry);

    while (has_entry)
    {
        ProcessInfo info;
        info.pid = entry.th32ProcessID;
        info.parentPid = entry.th32ParentProcessID;
        info.exeName = QString::fromWCharArray(entry.szExeFile);

        if (info.pid == IDLE_PROCESS_PID)
        {
            // The idle process has no handle; its CPU usage is the idle time
            // of all processors.
            FILETIME idle_time;
            FILETIME kernel_time;
            FILETIME user_time;
            info.name = QStringLiteral("System Idle Process");
            info.author = QString::fromLatin1(KERNEL_AUTHOR);
            info.networkKiB = 0.0;
            m_security.inspect(info, nullptr, true, info.author);

            if (GetSystemTimes(&idle_time, &kernel_time, &user_time))
            {
                const quint64 idle = toUInt64(idle_time);

                if (m_previous_wall_time != 0 && wall_delta > 0)
                {
                    info.cpuPercent = 100.0 * static_cast<double>(idle - m_previous_idle_time)
                                      / (static_cast<double>(wall_delta) * cpu_capacity);
                }

                m_previous_idle_time = idle;
            }

            processes.append(info);
            has_entry = Process32NextW(snapshot, &entry);
            continue;
        }

        quint64 creation_time_value = 0;
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, info.pid);

        if (process != nullptr)
        {
            wchar_t path_buffer[MAX_PATH * 4];
            DWORD path_length = static_cast<DWORD>(std::size(path_buffer));

            if (QueryFullProcessImageNameW(process, 0, path_buffer, &path_length))
            {
                info.path = QString::fromWCharArray(path_buffer, static_cast<int>(path_length));
            }

            FILETIME creation_time;
            FILETIME exit_time;
            FILETIME kernel_time;
            FILETIME user_time;

            if (GetProcessTimes(process, &creation_time, &exit_time, &kernel_time, &user_time))
            {
                CpuSample sample;
                sample.creation_time = toUInt64(creation_time);
                creation_time_value = sample.creation_time;
                sample.cpu_time = toUInt64(kernel_time) + toUInt64(user_time);

                const auto previous = m_previous_samples.constFind(info.pid);
                quint64 cpu_delta = sample.cpu_time;
                quint64 elapsed = wall_time > sample.creation_time ? wall_time - sample.creation_time : 0;

                if (previous != m_previous_samples.constEnd()
                    && previous->creation_time == sample.creation_time
                    && sample.cpu_time >= previous->cpu_time)
                {
                    cpu_delta = sample.cpu_time - previous->cpu_time;
                    elapsed = wall_delta;
                }

                if (elapsed > 0)
                {
                    info.cpuPercent = qBound(0.0,
                                             100.0 * static_cast<double>(cpu_delta)
                                                 / (static_cast<double>(elapsed) * cpu_capacity),
                                             100.0);
                }
                else
                {
                    info.cpuPercent = 0.0;
                }

                samples.insert(info.pid, sample);
            }
        }

        if (network_active)
        {
            // A different creation time means the process identifier was
            // reused by a new process, which starts counting from zero.
            NetworkTotal total = m_previous_network_totals.value(info.pid);

            if (total.creation_time != creation_time_value)
            {
                total = NetworkTotal();
                total.creation_time = creation_time_value;
            }

            total.bytes += network_bytes.value(info.pid);
            network_totals.insert(info.pid, total);
            info.networkKiB = static_cast<double>(total.bytes) / 1024.0;
        }

        const auto service_names = services.constFind(info.pid);

        if (service_names != services.constEnd())
        {
            info.isService = true;
            info.name = service_names->join(QStringLiteral(", "));
            info.serviceKeys = service_keys.value(info.pid);
        }
        else
        {
            info.startupSources = m_startup_entries.sourcesFor(info.path);
        }

        // Processes created by the kernel itself have no executable file
        // (System, Registry, Memory Compression, Secure System).
        const bool kernel_process = info.pid == SYSTEM_PROCESS_PID
                                    || (info.path.isEmpty()
                                        && entry.th32ParentProcessID == SYSTEM_PROCESS_PID);

        if (!info.path.isEmpty())
        {
            const VersionStrings &strings = versionStrings(info.path);

            if (info.name.isEmpty())
            {
                info.name = strings.description;
            }

            info.author = strings.company;
        }
        else if (kernel_process)
        {
            info.author = QString::fromLatin1(KERNEL_AUTHOR);
        }

        m_security.inspect(info, process, kernel_process, info.author);

        // Mund knows its own executable: the row of the running Mund process
        // is legitimate even when the build is not code-signed.
        if (info.pid == m_own_pid && !m_own_path.isEmpty()
            && info.path.compare(m_own_path, Qt::CaseInsensitive) == 0
            && info.verifyStatus != VerifyStatus::Ok)
        {
            info.verifyStatus = VerifyStatus::Ok;
            info.trustError = 0;
            info.verifyDetail = QCoreApplication::translate("ProcessMonitor",
                        "Mund - this application (the running Mund process "
                        "itself; this build is not code-signed)");
        }

        if (m_firewall_readable && !info.path.isEmpty())
        {
            info.firewallBlocked = Firewall::isBlocked(m_blocked_keys, info.path, info.serviceKeys) ? 1 : 0;
        }

        if (process != nullptr)
        {
            CloseHandle(process);
        }

        if (info.name.isEmpty())
        {
            info.name = info.exeName;
        }

        processes.append(info);
        has_entry = Process32NextW(snapshot, &entry);
    }

    CloseHandle(snapshot);
    m_threat_detector.analyze(processes);

    m_previous_samples = samples;
    m_previous_network_totals = network_totals;
    m_previous_wall_time = wall_time;

    return processes;
}

/*
 * Returns the file description and company name of an executable, reading
 * its version resource only the first time.
 *
 * Parameters:
 * - path: Full path of the executable.
 *
 * Returns: Version strings (empty strings when the file has no version resource).
 */
const ProcessMonitor::VersionStrings &ProcessMonitor::versionStrings(const QString &path)
{
    const auto cached = m_version_cache.constFind(path);

    if (cached != m_version_cache.constEnd())
    {
        return *cached;
    }

    VersionStrings strings;
    const LPCWSTR path_ptr = reinterpret_cast<LPCWSTR>(path.utf16());
    DWORD handle = 0;
    const DWORD size = GetFileVersionInfoSizeW(path_ptr, &handle);

    if (size > 0)
    {
        std::vector<char> data(size);

        if (GetFileVersionInfoW(path_ptr, 0, size, data.data()))
        {
            QList<DWORD> translations;
            LangCodePage *table_ptr = nullptr;
            UINT table_length = 0;

            if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation",
                               reinterpret_cast<void **>(&table_ptr), &table_length))
            {
                const UINT count = table_length / sizeof(LangCodePage);

                for (UINT i = 0; i < count; ++i)
                {
                    translations.append((static_cast<DWORD>(table_ptr[i].language) << 16)
                                        | table_ptr[i].code_page);
                }
            }

            for (const DWORD translation : FALLBACK_TRANSLATIONS)
            {
                translations.append(translation);
            }

            for (const DWORD translation : std::as_const(translations))
            {
                if (strings.description.isEmpty())
                {
                    strings.description = queryVersionString(data.data(), translation,
                                                             QStringLiteral("FileDescription"));
                }

                if (strings.company.isEmpty())
                {
                    strings.company = queryVersionString(data.data(), translation,
                                                         QStringLiteral("CompanyName"));
                }

                if (!strings.description.isEmpty() && !strings.company.isEmpty())
                {
                    break;
                }
            }
        }
    }

    return *m_version_cache.insert(path, strings);
}

/*
 * Lists the running Windows services grouped by their host process.
 *
 * Parameters:
 * - service_keys: Receives the service names (keys), e.g. "Dnscache", keyed
 *   by process identifier, in the same order as the display names.
 *
 * Returns: Service display names keyed by process identifier (empty when the
 * service control manager cannot be opened).
 */
QHash<quint32, QStringList> ProcessMonitor::serviceNamesByPid(QHash<quint32, QStringList> &service_keys)
{
    QHash<quint32, QStringList> result;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);

    if (manager == nullptr)
    {
        return result;
    }

    DWORD bytes_needed = 0;
    DWORD service_count = 0;
    DWORD resume_handle = 0;
    std::vector<BYTE> buffer;

    // The first call reports the buffer size; services may start in between,
    // so retry while the buffer is too small.
    BOOL ok = FALSE;

    for (int attempt = 0; attempt < 4; ++attempt)
    {
        resume_handle = 0;
        ok = EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                                   buffer.empty() ? nullptr : buffer.data(),
                                   static_cast<DWORD>(buffer.size()), &bytes_needed,
                                   &service_count, &resume_handle, nullptr);

        if (ok || GetLastError() != ERROR_MORE_DATA)
        {
            break;
        }

        buffer.resize(buffer.size() + bytes_needed + 4096);
    }

    if (ok)
    {
        const auto *services_ptr = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW *>(buffer.data());

        for (DWORD i = 0; i < service_count; ++i)
        {
            const DWORD pid = services_ptr[i].ServiceStatusProcess.dwProcessId;

            if (pid != 0)
            {
                result[pid].append(QString::fromWCharArray(services_ptr[i].lpDisplayName));
                service_keys[pid].append(QString::fromWCharArray(services_ptr[i].lpServiceName));
            }
        }
    }

    CloseServiceHandle(manager);

    return result;
}
