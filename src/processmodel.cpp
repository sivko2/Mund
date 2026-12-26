#include "processmodel.h"

#include "appsettings.h"
#include "firewall.h"
#include "processkill.h"
#include "processsecurity.h"
#include "trustlist.h"

#include <iterator>

#include <QCoreApplication>
#include <QHash>
#include <QLocale>
#include <QQmlEngine>

namespace
{

// Text shown for values Windows does not reveal
constexpr char UNKNOWN_TEXT[] = "—";

// Number of bytes in one KiB (and of each unit in the next one)
constexpr double BYTES_PER_KIB = 1024.0;

// Units of network traffic, from bytes up to tebibytes
constexpr const char *TRAFFIC_UNITS[] = {"B", "KiB", "MiB", "GiB", "TiB"};

// Number of network traffic units
constexpr int TRAFFIC_UNIT_COUNT = static_cast<int>(std::size(TRAFFIC_UNITS));

// Number of threat levels (ThreatLevel::None up to ThreatLevel::Malicious)
constexpr int THREAT_LEVEL_COUNT = static_cast<int>(ThreatLevel::Malicious) + 1;

// Number of youth levels that show a clock icon (BABY, KID and TEEN; ADULT has none)
constexpr int YOUTH_CLOCK_COUNT = static_cast<int>(YouthLevel::Adult);

// Process identifier of the System Idle Process
constexpr quint32 IDLE_PROCESS_PID = 0;

/*
 * Formats a CPU usage value for the table.
 *
 * Parameters:
 * - percent: CPU usage in percent, or PROCESS_VALUE_UNKNOWN.
 *
 * Returns: Text such as "3.2 %", or a dash when unknown.
 */
QString formatCpu(double percent)
{
    if (percent < 0.0)
    {
        return QString::fromUtf8(UNKNOWN_TEXT);
    }

    return QStringLiteral("%1 %").arg(QLocale().toString(percent, 'f', 1));
}

/*
 * Formats a network traffic amount for the table in the shortest form: the
 * largest binary unit (B, KiB, MiB, GiB, TiB) that keeps the number below
 * 1024, with one decimal (whole bytes below 1 KiB).
 *
 * Parameters:
 * - kib: Amount in KiB, or PROCESS_VALUE_UNKNOWN.
 *
 * Returns: Text such as "512 B", "12.1 KiB" or "3.4 GiB", or a dash when
 * unknown.
 */
QString formatTraffic(double kib)
{
    if (kib < 0.0)
    {
        return QString::fromUtf8(UNKNOWN_TEXT);
    }

    const double bytes = kib * BYTES_PER_KIB;

    if (bytes < BYTES_PER_KIB)
    {
        return QStringLiteral("%1 B").arg(static_cast<qint64>(bytes + 0.5));
    }

    double value = bytes / BYTES_PER_KIB;
    int unit = 1;

    // Moves up while the value, rounded to one decimal, would reach 1024
    // (1023.96 KiB is shown as "1.0 MiB", not "1024.0 KiB").
    while (unit < TRAFFIC_UNIT_COUNT - 1 && value >= BYTES_PER_KIB - 0.05)
    {
        value /= BYTES_PER_KIB;
        ++unit;
    }

    return QStringLiteral("%1 %2").arg(QLocale().toString(value, 'f', 1),
                                       QLatin1String(TRAFFIC_UNITS[unit]));
}

/*
 * Formats an exact network traffic amount for the tooltip.
 *
 * Parameters:
 * - kib: Amount in KiB, or PROCESS_VALUE_UNKNOWN.
 *
 * Returns: Text such as "12,345 bytes", or an empty string when unknown.
 */
QString formatTrafficBytes(double kib)
{
    if (kib < 0.0)
    {
        return QString();
    }

    return ProcessListModel::tr("%1 bytes").arg(QLocale().toString(static_cast<qint64>(kib * BYTES_PER_KIB + 0.5)));
}

/*
 * Formats a mandatory integrity level for the table.
 *
 * Parameters:
 * - level: RID of the integrity label, or PROCESS_INTEGRITY_UNKNOWN.
 * - app_container: True when the process runs in an AppContainer.
 *
 * Returns: Text such as "High" or "Low (AppContainer)", or a dash when unknown.
 */
QString formatIntegrity(int level, bool app_container)
{
    QString text;

    if (level < 0)
    {
        return QString::fromUtf8(UNKNOWN_TEXT);
    }

    if (level < 0x1000)
    {
        text = ProcessListModel::tr("Untrusted");
    }
    else if (level < 0x2000)
    {
        text = ProcessListModel::tr("Low");
    }
    else if (level < 0x2100)
    {
        text = ProcessListModel::tr("Medium");
    }
    else if (level < 0x3000)
    {
        text = ProcessListModel::tr("Medium Plus");
    }
    else if (level < 0x4000)
    {
        text = ProcessListModel::tr("High");
    }
    else if (level < 0x5000)
    {
        text = ProcessListModel::tr("System");
    }
    else
    {
        text = ProcessListModel::tr("Protected");
    }

    if (app_container)
    {
        text += QStringLiteral(" (AppContainer)");
    }

    return text;
}

/*
 * Formats the elevation state for the table.
 *
 * Parameters:
 * - elevated: 1, 0 or PROCESS_ELEVATION_UNKNOWN.
 *
 * Returns: "Yes", "No", or a dash when unknown.
 */
QString formatElevated(int elevated)
{
    if (elevated < 0)
    {
        return QString::fromUtf8(UNKNOWN_TEXT);
    }

    return elevated != 0 ? ProcessListModel::tr("Yes") : ProcessListModel::tr("No");
}

/*
 * Formats the verification result for the table.
 *
 * Parameters:
 * - status: Verification result.
 *
 * Returns: "OK", "NOT OK", or a dash when unknown.
 */
QString formatVerified(VerifyStatus status)
{
    switch (status)
    {

    case VerifyStatus::Ok:
        return ProcessListModel::tr("OK");

    case VerifyStatus::NotOk:
        return ProcessListModel::tr("NOT OK");

    default:
        return QString::fromUtf8(UNKNOWN_TEXT);
    }
}

/*
 * Formats the trust level of a process for the table.
 *
 * Parameters:
 * - info: Process.
 *
 * Returns: "TRUSTED" (on the trust list, overrides the others), "CRITICAL"
 * (RED exclamation mark), "SUSPICIOUS" (YELLOW exclamation mark) or "NORMAL"
 * (no exclamation mark).
 */
QString formatTrust(const ProcessInfo &info)
{
    if (info.trusted)
    {
        return ProcessListModel::tr("TRUSTED");
    }

    switch (info.threatLevel)
    {

    case ThreatLevel::Malicious:
        return ProcessListModel::tr("CRITICAL");

    case ThreatLevel::Suspicious:
        return ProcessListModel::tr("SUSPICIOUS");

    default:
        return ProcessListModel::tr("NORMAL");
    }
}

/*
 * Returns the account shown in the User column.
 *
 * Parameters:
 * - info: Process.
 *
 * Returns: Account name, the SID when the name is unknown, or a dash.
 */
QString displayUser(const ProcessInfo &info)
{
    if (!info.user.isEmpty())
    {
        return info.user;
    }

    return info.userSid.isEmpty() ? QString::fromUtf8(UNKNOWN_TEXT) : info.userSid;
}

}  // namespace

/*
 * Tells whether a column holds numbers (sorted numerically, unknown values
 * last).
 *
 * Parameters:
 * - column: Column number.
 *
 * Returns: True for numeric columns.
 */
bool ProcessListModel::isNumericColumn(int column)
{
    return column == TrustColumn || column == IntegrityColumn || column == ElevatedColumn || column == VerifiedColumn
           || column == CpuColumn || column == NetworkColumn;
}

/*
 * Creates an empty process list.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
ProcessListModel::ProcessListModel(QObject *parent_ptr)
    : QAbstractTableModel(parent_ptr)
{
}

/*
 * Returns the number of processes.
 *
 * Parameters:
 * - parent: Parent index (only the invalid root index has rows).
 *
 * Returns: Number of rows.
 */
int ProcessListModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid())
    {
        return 0;
    }

    return static_cast<int>(m_processes.size());
}

/*
 * Returns the number of table columns.
 *
 * Parameters:
 * - parent: Parent index (only the invalid root index has columns).
 *
 * Returns: Number of columns.
 */
int ProcessListModel::columnCount(const QModelIndex &parent) const
{
    if (parent.isValid())
    {
        return 0;
    }

    return ColumnCount;
}

/*
 * Returns the data of one table cell.
 *
 * Parameters:
 * - index: Cell.
 * - role: Requested data role.
 *
 * Returns: Cell data, or an invalid QVariant.
 */
QVariant ProcessListModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_processes.size())
    {
        return QVariant();
    }

    const ProcessInfo &info = m_processes.at(index.row());

    switch (role)
    {

    case Qt::DisplayRole:
        switch (index.column())
        {

        case NameColumn:
            return info.name;

        case TrustColumn:
            return formatTrust(info);

        case AuthorColumn:
            return info.author.isEmpty() ? QString::fromUtf8(UNKNOWN_TEXT) : info.author;

        case UserColumn:
            return displayUser(info);

        case IntegrityColumn:
            return formatIntegrity(info.integrityLevel, info.appContainer);

        case ElevatedColumn:
            return formatElevated(info.elevated);

        case VerifiedColumn:
            return formatVerified(info.verifyStatus);

        case CpuColumn:
            return formatCpu(info.cpuPercent);

        case NetworkColumn:
            return formatTraffic(info.networkKiB);

        default:
            return QVariant();
        }

    case Qt::ToolTipRole:
        switch (index.column())
        {

        case UserColumn:
            if (info.userSid.isEmpty())
            {
                return QString();
            }

            return info.user.isEmpty()
                       ? tr("%1\nNot resolved: Mund does not contact domain controllers")
                             .arg(info.userSid)
                       : QStringLiteral("%1\n%2").arg(info.user, info.userSid);

        case VerifiedColumn:
            return info.verifyDetail;

        case NetworkColumn:
            return formatTrafficBytes(info.networkKiB);

        default:
            return QString();
        }

    case SortRole:
        switch (index.column())
        {

        case NameColumn:
            return info.name;

        case TrustColumn:
            // TRUSTED (0) < NORMAL (1) < SUSPICIOUS (2) < CRITICAL (3)
            return info.trusted ? 0.0 : static_cast<double>(static_cast<int>(info.threatLevel) + 1);

        case AuthorColumn:
            return info.author;

        case UserColumn:
            return info.user.isEmpty() ? info.userSid : info.user;

        case IntegrityColumn:
            return static_cast<double>(info.integrityLevel);

        case ElevatedColumn:
            return static_cast<double>(info.elevated);

        case VerifiedColumn:
            return static_cast<double>(static_cast<int>(info.verifyStatus));

        case CpuColumn:
            return info.cpuPercent;

        case NetworkColumn:
            return info.networkKiB;

        default:
            return QVariant();
        }

    case PidRole:
        return info.pid;

    case ExeNameRole:
        return info.exeName;

    case PathRole:
        return info.path;

    case ServiceRole:
        return info.isService;

    case NumericRole:
        return index.column() == CpuColumn || index.column() == NetworkColumn;

    case VerifyStatusRole:
        return static_cast<int>(info.verifyStatus);

    case ThreatLevelRole:
        return static_cast<int>(info.effectiveThreatLevel());

    case ThreatDetailRole:
        return info.threatFindings.join(QLatin1Char('\n'));

    case FirewallBlockedRole:
        return info.firewallBlocked;

    case ProcessNameRole:
        return info.name;

    case WindowsProcessRole:
        return info.isWindowsProcess();

    case TrustedRole:
        return info.trusted;

    case YouthLevelRole:
        return static_cast<int>(info.youthLevel);

    case FirstRunRole:
        return info.firstRunTime > 0 ? QDateTime::fromSecsSinceEpoch(info.firstRunTime) : QDateTime();

    case StartupRole:
        return info.isStartup();

    case StartupDetailRole:
        return info.isStartup() ? info.startupSources.join(QLatin1Char('\n')) : QString();

    default:
        return QVariant();
    }
}

/*
 * Returns the column titles.
 *
 * Parameters:
 * - section: Column or row number.
 * - orientation: Header orientation.
 * - role: Requested data role.
 *
 * Returns: Column title for the horizontal header, otherwise an invalid QVariant.
 */
QVariant ProcessListModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
    {
        return QVariant();
    }

    switch (section)
    {

    case NameColumn:
        return tr("Service or application");

    case TrustColumn:
        return tr("Trust");

    case AuthorColumn:
        return tr("Author");

    case UserColumn:
        return tr("User");

    case IntegrityColumn:
        return tr("Integrity");

    case ElevatedColumn:
        return tr("Elevated");

    case VerifiedColumn:
        return tr("Verified");

    case CpuColumn:
        return tr("CPU");

    case NetworkColumn:
        return tr("Network traffic");

    default:
        return QVariant();
    }
}

/*
 * Returns the role names available to QML delegates.
 *
 * Returns: Role names.
 */
QHash<int, QByteArray> ProcessListModel::roleNames() const
{
    QHash<int, QByteArray> names = QAbstractTableModel::roleNames();
    names.insert(SortRole, "sortValue");
    names.insert(PidRole, "pid");
    names.insert(ExeNameRole, "exeName");
    names.insert(PathRole, "path");
    names.insert(ServiceRole, "isService");
    names.insert(NumericRole, "numeric");
    names.insert(VerifyStatusRole, "verifyStatus");
    names.insert(ThreatLevelRole, "threatLevel");
    names.insert(ThreatDetailRole, "threatDetail");
    names.insert(FirewallBlockedRole, "firewallBlocked");
    names.insert(ProcessNameRole, "processName");
    names.insert(TrustedRole, "trusted");
    names.insert(YouthLevelRole, "youthLevel");
    names.insert(FirstRunRole, "firstRun");
    names.insert(StartupRole, "isStartup");
    names.insert(StartupDetailRole, "startupDetail");

    return names;
}

/*
 * Shows the column titles and the cells again after the language changed.
 */
void ProcessListModel::retranslate()
{
    emit headerDataChanged(Qt::Horizontal, 0, ColumnCount - 1);

    if (!m_processes.isEmpty())
    {
        emit dataChanged(index(0, 0), index(static_cast<int>(m_processes.size()) - 1, ColumnCount - 1));
    }
}

/*
 * Replaces the rows with a new scan result: ended processes are removed,
 * running ones are updated in place and new ones are appended.
 *
 * Parameters:
 * - processes: Processes found by the latest scan.
 */
void ProcessListModel::setProcesses(const ProcessInfoList &processes)
{
    QHash<quint32, int> new_index_by_pid;
    new_index_by_pid.reserve(processes.size());

    for (int i = 0; i < processes.size(); ++i)
    {
        new_index_by_pid.insert(processes.at(i).pid, i);
    }

    // Remove ended processes (from the end, so row numbers stay valid).
    for (int row = static_cast<int>(m_processes.size()) - 1; row >= 0; --row)
    {
        if (!new_index_by_pid.contains(m_processes.at(row).pid))
        {
            beginRemoveRows(QModelIndex(), row, row);
            m_processes.removeAt(row);
            endRemoveRows();
        }
    }

    // Update running processes in place.
    QHash<quint32, bool> known_pids;
    known_pids.reserve(m_processes.size());

    for (ProcessInfo &info : m_processes)
    {
        info = processes.at(new_index_by_pid.value(info.pid));
        known_pids.insert(info.pid, true);
    }

    if (!m_processes.isEmpty())
    {
        emit dataChanged(index(0, 0), index(static_cast<int>(m_processes.size()) - 1, ColumnCount - 1));
    }

    // Append new processes.
    ProcessInfoList added;

    for (const ProcessInfo &info : processes)
    {
        if (!known_pids.contains(info.pid))
        {
            added.append(info);
        }
    }

    if (!added.isEmpty())
    {
        const int first = static_cast<int>(m_processes.size());
        beginInsertRows(QModelIndex(), first, first + static_cast<int>(added.size()) - 1);
        m_processes.append(added);
        endInsertRows();
    }
}

/*
 * Finds the row of a process.
 *
 * Parameters:
 * - pid: Process identifier.
 * - info: Receives the process.
 *
 * Returns: True when the process is in the table.
 */
bool ProcessListModel::processByPid(quint32 pid, ProcessInfo &info) const
{
    for (const ProcessInfo &process : m_processes)
    {
        if (process.pid == pid)
        {
            info = process;

            return true;
        }
    }

    return false;
}

/*
 * Updates the firewall state of a process right after it was changed (the
 * next scan confirms it).
 *
 * Parameters:
 * - pid: Process identifier.
 * - blocked: 1 when blocked, 0 when not.
 */
void ProcessListModel::setFirewallBlocked(quint32 pid, int blocked)
{
    for (int row = 0; row < m_processes.size(); ++row)
    {
        if (m_processes.at(row).pid == pid)
        {
            m_processes[row].firewallBlocked = blocked;
            emit dataChanged(index(row, 0), index(row, ColumnCount - 1), {FirewallBlockedRole});

            return;
        }
    }
}

/*
 * Updates the trust list state of all processes of an application or service
 * right after it was put onto or removed from the trust list.
 *
 * Parameters:
 * - path: Full path of the executable.
 * - service_keys: Names (keys) of the hosted Windows services.
 * - trusted: True when it is on the trust list now.
 */
void ProcessListModel::setTrusted(const QString &path, const QStringList &service_keys, bool trusted)
{
    const QString key = TrustList::keyFor(path, service_keys);

    for (int row = 0; row < m_processes.size(); ++row)
    {
        const ProcessInfo &info = m_processes.at(row);

        if (info.trusted != trusted && TrustList::keyFor(info.path, info.serviceKeys) == key)
        {
            m_processes[row].trusted = trusted;
            emit dataChanged(index(row, 0), index(row, ColumnCount - 1));
        }
    }
}

/*
 * Returns all current rows.
 *
 * Returns: Processes of the table.
 */
const ProcessInfoList &ProcessListModel::processes() const
{
    return m_processes;
}

/*
 * Creates the proxy model, sorted by network traffic (highest first). The
 * order is kept up to date after every scan.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
ProcessModel::ProcessModel(QObject *parent_ptr)
    : QSortFilterProxyModel(parent_ptr),
      m_sort_column(ProcessListModel::NetworkColumn),
      m_sort_descending(true),
      m_flagged_only(false),
      m_flagged_count(0),
      m_service_count(0),
      m_startup_count(0)
{
    for (int i = 0; i < THREAT_LEVEL_COUNT; ++i)
    {
        m_threat_counts.append(0);
    }

    for (int i = 0; i < YOUTH_CLOCK_COUNT; ++i)
    {
        m_youth_counts.append(0);
    }

    setSourceModel(&m_source);
    setSortRole(ProcessListModel::SortRole);
    setSortCaseSensitivity(Qt::CaseInsensitive);
    setSortLocaleAware(true);
    setFilterCaseSensitivity(Qt::CaseInsensitive);
    setFilterRole(Qt::DisplayRole);
    setFilterKeyColumn(-1);
    setDynamicSortFilter(true);
    // The direction is applied in lessThan(), so the proxy always sorts
    // "ascending" and unknown values stay last in both directions.
    sort(m_sort_column, Qt::AscendingOrder);

    // Show or hide the System Idle Process, the Windows applications and
    // services and the processes without traffic at once when the settings
    // change
    const auto refilter = [this]()
    {
        beginFilterChange();
        endFilterChange(QSortFilterProxyModel::Direction::Rows);
    };
    connect(AppSettings::instance(), &AppSettings::hideIdleProcessChanged, this, refilter);
    connect(AppSettings::instance(), &AppSettings::hideWindowsProcessesChanged, this, refilter);
    connect(AppSettings::instance(), &AppSettings::hideNoTrafficChanged, this, refilter);
}

/*
 * Returns the single application-wide process model.
 *
 * Returns: Pointer to the model (never nullptr).
 */
ProcessModel *ProcessModel::instance()
{
    static ProcessModel model;

    return &model;
}

/*
 * Factory used by the QML engine for the ProcessModel singleton.
 *
 * Parameters:
 * - qml_engine_ptr: QML engine requesting the singleton (unused).
 * - js_engine_ptr: JavaScript engine requesting the singleton (unused).
 *
 * Returns: Pointer to the model, owned by C++.
 */
ProcessModel *ProcessModel::create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr)
{
    Q_UNUSED(qml_engine_ptr)
    Q_UNUSED(js_engine_ptr)

    ProcessModel *model_ptr = instance();
    QQmlEngine::setObjectOwnership(model_ptr, QQmlEngine::CppOwnership);

    return model_ptr;
}

/*
 * Returns the number of live processes found by the last scan (unfiltered).
 *
 * Returns: Number of processes.
 */
int ProcessModel::processCount() const
{
    return m_source.rowCount();
}

/*
 * Returns when the last scan result arrived.
 *
 * Returns: Time of the last scan (invalid before the first scan).
 */
QDateTime ProcessModel::lastScanTime() const
{
    return m_last_scan_time;
}

/*
 * Returns the text the rows are filtered by.
 *
 * Returns: Filter text (empty shows all rows).
 */
QString ProcessModel::filterText() const
{
    return m_filter_text;
}

/*
 * Shows only rows whose cells contain the text (case-insensitive).
 *
 * Parameters:
 * - text: Filter text (empty shows all rows).
 */
void ProcessModel::setFilterText(const QString &text)
{
    if (text == m_filter_text)
    {
        return;
    }

    m_filter_text = text;
    setFilterFixedString(text);
    emit filterTextChanged();
}

/*
 * Returns the column the rows are sorted by.
 *
 * Returns: Column number.
 */
int ProcessModel::sortColumnIndex() const
{
    return m_sort_column;
}

/*
 * Returns the sort direction.
 *
 * Returns: True when sorted from highest to lowest (Z to A for text).
 */
bool ProcessModel::sortDescending() const
{
    return m_sort_descending;
}

/*
 * Returns how many processes the last scan flagged per threat level.
 *
 * Returns: Counts indexed by threat level (0 none, 1 yellow, 2 red).
 */
QVariantList ProcessModel::threatCounts() const
{
    return m_threat_counts;
}

/*
 * Returns how many processes the last scan flagged.
 *
 * Returns: Number of processes with any threat finding.
 */
int ProcessModel::flaggedCount() const
{
    return m_flagged_count;
}

/*
 * Returns how many processes of the last scan host Windows services.
 *
 * Returns: Number of processes with the SERVICE icon.
 */
int ProcessModel::serviceCount() const
{
    return m_service_count;
}

/*
 * Returns how many applications of the last scan are configured to start at
 * boot or logon.
 *
 * Returns: Number of processes with the STARTUP icon.
 */
int ProcessModel::startupCount() const
{
    return m_startup_count;
}

/*
 * Returns how many services of the last scan carry a clock icon, per youth
 * level.
 *
 * Returns: Counts indexed by youth level (0 BABY red, 1 KID yellow, 2 TEEN
 * green).
 */
QVariantList ProcessModel::youthCounts() const
{
    return m_youth_counts;
}

/*
 * Tells whether only flagged processes are shown.
 *
 * Returns: True when processes without a threat finding are hidden.
 */
bool ProcessModel::flaggedOnly() const
{
    return m_flagged_only;
}

/*
 * Shows only flagged processes, or all processes.
 *
 * Parameters:
 * - flagged_only: True to hide processes without a threat finding.
 */
void ProcessModel::setFlaggedOnly(bool flagged_only)
{
    if (flagged_only == m_flagged_only)
    {
        return;
    }

    beginFilterChange();
    m_flagged_only = flagged_only;
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
    emit flaggedOnlyChanged();
}

/*
 * Decides whether a row is shown: the System Idle Process is hidden when the
 * Don't show System Idle Process setting is on, Windows applications and
 * services are hidden when the Don't show Windows applications and services
 * setting is on, processes whose network traffic is known to be zero are
 * hidden when the Don't show processes without any traffic setting is on
 * (flagged processes and unknown traffic are always shown), with "flagged
 * only" (Important only) a row must show an exclamation mark (trust CRITICAL
 * or SUSPICIOUS) or a clock (service with youth BABY, KID or TEEN), and its
 * cells or threat findings must contain the filter text.
 *
 * Parameters:
 * - source_row: Row in the source model.
 * - source_parent: Parent index (always invalid for the table).
 *
 * Returns: True when the row is shown.
 */
bool ProcessModel::filterAcceptsRow(int source_row, const QModelIndex &source_parent) const
{
    const QModelIndex name_index = m_source.index(source_row, ProcessListModel::NameColumn);

    if (AppSettings::instance()->hideIdleProcess()
        && m_source.data(name_index, ProcessListModel::PidRole).toUInt() == IDLE_PROCESS_PID)
    {
        return false;
    }

    if (AppSettings::instance()->hideWindowsProcesses()
        && m_source.data(name_index, ProcessListModel::WindowsProcessRole).toBool())
    {
        return false;
    }

    if (AppSettings::instance()->hideNoTraffic()
        && m_source.data(name_index, ProcessListModel::ThreatLevelRole).toInt() == 0)
    {
        const double traffic_kib = m_source.data(m_source.index(source_row, ProcessListModel::NetworkColumn),
                                                 ProcessListModel::SortRole).toDouble();

        if (traffic_kib == 0.0)
        {
            return false;
        }
    }

    if (m_flagged_only && m_source.data(name_index, ProcessListModel::ThreatLevelRole).toInt() == 0)
    {
        // Only services get a clock icon.
        const bool has_clock = m_source.data(name_index, ProcessListModel::ServiceRole).toBool()
                               && m_source.data(name_index, ProcessListModel::YouthLevelRole).toInt()
                                      != static_cast<int>(YouthLevel::Adult);

        if (!has_clock)
        {
            return false;
        }
    }

    if (QSortFilterProxyModel::filterAcceptsRow(source_row, source_parent))
    {
        return true;
    }

    return m_source.data(name_index, ProcessListModel::ThreatDetailRole)
        .toString()
        .contains(m_filter_text, Qt::CaseInsensitive);
}

/*
 * Sorts by a column (clicked table header). Clicking the current sort column
 * reverses the direction; a new column starts A to Z for text and highest
 * first for numbers.
 *
 * Parameters:
 * - column: Column number.
 */
void ProcessModel::sortByColumn(int column)
{
    if (column < 0 || column >= ProcessListModel::ColumnCount)
    {
        return;
    }

    if (column == m_sort_column)
    {
        m_sort_descending = !m_sort_descending;
        invalidate();
    }
    else
    {
        m_sort_column = column;
        m_sort_descending = column == ProcessListModel::TrustColumn
                            || column == ProcessListModel::CpuColumn
                            || column == ProcessListModel::NetworkColumn;
        sort(m_sort_column, Qt::AscendingOrder);
    }

    emit sortChanged();
}

/*
 * Defines the row order for the sort column and direction. Unknown values
 * (no author or user, unknown integrity, elevation or verification, no CPU
 * usage or network traffic) are always last; equal values
 * are ordered by name, then by process identifier.
 *
 * Parameters:
 * - source_left: Row in the source model.
 * - source_right: Row in the source model.
 *
 * Returns: True when the left row is shown above the right row.
 */
bool ProcessModel::lessThan(const QModelIndex &source_left, const QModelIndex &source_right) const
{
    const int left_row = source_left.row();
    const int right_row = source_right.row();
    const QVariant left_value = m_source.data(m_source.index(left_row, m_sort_column),
                                              ProcessListModel::SortRole);
    const QVariant right_value = m_source.data(m_source.index(right_row, m_sort_column),
                                               ProcessListModel::SortRole);

    if (ProcessListModel::isNumericColumn(m_sort_column))
    {
        const double left_number = left_value.toDouble();
        const double right_number = right_value.toDouble();
        const bool left_unknown = left_number < 0.0;
        const bool right_unknown = right_number < 0.0;

        if (left_unknown != right_unknown)
        {
            return right_unknown;
        }

        if (left_number != right_number)
        {
            return m_sort_descending ? left_number > right_number : left_number < right_number;
        }
    }
    else
    {
        const QString left_text = left_value.toString();
        const QString right_text = right_value.toString();

        if (left_text.isEmpty() != right_text.isEmpty())
        {
            return right_text.isEmpty();
        }

        const int compare = QString::localeAwareCompare(left_text.toLower(), right_text.toLower());

        if (compare != 0)
        {
            return m_sort_descending ? compare > 0 : compare < 0;
        }
    }

    const QString left_name = m_source.data(m_source.index(left_row, ProcessListModel::NameColumn),
                                            ProcessListModel::SortRole).toString();
    const QString right_name = m_source.data(m_source.index(right_row, ProcessListModel::NameColumn),
                                             ProcessListModel::SortRole).toString();
    const int name_compare = QString::localeAwareCompare(left_name.toLower(), right_name.toLower());

    if (name_compare != 0)
    {
        return name_compare < 0;
    }

    return m_source.data(m_source.index(left_row, 0), ProcessListModel::PidRole).toUInt()
           < m_source.data(m_source.index(right_row, 0), ProcessListModel::PidRole).toUInt();
}

/*
 * Tells why the traffic of a process cannot be blocked or unblocked.
 *
 * Parameters:
 * - pid: Process identifier.
 *
 * Returns: Reason for the user, or an empty string when it is allowed.
 */
QString ProcessModel::blockRestriction(quint32 pid) const
{
    ProcessInfo info;

    if (!m_source.processByPid(pid, info))
    {
        return tr("The process has ended");
    }

    if (pid == static_cast<quint32>(QCoreApplication::applicationPid()))
    {
        return tr("Mund does not block itself");
    }

    if (info.path.isEmpty())
    {
        return tr("Windows does not reveal the executable of this process");
    }

    if (Firewall::isCriticalExecutable(info.exeName))
    {
        return tr("Critical Windows process - blocking it could make Windows unusable");
    }

    if (!isCurrentProcessElevated())
    {
        return tr("Changing the Windows firewall requires administrator rights");
    }

    return QString();
}

/*
 * Blocks or unblocks all network traffic of a process with the Windows
 * firewall. Services of a shared service host (svchost.exe) are blocked one
 * by one, never the whole host. A process on the trust list is not blocked.
 *
 * Parameters:
 * - pid: Process identifier.
 * - blocked: True to block, false to unblock.
 *
 * Returns: Map with "ok" (bool) and "message" (text for the user).
 */
QVariantMap ProcessModel::setTrafficBlocked(quint32 pid, bool blocked)
{
    QVariantMap result;
    const QString restriction = blockRestriction(pid);

    if (!restriction.isEmpty())
    {
        result.insert(QStringLiteral("ok"), false);
        result.insert(QStringLiteral("message"), restriction);

        return result;
    }

    ProcessInfo info;
    m_source.processByPid(pid, info);
    const QString name = info.name.isEmpty() ? info.exeName : info.name;

    if (blocked && TrustList::instance()->contains(info.path, info.serviceKeys))
    {
        result.insert(QStringLiteral("ok"), false);
        result.insert(QStringLiteral("message"),
                      tr("%1: on the trust list - remove it from the trust list to block it").arg(name));

        return result;
    }

    QString message;
    const bool ok = blocked ? Firewall::block(info.path, info.serviceKeys, name, message)
                            : Firewall::unblock(info.path, info.serviceKeys, message);

    if (ok)
    {
        m_source.setFirewallBlocked(pid, blocked ? 1 : 0);
    }

    // The next scan reads the firewall rules again and confirms the state.
    emit refreshRequested();
    result.insert(QStringLiteral("ok"), ok);
    result.insert(QStringLiteral("message"), QStringLiteral("%1: %2").arg(name, message));

    return result;
}

/*
 * Tells why a process cannot be put onto or removed from the trust list.
 *
 * Parameters:
 * - pid: Process identifier.
 *
 * Returns: Reason for the user, or an empty string when it is allowed.
 */
QString ProcessModel::trustRestriction(quint32 pid) const
{
    ProcessInfo info;

    if (!m_source.processByPid(pid, info))
    {
        return tr("The process has ended");
    }

    if (info.path.isEmpty())
    {
        return tr("Windows does not reveal the executable of this process");
    }

    return QString();
}

/*
 * Puts the application or service of a process onto the trust list, or
 * removes it from there. The change is stored at once and all its processes
 * get trust TRUSTED (or their detected trust back). A blocked program that is
 * added is unblocked in the Windows firewall too (needs administrator rights).
 *
 * Parameters:
 * - pid: Process identifier.
 * - trusted: True to add it to the trust list, false to remove it.
 *
 * Returns: Map with "ok" (bool) and "message" (text for the user).
 */
QVariantMap ProcessModel::setTrusted(quint32 pid, bool trusted)
{
    QVariantMap result;
    const QString restriction = trustRestriction(pid);

    if (!restriction.isEmpty())
    {
        result.insert(QStringLiteral("ok"), false);
        result.insert(QStringLiteral("message"), restriction);

        return result;
    }

    ProcessInfo info;
    m_source.processByPid(pid, info);
    const QString name = info.name.isEmpty() ? info.exeName : info.name;

    if (trusted)
    {
        TrustList::instance()->add(info.path, info.serviceKeys);
    }
    else
    {
        TrustList::instance()->remove(info.path, info.serviceKeys);
    }

    m_source.setTrusted(info.path, info.serviceKeys, trusted);

    // A trusted program is never blocked, so a block is lifted at once.
    QString unblock_message;
    bool unblock_failed = false;

    if (trusted && info.firewallBlocked == 1)
    {
        const QString block_restriction = blockRestriction(pid);

        if (!block_restriction.isEmpty())
        {
            unblock_failed = true;
            unblock_message = tr("not unblocked: %1").arg(block_restriction);
        }
        else if (Firewall::unblock(info.path, info.serviceKeys, unblock_message))
        {
            m_source.setFirewallBlocked(pid, 0);
        }
        else
        {
            unblock_failed = true;
            unblock_message = tr("not unblocked: %1").arg(unblock_message);
        }
    }

    countThreats();

    // Rows whose trust changed may have to be shown or hidden now.
    beginFilterChange();
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
    emit processesUpdated();

    // The next scan applies the trust list to auto-blocking at once.
    emit refreshRequested();
    QString message = trusted ? tr("%1: added to the trust list").arg(name)
                              : tr("%1: removed from the trust list").arg(name);

    if (!unblock_message.isEmpty())
    {
        message += QStringLiteral(" - ") + unblock_message;
    }

    result.insert(QStringLiteral("ok"), !unblock_failed);
    result.insert(QStringLiteral("message"), message);

    return result;
}

/*
 * Tells why a process cannot be killed.
 *
 * Parameters:
 * - pid: Process identifier.
 *
 * Returns: Reason for the user, or an empty string when it is allowed.
 */
QString ProcessModel::killRestriction(quint32 pid) const
{
    ProcessInfo info;

    if (!m_source.processByPid(pid, info))
    {
        return tr("The process has ended");
    }

    if (pid == static_cast<quint32>(QCoreApplication::applicationPid()))
    {
        return tr("Mund does not kill itself - use Exit in the tray menu");
    }

    if (info.path.isEmpty())
    {
        return tr("Windows does not reveal the executable of this process");
    }

    if (Firewall::isCriticalExecutable(info.exeName) || isCriticalProcess(pid))
    {
        return tr("Critical Windows process - killing it would stop Windows");
    }

    return QString();
}

/*
 * Kills (ends at once) a process. Unsaved data of the process is lost and a
 * service host ends all the services it hosts.
 *
 * Parameters:
 * - pid: Process identifier.
 *
 * Returns: Map with "ok" (bool) and "message" (text for the user).
 */
QVariantMap ProcessModel::killProcess(quint32 pid)
{
    QVariantMap result;
    const QString restriction = killRestriction(pid);

    if (!restriction.isEmpty())
    {
        result.insert(QStringLiteral("ok"), false);
        result.insert(QStringLiteral("message"), restriction);

        return result;
    }

    ProcessInfo info;
    m_source.processByPid(pid, info);
    const QString name = info.name.isEmpty() ? info.exeName : info.name;
    QString message;
    const bool ok = ::killProcess(pid, info.path, message);

    // The next scan removes the ended process from the table.
    emit refreshRequested();
    result.insert(QStringLiteral("ok"), ok);
    result.insert(QStringLiteral("message"), QStringLiteral("%1: %2").arg(name, message));

    return result;
}

/*
 * Asks the background scanner for an immediate scan.
 */
void ProcessModel::refresh()
{
    emit refreshRequested();
}

/*
 * Shows the table in the new language and asks for an immediate scan, because
 * the findings are written by the background scanner.
 */
void ProcessModel::retranslate()
{
    m_source.retranslate();
    emit refreshRequested();
}

/*
 * Takes over the result of a scan.
 *
 * Parameters:
 * - processes: Processes found by the scan.
 */
void ProcessModel::updateProcesses(const ProcessInfoList &processes)
{
    // The trust list may have changed while the scan was running.
    ProcessInfoList current = processes;

    for (ProcessInfo &info : current)
    {
        info.trusted = TrustList::instance()->contains(info.path, info.serviceKeys);
    }

    m_source.setProcesses(current);
    m_last_scan_time = QDateTime::currentDateTime();
    countThreats();
    emit processesUpdated();
}

/*
 * Counts the processes per effective threat level (trusted processes count
 * as NORMAL), the services, the young services per clock colour and the
 * startup applications for the toolbar.
 */
void ProcessModel::countThreats()
{
    QList<int> counts(THREAT_LEVEL_COUNT, 0);
    QList<int> youth_counts(YOUTH_CLOCK_COUNT, 0);
    m_service_count = 0;
    m_startup_count = 0;

    for (const ProcessInfo &info : m_source.processes())
    {
        counts[static_cast<int>(info.effectiveThreatLevel())] += 1;

        if (info.isService)
        {
            m_service_count += 1;
            const int youth = static_cast<int>(info.youthLevel);

            if (youth < YOUTH_CLOCK_COUNT)
            {
                youth_counts[youth] += 1;
            }
        }

        if (info.isStartup())
        {
            m_startup_count += 1;
        }
    }

    m_youth_counts.clear();

    for (int i = 0; i < YOUTH_CLOCK_COUNT; ++i)
    {
        m_youth_counts.append(youth_counts.at(i));
    }

    m_threat_counts.clear();
    m_flagged_count = 0;

    for (int i = 0; i < THREAT_LEVEL_COUNT; ++i)
    {
        m_threat_counts.append(counts.at(i));

        if (i > 0)
        {
            m_flagged_count += counts.at(i);
        }
    }
}
