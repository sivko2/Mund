#include "processmodel.h"

#include <QHash>
#include <QLocale>
#include <QQmlEngine>

namespace
{

// Text shown for values Windows does not reveal
constexpr char UNKNOWN_TEXT[] = "—";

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
 * Formats a network traffic amount for the table.
 *
 * Parameters:
 * - kib: Amount in KiB, or PROCESS_VALUE_UNKNOWN.
 *
 * Returns: Text such as "12,345 KiB", or a dash when unknown.
 */
QString formatKiB(double kib)
{
    if (kib < 0.0)
    {
        return QString::fromUtf8(UNKNOWN_TEXT);
    }

    return QStringLiteral("%1 KiB").arg(QLocale().toString(static_cast<qint64>(kib + 0.5)));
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
        text = QStringLiteral("Untrusted");
    }
    else if (level < 0x2000)
    {
        text = QStringLiteral("Low");
    }
    else if (level < 0x2100)
    {
        text = QStringLiteral("Medium");
    }
    else if (level < 0x3000)
    {
        text = QStringLiteral("Medium Plus");
    }
    else if (level < 0x4000)
    {
        text = QStringLiteral("High");
    }
    else if (level < 0x5000)
    {
        text = QStringLiteral("System");
    }
    else
    {
        text = QStringLiteral("Protected");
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

    return elevated != 0 ? QStringLiteral("Yes") : QStringLiteral("No");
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
        return QStringLiteral("OK");

    case VerifyStatus::NotOk:
        return QStringLiteral("NOT OK");

    default:
        return QString::fromUtf8(UNKNOWN_TEXT);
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
    return column == IntegrityColumn || column == ElevatedColumn || column == VerifiedColumn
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
            return formatKiB(info.networkKiB);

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

        default:
            return QString();
        }

    case SortRole:
        switch (index.column())
        {

        case NameColumn:
            return info.name;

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

    return names;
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
 * Creates the proxy model, sorted by CPU usage (highest first). The order is
 * kept up to date after every scan.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
ProcessModel::ProcessModel(QObject *parent_ptr)
    : QSortFilterProxyModel(parent_ptr),
      m_sort_column(ProcessListModel::CpuColumn),
      m_sort_descending(true)
{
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
        m_sort_descending = column == ProcessListModel::CpuColumn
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
 * Asks the background scanner for an immediate scan.
 */
void ProcessModel::refresh()
{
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
    m_source.setProcesses(processes);
    m_last_scan_time = QDateTime::currentDateTime();
    emit processesUpdated();
}
