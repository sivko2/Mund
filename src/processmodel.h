// ProcessModel - live process table shown in the main window, exposed to QML
// as the ProcessModel singleton (sortable by every column, filterable).

#pragma once

#include "processinfo.h"

#include <QAbstractTableModel>
#include <QDateTime>
#include <QSortFilterProxyModel>
#include <QVariantList>
#include <QVariantMap>
#include <QtQml/qqmlregistration.h>

class QJSEngine;
class QQmlEngine;

// Unsorted list of live processes. Rows are kept per process identifier and
// updated in place, so the view keeps its scroll position between scans.
class ProcessListModel : public QAbstractTableModel
{
    Q_OBJECT

public:
    // Table columns, in the order shown in the main window.
    enum Column
    {
        NameColumn = 0,
        TrustColumn,
        AuthorColumn,
        UserColumn,
        IntegrityColumn,
        ElevatedColumn,
        VerifiedColumn,
        CpuColumn,
        NetworkColumn,
        ColumnCount
    };

    // Additional item data roles.
    enum Role
    {
        // Raw value used for sorting (string or number)
        SortRole = Qt::UserRole + 1,

        // Process identifier
        PidRole,

        // Executable file name
        ExeNameRole,

        // Full executable path
        PathRole,

        // True when the process hosts Windows services
        ServiceRole,

        // True for numeric columns (shown right-aligned)
        NumericRole,

        // Verification result (-1 unknown, 0 NOT OK, 1 OK)
        VerifyStatusRole,

        // Threat level (0 none, 1 yellow, 2 red)
        ThreatLevelRole,

        // Findings of the threat detector, one per line
        ThreatDetailRole,

        // Firewall state (-1 unknown, 0 not blocked, 1 blocked)
        FirewallBlockedRole,

        // Service or application name (same in every column)
        ProcessNameRole,

        // True for a Windows application or service
        WindowsProcessRole,

        // True when the application or service is on the trust list
        TrustedRole,

        // Youth level (0 BABY, 1 KID, 2 TEEN, 3 ADULT)
        YouthLevelRole,

        // Time of the first run (invalid QDateTime when it was already there
        // before Mund started tracking first runs)
        FirstRunRole,

        // True for an application (not a service) configured to start at
        // boot or logon
        StartupRole,

        // Places that start the application at boot or logon, one per line
        StartupDetailRole
    };

    explicit ProcessListModel(QObject *parent_ptr = nullptr);

    static bool isNumericColumn(int column);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    void retranslate();
    void setProcesses(const ProcessInfoList &processes);
    bool processByPid(quint32 pid, ProcessInfo &info) const;
    void setFirewallBlocked(quint32 pid, int blocked);
    void setTrusted(const QString &path, const QStringList &service_keys, bool trusted);
    const ProcessInfoList &processes() const;

private:
    // Current rows
    ProcessInfoList m_processes;
};

// View of the live processes for QML: sortable by every column (default
// network traffic, highest first) and filterable. Receives the scan results from the
// background scanner.
class ProcessModel : public QSortFilterProxyModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    Q_PROPERTY(int processCount READ processCount NOTIFY processesUpdated)
    Q_PROPERTY(QDateTime lastScanTime READ lastScanTime NOTIFY processesUpdated)
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterTextChanged)
    Q_PROPERTY(int sortColumnIndex READ sortColumnIndex NOTIFY sortChanged)
    Q_PROPERTY(bool sortDescending READ sortDescending NOTIFY sortChanged)
    Q_PROPERTY(QVariantList threatCounts READ threatCounts NOTIFY processesUpdated)
    Q_PROPERTY(int flaggedCount READ flaggedCount NOTIFY processesUpdated)
    Q_PROPERTY(int serviceCount READ serviceCount NOTIFY processesUpdated)
    Q_PROPERTY(int startupCount READ startupCount NOTIFY processesUpdated)
    Q_PROPERTY(QVariantList youthCounts READ youthCounts NOTIFY processesUpdated)
    Q_PROPERTY(bool flaggedOnly READ flaggedOnly WRITE setFlaggedOnly NOTIFY flaggedOnlyChanged)

public:
    static ProcessModel *instance();
    static ProcessModel *create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr);

    int processCount() const;
    QDateTime lastScanTime() const;

    QString filterText() const;
    void setFilterText(const QString &text);

    int sortColumnIndex() const;
    bool sortDescending() const;

    QVariantList threatCounts() const;
    int flaggedCount() const;
    int serviceCount() const;
    int startupCount() const;
    QVariantList youthCounts() const;

    bool flaggedOnly() const;
    void setFlaggedOnly(bool flagged_only);

    Q_INVOKABLE void sortByColumn(int column);
    Q_INVOKABLE QString blockRestriction(quint32 pid) const;
    Q_INVOKABLE QVariantMap setTrafficBlocked(quint32 pid, bool blocked);
    Q_INVOKABLE QString trustRestriction(quint32 pid) const;
    Q_INVOKABLE QVariantMap setTrusted(quint32 pid, bool trusted);
    Q_INVOKABLE QString killRestriction(quint32 pid) const;
    Q_INVOKABLE QVariantMap killProcess(quint32 pid);
    Q_INVOKABLE void refresh();

public slots:
    void retranslate();
    void updateProcesses(const ProcessInfoList &processes);

signals:
    // Emitted after the rows were updated by a scan.
    void processesUpdated();

    // Emitted when the filter text changes.
    void filterTextChanged();

    // Emitted when the sort column or direction changes.
    void sortChanged();

    // Emitted when showing only flagged processes is switched on or off.
    void flaggedOnlyChanged();

    // Emitted when the user asks for an immediate scan.
    void refreshRequested();

protected:
    bool filterAcceptsRow(int source_row, const QModelIndex &source_parent) const override;
    bool lessThan(const QModelIndex &source_left, const QModelIndex &source_right) const override;

private:
    explicit ProcessModel(QObject *parent_ptr = nullptr);

    void countThreats();

    // Source rows
    ProcessListModel m_source;

    // Time of the last scan result
    QDateTime m_last_scan_time;

    // Text the rows are filtered by (any column)
    QString m_filter_text;

    // Column the rows are sorted by
    int m_sort_column;

    // True when sorted from highest to lowest (Z to A for text)
    bool m_sort_descending;

    // True when only important processes are shown (Important only): the
    // ones with an exclamation mark or a clock icon
    bool m_flagged_only;

    // Number of processes per threat level (index = ThreatLevel value)
    QVariantList m_threat_counts;

    // Number of processes with any threat finding
    int m_flagged_count;

    // Number of processes that host Windows services (SERVICE icon)
    int m_service_count;

    // Number of applications configured to start at boot or logon (STARTUP icon)
    int m_startup_count;

    // Number of services with a clock icon per youth level (index 0 BABY red,
    // 1 KID yellow, 2 TEEN green)
    QVariantList m_youth_counts;
};
