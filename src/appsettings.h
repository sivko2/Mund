// AppSettings - user settings of Mund, exposed to QML as the AppSettings
// singleton. Values are stored in the registry (HKCU\Software\Mund\Mund) so
// they are restored at the next application start-up.

#pragma once

#include <QObject>
#include <QStringList>
#include <QThread>
#include <QtQml/qqmlregistration.h>

class QJSEngine;
class QQmlEngine;

// User settings: language of the user interface, protection on/off, auto-blocking on/off, auto-blocking
// level, block notification on/off, start hidden, hiding the System Idle Process, hiding Windows
// applications and services, hiding processes without network traffic, and
// refresh time and runtime priority of the background scanner.
// Every change is saved immediately and announced with settingsChanged(), so
// the background functionality picks it up automatically.
class AppSettings : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    Q_PROPERTY(QStringList languageNames READ languageNames CONSTANT)
    Q_PROPERTY(int languageIndex READ languageIndex WRITE setLanguageIndex NOTIFY languageIndexChanged)
    Q_PROPERTY(QString languageCode READ languageCode NOTIFY languageIndexChanged)
    Q_PROPERTY(bool protectionEnabled READ protectionEnabled WRITE setProtectionEnabled
               NOTIFY protectionEnabledChanged)
    Q_PROPERTY(bool autoBlockEnabled READ autoBlockEnabled WRITE setAutoBlockEnabled
               NOTIFY autoBlockEnabledChanged)
    Q_PROPERTY(QStringList autoBlockLevelNames READ autoBlockLevelNames NOTIFY languageIndexChanged)
    Q_PROPERTY(int autoBlockLevelIndex READ autoBlockLevelIndex WRITE setAutoBlockLevelIndex
               NOTIFY autoBlockLevelIndexChanged)
    Q_PROPERTY(bool blockNotificationEnabled READ blockNotificationEnabled
               WRITE setBlockNotificationEnabled NOTIFY blockNotificationEnabledChanged)
    Q_PROPERTY(bool startHidden READ startHidden WRITE setStartHidden NOTIFY startHiddenChanged)
    Q_PROPERTY(bool hideIdleProcess READ hideIdleProcess WRITE setHideIdleProcess
               NOTIFY hideIdleProcessChanged)
    Q_PROPERTY(bool hideWindowsProcesses READ hideWindowsProcesses WRITE setHideWindowsProcesses
               NOTIFY hideWindowsProcessesChanged)
    Q_PROPERTY(bool hideNoTraffic READ hideNoTraffic WRITE setHideNoTraffic
               NOTIFY hideNoTrafficChanged)
    Q_PROPERTY(QStringList refreshTimeNames READ refreshTimeNames NOTIFY languageIndexChanged)
    Q_PROPERTY(QStringList runtimePriorityNames READ runtimePriorityNames
               NOTIFY languageIndexChanged)
    Q_PROPERTY(int refreshTimeIndex READ refreshTimeIndex WRITE setRefreshTimeIndex
               NOTIFY refreshTimeIndexChanged)
    Q_PROPERTY(int runtimePriorityIndex READ runtimePriorityIndex WRITE setRuntimePriorityIndex
               NOTIFY runtimePriorityIndexChanged)

public:
    static AppSettings *instance();
    static AppSettings *create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr);

    QStringList languageNames() const;
    int languageIndex() const;
    void setLanguageIndex(int index);
    QString languageCode() const;

    bool protectionEnabled() const;
    void setProtectionEnabled(bool enabled);

    bool autoBlockEnabled() const;
    void setAutoBlockEnabled(bool enabled);

    QStringList autoBlockLevelNames() const;
    int autoBlockLevelIndex() const;
    void setAutoBlockLevelIndex(int index);
    bool autoBlockLevelHigh() const;

    bool blockNotificationEnabled() const;
    void setBlockNotificationEnabled(bool enabled);

    bool startHidden() const;
    void setStartHidden(bool hidden);

    bool hideIdleProcess() const;
    void setHideIdleProcess(bool hide);

    bool hideWindowsProcesses() const;
    void setHideWindowsProcesses(bool hide);

    bool hideNoTraffic() const;
    void setHideNoTraffic(bool hide);

    QStringList refreshTimeNames() const;
    QStringList runtimePriorityNames() const;

    int refreshTimeIndex() const;
    void setRefreshTimeIndex(int index);

    int runtimePriorityIndex() const;
    void setRuntimePriorityIndex(int index);

    int refreshTimeMs() const;
    QThread::Priority threadPriority() const;

signals:
    // Emitted when the language changes (after it was installed, so texts
    // read by the receivers are already translated).
    void languageIndexChanged();

    // Emitted when protection is switched on or off.
    void protectionEnabledChanged();

    // Emitted when auto-blocking is switched on or off.
    void autoBlockEnabledChanged();

    // Emitted when the auto-blocking level changes.
    void autoBlockLevelIndexChanged();

    // Emitted when the block notification is switched on or off.
    void blockNotificationEnabledChanged();

    // Emitted when the start hidden setting changes.
    void startHiddenChanged();

    // Emitted when hiding the System Idle Process is switched on or off.
    void hideIdleProcessChanged();

    // Emitted when hiding Windows applications and services is switched on
    // or off.
    void hideWindowsProcessesChanged();

    // Emitted when hiding processes without network traffic is switched on
    // or off.
    void hideNoTrafficChanged();

    // Emitted when the refresh time changes.
    void refreshTimeIndexChanged();

    // Emitted when the runtime priority changes.
    void runtimePriorityIndexChanged();

    // Emitted after any setting changes.
    void settingsChanged();

private:
    explicit AppSettings(QObject *parent_ptr = nullptr);

    void load();
    void save() const;

    // Index into the language list
    int m_language_index;

    // True when abuse detection runs; false puts it on hold
    bool m_protection_enabled;

    // True when marked applications and services are blocked automatically
    bool m_auto_block_enabled;

    // Index into the auto-blocking level list (0 = Critical and suspicious,
    // 1 = Critical only)
    int m_auto_block_level_index;

    // True when a 3-second toaster is shown each time Mund blocks a process
    bool m_block_notification_enabled;

    // True when Mund starts hidden in the system tray (no main window)
    bool m_start_hidden;

    // True when the System Idle Process is not shown in the process table
    bool m_hide_idle_process;

    // True when Windows applications and services are not shown in the
    // process table
    bool m_hide_windows_processes;

    // True when processes without any network traffic are not shown in the
    // process table
    bool m_hide_no_traffic;

    // Index into the refresh time list
    int m_refresh_time_index;

    // Index into the runtime priority list
    int m_runtime_priority_index;
};
