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

// User settings: protection on/off, auto-blocking on/off, start hidden, and
// refresh time and runtime priority of the background scanner.
// Every change is saved immediately and announced with settingsChanged(), so
// the background functionality picks it up automatically.
class AppSettings : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    Q_PROPERTY(bool protectionEnabled READ protectionEnabled WRITE setProtectionEnabled
               NOTIFY protectionEnabledChanged)
    Q_PROPERTY(bool autoBlockEnabled READ autoBlockEnabled WRITE setAutoBlockEnabled
               NOTIFY autoBlockEnabledChanged)
    Q_PROPERTY(bool startHidden READ startHidden WRITE setStartHidden NOTIFY startHiddenChanged)
    Q_PROPERTY(QStringList refreshTimeNames READ refreshTimeNames CONSTANT)
    Q_PROPERTY(QStringList runtimePriorityNames READ runtimePriorityNames CONSTANT)
    Q_PROPERTY(int refreshTimeIndex READ refreshTimeIndex WRITE setRefreshTimeIndex
               NOTIFY refreshTimeIndexChanged)
    Q_PROPERTY(int runtimePriorityIndex READ runtimePriorityIndex WRITE setRuntimePriorityIndex
               NOTIFY runtimePriorityIndexChanged)

public:
    static AppSettings *instance();
    static AppSettings *create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr);

    bool protectionEnabled() const;
    void setProtectionEnabled(bool enabled);

    bool autoBlockEnabled() const;
    void setAutoBlockEnabled(bool enabled);

    bool startHidden() const;
    void setStartHidden(bool hidden);

    QStringList refreshTimeNames() const;
    QStringList runtimePriorityNames() const;

    int refreshTimeIndex() const;
    void setRefreshTimeIndex(int index);

    int runtimePriorityIndex() const;
    void setRuntimePriorityIndex(int index);

    int refreshTimeMs() const;
    QThread::Priority threadPriority() const;

signals:
    // Emitted when protection is switched on or off.
    void protectionEnabledChanged();

    // Emitted when auto-blocking is switched on or off.
    void autoBlockEnabledChanged();

    // Emitted when the start hidden setting changes.
    void startHiddenChanged();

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

    // True when abuse detection runs; false puts it on hold
    bool m_protection_enabled;

    // True when marked applications and services are blocked automatically
    bool m_auto_block_enabled;

    // True when Mund starts hidden in the system tray (no main window)
    bool m_start_hidden;

    // Index into the refresh time list
    int m_refresh_time_index;

    // Index into the runtime priority list
    int m_runtime_priority_index;
};
