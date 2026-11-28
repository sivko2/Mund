#include "appsettings.h"

#include <QQmlEngine>
#include <QSettings>

#include <iterator>

namespace
{

// Default of the Protection setting (on)
constexpr bool DEFAULT_PROTECTION_ENABLED = true;

// Default of the Auto-blocking setting (on)
constexpr bool DEFAULT_AUTO_BLOCK_ENABLED = true;

// Default of the Start hidden setting (on)
constexpr bool DEFAULT_START_HIDDEN = true;

// Refresh times in seconds, in the order shown in the Settings window
constexpr int REFRESH_TIME_SECONDS[] = {1, 5, 10, 30, 60};

// Number of selectable refresh times
constexpr int REFRESH_TIME_COUNT = static_cast<int>(std::size(REFRESH_TIME_SECONDS));

// Index of the default refresh time (10 seconds)
constexpr int DEFAULT_REFRESH_TIME_INDEX = 2;

// Thread priorities, in the order shown in the Settings window
constexpr QThread::Priority RUNTIME_PRIORITIES[] = {
    QThread::LowestPriority,
    QThread::LowPriority,
    QThread::NormalPriority,
    QThread::HighPriority,
    QThread::HighestPriority};

// Number of selectable runtime priorities
constexpr int RUNTIME_PRIORITY_COUNT = static_cast<int>(std::size(RUNTIME_PRIORITIES));

// Index of the default runtime priority (Lowest)
constexpr int DEFAULT_RUNTIME_PRIORITY_INDEX = 0;

// Registry value holding the Protection setting (true = abuse detection runs)
constexpr char KEY_PROTECTION_ENABLED[] = "Background/ProtectionEnabled";

// Registry value holding the Auto-blocking setting (true = block marked apps)
constexpr char KEY_AUTO_BLOCK_ENABLED[] = "Background/AutoBlockEnabled";

// Registry value holding the Start hidden setting
constexpr char KEY_START_HIDDEN[] = "Startup/StartHidden";

// Registry value holding the refresh time in seconds
constexpr char KEY_REFRESH_TIME_SECONDS[] = "Background/RefreshTimeSeconds";

// Registry value holding the runtime priority (0 = Lowest ... 4 = Highest)
constexpr char KEY_RUNTIME_PRIORITY[] = "Background/RuntimePriority";

}  // namespace

/*
 * Creates the settings object and loads the stored values.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
AppSettings::AppSettings(QObject *parent_ptr)
    : QObject(parent_ptr),
      m_protection_enabled(DEFAULT_PROTECTION_ENABLED),
      m_auto_block_enabled(DEFAULT_AUTO_BLOCK_ENABLED),
      m_start_hidden(DEFAULT_START_HIDDEN),
      m_refresh_time_index(DEFAULT_REFRESH_TIME_INDEX),
      m_runtime_priority_index(DEFAULT_RUNTIME_PRIORITY_INDEX)
{
    load();
}

/*
 * Returns the single application-wide settings object. The application and
 * organization names must be set before the first call.
 *
 * Returns: Pointer to the settings object (never nullptr).
 */
AppSettings *AppSettings::instance()
{
    static AppSettings settings;

    return &settings;
}

/*
 * Factory used by the QML engine for the AppSettings singleton.
 *
 * Parameters:
 * - qml_engine_ptr: QML engine requesting the singleton (unused).
 * - js_engine_ptr: JavaScript engine requesting the singleton (unused).
 *
 * Returns: Pointer to the settings object, owned by C++.
 */
AppSettings *AppSettings::create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr)
{
    Q_UNUSED(qml_engine_ptr)
    Q_UNUSED(js_engine_ptr)

    AppSettings *settings_ptr = instance();
    QQmlEngine::setObjectOwnership(settings_ptr, QQmlEngine::CppOwnership);

    return settings_ptr;
}

/*
 * Returns whether abuse detection runs.
 *
 * Returns: True when protection is on, false when abuse detection is on hold.
 */
bool AppSettings::protectionEnabled() const
{
    return m_protection_enabled;
}

/*
 * Switches protection on or off, stores it and announces the change. When
 * off, the background scanner puts abuse detection on hold.
 *
 * Parameters:
 * - enabled: True to run abuse detection, false to put it on hold.
 */
void AppSettings::setProtectionEnabled(bool enabled)
{
    if (enabled == m_protection_enabled)
    {
        return;
    }

    m_protection_enabled = enabled;
    save();
    emit protectionEnabledChanged();
    emit settingsChanged();
}

/*
 * Returns whether applications and services marked with an exclamation mark
 * icon are blocked automatically (only while protection is on).
 *
 * Returns: True when auto-blocking is on.
 */
bool AppSettings::autoBlockEnabled() const
{
    return m_auto_block_enabled;
}

/*
 * Switches auto-blocking on or off, stores it and announces the change.
 *
 * Parameters:
 * - enabled: True to block marked applications and services automatically.
 */
void AppSettings::setAutoBlockEnabled(bool enabled)
{
    if (enabled == m_auto_block_enabled)
    {
        return;
    }

    m_auto_block_enabled = enabled;
    save();
    emit autoBlockEnabledChanged();
    emit settingsChanged();
}

/*
 * Returns whether Mund starts hidden in the system tray.
 *
 * Returns: True when the main window is not shown at start-up.
 */
bool AppSettings::startHidden() const
{
    return m_start_hidden;
}

/*
 * Selects whether Mund starts hidden in the system tray, stores it and
 * announces the change (takes effect at the next start-up).
 *
 * Parameters:
 * - hidden: True to start hidden, false to show the main window after the intro.
 */
void AppSettings::setStartHidden(bool hidden)
{
    if (hidden == m_start_hidden)
    {
        return;
    }

    m_start_hidden = hidden;
    save();
    emit startHiddenChanged();
    emit settingsChanged();
}

/*
 * Returns the refresh time texts shown in the Settings window.
 *
 * Returns: List of refresh time names, matching the refresh time indexes.
 */
QStringList AppSettings::refreshTimeNames() const
{
    return {tr("1 second"), tr("5 seconds"), tr("10 seconds"), tr("30 seconds"), tr("1 minute")};
}

/*
 * Returns the runtime priority texts shown in the Settings window.
 *
 * Returns: List of runtime priority names, matching the priority indexes.
 */
QStringList AppSettings::runtimePriorityNames() const
{
    return {tr("Lowest"), tr("Low"), tr("Medium"), tr("High"), tr("Highest")};
}

/*
 * Returns the selected refresh time.
 *
 * Returns: Index into refreshTimeNames().
 */
int AppSettings::refreshTimeIndex() const
{
    return m_refresh_time_index;
}

/*
 * Selects a new refresh time, stores it and announces the change.
 *
 * Parameters:
 * - index: Index into refreshTimeNames(); invalid values are ignored.
 */
void AppSettings::setRefreshTimeIndex(int index)
{
    if (index < 0 || index >= REFRESH_TIME_COUNT || index == m_refresh_time_index)
    {
        return;
    }

    m_refresh_time_index = index;
    save();
    emit refreshTimeIndexChanged();
    emit settingsChanged();
}

/*
 * Returns the selected runtime priority.
 *
 * Returns: Index into runtimePriorityNames().
 */
int AppSettings::runtimePriorityIndex() const
{
    return m_runtime_priority_index;
}

/*
 * Selects a new runtime priority, stores it and announces the change.
 *
 * Parameters:
 * - index: Index into runtimePriorityNames(); invalid values are ignored.
 */
void AppSettings::setRuntimePriorityIndex(int index)
{
    if (index < 0 || index >= RUNTIME_PRIORITY_COUNT || index == m_runtime_priority_index)
    {
        return;
    }

    m_runtime_priority_index = index;
    save();
    emit runtimePriorityIndexChanged();
    emit settingsChanged();
}

/*
 * Returns the selected refresh time, used as the sleep time between scans.
 *
 * Returns: Refresh time in milliseconds.
 */
int AppSettings::refreshTimeMs() const
{
    return REFRESH_TIME_SECONDS[m_refresh_time_index] * 1000;
}

/*
 * Returns the thread priority for the background scanner.
 *
 * Returns: Thread priority matching the selected runtime priority.
 */
QThread::Priority AppSettings::threadPriority() const
{
    return RUNTIME_PRIORITIES[m_runtime_priority_index];
}

/*
 * Loads the stored values. Missing or invalid values fall back to the
 * defaults (protection on, auto-blocking on, start hidden, 10 seconds,
 * Lowest).
 */
void AppSettings::load()
{
    QSettings settings;
    m_protection_enabled = settings.value(KEY_PROTECTION_ENABLED, DEFAULT_PROTECTION_ENABLED).toBool();
    m_auto_block_enabled = settings.value(KEY_AUTO_BLOCK_ENABLED, DEFAULT_AUTO_BLOCK_ENABLED).toBool();
    m_start_hidden = settings.value(KEY_START_HIDDEN, DEFAULT_START_HIDDEN).toBool();

    const int seconds = settings.value(KEY_REFRESH_TIME_SECONDS,
                                       REFRESH_TIME_SECONDS[DEFAULT_REFRESH_TIME_INDEX]).toInt();

    m_refresh_time_index = DEFAULT_REFRESH_TIME_INDEX;

    for (int index = 0; index < REFRESH_TIME_COUNT; ++index)
    {
        if (REFRESH_TIME_SECONDS[index] == seconds)
        {
            m_refresh_time_index = index;
        }
    }

    const int priority = settings.value(KEY_RUNTIME_PRIORITY, DEFAULT_RUNTIME_PRIORITY_INDEX).toInt();

    if (priority >= 0 && priority < RUNTIME_PRIORITY_COUNT)
    {
        m_runtime_priority_index = priority;
    }
    else
    {
        m_runtime_priority_index = DEFAULT_RUNTIME_PRIORITY_INDEX;
    }
}

/*
 * Stores the current values so they are restored at the next start-up.
 */
void AppSettings::save() const
{
    QSettings settings;
    settings.setValue(KEY_PROTECTION_ENABLED, m_protection_enabled);
    settings.setValue(KEY_AUTO_BLOCK_ENABLED, m_auto_block_enabled);
    settings.setValue(KEY_START_HIDDEN, m_start_hidden);
    settings.setValue(KEY_REFRESH_TIME_SECONDS, REFRESH_TIME_SECONDS[m_refresh_time_index]);
    settings.setValue(KEY_RUNTIME_PRIORITY, m_runtime_priority_index);
}
