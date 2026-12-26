#include "appsettings.h"

#include "translation.h"

#include <QQmlEngine>
#include <QSettings>

#include <iterator>

namespace
{

// Default of the Protection setting (on)
constexpr bool DEFAULT_PROTECTION_ENABLED = true;

// Default of the Auto-blocking setting (on)
constexpr bool DEFAULT_AUTO_BLOCK_ENABLED = true;

// Auto-blocking level texts stored in the registry, in the order shown in the
// Settings window ("High" = Critical and suspicious: blocks SUSPICIOUS and CRITICAL
// trust, "Low" = Critical only: blocks CRITICAL trust only). The stored texts
// are kept from earlier versions.
constexpr const char *AUTO_BLOCK_LEVEL_KEYS[] = {"High", "Low"};

// Number of selectable auto-blocking levels
constexpr int AUTO_BLOCK_LEVEL_COUNT = static_cast<int>(std::size(AUTO_BLOCK_LEVEL_KEYS));

// Index of the Critical and suspicious auto-blocking level
constexpr int AUTO_BLOCK_LEVEL_HIGH_INDEX = 0;

// Index of the default auto-blocking level (Critical only)
constexpr int DEFAULT_AUTO_BLOCK_LEVEL_INDEX = 1;

// Default of the Block notification setting (on)
constexpr bool DEFAULT_BLOCK_NOTIFICATION_ENABLED = true;

// Default of the Start hidden setting (on)
constexpr bool DEFAULT_START_HIDDEN = true;

// Default of the Don't show System Idle Process setting (on)
constexpr bool DEFAULT_HIDE_IDLE_PROCESS = true;

// Default of the Don't show Windows applications and services setting (off)
constexpr bool DEFAULT_HIDE_WINDOWS_PROCESSES = false;

// Default of the Don't show processes without any traffic setting (off)
constexpr bool DEFAULT_HIDE_NO_TRAFFIC = false;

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

// Registry value holding the language of the user interface (ISO 639-1 code)
constexpr char KEY_LANGUAGE[] = "View/Language";

// Registry value holding the Protection setting (true = abuse detection runs)
constexpr char KEY_PROTECTION_ENABLED[] = "Background/ProtectionEnabled";

// Registry value holding the Auto-blocking setting (true = block marked apps)
constexpr char KEY_AUTO_BLOCK_ENABLED[] = "Background/AutoBlockEnabled";

// Registry value holding the auto-blocking level ("High" or "Low")
constexpr char KEY_AUTO_BLOCK_LEVEL[] = "Background/AutoBlockLevel";

// Registry value holding the Block notification setting (true = show toaster)
constexpr char KEY_BLOCK_NOTIFICATION_ENABLED[] = "Background/BlockNotificationEnabled";

// Registry value holding the Start hidden setting
constexpr char KEY_START_HIDDEN[] = "Startup/StartHidden";

// Registry value holding the Don't show System Idle Process setting
constexpr char KEY_HIDE_IDLE_PROCESS[] = "View/HideIdleProcess";

// Registry value holding the Don't show Windows applications and services setting
constexpr char KEY_HIDE_WINDOWS_PROCESSES[] = "View/HideWindowsProcesses";

// Registry value holding the Don't show processes without any traffic setting
constexpr char KEY_HIDE_NO_TRAFFIC[] = "View/HideNoTraffic";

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
      m_language_index(Translation::systemLanguageIndex()),
      m_protection_enabled(DEFAULT_PROTECTION_ENABLED),
      m_auto_block_enabled(DEFAULT_AUTO_BLOCK_ENABLED),
      m_auto_block_level_index(DEFAULT_AUTO_BLOCK_LEVEL_INDEX),
      m_block_notification_enabled(DEFAULT_BLOCK_NOTIFICATION_ENABLED),
      m_start_hidden(DEFAULT_START_HIDDEN),
      m_hide_idle_process(DEFAULT_HIDE_IDLE_PROCESS),
      m_hide_windows_processes(DEFAULT_HIDE_WINDOWS_PROCESSES),
      m_hide_no_traffic(DEFAULT_HIDE_NO_TRAFFIC),
      m_refresh_time_index(DEFAULT_REFRESH_TIME_INDEX),
      m_runtime_priority_index(DEFAULT_RUNTIME_PRIORITY_INDEX)
{
    load();
    Translation::install(m_language_index);
}

/*
 * Returns the single application-wide settings object. The application and
 * organization names must be set before the first call. The first call also
 * installs the stored language.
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
 * Returns the languages shown in the Settings window.
 *
 * Returns: Native language names, matching the language indexes.
 */
QStringList AppSettings::languageNames() const
{
    return Translation::languageNames();
}

/*
 * Returns the selected language of the user interface.
 *
 * Returns: Index into languageNames().
 */
int AppSettings::languageIndex() const
{
    return m_language_index;
}

/*
 * Selects the language of the user interface, stores it, installs it and
 * announces the change (takes effect at once).
 *
 * Parameters:
 * - index: Index into languageNames(); invalid values are ignored.
 */
void AppSettings::setLanguageIndex(int index)
{
    if (index < 0 || index >= Translation::languageCount() || index == m_language_index)
    {
        return;
    }

    m_language_index = index;
    save();
    Translation::install(m_language_index);
    emit languageIndexChanged();
    emit settingsChanged();
}

/*
 * Returns the code of the selected language, part of the help file name.
 *
 * Returns: ISO 639-1 code, for example "sl".
 */
QString AppSettings::languageCode() const
{
    return Translation::languageCode(m_language_index);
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
 * Returns the auto-blocking level texts shown in the Settings window.
 *
 * Returns: List of auto-blocking level names, matching the level indexes.
 */
QStringList AppSettings::autoBlockLevelNames() const
{
    return {tr("Critical and suspicious"), tr("Critical only")};
}

/*
 * Returns the selected auto-blocking level.
 *
 * Returns: Index into autoBlockLevelNames().
 */
int AppSettings::autoBlockLevelIndex() const
{
    return m_auto_block_level_index;
}

/*
 * Selects a new auto-blocking level, stores it and announces the change.
 *
 * Parameters:
 * - index: Index into autoBlockLevelNames(); invalid values are ignored.
 */
void AppSettings::setAutoBlockLevelIndex(int index)
{
    if (index < 0 || index >= AUTO_BLOCK_LEVEL_COUNT || index == m_auto_block_level_index)
    {
        return;
    }

    m_auto_block_level_index = index;
    save();
    emit autoBlockLevelIndexChanged();
    emit settingsChanged();
}

/*
 * Returns whether auto-blocking also blocks applications and services with
 * SUSPICIOUS trust (YELLOW exclamation mark); CRITICAL ones are always blocked.
 *
 * Returns: True for Critical and suspicious, false for Critical only.
 */
bool AppSettings::autoBlockLevelHigh() const
{
    return m_auto_block_level_index == AUTO_BLOCK_LEVEL_HIGH_INDEX;
}

/*
 * Returns whether a 3-second toaster (bottom right, above the date and time)
 * is shown each time Mund blocks a process automatically.
 *
 * Returns: True when the block notification is on.
 */
bool AppSettings::blockNotificationEnabled() const
{
    return m_block_notification_enabled;
}

/*
 * Switches the block notification on or off, stores it and announces the
 * change (takes effect at the next block).
 *
 * Parameters:
 * - enabled: True to show a toaster when Mund blocks a process.
 */
void AppSettings::setBlockNotificationEnabled(bool enabled)
{
    if (enabled == m_block_notification_enabled)
    {
        return;
    }

    m_block_notification_enabled = enabled;
    save();
    emit blockNotificationEnabledChanged();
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
 * Returns whether the System Idle Process is hidden in the process table.
 *
 * Returns: True when the System Idle Process is not shown.
 */
bool AppSettings::hideIdleProcess() const
{
    return m_hide_idle_process;
}

/*
 * Selects whether the System Idle Process is shown in the process table,
 * stores it and announces the change (takes effect at once).
 *
 * Parameters:
 * - hide: True to hide the System Idle Process, false to show it.
 */
void AppSettings::setHideIdleProcess(bool hide)
{
    if (hide == m_hide_idle_process)
    {
        return;
    }

    m_hide_idle_process = hide;
    save();
    emit hideIdleProcessChanged();
    emit settingsChanged();
}

/*
 * Returns whether Windows applications and services are hidden in the
 * process table.
 *
 * Returns: True when they are not shown.
 */
bool AppSettings::hideWindowsProcesses() const
{
    return m_hide_windows_processes;
}

/*
 * Selects whether Windows applications and services are shown in the
 * process table, stores it and announces the change (takes effect at
 * once).
 *
 * Parameters:
 * - hide: True to hide them, false to show them.
 */
void AppSettings::setHideWindowsProcesses(bool hide)
{
    if (hide == m_hide_windows_processes)
    {
        return;
    }

    m_hide_windows_processes = hide;
    save();
    emit hideWindowsProcessesChanged();
    emit settingsChanged();
}

/*
 * Returns whether processes without any network traffic are hidden in the
 * process table.
 *
 * Returns: True when they are not shown.
 */
bool AppSettings::hideNoTraffic() const
{
    return m_hide_no_traffic;
}

/*
 * Selects whether processes without any network traffic are shown in the
 * process table, stores it and announces the change (takes effect at once).
 *
 * Parameters:
 * - hide: True to hide them, false to show them.
 */
void AppSettings::setHideNoTraffic(bool hide)
{
    if (hide == m_hide_no_traffic)
    {
        return;
    }

    m_hide_no_traffic = hide;
    save();
    emit hideNoTrafficChanged();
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
 * defaults (protection on, auto-blocking on, auto-blocking level Critical
 * only, block notification on, start hidden, System Idle Process, Windows applications and services and
 * processes without traffic hidden, 10 seconds, Lowest). On the first run
 * no language is stored: the language of Windows is taken and stored.
 */
void AppSettings::load()
{
    QSettings settings;
    const int language = Translation::indexOfCode(settings.value(KEY_LANGUAGE).toString());

    if (language >= 0)
    {
        m_language_index = language;
    }
    else
    {
        m_language_index = Translation::systemLanguageIndex();
        settings.setValue(KEY_LANGUAGE, Translation::languageCode(m_language_index));
    }

    m_protection_enabled = settings.value(KEY_PROTECTION_ENABLED, DEFAULT_PROTECTION_ENABLED).toBool();
    m_auto_block_enabled = settings.value(KEY_AUTO_BLOCK_ENABLED, DEFAULT_AUTO_BLOCK_ENABLED).toBool();
    m_block_notification_enabled = settings.value(KEY_BLOCK_NOTIFICATION_ENABLED,
                                                  DEFAULT_BLOCK_NOTIFICATION_ENABLED).toBool();
    m_start_hidden = settings.value(KEY_START_HIDDEN, DEFAULT_START_HIDDEN).toBool();
    m_hide_idle_process = settings.value(KEY_HIDE_IDLE_PROCESS, DEFAULT_HIDE_IDLE_PROCESS).toBool();
    m_hide_windows_processes = settings.value(KEY_HIDE_WINDOWS_PROCESSES, DEFAULT_HIDE_WINDOWS_PROCESSES).toBool();
    m_hide_no_traffic = settings.value(KEY_HIDE_NO_TRAFFIC, DEFAULT_HIDE_NO_TRAFFIC).toBool();

    const QString level = settings.value(KEY_AUTO_BLOCK_LEVEL,
                                         AUTO_BLOCK_LEVEL_KEYS[DEFAULT_AUTO_BLOCK_LEVEL_INDEX]).toString();

    m_auto_block_level_index = DEFAULT_AUTO_BLOCK_LEVEL_INDEX;

    for (int index = 0; index < AUTO_BLOCK_LEVEL_COUNT; ++index)
    {
        if (level.compare(QLatin1String(AUTO_BLOCK_LEVEL_KEYS[index]), Qt::CaseInsensitive) == 0)
        {
            m_auto_block_level_index = index;
        }
    }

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
    settings.setValue(KEY_LANGUAGE, Translation::languageCode(m_language_index));
    settings.setValue(KEY_PROTECTION_ENABLED, m_protection_enabled);
    settings.setValue(KEY_AUTO_BLOCK_ENABLED, m_auto_block_enabled);
    settings.setValue(KEY_AUTO_BLOCK_LEVEL, QString::fromLatin1(AUTO_BLOCK_LEVEL_KEYS[m_auto_block_level_index]));
    settings.setValue(KEY_BLOCK_NOTIFICATION_ENABLED, m_block_notification_enabled);
    settings.setValue(KEY_START_HIDDEN, m_start_hidden);
    settings.setValue(KEY_HIDE_IDLE_PROCESS, m_hide_idle_process);
    settings.setValue(KEY_HIDE_WINDOWS_PROCESSES, m_hide_windows_processes);
    settings.setValue(KEY_HIDE_NO_TRAFFIC, m_hide_no_traffic);
    settings.setValue(KEY_REFRESH_TIME_SECONDS, REFRESH_TIME_SECONDS[m_refresh_time_index]);
    settings.setValue(KEY_RUNTIME_PRIORITY, m_runtime_priority_index);
}
