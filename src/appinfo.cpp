#include "appinfo.h"

#include "buildrun.h"
#include "processsecurity.h"
#include "version.h"

#include <QFile>
#include <QGuiApplication>
#include <QQmlEngine>
#include <QQmlFile>
#include <QScreen>

/*
 * Creates the application information object.
 *
 * Parameters:
 * - parent_ptr: Parent object (may be nullptr).
 */
AppInfo::AppInfo(QObject *parent_ptr)
    : QObject(parent_ptr)
{
}

/*
 * Returns the single application-wide information object.
 *
 * Returns: Pointer to the information object (never nullptr).
 */
AppInfo *AppInfo::instance()
{
    static AppInfo info;

    return &info;
}

/*
 * Factory used by the QML engine for the AppInfo singleton.
 *
 * Parameters:
 * - qml_engine_ptr: QML engine requesting the singleton (unused).
 * - js_engine_ptr: JavaScript engine requesting the singleton (unused).
 *
 * Returns: Pointer to the information object, owned by C++.
 */
AppInfo *AppInfo::create(QQmlEngine *qml_engine_ptr, QJSEngine *js_engine_ptr)
{
    Q_UNUSED(qml_engine_ptr)
    Q_UNUSED(js_engine_ptr)

    AppInfo *info_ptr = instance();
    QQmlEngine::setObjectOwnership(info_ptr, QQmlEngine::CppOwnership);

    return info_ptr;
}

/*
 * Returns the application name.
 *
 * Returns: "Mund".
 */
QString AppInfo::name() const
{
    return QStringLiteral(MUND_APP_NAME);
}

/*
 * Returns the one-line application description.
 *
 * Returns: Application description.
 */
QString AppInfo::description() const
{
    return QStringLiteral(MUND_APP_DESCRIPTION);
}

/*
 * Returns the major version number (defined in CMakeLists.txt).
 *
 * Returns: MAJOR version number.
 */
int AppInfo::versionMajor() const
{
    return MUND_VERSION_MAJOR;
}

/*
 * Returns the minor version number (defined in CMakeLists.txt).
 *
 * Returns: MINOR version number.
 */
int AppInfo::versionMinor() const
{
    return MUND_VERSION_MINOR;
}

/*
 * Returns the build run number, increased by 1 on every build.
 *
 * Returns: BUILDRUN number.
 */
int AppInfo::buildRun() const
{
    return MUND_BUILDRUN;
}

/*
 * Returns the full version text.
 *
 * Returns: "v<MAJOR>.<MINOR>-b<BUILDRUN>".
 */
QString AppInfo::versionText() const
{
    return QStringLiteral("v%1.%2-b%3").arg(versionMajor()).arg(versionMinor()).arg(buildRun());
}

/*
 * Returns the version of the Qt runtime in use.
 *
 * Returns: Qt version text, for example "6.12.0".
 */
QString AppInfo::qtVersion() const
{
    return QString::fromLatin1(qVersion());
}

/*
 * Tells whether Mund runs with administrator rights, which it needs to see
 * the account, integrity level and executable of every process.
 *
 * Returns: True when elevated.
 */
bool AppInfo::elevated() const
{
    static const bool is_elevated = isCurrentProcessElevated();

    return is_elevated;
}

/*
 * Reads a UTF-8 text file built into the application (e.g. the help text),
 * so QML never has to load files itself.
 *
 * Parameters:
 * - url: qrc: URL of the built-in file, as given by Qt.resolvedUrl() in QML.
 *
 * Returns: Contents of the file, or an empty string when it cannot be read.
 */
QString AppInfo::readTextResource(const QUrl &url) const
{
    const QString path = QQmlFile::urlToLocalFileOrQrc(url);

    if (!path.startsWith(QLatin1Char(':')))
    {
        return QString();
    }

    QFile file(path);

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
    {
        return QString();
    }

    return QString::fromUtf8(file.readAll());
}

/*
 * Returns the area of the primary screen not covered by the taskbar, so a
 * toaster can be placed at its bottom right corner, just above the date and
 * time of the taskbar.
 *
 * Returns: Available geometry of the primary screen in device independent
 * pixels (empty when there is no screen).
 */
QRect AppInfo::notificationArea() const
{
    const QScreen *screen_ptr = QGuiApplication::primaryScreen();

    if (screen_ptr == nullptr)
    {
        return QRect();
    }

    return screen_ptr->availableGeometry();
}
