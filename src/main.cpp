// Mund - Windows Protector.
//
// Entry point: enforces a single instance, sets up the Qt application so it
// keeps running in the system tray when all windows are closed, starts the
// background scanner and loads the QML user interface (tray icon, intro
// screen, main window and dialogs).

#include "appinfo.h"
#include "appsettings.h"
#include "offlineguard.h"
#include "processinfo.h"
#include "processmodel.h"
#include "processsecurity.h"
#include "scanner.h"
#include "singleinstance.h"

#include <QApplication>
#include <QIcon>
#include <QMessageBox>
#include <QQmlApplicationEngine>
#include <QQuickStyle>

namespace
{

/*
 * Builds the multi-resolution application icon from the embedded PNG files.
 *
 * Returns: Icon used for all windows.
 */
QIcon applicationIcon()
{
    QIcon icon;

    for (const int size : {16, 24, 32, 48, 64, 128, 256})
    {
        icon.addFile(QStringLiteral(":/qt/qml/Mund/resources/icons/mund_%1.png").arg(size),
                     QSize(size, size));
    }

    return icon;
}

}  // namespace

/*
 * Application entry point.
 *
 * Parameters:
 * - argc: Number of command line arguments.
 * - argv_ptr_ptr: Command line arguments.
 *
 * Returns: Process exit code (0 on success).
 */
int main(int argc, char **argv_ptr_ptr)
{
    // QApplication (not QGuiApplication) is required by the system tray
    // implementation of Qt.labs.platform on Windows.
    QApplication app(argc, argv_ptr_ptr);
    QApplication::setApplicationName(AppInfo::instance()->name());
    QApplication::setOrganizationName(AppInfo::instance()->name());
    QApplication::setApplicationVersion(AppInfo::instance()->versionText());
    QApplication::setWindowIcon(applicationIcon());

    // Background application: closing windows must not quit it.
    QApplication::setQuitOnLastWindowClosed(false);

    // Loads the settings and installs the stored language (on the first run the
    // language of Windows), before any text is shown.
    AppSettings::instance();

    // Only one instance of Mund can run on the computer.
    SingleInstance single_instance;

    if (!single_instance.isPrimary())
    {
        if (!single_instance.activatePrimary())
        {
            QMessageBox::information(nullptr, AppInfo::instance()->name(),
                                     QObject::tr("%1 is already running in another user session.")
                                         .arg(AppInfo::instance()->name()));
        }

        return 0;
    }

    QObject::connect(&single_instance, &SingleInstance::activationRequested,
                     AppInfo::instance(), &AppInfo::activationRequested);

    // Background functionality: scan for abuses until the application exits.
    // Settings changes are propagated to the running scanner; scan results
    // are passed (queued) to the process table of the main window, and
    // auto-blocked processes to the block notification (toaster).
    // With administrator rights, SeDebugPrivilege lets the scanner open the
    // processes (and tokens) of all users and services.
    enableDebugPrivilege();

    qRegisterMetaType<ProcessInfoList>();
    Scanner scanner;
    QObject::connect(AppSettings::instance(), &AppSettings::settingsChanged,
                     &scanner, &Scanner::applySettings);
    QObject::connect(&scanner, &Scanner::processesScanned,
                     ProcessModel::instance(), &ProcessModel::updateProcesses,
                     Qt::QueuedConnection);
    QObject::connect(&scanner, &Scanner::processesBlocked,
                     AppInfo::instance(), &AppInfo::processesBlocked,
                     Qt::QueuedConnection);
    QObject::connect(ProcessModel::instance(), &ProcessModel::refreshRequested,
                     &scanner, &Scanner::requestScan, Qt::DirectConnection);
    scanner.startScanning();

    // Material style; theme, accent and variant are in qtquickcontrols2.conf.
    QQuickStyle::setStyle(QStringLiteral("Material"));

    // Mund never sends data to other servers: the QML engine gets only
    // offline network access (local qrc: and file: resources).
    OfflineNetworkAccessManagerFactory offline_factory;
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&offline_factory);
    QObject::connect(
        &engine,
        &QQmlApplicationEngine::objectCreationFailed,
        &app,
        []()
        {
            QCoreApplication::exit(-1);
        },
        Qt::QueuedConnection);

    // A language selected in the Settings window takes effect at once
    QObject::connect(AppSettings::instance(), &AppSettings::languageIndexChanged,
                     &engine, &QQmlEngine::retranslate);
    QObject::connect(AppSettings::instance(), &AppSettings::languageIndexChanged,
                     ProcessModel::instance(), &ProcessModel::retranslate);
    engine.loadFromModule("Mund", "Main");

    const int exit_code = QApplication::exec();
    scanner.stopScanning();

    return exit_code;
}
