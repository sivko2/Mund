import QtQuick
import Qt.labs.platform as Platform
import Mund

// Application root: owns the system tray icon with its pop-up menu, the
// start-up intro screen and the main window. Dialogs opened from the tray menu are created on demand from
// JavaScript (see openDialog()).
QtObject {
    id: root

    // Dialogs currently open, keyed by their QML file name.
    property var openDialogs: ({})

    // Creates (or re-activates) a dialog window from a QML file next to this one.
    function openDialog(fileName) {
        var existing = root.openDialogs[fileName];
        if (existing) {
            existing.show();
            existing.raise();
            existing.requestActivate();
            return existing;
        }

        var component = Qt.createComponent(fileName);
        if (component.status !== Component.Ready) {
            console.error("Cannot load " + fileName + ": " + component.errorString());
            return null;
        }

        // A visible main window becomes the owner (transient parent), so the
        // modal dialog always stays above it.
        var dialog = component.createObject(null, {
            transientParent: mainWindow.visible ? mainWindow : null
        });
        if (dialog === null) {
            console.error("Cannot create " + fileName);
            return null;
        }

        root.openDialogs[fileName] = dialog;
        dialog.closing.connect(function () {
            delete root.openDialogs[fileName];
            dialog.destroy();
        });
        dialog.show();
        dialog.raise();
        dialog.requestActivate();
        return dialog;
    }

    function openSettings() {
        openDialog("SettingsWindow.qml");
    }

    function openHelp() {
        openDialog("HelpWindow.qml");
    }

    function openAbout() {
        openDialog("AboutDialog.qml");
    }

    // Shows the main window. Open dialogs are modal and must stay above it, so
    // the main window becomes their owner and they are brought to the front.
    function showMainWindow() {
        mainWindow.showNormal();
        mainWindow.raise();

        var fileNames = Object.keys(root.openDialogs);
        if (fileNames.length === 0) {
            mainWindow.requestActivate();
            return;
        }

        for (var i = 0; i < fileNames.length; ++i) {
            var dialog = root.openDialogs[fileNames[i]];
            if (!dialog.transientParent) {
                dialog.transientParent = mainWindow;
            }
            dialog.raise();
            dialog.requestActivate();
        }
    }

    property Platform.SystemTrayIcon tray: Platform.SystemTrayIcon {
        id: tray
        visible: true
        icon.source: Theme.trayIcon
        tooltip: AppInfo.name + " " + AppInfo.versionText
                 + " - " + (AppSettings.protectionEnabled ? qsTr("Protection active") : qsTr("Protection paused"))

        menu: Platform.Menu {
            Platform.MenuItem {
                text: qsTr("Open %1").arg(AppInfo.name)
                onTriggered: root.showMainWindow()
            }
            Platform.MenuItem {
                text: qsTr("Settings...")
                onTriggered: root.openSettings()
            }
            Platform.MenuItem {
                text: qsTr("Help...")
                onTriggered: root.openHelp()
            }
            Platform.MenuItem {
                text: qsTr("About...")
                onTriggered: root.openAbout()
            }
            Platform.MenuSeparator {}
            Platform.MenuItem {
                text: qsTr("Exit")
                onTriggered: root.openDialog("ExitDialog.qml")
            }
        }

        onActivated: function (reason) {
            if (reason === Platform.SystemTrayIcon.DoubleClick
                    || reason === Platform.SystemTrayIcon.Trigger) {
                root.showMainWindow();
            }
        }
    }

    // Start-up: a 2-second intro screen, then only the tray icon remains when
    // "Start hidden" is on (default); otherwise the main window is shown.
    property SplashWindow splash: SplashWindow {
        id: splash
        visible: true
        onFinished: {
            splash.close();
            if (!AppSettings.startHidden) {
                root.showMainWindow();
            }
        }
    }

    property MainWindow mainWindow: MainWindow {
        id: mainWindow
        visible: false
        onSettingsRequested: root.openSettings()
        onHelpRequested: root.openHelp()
        onAboutRequested: root.openAbout()
    }

    // Block notification: a 3-second toaster above the taskbar clock each
    // time auto-blocking blocks processes (when switched on in Settings).
    property BlockToast blockToast: BlockToast {
        id: blockToast
        onClicked: root.showMainWindow()
    }

    property Connections activation: Connections {
        target: AppInfo
        function onActivationRequested() {
            root.showMainWindow();
        }
        function onProcessesBlocked(blocked) {
            if (AppSettings.blockNotificationEnabled) {
                blockToast.showBlocked(blocked);
            }
        }
    }
}
