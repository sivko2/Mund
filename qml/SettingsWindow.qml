import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Modal settings window opened from the tray menu "Settings" item. Every
// change is stored at once (AppSettings) and propagated to the background
// scanner, so there is only a Close button. Items in the order required by
// CLAUDE.md: Protection, Auto-blocking, Refresh time, Runtime priority,
// Start hidden.
ApplicationWindow {
    id: window

    width: 520
    height: 380
    minimumWidth: width
    maximumWidth: width
    minimumHeight: height
    maximumHeight: height
    modality: Qt.ApplicationModal
    flags: Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint
    title: qsTr("%1 Settings").arg(AppInfo.name)
    color: Theme.background

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 16

        GridLayout {
            columns: 2
            columnSpacing: 16
            rowSpacing: 8
            Layout.fillWidth: true

            Label {
                text: qsTr("Protection:")
                color: Theme.text
            }
            CheckBox {
                id: protectionBox
                text: checked ? qsTr("On") : qsTr("Off - abuse detection is on hold")
                checked: AppSettings.protectionEnabled
                Layout.fillWidth: true
                onToggled: AppSettings.protectionEnabled = checked
            }

            Label {
                text: qsTr("Auto-blocking:")
                color: Theme.text
            }
            CheckBox {
                id: autoBlockBox
                text: checked ? qsTr("Block apps and services marked with an exclamation mark")
                              : qsTr("Off - marked apps and services are not blocked")
                checked: AppSettings.autoBlockEnabled
                Layout.fillWidth: true
                onToggled: AppSettings.autoBlockEnabled = checked
            }

            Label {
                text: qsTr("Refresh time:")
                color: Theme.text
            }
            ComboBox {
                id: refreshTimeBox
                model: AppSettings.refreshTimeNames
                currentIndex: AppSettings.refreshTimeIndex
                Layout.fillWidth: true
                onActivated: function (index) {
                    AppSettings.refreshTimeIndex = index;
                }
            }

            Label {
                text: qsTr("Runtime priority:")
                color: Theme.text
            }
            ComboBox {
                id: runtimePriorityBox
                model: AppSettings.runtimePriorityNames
                currentIndex: AppSettings.runtimePriorityIndex
                Layout.fillWidth: true
                onActivated: function (index) {
                    AppSettings.runtimePriorityIndex = index;
                }
            }

            Label {
                text: qsTr("Start hidden:")
                color: Theme.text
            }
            CheckBox {
                id: startHiddenBox
                text: checked ? qsTr("Hide as the tray icon at start-up")
                              : qsTr("Show the main window at start-up")
                checked: AppSettings.startHidden
                Layout.fillWidth: true
                onToggled: AppSettings.startHidden = checked
            }
        }

        Item { Layout.fillHeight: true }

        Button {
            text: qsTr("Close")
            highlighted: true
            focus: true
            Layout.alignment: Qt.AlignRight
            onClicked: window.close()
        }
    }
}
