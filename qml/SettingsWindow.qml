import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Modal settings window opened from the tray menu "Settings" item. Every
// change is stored at once (AppSettings) and propagated to the background
// scanner, so there is only a Close button. Items in the order required by
// CLAUDE.md: Language, separator, Protection, Auto-blocking, Auto-blocking level, Block
// notification, separator,
// Refresh time, Runtime priority, separator, Start hidden, Don't show System
// Idle Process, Don't show Windows applications and services, Don't show
// processes without any traffic. The items sit in a
// scroll pane whose vertical scroll bar is always on and never covers the
// drop boxes; the Close button stays at the bottom, outside the scroller.
ApplicationWindow {
    id: window

    // Widest the setting names may get before they wrap (long translations)
    readonly property int labelWidth: 330

    width: 760
    height: 640
    minimumWidth: width
    maximumWidth: width
    minimumHeight: 240
    modality: Qt.ApplicationModal
    flags: Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint
    title: qsTr("%1 Settings").arg(AppInfo.name)
    color: Theme.background

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 16

        ScrollView {
            id: scroller

            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            clip: true
            // Keep the always-on scroll bar from covering the settings
            rightPadding: ScrollBar.vertical.width + 8
            ScrollBar.vertical.policy: ScrollBar.AlwaysOn

            GridLayout {
                width: scroller.availableWidth
                columns: 2
                columnSpacing: 16
                rowSpacing: 8

                Label {
                    text: qsTr("Language:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                ComboBox {
                    id: languageBox
                    model: AppSettings.languageNames
                    currentIndex: AppSettings.languageIndex
                    Layout.fillWidth: true
                    onActivated: function (index) {
                        AppSettings.languageIndex = index;
                    }
                }

                MenuSeparator {
                    Layout.columnSpan: 2
                    Layout.fillWidth: true
                }

                Label {
                    text: qsTr("Protection:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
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
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                CheckBox {
                    id: autoBlockBox
                    text: checked ? qsTr("Block fraudulent processes")
                                  : qsTr("Doesn't block fraudulent processes")
                    checked: AppSettings.autoBlockEnabled
                    Layout.fillWidth: true
                    onToggled: AppSettings.autoBlockEnabled = checked
                }

                Label {
                    text: qsTr("Auto-blocking level:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                    enabled: autoBlockBox.checked
                }
                ComboBox {
                    id: autoBlockLevelBox
                    model: AppSettings.autoBlockLevelNames
                    currentIndex: AppSettings.autoBlockLevelIndex
                    enabled: autoBlockBox.checked
                    Layout.fillWidth: true
                    // A new list (language change) resets the selection
                    onModelChanged: currentIndex = Qt.binding(() => AppSettings.autoBlockLevelIndex)
                    onActivated: function (index) {
                        AppSettings.autoBlockLevelIndex = index;
                    }
                }

                Item {
                    implicitWidth: 1
                    implicitHeight: 1
                }
                Label {
                    text: AppSettings.autoBlockLevelIndex === 0
                          ? qsTr("Blocks processes with CRITICAL or SUSPICIOUS trust")
                          : qsTr("Blocks processes with CRITICAL trust only")
                    color: Theme.text
                    opacity: autoBlockBox.checked ? 0.7 : 0.4
                    font.pixelSize: 12
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }

                Label {
                    text: qsTr("Block notification:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                    enabled: autoBlockBox.checked
                }
                CheckBox {
                    id: blockNotificationBox
                    text: checked ? qsTr("Show a popup when a process is blocked")
                                  : qsTr("No popup when a process is blocked")
                    checked: AppSettings.blockNotificationEnabled
                    enabled: autoBlockBox.checked
                    Layout.fillWidth: true
                    onToggled: AppSettings.blockNotificationEnabled = checked
                }

                MenuSeparator {
                    Layout.columnSpan: 2
                    Layout.fillWidth: true
                }

                Label {
                    text: qsTr("Refresh time:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                ComboBox {
                    id: refreshTimeBox
                    model: AppSettings.refreshTimeNames
                    currentIndex: AppSettings.refreshTimeIndex
                    Layout.fillWidth: true
                    onModelChanged: currentIndex = Qt.binding(() => AppSettings.refreshTimeIndex)
                    onActivated: function (index) {
                        AppSettings.refreshTimeIndex = index;
                    }
                }

                Label {
                    text: qsTr("Runtime priority:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                ComboBox {
                    id: runtimePriorityBox
                    model: AppSettings.runtimePriorityNames
                    currentIndex: AppSettings.runtimePriorityIndex
                    Layout.fillWidth: true
                    onModelChanged: currentIndex = Qt.binding(() => AppSettings.runtimePriorityIndex)
                    onActivated: function (index) {
                        AppSettings.runtimePriorityIndex = index;
                    }
                }

                MenuSeparator {
                    Layout.columnSpan: 2
                    Layout.fillWidth: true
                }

                Label {
                    text: qsTr("Start hidden:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                CheckBox {
                    id: startHiddenBox
                    text: checked ? qsTr("Start as the tray icon")
                                  : qsTr("Start as the main window")
                    checked: AppSettings.startHidden
                    Layout.fillWidth: true
                    onToggled: AppSettings.startHidden = checked
                }

                Label {
                    text: qsTr("Don't show System Idle Process:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                CheckBox {
                    id: hideIdleProcessBox
                    text: checked ? qsTr("Hidden")
                                  : qsTr("Shown")
                    checked: AppSettings.hideIdleProcess
                    Layout.fillWidth: true
                    onToggled: AppSettings.hideIdleProcess = checked
                }

                Label {
                    text: qsTr("Don't show Windows processes:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                CheckBox {
                    id: hideWindowsProcessesBox
                    text: checked ? qsTr("Hidden (unless important)")
                                  : qsTr("Shown")
                    checked: AppSettings.hideWindowsProcesses
                    Layout.fillWidth: true
                    onToggled: AppSettings.hideWindowsProcesses = checked
                }

                Label {
                    text: qsTr("Don't show processes without any traffic:")
                    color: Theme.text
                    wrapMode: Text.WordWrap
                    Layout.maximumWidth: window.labelWidth
                }
                CheckBox {
                    id: hideNoTrafficBox
                    text: checked ? qsTr("With network traffic only (and important ones)")
                                  : qsTr("All")
                    checked: AppSettings.hideNoTraffic
                    Layout.fillWidth: true
                    onToggled: AppSettings.hideNoTraffic = checked
                }
            }
        }

        Button {
            text: qsTr("Close")
            highlighted: true
            focus: true
            Layout.alignment: Qt.AlignRight
            onClicked: window.close()
        }
    }
}
