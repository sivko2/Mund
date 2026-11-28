import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Main window: lists all live processes found by the background scanner
// (service or application name, author, user, integrity level, elevation,
// verification, CPU usage, network traffic).
// Closing it only hides it - Mund keeps running in the tray.
ApplicationWindow {
    id: window

    signal settingsRequested()
    signal aboutRequested()

    // Relative column widths: name, author, user, integrity, elevated,
    // verified, CPU, network traffic
    readonly property var columnShares: [0.22, 0.15, 0.17, 0.09, 0.07, 0.09, 0.08, 0.13]

    // Columns shown right-aligned (CPU and network traffic)
    readonly property int firstRightAlignedColumn: 6

    // Column with the OK / NOT OK verification icon
    readonly property int verifiedColumn: 5

    width: 1200
    height: 640
    minimumWidth: 960
    minimumHeight: 420
    title: AppInfo.name
    color: Theme.background

    onClosing: function (close) {
        close.accepted = false;
        window.hide();
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 14

        // Header: logo, name, version and protection status
        RowLayout {
            spacing: 14
            Layout.fillWidth: true

            Image {
                source: Theme.logo
                sourceSize: Qt.size(48, 48)
                Layout.preferredWidth: 48
                Layout.preferredHeight: 48
            }
            ColumnLayout {
                spacing: 0
                Label {
                    text: AppInfo.name
                    color: Theme.text
                    font.pixelSize: 24
                    font.bold: true
                }
                Label {
                    text: qsTr("System Protector  ·  %1").arg(AppInfo.versionText)
                    color: Theme.textMuted
                }
            }
            Item { Layout.fillWidth: true }
            Label {
                visible: !AppInfo.elevated
                text: qsTr("Limited view - not running as administrator")
                color: Theme.danger
                font.bold: true
            }
            Rectangle {
                radius: height / 2
                color: Theme.surface
                border.color: Theme.border
                implicitWidth: statusRow.implicitWidth + 24
                implicitHeight: statusRow.implicitHeight + 12

                RowLayout {
                    id: statusRow
                    anchors.centerIn: parent
                    spacing: 8
                    Rectangle {
                        width: 10
                        height: 10
                        radius: 5
                        color: AppSettings.protectionEnabled ? Theme.ok : Theme.paused
                    }
                    Label {
                        text: AppSettings.protectionEnabled ? qsTr("Protection active")
                                                            : qsTr("Protection paused")
                        color: Theme.text
                        font.bold: true
                    }
                }
            }
        }

        // Toolbar: search and immediate refresh
        RowLayout {
            spacing: 8
            Layout.fillWidth: true

            Label {
                text: qsTr("Live processes")
                color: Theme.text
                font.pixelSize: 16
                font.bold: true
            }
            Label {
                text: ProcessModel.filterText.length > 0
                      ? qsTr("%1 of %2").arg(processTable.rows).arg(ProcessModel.processCount)
                      : ProcessModel.processCount
                color: Theme.textMuted
            }
            Item { Layout.fillWidth: true }
            TextField {
                id: searchField
                placeholderText: qsTr("Search name, author, user, OK…")
                Layout.preferredWidth: 260
                text: ProcessModel.filterText
                onTextEdited: ProcessModel.filterText = text
            }
            Button {
                text: qsTr("Refresh now")
                enabled: AppSettings.protectionEnabled
                onClicked: ProcessModel.refresh()
            }
        }

        // Process table
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: 8
            color: Theme.surface
            border.color: Theme.border
            clip: true

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 1
                spacing: 0

                HorizontalHeaderView {
                    id: header
                    syncView: processTable
                    clip: true
                    Layout.fillWidth: true

                    delegate: Rectangle {
                        id: headerCell

                        required property int column
                        required property string display

                        readonly property bool numeric: column >= window.firstRightAlignedColumn
                        readonly property bool sorted: ProcessModel.sortColumnIndex === column

                        implicitHeight: 34
                        color: headerHover.hovered ? Theme.rowHover : Theme.tableHeader

                        Rectangle {
                            anchors.bottom: parent.bottom
                            width: parent.width
                            height: 1
                            color: Theme.border
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 6
                            layoutDirection: headerCell.numeric ? Qt.RightToLeft : Qt.LeftToRight

                            Label {
                                text: headerCell.display
                                color: Theme.text
                                font.bold: true
                                elide: Text.ElideRight
                                Layout.fillWidth: !headerCell.numeric
                                horizontalAlignment: headerCell.numeric ? Text.AlignRight : Text.AlignLeft
                            }
                            Label {
                                visible: headerCell.sorted
                                text: ProcessModel.sortDescending ? "\u25BC" : "\u25B2"
                                color: Theme.accent
                                font.pixelSize: 9
                            }
                            Item {
                                visible: headerCell.numeric
                                Layout.fillWidth: true
                            }
                        }

                        // Click sorts by this column; clicking again reverses it
                        HoverHandler {
                            id: headerHover
                            cursorShape: Qt.PointingHandCursor
                        }
                        TapHandler {
                            onTapped: ProcessModel.sortByColumn(headerCell.column)
                        }
                    }
                }

                TableView {
                    id: processTable

                    // Row under the mouse pointer (-1 when none)
                    property int hoveredRow: -1

                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    model: ProcessModel
                    boundsBehavior: Flickable.StopAtBounds
                    columnSpacing: 0
                    rowSpacing: 0
                    columnWidthProvider: function (column) {
                        return Math.floor(processTable.width * window.columnShares[column]);
                    }
                    onWidthChanged: forceLayout()

                    ScrollBar.vertical: ScrollBar {
                        policy: ScrollBar.AsNeeded
                    }

                    delegate: Rectangle {
                        id: cell

                        required property int row
                        required property int column
                        required property string display
                        required property bool numeric
                        required property bool isService
                        required property var pid
                        required property string exeName
                        required property string path
                        required property string toolTip
                        required property int verifyStatus

                        implicitHeight: 30
                        color: processTable.hoveredRow === row
                               ? Theme.rowHover
                               : (row % 2 === 1 ? Theme.rowAlternate : Theme.surface)

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 6

                            // OK / NOT OK icon of the Verified column
                            Image {
                                visible: cell.column === window.verifiedColumn
                                source: cell.verifyStatus === 1 ? Theme.statusOk
                                        : cell.verifyStatus === 0 ? Theme.statusNotOk
                                        : Theme.statusUnknown
                                sourceSize: Qt.size(16, 16)
                                Layout.preferredWidth: 16
                                Layout.preferredHeight: 16
                            }
                            Label {
                                id: cellText
                                text: cell.display
                                color: cell.column === window.verifiedColumn && cell.verifyStatus === 0
                                       ? Theme.danger
                                       : cell.display === "—" ? Theme.textMuted : Theme.text
                                font.bold: cell.column === window.verifiedColumn && cell.verifyStatus === 0
                                elide: Text.ElideRight
                                horizontalAlignment: cell.numeric ? Text.AlignRight : Text.AlignLeft
                                Layout.fillWidth: true
                            }
                            Rectangle {
                                visible: cell.column === 0 && cell.isService
                                radius: 3
                                color: "transparent"
                                border.color: Theme.serviceTag
                                implicitWidth: serviceLabel.implicitWidth + 10
                                implicitHeight: serviceLabel.implicitHeight + 2

                                Label {
                                    id: serviceLabel
                                    anchors.centerIn: parent
                                    text: qsTr("service")
                                    color: Theme.serviceTag
                                    font.pixelSize: 10
                                }
                            }
                        }

                        HoverHandler {
                            id: cellHover
                            onHoveredChanged: {
                                if (hovered) {
                                    processTable.hoveredRow = cell.row;
                                } else if (processTable.hoveredRow === cell.row) {
                                    processTable.hoveredRow = -1;
                                }
                            }
                        }

                        ToolTip.visible: cellHover.hovered
                                         && (cell.column === 0 || cell.toolTip.length > 0)
                        ToolTip.delay: 600
                        ToolTip.text: cell.column === 0
                                      ? cell.display + "\n"
                                        + qsTr("Process: %1 (PID %2)").arg(cell.exeName).arg(cell.pid)
                                        + (cell.path.length > 0 ? "\n" + cell.path : "")
                                      : cell.toolTip
                    }

                    Label {
                        anchors.centerIn: parent
                        visible: processTable.rows === 0
                        text: ProcessModel.processCount === 0
                              ? (AppSettings.protectionEnabled
                                 ? qsTr("Scanning live processes…")
                                 : qsTr("Protection is off - abuse detection is on hold"))
                              : qsTr("No process matches \"%1\"").arg(ProcessModel.filterText)
                        color: Theme.textMuted
                    }
                }
            }
        }

        // Footer: last scan, refresh time and actions
        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            Label {
                text: !AppSettings.protectionEnabled
                      ? (ProcessModel.processCount === 0
                         ? qsTr("Protection off - abuse detection on hold")
                         : qsTr("Protection off - abuse detection on hold  ·  last scan %1")
                               .arg(Qt.formatTime(ProcessModel.lastScanTime, "HH:mm:ss")))
                      : ProcessModel.processCount === 0
                      ? qsTr("Refresh every %1").arg(AppSettings.refreshTimeNames[AppSettings.refreshTimeIndex])
                      : qsTr("Last scan %1  ·  refresh every %2")
                            .arg(Qt.formatTime(ProcessModel.lastScanTime, "HH:mm:ss"))
                            .arg(AppSettings.refreshTimeNames[AppSettings.refreshTimeIndex])
                color: Theme.textMuted
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            Button {
                text: qsTr("Settings")
                onClicked: window.settingsRequested()
            }
            Button {
                text: qsTr("About")
                onClicked: window.aboutRequested()
            }
            Button {
                text: qsTr("Hide to tray")
                highlighted: true
                onClicked: window.hide()
            }
        }
    }
}
