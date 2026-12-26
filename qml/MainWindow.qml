import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Main window: lists all live processes found by the background scanner
// (service or application name, trust, author, user, integrity level,
// elevation, verification, CPU usage, network traffic).
// Closing it only hides it - Mund keeps running in the tray.
ApplicationWindow {
    id: window

    signal settingsRequested()
    signal helpRequested()
    signal aboutRequested()

    // Relative column widths: name, trust, author, user, integrity, elevated,
    // verified, CPU, network traffic
    readonly property var columnShares: [0.19, 0.10, 0.14, 0.14, 0.09, 0.07, 0.08, 0.07, 0.12]

    // Column with the CRITICAL / SUSPICIOUS / NORMAL / TRUSTED trust level
    readonly property int trustColumn: 1

    // Columns shown right-aligned (CPU and network traffic)
    readonly property int firstRightAlignedColumn: 7

    // Column with the OK / NOT OK verification icon
    readonly property int verifiedColumn: 6

    // Share of the screen width and height the window takes when created
    readonly property real screenShare: 0.7

    minimumWidth: Math.min(960, Math.round(Screen.width * screenShare))
    minimumHeight: Math.min(420, Math.round(Screen.height * screenShare))
    title: AppInfo.name
    color: Theme.background

    // 70 % of the screen width and height, centered on the screen. Set once,
    // so a size or position chosen by the user is kept while Mund runs.
    Component.onCompleted: {
        width = Math.round(Screen.width * screenShare);
        height = Math.round(Screen.height * screenShare);
        x = Screen.virtualX + Math.round((Screen.width - width) / 2);
        y = Screen.virtualY + Math.round((Screen.height - height) / 2);
    }

    // Result of the last block / unblock action shown in the footer
    property string actionMessage: ""
    property bool actionOk: true

    onClosing: function (close) {
        close.accepted = false;
        window.hide();
    }

    // Shows the result of a protection action for a few seconds.
    function showActionResult(result) {
        window.actionOk = result.ok;
        window.actionMessage = result.message;
        actionMessageTimer.restart();
    }

    Timer {
        id: actionMessageTimer
        interval: 8000
        onTriggered: window.actionMessage = ""
    }

    // Protection actions of a table row (right click)
    Menu {
        id: rowMenu

        // Process the menu was opened for
        property int pid: 0
        property string processName: ""
        property int blocked: -1
        property bool trusted: false

        // Why blocking / unblocking is not allowed (empty when allowed)
        property string restriction: ""

        // Why changing the trust list is not allowed (empty when allowed)
        property string trustRestriction: ""

        // True when the process hosts Windows services
        property bool isService: false

        // Why killing the process is not allowed (empty when allowed)
        property string killRestriction: ""

        function openFor(pid, name, blocked, trusted, isService, x, y) {
            rowMenu.pid = pid;
            rowMenu.processName = name;
            rowMenu.blocked = blocked;
            rowMenu.trusted = trusted;
            rowMenu.isService = isService;
            rowMenu.restriction = ProcessModel.blockRestriction(pid);
            rowMenu.trustRestriction = ProcessModel.trustRestriction(pid);
            rowMenu.killRestriction = ProcessModel.killRestriction(pid);
            rowMenu.popup(window.contentItem, x, y);
        }

        MenuItem {
            text: rowMenu.processName
            enabled: false
            font.bold: true
        }
        MenuSeparator {}
        MenuItem {
            text: qsTr("Block traffic")
            visible: rowMenu.blocked !== 1
            height: visible ? implicitHeight : 0
            // A process on the trust list is never blocked
            enabled: rowMenu.restriction.length === 0 && !rowMenu.trusted
            onTriggered: window.showActionResult(ProcessModel.setTrafficBlocked(rowMenu.pid, true))
        }
        MenuItem {
            text: qsTr("Unblock traffic")
            visible: rowMenu.blocked === 1
            height: visible ? implicitHeight : 0
            enabled: rowMenu.restriction.length === 0
            onTriggered: window.showActionResult(ProcessModel.setTrafficBlocked(rowMenu.pid, false))
        }
        MenuItem {
            text: rowMenu.restriction
            visible: rowMenu.restriction.length > 0
            height: visible ? implicitHeight : 0
            enabled: false
            font.pixelSize: 11
        }
        MenuItem {
            text: qsTr("On the trust list - not blocked")
            visible: rowMenu.trusted && rowMenu.blocked !== 1 && rowMenu.restriction.length === 0
            height: visible ? implicitHeight : 0
            enabled: false
            font.pixelSize: 11
        }
        MenuSeparator {}
        MenuItem {
            text: qsTr("Add to trust list")
            visible: !rowMenu.trusted
            height: visible ? implicitHeight : 0
            enabled: rowMenu.trustRestriction.length === 0
            onTriggered: window.showActionResult(ProcessModel.setTrusted(rowMenu.pid, true))
        }
        MenuItem {
            text: qsTr("Remove from trust list")
            visible: rowMenu.trusted
            height: visible ? implicitHeight : 0
            enabled: rowMenu.trustRestriction.length === 0
            onTriggered: window.showActionResult(ProcessModel.setTrusted(rowMenu.pid, false))
        }
        MenuItem {
            text: rowMenu.trustRestriction
            visible: rowMenu.trustRestriction.length > 0
                     && rowMenu.trustRestriction !== rowMenu.restriction
            height: visible ? implicitHeight : 0
            enabled: false
            font.pixelSize: 11
        }
        MenuSeparator {}
        MenuItem {
            text: qsTr("Kill process")
            enabled: rowMenu.killRestriction.length === 0
            onTriggered: killDialog.openFor(rowMenu.pid, rowMenu.processName, rowMenu.isService)
        }
        MenuItem {
            text: rowMenu.killRestriction
            visible: rowMenu.killRestriction.length > 0
                     && rowMenu.killRestriction !== rowMenu.restriction
                     && rowMenu.killRestriction !== rowMenu.trustRestriction
            height: visible ? implicitHeight : 0
            enabled: false
            font.pixelSize: 11
        }
    }

    // YES/NO confirmation before a process is killed
    Dialog {
        id: killDialog

        // Process to kill
        property int pid: 0
        property string processName: ""
        property bool isService: false

        function openFor(pid, name, isService) {
            killDialog.pid = pid;
            killDialog.processName = name;
            killDialog.isService = isService;
            killDialog.open();
        }

        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(460, window.width - 40)
        modal: true
        title: qsTr("Kill process")
        // Own buttons: Qt has no translations of its standard buttons for
        // several languages of Mund
        footer: DialogButtonBox {
            Button {
                text: qsTr("Yes")
                flat: true
                DialogButtonBox.buttonRole: DialogButtonBox.AcceptRole
            }
            Button {
                id: killNoButton
                text: qsTr("No")
                flat: true
                DialogButtonBox.buttonRole: DialogButtonBox.RejectRole
            }
        }

        Label {
            width: parent.width
            wrapMode: Text.WordWrap
            color: Theme.text
            text: qsTr("Do you really want to kill %1 (PID %2)?\nUnsaved data of the process is lost.")
                    .arg(killDialog.processName).arg(killDialog.pid)
                  + (killDialog.isService
                     ? "\n" + qsTr("All Windows services hosted by this process are stopped too.")
                     : "")
        }

        // No is the default, so Enter does not kill by accident.
        onOpened: killNoButton.forceActiveFocus()
        onAccepted: window.showActionResult(ProcessModel.killProcess(killDialog.pid))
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
                    text: "Windows Protector  ·  " + AppInfo.versionText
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
                      || ProcessModel.flaggedOnly
                      ? qsTr("%1 of %2").arg(processTable.rows).arg(ProcessModel.processCount)
                      : ProcessModel.processCount
                color: Theme.textMuted
            }

            // Number of flagged processes per threat colour (red first)
            Repeater {
                model: [2, 1]

                delegate: RowLayout {
                    id: legendItem

                    required property int modelData

                    readonly property int count: ProcessModel.threatCounts[modelData] || 0

                    visible: count > 0
                    spacing: 4
                    Layout.leftMargin: 6

                    Image {
                        source: Theme.threatIcons[legendItem.modelData]
                        sourceSize: Qt.size(16, 16)
                        Layout.preferredWidth: 16
                        Layout.preferredHeight: 16
                    }
                    Label {
                        text: legendItem.count
                        color: Theme.text
                        font.bold: true
                    }

                    HoverHandler {
                        id: legendHover
                    }

                    ToolTip.visible: legendHover.hovered
                    ToolTip.delay: 300
                    ToolTip.text: Theme.threatNames[legendItem.modelData]
                }
            }

            // Number of young services per clock colour (BABY red, KID
            // yellow, TEEN green)
            Repeater {
                model: [0, 1, 2]

                delegate: RowLayout {
                    id: youthItem

                    required property int modelData

                    readonly property int count: ProcessModel.youthCounts[modelData] || 0

                    visible: count > 0
                    spacing: 4
                    Layout.leftMargin: 6

                    Image {
                        source: Theme.clockIcons[youthItem.modelData]
                        sourceSize: Qt.size(16, 16)
                        Layout.preferredWidth: 16
                        Layout.preferredHeight: 16
                    }
                    Label {
                        text: youthItem.count
                        color: Theme.text
                        font.bold: true
                    }

                    HoverHandler {
                        id: youthHover
                    }

                    ToolTip.visible: youthHover.hovered
                    ToolTip.delay: 300
                    ToolTip.text: qsTr("Services: %1").arg(Theme.youthNames[youthItem.modelData])
                }
            }

            // Number of services and of startup applications (same tags as
            // in the table)
            Repeater {
                model: [
                    { name: qsTr("service"), color: Theme.serviceTag, count: ProcessModel.serviceCount,
                      tip: qsTr("Processes that host Windows services") },
                    { name: qsTr("startup"), color: Theme.startupTag, count: ProcessModel.startupCount,
                      tip: qsTr("Applications configured to start at boot or logon "
                                + "(Run keys, Startup folders, scheduled tasks)") }
                ]

                delegate: RowLayout {
                    id: tagCounter

                    required property var modelData

                    visible: modelData.count > 0
                    spacing: 4
                    Layout.leftMargin: 6

                    Rectangle {
                        radius: 3
                        color: "transparent"
                        border.color: tagCounter.modelData.color
                        implicitWidth: tagCounterLabel.implicitWidth + 10
                        implicitHeight: tagCounterLabel.implicitHeight + 2

                        Label {
                            id: tagCounterLabel
                            anchors.centerIn: parent
                            text: tagCounter.modelData.name
                            color: tagCounter.modelData.color
                            font.pixelSize: 10
                        }
                    }
                    Label {
                        text: tagCounter.modelData.count
                        color: Theme.text
                        font.bold: true
                    }

                    HoverHandler {
                        id: tagCounterHover
                    }

                    ToolTip.visible: tagCounterHover.hovered
                    ToolTip.delay: 300
                    ToolTip.text: tagCounter.modelData.tip
                }
            }
            Item { Layout.fillWidth: true }
            CheckBox {
                text: qsTr("Important only")
                checked: ProcessModel.flaggedOnly
                onToggled: ProcessModel.flaggedOnly = checked

                HoverHandler {
                    id: importantHover
                }

                ToolTip.visible: importantHover.hovered
                ToolTip.delay: 600
                ToolTip.text: qsTr("Show only processes with an exclamation mark (CRITICAL or SUSPICIOUS) "
                                   + "or a clock icon (service first run within 168 hours)")
            }
            TextField {
                id: searchField
                placeholderText: qsTr("Search name, author, user, finding…")
                // Shrinks in a narrow window when translated texts are long
                Layout.fillWidth: true
                Layout.minimumWidth: 160
                Layout.preferredWidth: 320
                Layout.maximumWidth: 320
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
                                id: headerLabel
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

                        // Full name when the column is too narrow for it
                        ToolTip.visible: headerHover.hovered && headerLabel.truncated
                        ToolTip.delay: 300
                        ToolTip.text: headerCell.display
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
                    // Never 0: a column of width 0 is hidden by TableView and
                    // stays hidden (empty table) until it is rebuilt, which
                    // happens when the table is laid out while the window is
                    // still hidden (Start hidden) and has no width yet.
                    columnWidthProvider: function (column) {
                        return Math.max(1, Math.floor(processTable.width * window.columnShares[column]));
                    }

                    // Lays the table out again on the next frame; several
                    // requests in the same frame cause only one layout.
                    function scheduleLayout() {
                        Qt.callLater(processTable.relayout);
                    }

                    // Recomputes the column widths and loads the delegates
                    // of all visible rows (same as resizing the window).
                    function relayout() {
                        if (processTable.width > 0 && processTable.height > 0) {
                            processTable.forceLayout();
                        }
                    }

                    onWidthChanged: scheduleLayout()
                    onHeightChanged: scheduleLayout()
                    onRowsChanged: scheduleLayout()
                    onColumnsChanged: scheduleLayout()

                    // Auto-refresh after every scan and every model change,
                    // so the rows appear without resizing the window
                    Connections {
                        target: ProcessModel

                        function onProcessesUpdated() { processTable.scheduleLayout(); }
                        function onRowsInserted() { processTable.scheduleLayout(); }
                        function onRowsRemoved() { processTable.scheduleLayout(); }
                        function onModelReset() { processTable.scheduleLayout(); }
                        function onLayoutChanged() { processTable.scheduleLayout(); }
                    }

                    // The window is hidden in the tray most of the time and
                    // is laid out again whenever it is shown
                    Connections {
                        target: window

                        function onVisibleChanged() { processTable.scheduleLayout(); }
                        function onActiveChanged() { processTable.scheduleLayout(); }
                    }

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
                        required property int threatLevel
                        required property string threatDetail
                        required property int firewallBlocked
                        required property string processName
                        required property bool trusted
                        required property int youthLevel
                        required property var firstRun
                        required property bool isStartup
                        required property string startupDetail

                        implicitHeight: 30
                        color: processTable.hoveredRow === row
                               ? Theme.rowHover
                               : (row % 2 === 1 ? Theme.rowAlternate : Theme.surface)

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 6

                            // Exclamation mark of a flagged process in the Name column
                            Image {
                                visible: cell.column === 0 && cell.threatLevel > 0
                                source: cell.threatLevel > 0 ? Theme.threatIcons[cell.threatLevel] : ""
                                sourceSize: Qt.size(16, 16)
                                Layout.preferredWidth: 16
                                Layout.preferredHeight: 16
                            }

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
                                color: (cell.column === window.verifiedColumn && cell.verifyStatus === 0)
                                       || (cell.column === window.trustColumn && cell.threatLevel === 2)
                                       ? Theme.danger
                                       : cell.column === window.trustColumn && cell.threatLevel === 1
                                         ? Theme.paused
                                         : cell.column === window.trustColumn && cell.trusted
                                           ? Theme.ok
                                           : cell.display === "—" ? Theme.textMuted : Theme.text
                                font.bold: (cell.column === window.verifiedColumn && cell.verifyStatus === 0)
                                           || (cell.column === window.trustColumn
                                               && (cell.threatLevel > 0 || cell.trusted))
                                elide: Text.ElideRight
                                horizontalAlignment: cell.numeric ? Text.AlignRight : Text.AlignLeft
                                Layout.fillWidth: true
                            }

                            // Clock of a young service (BABY red, KID yellow,
                            // TEEN green) right of the process name
                            Image {
                                visible: cell.column === 0 && cell.isService && cell.youthLevel < 3
                                source: cell.isService && cell.youthLevel < 3 ? Theme.clockIcons[cell.youthLevel] : ""
                                sourceSize: Qt.size(16, 16)
                                Layout.preferredWidth: 16
                                Layout.preferredHeight: 16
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

                            // Tag of an application configured to start at
                            // boot or logon (same place as the service tag)
                            Rectangle {
                                visible: cell.column === 0 && cell.isStartup
                                radius: 3
                                color: "transparent"
                                border.color: Theme.startupTag
                                implicitWidth: startupLabel.implicitWidth + 10
                                implicitHeight: startupLabel.implicitHeight + 2

                                Label {
                                    id: startupLabel
                                    anchors.centerIn: parent
                                    text: qsTr("startup")
                                    color: Theme.startupTag
                                    font.pixelSize: 10
                                }
                            }

                            // Tag of a process blocked by the Windows firewall
                            Rectangle {
                                visible: cell.column === 0 && cell.firewallBlocked === 1
                                radius: 3
                                color: Theme.danger
                                implicitWidth: blockedLabel.implicitWidth + 10
                                implicitHeight: blockedLabel.implicitHeight + 2

                                Label {
                                    id: blockedLabel
                                    anchors.centerIn: parent
                                    text: qsTr("blocked")
                                    color: Theme.surface
                                    font.pixelSize: 10
                                    font.bold: true
                                }
                            }
                        }

                        // Right click opens the protection actions of the row
                        TapHandler {
                            acceptedButtons: Qt.RightButton
                            onTapped: function (eventPoint) {
                                const position = cell.mapToItem(window.contentItem, eventPoint.position);
                                rowMenu.openFor(Number(cell.pid), cell.processName, cell.firewallBlocked,
                                                cell.trusted, cell.isService, position.x, position.y);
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
                                        + "\n" + qsTr("Youth: %1").arg(Theme.youthNames[cell.youthLevel])
                                        + "\n" + (cell.firstRun instanceof Date && !isNaN(cell.firstRun.getTime())
                                                  ? qsTr("First run: %1").arg(cell.firstRun.toLocaleString(
                                                        Qt.locale(), Locale.ShortFormat))
                                                  : qsTr("First run: before Mund started tracking"))
                                        + (cell.isStartup
                                           ? "\n\n" + qsTr("Starts at boot or logon:") + "\n• "
                                             + cell.startupDetail.split("\n").join("\n• ")
                                           : "")
                                        + (cell.threatLevel > 0
                                           ? "\n\n" + Theme.threatNames[cell.threatLevel] + ":\n• "
                                             + cell.threatDetail.split("\n").join("\n• ")
                                           : "")
                                        + (cell.trusted
                                           ? "\n\n" + Theme.trustedName
                                             + (cell.threatDetail.length > 0
                                                ? "\n" + qsTr("Overridden findings:") + "\n• "
                                                  + cell.threatDetail.split("\n").join("\n• ")
                                                : "")
                                           : "")
                                      : cell.toolTip
                    }

                }
            }
        }

        // Footer: last scan, refresh time and actions
        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            // Result of the last block / unblock action (shown for a while)
            Label {
                visible: window.actionMessage.length > 0
                text: window.actionMessage
                color: window.actionOk ? Theme.ok : Theme.danger
                font.bold: true
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            Label {
                visible: window.actionMessage.length === 0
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
                text: qsTr("Settings...")
                onClicked: window.settingsRequested()
            }
            Button {
                text: qsTr("Help...")
                onClicked: window.helpRequested()
            }
            Button {
                text: qsTr("About...")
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
