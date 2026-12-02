pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Block notification: a small frameless toaster shown for 3 seconds at the
// bottom right of the primary screen, just above the date and time of the
// taskbar, each time Mund blocks processes automatically. It never takes the
// focus; clicking it opens the main window. Blocks reported while it is on
// screen are added to it and restart the 3 seconds.
Window {
    id: toast

    // Total time the toaster is on screen, including the fade-out.
    readonly property int displayMs: 3000
    readonly property int fadeMs: 300

    // Most process names listed; the rest are counted ("and N more").
    readonly property int maxListed: 3

    // Gap between the toaster and the taskbar / screen edge.
    readonly property int edgeMargin: 12

    // Blocked processes shown, each a map with "name", "path", "threatLevel".
    property var blocked: []

    // Emitted when the user clicks the toaster.
    signal clicked()

    // Adds blocked processes to the toaster and (re)starts its 3 seconds.
    function showBlocked(entries) {
        var list = toast.visible ? toast.blocked.slice() : [];
        for (var i = 0; i < entries.length; ++i) {
            list.push(entries[i]);
        }
        toast.blocked = list;

        fadeOut.stop();
        toast.opacity = 1.0;
        holdTimer.restart();

        if (!toast.visible) {
            toast.visible = true;
        }
        Qt.callLater(toast.placeAtCorner);
    }

    // Places the toaster at the bottom right corner above the taskbar.
    function placeAtCorner() {
        var area = AppInfo.notificationArea();
        toast.x = area.x + area.width - toast.width - toast.edgeMargin;
        toast.y = area.y + area.height - toast.height - toast.edgeMargin;
    }

    width: 360
    height: content.implicitHeight + 2 * 16
    visible: false
    flags: Qt.Tool | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint
           | Qt.WindowDoesNotAcceptFocus
    color: "transparent"
    title: qsTr("%1 blocked traffic").arg(AppInfo.name)

    onHeightChanged: {
        if (toast.visible) {
            toast.placeAtCorner();
        }
    }

    Rectangle {
        anchors.fill: parent
        radius: 10
        color: Theme.surface
        border.color: Theme.border
        border.width: 1

        // Red accent stripe on the left
        Rectangle {
            width: 4
            radius: 2
            color: Theme.danger
            anchors.left: parent.left
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            anchors.margins: 8
        }

        RowLayout {
            id: content

            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.leftMargin: 22
            anchors.rightMargin: 16
            anchors.topMargin: 16
            spacing: 12

            Image {
                source: Theme.logo
                sourceSize: Qt.size(40, 40)
                Layout.preferredWidth: 40
                Layout.preferredHeight: 40
                Layout.alignment: Qt.AlignTop
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 4

                Label {
                    text: toast.blocked.length === 1
                          ? qsTr("%1 blocked a process").arg(AppInfo.name)
                          : qsTr("%1 blocked %2 processes").arg(AppInfo.name).arg(toast.blocked.length)
                    color: Theme.text
                    font.pixelSize: 14
                    font.bold: true
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                Repeater {
                    model: Math.min(toast.blocked.length, toast.maxListed)

                    RowLayout {
                        id: entryRow

                        required property int index

                        spacing: 6
                        Layout.fillWidth: true

                        Image {
                            source: Theme.threatIcons[toast.blocked[entryRow.index].threatLevel] || ""
                            visible: source.toString() !== ""
                            sourceSize: Qt.size(14, 14)
                            Layout.preferredWidth: 14
                            Layout.preferredHeight: 14
                        }
                        Label {
                            text: toast.blocked[entryRow.index].name
                            color: Theme.text
                            font.pixelSize: 12
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                    }
                }

                Label {
                    visible: toast.blocked.length > toast.maxListed
                    text: qsTr("and %1 more").arg(toast.blocked.length - toast.maxListed)
                    color: Theme.textMuted
                    font.pixelSize: 12
                }

                Label {
                    text: qsTr("Network traffic blocked in the Windows firewall")
                    color: Theme.textMuted
                    font.pixelSize: 11
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }

        MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: {
                holdTimer.stop();
                fadeOut.stop();
                toast.visible = false;
                toast.clicked();
            }
        }
    }

    Timer {
        id: holdTimer
        interval: toast.displayMs - toast.fadeMs
        onTriggered: fadeOut.start()
    }

    SequentialAnimation {
        id: fadeOut
        NumberAnimation { target: toast; property: "opacity"; to: 0.0; duration: toast.fadeMs }
        ScriptAction {
            script: {
                toast.visible = false;
                toast.opacity = 1.0;
                toast.blocked = [];
            }
        }
    }
}
