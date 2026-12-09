import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Frameless start-up intro screen, shown for 2 seconds while Mund moves into
// the system tray.
Window {
    id: splash

    // Total time the intro is on screen, including the fade-out.
    readonly property int displayMs: 2000
    readonly property int fadeMs: 300

    signal finished()

    width: 440
    height: 260
    flags: Qt.SplashScreen | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint
    color: "transparent"
    title: AppInfo.name

    Rectangle {
        anchors.fill: parent
        radius: 12
        border.color: "#3A6FD0"
        border.width: 1
        gradient: Gradient {
            GradientStop { position: 0.0; color: "#0F2A5C" }
            GradientStop { position: 1.0; color: "#06142E" }
        }

        RowLayout {
            anchors.fill: parent
            anchors.margins: 28
            spacing: 24

            Image {
                source: Theme.logo
                sourceSize: Qt.size(128, 128)
                Layout.preferredWidth: 128
                Layout.preferredHeight: 128
                Layout.alignment: Qt.AlignVCenter
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.alignment: Qt.AlignVCenter
                spacing: 6

                Label {
                    text: AppInfo.name
                    color: "#FFFFFF"
                    font.pixelSize: 36
                    font.bold: true
                }
                Label {
                    text: qsTr("Windows Protector")
                    color: "#A9D4FF"
                    font.pixelSize: 16
                    font.bold: true
                }
                Label {
                    text: qsTr("Starting protection...")
                    color: "#DDE8FF"
                    font.pixelSize: 13
                    Layout.topMargin: 18
                }
            }
        }

        // Pronic Apps logo (transparent background, embedded)
        Image {
            source: Theme.pronicLogo
            fillMode: Image.PreserveAspectFit
            smooth: true
            mipmap: true
            width: 42
            height: 35
            anchors.left: parent.left
            anchors.bottom: parent.bottom
            anchors.leftMargin: 14
            anchors.bottomMargin: 10
        }

        Label {
            text: AppInfo.versionText
            color: "#7F9CCB"
            font.pixelSize: 11
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.margins: 10
        }
    }

    SequentialAnimation {
        running: splash.visible
        PauseAnimation { duration: splash.displayMs - splash.fadeMs }
        NumberAnimation { target: splash; property: "opacity"; to: 0.0; duration: splash.fadeMs }
        ScriptAction { script: splash.finished() }
    }
}
