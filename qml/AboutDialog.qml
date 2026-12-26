import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// About dialog. Title bar per CLAUDE.md: "Mund - Windows Protector v<MAJOR>.<MINOR>-b<BUILDRUN>".
ApplicationWindow {
    id: dialog

    width: 420
    height: 440
    minimumWidth: width
    maximumWidth: width
    minimumHeight: height
    maximumHeight: height
    modality: Qt.ApplicationModal
    flags: Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint
    title: "Mund - Windows Protector " + AppInfo.versionText
    color: Theme.background

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 24
        spacing: 10

        Image {
            source: Theme.logo
            sourceSize: Qt.size(96, 96)
            Layout.preferredWidth: 96
            Layout.preferredHeight: 96
            Layout.alignment: Qt.AlignHCenter
        }
        Label {
            text: AppInfo.name
            color: Theme.text
            font.pixelSize: 24
            font.bold: true
            Layout.alignment: Qt.AlignHCenter
        }
        Label {
            text: qsTr("Version %1.%2, build %3\nBuilt with Qt %4")
                    .arg(AppInfo.versionMajor).arg(AppInfo.versionMinor).arg(AppInfo.buildRun)
                    .arg(AppInfo.qtVersion)
            color: Theme.textMuted
            horizontalAlignment: Text.AlignHCenter
            Layout.alignment: Qt.AlignHCenter
        }
        Label {
            text: qsTr("Protects Windows 11 against cyber-attacks")
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
            color: Theme.textMuted
            font.bold: true
            horizontalAlignment: Text.AlignHCenter
            Layout.alignment: Qt.AlignHCenter
        }
        // Pronic Apps logo (transparent background)
        Image {
            source: Theme.pronicLogo
            fillMode: Image.PreserveAspectFit
            smooth: true
            mipmap: true
            Layout.preferredWidth: 60
            Layout.preferredHeight: 50
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: 8
        }
        Label {
            text: qsTr("Copyright © 2026 Pronic Apps, Roman Verhovšek s.p.")
            color: Theme.textMuted
            font.pixelSize: 12
            font.italic: true
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: 6
        }
        Item { Layout.fillHeight: true }
        Button {
            text: qsTr("OK")
            highlighted: true
            Layout.alignment: Qt.AlignHCenter
            onClicked: dialog.close()
        }
    }
}
