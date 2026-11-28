import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// YES/NO confirmation shown by the tray menu "Exit" item.
ApplicationWindow {
    id: dialog

    width: 380
    height: 170
    minimumWidth: width
    maximumWidth: width
    minimumHeight: height
    maximumHeight: height
    modality: Qt.ApplicationModal
    flags: Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint | Qt.WindowStaysOnTopHint
    title: qsTr("Exit %1").arg(AppInfo.name)
    color: Theme.background

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 16

        RowLayout {
            spacing: 14
            Layout.fillWidth: true
            Image {
                source: Theme.logo
                sourceSize: Qt.size(40, 40)
                Layout.preferredWidth: 40
                Layout.preferredHeight: 40
            }
            Label {
                text: qsTr("Do you really want to exit %1?\nYour computer will no longer be protected.")
                        .arg(AppInfo.name)
                color: Theme.text
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
        Item { Layout.fillHeight: true }
        RowLayout {
            spacing: 8
            Layout.alignment: Qt.AlignRight
            Button {
                text: qsTr("Yes")
                onClicked: Qt.quit()
            }
            Button {
                text: qsTr("No")
                highlighted: true
                focus: true
                onClicked: dialog.close()
            }
        }
    }
}
