pragma Singleton

import QtQuick

// Shared colours for Mund windows, matching the Material style (Material 3
// neutral tones with a blue seed); follows the Windows light/dark setting.
QtObject {
    readonly property bool dark: Application.styleHints.colorScheme === Qt.ColorScheme.Dark

    // Same as Material Blue accent (shade 700 light, shade 200 dark)
    readonly property color accent: dark ? "#90CAF9" : "#1976D2"
    readonly property color accentDeep: "#0A3A8C"
    readonly property color ok: dark ? "#81C784" : "#2E7D32"
    readonly property color paused: dark ? "#FFB74D" : "#E65100"
    readonly property color danger: dark ? "#EF9A9A" : "#C62828"

    readonly property color background: dark ? "#1A1C1E" : "#FDFBFF"
    readonly property color surface: dark ? "#222428" : "#FFFFFF"
    readonly property color border: dark ? "#43474E" : "#C3C6CF"
    readonly property color text: dark ? "#E3E2E6" : "#1A1C1E"
    readonly property color textMuted: dark ? "#C3C6CF" : "#43474E"

    // Process table
    readonly property color tableHeader: dark ? "#2A2D32" : "#EFF0F7"
    readonly property color rowAlternate: dark ? "#25272B" : "#F7F8FC"
    readonly property color rowHover: dark ? "#2F3A4A" : "#E3EEFC"
    readonly property color serviceTag: accent

    readonly property url logo: Qt.resolvedUrl("../resources/icons/mund.svg")
    readonly property url trayIcon: Qt.resolvedUrl("../resources/icons/mund.ico")

    // Verification icons of the process table
    readonly property url statusOk: Qt.resolvedUrl("../resources/icons/status_ok.svg")
    readonly property url statusNotOk: Qt.resolvedUrl("../resources/icons/status_notok.svg")
    readonly property url statusUnknown: Qt.resolvedUrl("../resources/icons/status_unknown.svg")

    // Threat icons (exclamation marks) indexed by threat level: none, green
    // (parental control), yellow (author or user not legitimate), magenta
    // (employee monitoring), red (stalkerware, criminal tooling, impersonation)
    readonly property var threatIcons: [
        "",
        Qt.resolvedUrl("../resources/icons/threat_green.svg"),
        Qt.resolvedUrl("../resources/icons/threat_yellow.svg"),
        Qt.resolvedUrl("../resources/icons/threat_magenta.svg"),
        Qt.resolvedUrl("../resources/icons/threat_red.svg")
    ]

    // Threat category names indexed by threat level
    readonly property var threatNames: [
        "",
        qsTr("School / parental control"),
        qsTr("Author or user not legitimate"),
        qsTr("Employee monitoring / insider threat"),
        qsTr("Stalkerware, criminal tooling or impersonation")
    ]

    // Pronic Apps logo (from pronic.si, embedded - never loaded from the web)
    readonly property url pronicLogo: Qt.resolvedUrl("../resources/images/pronic_apps_logo.png")
}
