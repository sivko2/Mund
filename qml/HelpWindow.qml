import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Mund

// Modal help window opened from the tray menu "Help..." item and the Help...
// button of the main window. The help text is an HTML file built into the
// application (resources/help/help.html, or help_<language>.html for a
// translation; never loaded from the web).
//
// The file is split at its <h2> headings into sections: a contents list on the
// left jumps to a section, and each section is a card on the right. Inside a
// section, ordinary HTML is shown as Qt rich text, while the special blocks
// <div class="callout|cards|defs|trust"> are drawn as QML components (Qt Quick
// rich text cannot paint padded boxes). {{name}} placeholders are replaced with
// theme colours, so the help follows the light/dark setting. The Close button
// stays at the bottom.
ApplicationWindow {
    id: window

    // Theme values filled into the {{name}} placeholders of the help text
    readonly property var placeholders: ({
        "text": Theme.text,
        "muted": Theme.textMuted,
        "accent": Theme.accent,
        "version": AppInfo.versionText
    })

    // Help text sections: [{ title, blocks }] parsed from the HTML file
    readonly property var sections: parseSections(fillPlaceholders(helpText(AppSettings.languageCode)))

    width: 960
    height: 700
    minimumWidth: 700
    minimumHeight: 440
    modality: Qt.ApplicationModal
    flags: Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint
    title: qsTr("%1 Help").arg(AppInfo.name)
    color: Theme.background

    // Reads the help text in a language (English when it is not translated).
    function helpText(code) {
        var text = AppInfo.readTextResource(Qt.resolvedUrl("../resources/help/help_" + code + ".html"));
        return text.length > 0
               ? text : AppInfo.readTextResource(Qt.resolvedUrl("../resources/help/help.html"));
    }

    // Replaces every {{name}} in the text with the theme value of that name.
    function fillPlaceholders(html) {
        return html.replace(/\{\{(\w+)\}\}/g, function (match, name) {
            var value = window.placeholders[name];
            return value === undefined ? match : String(value);
        });
    }

    // Replaces the basic HTML character entities with their characters.
    function decodeEntities(text) {
        return text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, "\"")
                   .replace(/&#39;/g, "'").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&");
    }

    // Reads the name="value" attributes of an HTML start tag (entities decoded).
    function parseAttributes(tagText) {
        var attributes = {};
        var pattern = /(\w+)\s*=\s*"([^"]*)"/g;
        var match;

        while ((match = pattern.exec(tagText)) !== null) {
            attributes[match[1].toLowerCase()] = decodeEntities(match[2]);
        }
        return attributes;
    }

    // Splits HTML into its top-level <div> elements and the text between
    // them. Returns [{ div: bool, attributes, html }].
    function splitDivs(html) {
        var parts = [];
        var pattern = /<div\b([^>]*)>|<\/div>/gi;
        var depth = 0;
        var textStart = 0;
        var divStart = 0;
        var attributes = {};
        var match;

        while ((match = pattern.exec(html)) !== null) {
            if (match[0].charAt(1) !== "/") {
                if (depth === 0) {
                    parts.push({ "div": false, "attributes": {}, "html": html.substring(textStart, match.index) });
                    attributes = parseAttributes(match[1]);
                    divStart = pattern.lastIndex;
                }
                depth += 1;
            } else if (depth > 0) {
                depth -= 1;
                if (depth === 0) {
                    parts.push({ "div": true, "attributes": attributes,
                                 "html": html.substring(divStart, match.index) });
                    textStart = pattern.lastIndex;
                }
            }
        }
        parts.push({ "div": false, "attributes": {}, "html": html.substring(textStart) });
        return parts;
    }

    // Turns the HTML of one section into display blocks:
    // { type: "html" | "callout" | "cards" | "defs" | "trust", ... }.
    function parseBlocks(html) {
        var blocks = [];
        var parts = splitDivs(html);

        for (var i = 0; i < parts.length; ++i) {
            var part = parts[i];
            var classes = (part.attributes["class"] || "").split(/\s+/);
            var kind = classes[0];

            if (!part.div || ["callout", "cards", "defs", "trust"].indexOf(kind) < 0) {
                if (part.html.trim().length > 0) {
                    blocks.push({ "type": "html", "html": part.html.trim() });
                }
                continue;
            }

            var block = {
                "type": kind,
                "variant": kind === "trust" ? (part.attributes["level"] || "normal") : (classes[1] || "tip"),
                "title": part.attributes["title"] || "",
                "html": part.html.trim(),
                "items": []
            };

            if (kind === "cards" || kind === "defs") {
                var children = splitDivs(part.html);
                for (var j = 0; j < children.length; ++j) {
                    if (children[j].div) {
                        block.items.push({ "title": children[j].attributes["title"] || "",
                                           "html": children[j].html.trim() });
                    }
                }
            }
            blocks.push(block);
        }
        return blocks;
    }

    // Splits the help HTML at its <h2> headings into sections. Comments and
    // text before the first heading are dropped.
    function parseSections(html) {
        var result = [];
        var parts = html.replace(/<!--[\s\S]*?-->/g, "").split(/<h2[^>]*>/i);

        for (var i = 1; i < parts.length; ++i) {
            var end = parts[i].search(/<\/h2>/i);
            if (end < 0) {
                continue;
            }
            result.push({
                "title": decodeEntities(parts[i].substring(0, end).replace(/<[^>]*>/g, "").trim()),
                "blocks": parseBlocks(parts[i].substring(end + 5))
            });
        }
        return result;
    }

    // Colour of a callout or trust variant.
    function variantColor(variant) {
        if (variant === "critical") {
            return Theme.danger;
        }
        if (variant === "suspicious" || variant === "note") {
            return Theme.paused;
        }
        if (variant === "ok" || variant === "normal" || variant === "trusted") {
            return Theme.ok;
        }
        return Theme.accent;
    }

    // Rich text paragraph(s) of the help text
    component RichBlock: TextEdit {
        textFormat: TextEdit.RichText
        wrapMode: TextEdit.Wrap
        readOnly: true
        selectByMouse: false
        activeFocusOnPress: false
        color: Theme.text
        font.pixelSize: 14
    }

    // Rounded box with a coloured bar, bold title and text
    component CalloutBlock: Rectangle {
        id: callout

        property var block

        implicitHeight: calloutColumn.implicitHeight + 28
        radius: 10
        color: {
            var base = window.variantColor(callout.block.variant);
            return Qt.rgba(base.r, base.g, base.b, Theme.dark ? 0.16 : 0.09);
        }

        Rectangle {
            width: 4
            height: parent.height - 16
            anchors.left: parent.left
            anchors.leftMargin: 8
            anchors.verticalCenter: parent.verticalCenter
            radius: 2
            color: window.variantColor(callout.block.variant)
        }

        ColumnLayout {
            id: calloutColumn

            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.leftMargin: 24
            anchors.rightMargin: 16
            spacing: 2

            Label {
                visible: callout.block.title.length > 0
                text: callout.block.title
                color: window.variantColor(callout.block.variant)
                font.pixelSize: 14
                font.bold: true
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
            RichBlock {
                text: callout.block.html
                Layout.fillWidth: true
            }
        }
    }

    // Two-column grid of tiles
    component CardsBlock: GridLayout {
        id: cards

        property var block

        columns: 2
        columnSpacing: 12
        rowSpacing: 12

        Repeater {
            model: cards.block.items

            delegate: Rectangle {
                id: tile

                required property var modelData

                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.preferredWidth: 1
                implicitHeight: tileColumn.implicitHeight + 28
                radius: 10
                color: Theme.tableHeader
                border.color: Theme.border

                ColumnLayout {
                    id: tileColumn

                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: 14
                    spacing: 4

                    RowLayout {
                        spacing: 8

                        Rectangle {
                            implicitWidth: 8
                            implicitHeight: 8
                            radius: 4
                            color: Theme.danger
                        }
                        Label {
                            text: tile.modelData.title
                            color: Theme.text
                            font.pixelSize: 15
                            font.bold: true
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                    }
                    RichBlock {
                        text: tile.modelData.html
                        color: Theme.textMuted
                        Layout.fillWidth: true
                    }
                }
            }
        }
    }

    // Striped list of name / description rows
    component DefsBlock: Rectangle {
        id: defs

        property var block

        implicitHeight: defsColumn.implicitHeight
        radius: 10
        color: "transparent"
        border.color: Theme.border
        clip: true

        Column {
            id: defsColumn

            width: parent.width

            Repeater {
                model: defs.block.items

                delegate: Rectangle {
                    id: defRow

                    required property int index
                    required property var modelData

                    width: defsColumn.width
                    implicitHeight: Math.max(nameLabel.implicitHeight, valueText.implicitHeight) + 18
                    color: defRow.index % 2 === 0 ? Theme.tableHeader : Theme.surface
                    radius: defRow.index === 0 || defRow.index === defs.block.items.length - 1 ? 10 : 0

                    // Square off the inner corners of the first and last row
                    Rectangle {
                        visible: defs.block.items.length > 1
                                 && (defRow.index === 0 || defRow.index === defs.block.items.length - 1)
                        width: parent.width
                        height: 10
                        y: defRow.index === 0 ? parent.height - height : 0
                        color: parent.color
                    }

                    Label {
                        id: nameLabel

                        x: 16
                        width: Math.min(260, parent.width * 0.38)
                        anchors.verticalCenter: parent.verticalCenter
                        text: defRow.modelData.title
                        color: Theme.text
                        font.pixelSize: 14
                        font.bold: true
                        wrapMode: Text.WordWrap
                    }
                    RichBlock {
                        id: valueText

                        anchors.left: nameLabel.right
                        anchors.leftMargin: 16
                        anchors.right: parent.right
                        anchors.rightMargin: 16
                        anchors.verticalCenter: parent.verticalCenter
                        text: defRow.modelData.html
                    }
                }
            }
        }
    }

    // Coloured trust badge followed by text
    component TrustBlock: RowLayout {
        id: trust

        property var block

        spacing: 14

        Rectangle {
            Layout.preferredWidth: Math.max(112, badgeLabel.implicitWidth + 24)
            Layout.alignment: Qt.AlignTop
            implicitHeight: 28
            radius: 14
            color: window.variantColor(trust.block.variant)

            Label {
                id: badgeLabel

                anchors.centerIn: parent
                text: trust.block.title
                color: Theme.surface
                font.pixelSize: 12
                font.bold: true
                font.letterSpacing: 0.8
            }
        }
        RichBlock {
            text: trust.block.html
            Layout.fillWidth: true
            Layout.topMargin: 3
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Header band: logo, title and version
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: 88
            gradient: Gradient {
                orientation: Gradient.Horizontal
                GradientStop { position: 0.0; color: "#0F2A5C" }
                GradientStop { position: 1.0; color: "#1F5FBF" }
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 24
                anchors.rightMargin: 24
                spacing: 16

                Image {
                    source: Theme.logo
                    sourceSize: Qt.size(52, 52)
                    fillMode: Image.PreserveAspectFit
                    Layout.preferredWidth: 52
                    Layout.preferredHeight: 52
                }
                ColumnLayout {
                    spacing: 2
                    Layout.fillWidth: true

                    Label {
                        text: qsTr("%1 Help").arg(AppInfo.name)
                        color: "#FFFFFF"
                        font.pixelSize: 24
                        font.bold: true
                        Layout.fillWidth: true
                    }
                    Label {
                        text: qsTr("Windows Protector %1  ·  works fully offline").arg(AppInfo.versionText)
                        color: "#CFE4FF"
                        font.pixelSize: 13
                        Layout.fillWidth: true
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            // Contents: one entry per section
            Rectangle {
                Layout.preferredWidth: 220
                Layout.fillHeight: true
                color: Theme.tableHeader

                ColumnLayout {
                    anchors.fill: parent
                    anchors.topMargin: 18
                    anchors.bottomMargin: 8
                    spacing: 4

                    Label {
                        text: qsTr("CONTENTS")
                        color: Theme.textMuted
                        font.pixelSize: 11
                        font.bold: true
                        font.letterSpacing: 1.2
                        Layout.leftMargin: 20
                        Layout.bottomMargin: 6
                    }

                    ListView {
                        id: contents

                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        model: window.sections
                        currentIndex: sectionList.visibleSection
                        boundsBehavior: Flickable.StopAtBounds

                        delegate: ItemDelegate {
                            id: entry

                            required property int index
                            required property var modelData

                            width: ListView.view.width
                            text: entry.modelData.title
                            highlighted: ListView.isCurrentItem
                            leftPadding: 20
                            font.bold: highlighted
                            onClicked: sectionList.positionViewAtIndex(entry.index, ListView.Beginning)

                            // Long (translated) titles wrap; a Label also
                            // shows "&" as it is, not as a mnemonic
                            contentItem: Label {
                                text: entry.text
                                font: entry.font
                                color: Theme.text
                                wrapMode: Text.WordWrap
                                verticalAlignment: Text.AlignVCenter
                            }

                            // Accent bar of the current section
                            Rectangle {
                                visible: entry.highlighted
                                width: 3
                                height: parent.height - 12
                                anchors.left: parent.left
                                anchors.verticalCenter: parent.verticalCenter
                                radius: 1.5
                                color: Theme.accent
                            }
                        }
                    }
                }

                // Divider between contents and sections
                Rectangle {
                    anchors.right: parent.right
                    width: 1
                    height: parent.height
                    color: Theme.border
                }
            }

            // Sections, one card each
            ListView {
                id: sectionList

                // Index of the section at the top of the view
                readonly property int visibleSection: {
                    if (atYEnd && count > 0) {
                        return count - 1;
                    }
                    var index = indexAt(width / 2, contentY + 24);
                    return index < 0 ? 0 : index;
                }

                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 18
                topMargin: 22
                bottomMargin: 22
                model: window.sections
                boundsBehavior: Flickable.StopAtBounds

                ScrollBar.vertical: ScrollBar {
                    policy: ScrollBar.AlwaysOn
                }

                delegate: Rectangle {
                    id: card

                    required property int index
                    required property var modelData

                    x: 24
                    width: ListView.view.width - 48 - 12
                    implicitHeight: cardContent.implicitHeight + 48
                    radius: 14
                    color: Theme.surface
                    border.color: Theme.border

                    ColumnLayout {
                        id: cardContent

                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: 24
                        spacing: 14

                        RowLayout {
                            spacing: 12
                            Layout.bottomMargin: 2

                            // Section number badge
                            Rectangle {
                                implicitWidth: 32
                                implicitHeight: 32
                                radius: 16
                                color: Theme.accent

                                Label {
                                    anchors.centerIn: parent
                                    text: card.index + 1
                                    color: Theme.surface
                                    font.pixelSize: 14
                                    font.bold: true
                                }
                            }
                            Label {
                                text: card.modelData.title
                                color: Theme.text
                                font.pixelSize: 21
                                font.bold: true
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                        }

                        Repeater {
                            model: card.modelData.blocks

                            delegate: Loader {
                                id: blockLoader

                                required property var modelData

                                Layout.fillWidth: true
                                sourceComponent: {
                                    switch (blockLoader.modelData.type) {
                                    case "callout":
                                        return calloutComponent;
                                    case "cards":
                                        return cardsComponent;
                                    case "defs":
                                        return defsComponent;
                                    case "trust":
                                        return trustComponent;
                                    default:
                                        return richComponent;
                                    }
                                }

                                Component {
                                    id: richComponent
                                    RichBlock {
                                        text: blockLoader.modelData.html
                                    }
                                }
                                Component {
                                    id: calloutComponent
                                    CalloutBlock {
                                        block: blockLoader.modelData
                                    }
                                }
                                Component {
                                    id: cardsComponent
                                    CardsBlock {
                                        block: blockLoader.modelData
                                    }
                                }
                                Component {
                                    id: defsComponent
                                    DefsBlock {
                                        block: blockLoader.modelData
                                    }
                                }
                                Component {
                                    id: trustComponent
                                    TrustBlock {
                                        block: blockLoader.modelData
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Footer with the Close button
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: 64
            color: Theme.background

            Rectangle {
                width: parent.width
                height: 1
                color: Theme.border
            }

            Button {
                anchors.right: parent.right
                anchors.rightMargin: 20
                anchors.verticalCenter: parent.verticalCenter
                text: qsTr("Close")
                highlighted: true
                focus: true
                onClicked: window.close()
            }
        }
    }
}
