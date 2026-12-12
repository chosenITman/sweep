import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 1080
    height: 680
    minimumWidth: 520
    minimumHeight: 420
    visible: true
    title: "Omalanscan"
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property bool typing: rangeField.activeFocus || filterField.activeFocus || sipReflectorField.activeFocus || profilesDialog.opened
    readonly property bool showMacColumn: win.width >= 860
    readonly property bool showVendorColumn: win.width >= 660
    readonly property color surfaceColor: theme.colors.lighter_background || theme.background
    readonly property color borderColor: theme.colors.selection || theme.foreground
    readonly property color mutedColor: Qt.alpha(theme.foreground, 0.72)
    readonly property color errorColor: theme.colors.red || theme.accent
    readonly property color onlineColor: theme.colors.green || theme.accent

    property string expandedIp: ""

    function currentHost() {
        if (hostList.currentIndex < 0 || hostList.currentIndex >= hostList.count)
            return null
        return backend.hosts.get(hostList.currentIndex)
    }

    function toggleExpandCurrent() {
        const host = currentHost()
        if (!host || !host.ip)
            return
        win.expandedIp = (win.expandedIp === host.ip) ? "" : host.ip
    }

    function formattedStatus() {
        const lang = translator.language
        void lang
        if (backend.lastError.length > 0)
            return backend.lastError
        if (backend.scanning)
            return qsTr("Scanning %1… (%2/%3)")
                .arg(backend.targetRange)
                .arg(backend.scannedCount)
                .arg(backend.totalCount)
        if (backend.noticeKind === "complete")
            return backend.newCount > 0
                ? qsTr("Scan complete — %Ln new", "", backend.newCount)
                : qsTr("Scan complete")
        if (backend.noticeKind === "stopped")
            return qsTr("Scan stopped")
        if (backend.noticeKind === "wol")
            return qsTr("Wake-on-LAN sent to %1").arg(backend.noticeArg)
        if (backend.noticeKind === "copied")
            return qsTr("Copied %1").arg(backend.noticeArg)
        if (backend.noticeKind === "exported")
            return qsTr("Exported %1").arg(backend.noticeArg)
        if (backend.noticeKind === "favorited")
            return qsTr("Saved %1 to favorites").arg(backend.noticeArg)
        if (backend.noticeKind === "unfavorited")
            return qsTr("Removed %1 from favorites").arg(backend.noticeArg)
        if (backend.noticeKind === "profileSaved")
            return qsTr("Saved profile %1").arg(backend.noticeArg)
        if (backend.noticeKind === "profileLoaded")
            return qsTr("Loaded profile %1").arg(backend.noticeArg)
        if (backend.noticeKind === "profileDeleted")
            return qsTr("Deleted profile %1").arg(backend.noticeArg)
        return qsTr("Ready")
    }

    // Single-key shortcuts are disabled while a text field has focus so typing
    // into the range or filter inputs never triggers actions.
    Shortcut { sequence: "?"; enabled: !win.typing; onActivated: help.opened ? help.close() : help.open() }
    Shortcut { sequence: "Q"; enabled: !win.typing && !help.opened; onActivated: Qt.quit() }
    Shortcut { sequence: "Space"; enabled: !win.typing && !help.opened; onActivated: backend.toggleScan() }
    Shortcut { sequence: "/"; enabled: !win.typing && !help.opened; onActivated: { filterField.forceActiveFocus(); filterField.selectAll() } }
    Shortcut { sequence: "Up"; enabled: !win.typing && !help.opened && hostList.count > 0; onActivated: hostList.decrementCurrentIndex() }
    Shortcut { sequence: "Down"; enabled: !win.typing && !help.opened && hostList.count > 0; onActivated: hostList.incrementCurrentIndex() }
    Shortcut { sequence: "Return"; enabled: !win.typing && !help.opened && hostList.count > 0; onActivated: win.toggleExpandCurrent() }
    Shortcut {
        sequence: "W"
        enabled: !win.typing && !help.opened && hostList.count > 0
        onActivated: {
            const host = win.currentHost()
            if (host && host.hasMac)
                backend.sendWakeOnLan(host.mac)
        }
    }
    Shortcut {
        sequence: "C"
        enabled: !win.typing && !help.opened && hostList.count > 0
        onActivated: {
            const host = win.currentHost()
            if (host && host.ip)
                backend.copyText(host.ip)
        }
    }
    Shortcut {
        sequence: "S"
        enabled: !win.typing && !help.opened && hostList.count > 0
        onActivated: {
            const host = win.currentHost()
            if (host && host.ip)
                backend.toggleFavorite(host.ip)
        }
    }
    Shortcut {
        sequence: "F"
        enabled: !win.typing && !help.opened
        onActivated: backend.toggleFavoritesOnly()
    }
    Shortcut {
        sequence: "P"
        enabled: !win.typing && !help.opened
        onActivated: profilesDialog.open()
    }
    Shortcut {
        sequence: "Ctrl+E"
        enabled: !help.opened && (backend.aliveCount > 0 || backend.hosts.count > 0)
        onActivated: backend.exportCsv()
    }
    Shortcut {
        sequence: "Escape"
        enabled: !help.opened
        onActivated: {
            if (win.typing) {
                contentRoot.forceActiveFocus()
            } else if (win.expandedIp.length > 0) {
                win.expandedIp = ""
            } else if (backend.filterText.length > 0) {
                backend.filterText = ""
            }
        }
    }

    Item {
        id: contentRoot
        anchors.fill: parent
        focus: true
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            spacing: 0

            // Top scan controls bar.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 78
                color: win.surfaceColor

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    anchors.topMargin: 8
                    anchors.bottomMargin: 4
                    spacing: 12

                    TextField {
                        id: rangeField
                        objectName: "rangeField"
                        Layout.fillWidth: true
                        Layout.minimumWidth: 120
                        text: backend.targetRange
                        placeholderText: qsTr("Target range (e.g. 192.168.1.0/24)")
                        selectByMouse: true
                        onTextEdited: backend.targetRange = text
                        onAccepted: {
                            backend.targetRange = text
                            contentRoot.forceActiveFocus()
                            backend.startScan()
                        }
                    }

                    ComboBox {
                        id: subnetPicker
                        objectName: "subnetPicker"
                        visible: backend.detectedSubnets.length > 1
                        Layout.preferredWidth: 168
                        model: backend.detectedSubnets
                        Material.roundedScale: theme.radius
                        onActivated: {
                            backend.targetRange = currentText
                            contentRoot.forceActiveFocus()
                        }
                    }

                    Button {
                        id: scanButton
                        objectName: "scanButton"
                        text: backend.scanning ? qsTr("Stop") : qsTr("Scan")
                        highlighted: true
                        Material.roundedScale: theme.radius
                        focusPolicy: Qt.NoFocus
                        Layout.preferredWidth: 112
                        onClicked: {
                            backend.targetRange = rangeField.text
                            contentRoot.forceActiveFocus()
                            backend.toggleScan()
                        }
                        contentItem: Label {
                            text: scanButton.text
                            font: scanButton.font
                            color: theme.accentForeground
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                    }

                    Button {
                        id: exportButton
                        objectName: "exportButton"
                        text: qsTr("Export CSV")
                        enabled: backend.aliveCount > 0 || backend.hosts.count > 0
                        Material.roundedScale: theme.radius
                        focusPolicy: Qt.NoFocus
                        onClicked: backend.exportCsv()
                    }
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: win.borderColor
                    opacity: 0.45
                }
            }

            // Thin scan progress bar directly below the scan bar.
            ProgressBar {
                objectName: "scanProgress"
                Layout.fillWidth: true
                Layout.preferredHeight: backend.scanning ? 4 : 0
                visible: backend.scanning
                from: 0
                to: 1
                value: backend.progress
            }

            // Live filter bar and host counter.
            RowLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.topMargin: 8
                Layout.bottomMargin: 8
                spacing: 12

                TextField {
                    id: filterField
                    objectName: "filterField"
                    Layout.fillWidth: true
                    text: backend.filterText
                    placeholderText: qsTr("Filter hosts (IP, name, MAC, vendor, service, new)")
                    selectByMouse: true
                    onTextEdited: backend.filterText = text
                    onAccepted: contentRoot.forceActiveFocus()
                }

                Button {
                    id: favoritesFilterButton
                    objectName: "favoritesFilterButton"
                    text: backend.favoritesOnly ? qsTr("★ Favorites") : qsTr("☆ Favorites")
                    highlighted: backend.favoritesOnly
                    Material.roundedScale: theme.radius
                    focusPolicy: Qt.NoFocus
                    onClicked: backend.toggleFavoritesOnly()
                    contentItem: Label {
                        text: favoritesFilterButton.text
                        font: favoritesFilterButton.font
                        color: favoritesFilterButton.highlighted ? theme.accentForeground : theme.foreground
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    id: profilesButton
                    objectName: "profilesButton"
                    text: backend.activeProfile.length > 0 ? backend.activeProfile : qsTr("Profiles")
                    Material.roundedScale: theme.radius
                    focusPolicy: Qt.NoFocus
                    onClicked: profilesDialog.open()
                }

                Label {
                    objectName: "hostCountLabel"
                    text: {
                        const lang = translator.language
                        void lang
                        return qsTr("%Ln hosts", "", backend.hosts.count)
                    }
                    color: win.mutedColor
                    font.bold: true
                }
            }

            // Minimal SIP ALG detector bar (UDP 5060 reflector check).
            RowLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 8
                spacing: 10

                TextField {
                    id: sipReflectorField
                    objectName: "sipReflectorField"
                    Layout.preferredWidth: 210
                    text: backend.sipReflectorHost
                    placeholderText: qsTr("SIP reflector IP (UDP 5060)")
                    selectByMouse: true
                    onTextEdited: backend.sipReflectorHost = text
                    onAccepted: {
                        backend.sipReflectorHost = text
                        contentRoot.forceActiveFocus()
                        backend.checkSipAlg(text)
                    }
                }

                Button {
                    id: sipAlgButton
                    objectName: "sipAlgButton"
                    text: backend.sipAlgChecking ? qsTr("Checking…") : qsTr("Check SIP ALG")
                    enabled: !backend.sipAlgChecking && sipReflectorField.text.trim().length > 0
                    Material.roundedScale: theme.radius
                    focusPolicy: Qt.NoFocus
                    onClicked: {
                        backend.sipReflectorHost = sipReflectorField.text
                        contentRoot.forceActiveFocus()
                        backend.checkSipAlg(sipReflectorField.text)
                    }
                }

                Rectangle {
                    id: sipAlgBadge
                    objectName: "sipAlgBadge"
                    visible: backend.sipAlgState === "off" || backend.sipAlgState === "on" || backend.sipAlgState === "timeout"
                    implicitHeight: 28
                    implicitWidth: sipAlgBadgeLabel.implicitWidth + 20
                    radius: Math.max(4, theme.radius)
                    color: backend.sipAlgState === "off"
                        ? Qt.alpha(win.onlineColor, 0.20)
                        : backend.sipAlgState === "on"
                            ? Qt.alpha(win.errorColor, 0.22)
                            : Qt.alpha(theme.foreground, 0.14)
                    border.width: 1
                    border.color: backend.sipAlgState === "off"
                        ? win.onlineColor
                        : backend.sipAlgState === "on"
                            ? win.errorColor
                            : win.mutedColor

                    Label {
                        id: sipAlgBadgeLabel
                        objectName: "sipAlgBadgeLabel"
                        anchors.centerIn: parent
                        font.pixelSize: 12
                        font.bold: true
                        color: backend.sipAlgState === "off"
                            ? win.onlineColor
                            : backend.sipAlgState === "on"
                                ? win.errorColor
                                : win.mutedColor
                        text: backend.sipAlgState === "off"
                            ? "SIP ALG: OFF"
                            : backend.sipAlgState === "on"
                                ? "SIP ALG: ON"
                                : "TIMEOUT"
                    }
                }

                Item { Layout.fillWidth: true }
            }

            // Column headers.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 34
                color: win.surfaceColor

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 28
                    anchors.rightMargin: 20
                    spacing: 12

                    Label {
                        Layout.minimumWidth: 140
                        Layout.preferredWidth: 140
                        Layout.maximumWidth: 140
                        text: qsTr("IP")
                        color: win.mutedColor
                        font.bold: true
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        clip: true
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 150
                        text: qsTr("Hostname")
                        color: win.mutedColor
                        font.bold: true
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        clip: true
                    }
                    Label {
                        visible: win.showMacColumn
                        Layout.minimumWidth: 148
                        Layout.preferredWidth: 148
                        Layout.maximumWidth: 148
                        text: qsTr("MAC")
                        color: win.mutedColor
                        font.bold: true
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        clip: true
                    }
                    Label {
                        visible: win.showVendorColumn
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 170
                        text: qsTr("Vendor")
                        color: win.mutedColor
                        font.bold: true
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        clip: true
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 150
                        text: qsTr("Services")
                        color: win.mutedColor
                        font.bold: true
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        clip: true
                    }
                    Label {
                        Layout.minimumWidth: 52
                        Layout.preferredWidth: 52
                        Layout.maximumWidth: 52
                        text: qsTr("Ping")
                        color: win.mutedColor
                        font.bold: true
                        font.pixelSize: 12
                        horizontalAlignment: Text.AlignRight
                        elide: Text.ElideRight
                        clip: true
                    }
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: win.borderColor
                    opacity: 0.45
                }
            }

            // Discovered host list + empty state.
            Item {
                Layout.fillWidth: true
                Layout.fillHeight: true

                ListView {
                    id: hostList
                    objectName: "hostList"
                    anchors.fill: parent
                    anchors.margins: 8
                    clip: true
                    spacing: 4
                    model: backend.hosts
                    boundsBehavior: Flickable.StopAtBounds

                    delegate: Rectangle {
                        id: hostRow
                        required property int index
                        required property string ip
                        required property string hostname
                        required property string mac
                        required property string vendor
                        required property string workgroup
                        required property int latencyMs
                        required property var services
                        required property string serviceSummary
                        required property bool hasMac
                        required property bool online
                        required property bool favorite
                        required property bool newlyDiscovered

                        readonly property bool selected: ListView.isCurrentItem
                        readonly property bool expanded: win.expandedIp === ip

                        width: ListView.view.width
                        height: rowColumn.implicitHeight + 12
                        radius: Math.min(4, theme.radius)
                        color: selected ? win.borderColor : (index % 2 === 1 ? win.surfaceColor : "transparent")
                        border.width: expanded ? 1 : 0
                        border.color: theme.accent

                        ColumnLayout {
                            id: rowColumn
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.topMargin: 6
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 8

                            // Primary host summary line.
                            Item {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 32

                                MouseArea {
                                    anchors.fill: parent
                                    onClicked: {
                                        hostList.currentIndex = hostRow.index
                                        contentRoot.forceActiveFocus()
                                    }
                                    onDoubleClicked: {
                                        hostList.currentIndex = hostRow.index
                                        win.toggleExpandCurrent()
                                    }
                                }

                                RowLayout {
                                    anchors.fill: parent
                                    spacing: 12

                                    Rectangle {
                                        Layout.minimumWidth: 8
                                        Layout.preferredWidth: 8
                                        Layout.maximumWidth: 8
                                        Layout.preferredHeight: 8
                                        radius: 4
                                        color: hostRow.online ? win.onlineColor : "transparent"
                                        border.width: hostRow.online ? 0 : 2
                                        border.color: win.mutedColor
                                    }

                                    Label {
                                        Layout.minimumWidth: 132
                                        Layout.preferredWidth: 132
                                        Layout.maximumWidth: 132
                                        text: hostRow.favorite ? "★ " + hostRow.ip : hostRow.ip
                                        font.family: "monospace"
                                        font.bold: true
                                        color: hostRow.online ? (hostRow.favorite ? theme.accent : theme.foreground) : win.mutedColor
                                        elide: Text.ElideRight
                                        clip: true
                                    }

                                    RowLayout {
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        Layout.preferredWidth: 150
                                        spacing: 6
                                        clip: true

                                        Label {
                                            Layout.fillWidth: true
                                            Layout.minimumWidth: 0
                                            text: hostRow.hostname.length > 0 ? hostRow.hostname : "—"
                                            color: hostRow.hostname.length > 0 ? theme.foreground : win.mutedColor
                                            elide: Text.ElideRight
                                            clip: true
                                        }

                                        Rectangle {
                                            visible: hostRow.newlyDiscovered
                                            Layout.preferredWidth: newBadgeLabel.implicitWidth + 10
                                            Layout.preferredHeight: 18
                                            radius: Math.min(3, theme.radius)
                                            color: theme.accent

                                            Label {
                                                id: newBadgeLabel
                                                anchors.centerIn: parent
                                                text: qsTr("NEW")
                                                color: theme.accentForeground
                                                font.pixelSize: 10
                                                font.bold: true
                                            }
                                        }
                                    }

                                    Label {
                                        visible: win.showMacColumn
                                        Layout.minimumWidth: 148
                                        Layout.preferredWidth: 148
                                        Layout.maximumWidth: 148
                                        text: hostRow.mac.length > 0 ? hostRow.mac : "—"
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: hostRow.mac.length > 0 ? theme.foreground : win.mutedColor
                                        elide: Text.ElideRight
                                        clip: true
                                    }

                                    Label {
                                        visible: win.showVendorColumn
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        Layout.preferredWidth: 170
                                        text: hostRow.vendor.length > 0 ? hostRow.vendor : "—"
                                        color: hostRow.vendor.length > 0 ? theme.foreground : win.mutedColor
                                        elide: Text.ElideRight
                                        clip: true
                                    }

                                    Label {
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        Layout.preferredWidth: 150
                                        text: hostRow.serviceSummary.length > 0 ? hostRow.serviceSummary : "—"
                                        color: hostRow.serviceSummary.length > 0 ? theme.accent : win.mutedColor
                                        elide: Text.ElideRight
                                        clip: true
                                    }

                                    Label {
                                        Layout.minimumWidth: 52
                                        Layout.preferredWidth: 52
                                        Layout.maximumWidth: 52
                                        text: {
                                            const lang = translator.language
                                            void lang
                                            if (!hostRow.online)
                                                return qsTr("Offline")
                                            return hostRow.latencyMs >= 0 ? qsTr("%1 ms").arg(hostRow.latencyMs) : "—"
                                        }
                                        color: win.mutedColor
                                        horizontalAlignment: Text.AlignRight
                                        elide: Text.ElideRight
                                        clip: true
                                    }
                                }
                            }

                            // Expandable detail & one-click action drawer.
                            ColumnLayout {
                                objectName: hostRow.expanded ? "expandedDrawer" : ""
                                visible: hostRow.expanded
                                Layout.fillWidth: true
                                Layout.leftMargin: 20
                                Layout.bottomMargin: 4
                                spacing: 8

                                Label {
                                    visible: (!win.showMacColumn && hostRow.mac.length > 0)
                                        || (!win.showVendorColumn && hostRow.vendor.length > 0)
                                    Layout.fillWidth: true
                                    text: hostRow.mac.length > 0 && hostRow.vendor.length > 0
                                        ? hostRow.mac + "  ·  " + hostRow.vendor
                                        : (hostRow.mac.length > 0 ? hostRow.mac : hostRow.vendor)
                                    color: win.mutedColor
                                    font.pixelSize: 12
                                    elide: Text.ElideRight
                                }

                                Label {
                                    visible: hostRow.workgroup.length > 0
                                    text: qsTr("Workgroup: %1").arg(hostRow.workgroup)
                                    color: win.mutedColor
                                    font.pixelSize: 12
                                }

                                Flow {
                                    Layout.fillWidth: true
                                    spacing: 8

                                    Repeater {
                                        model: hostRow.services
                                        delegate: Button {
                                            required property var modelData
                                            text: modelData.detail && modelData.detail.length > 0
                                                ? modelData.name + " :" + modelData.port + " (" + modelData.detail + ")"
                                                : modelData.name + " :" + modelData.port
                                            Material.roundedScale: theme.radius
                                            focusPolicy: Qt.NoFocus
                                            onClicked: backend.openService(modelData.name, hostRow.ip, modelData.port)
                                        }
                                    }

                                    Label {
                                        visible: !hostRow.services || hostRow.services.length === 0
                                        text: qsTr("No open services detected")
                                        color: win.mutedColor
                                        font.pixelSize: 12
                                    }
                                }

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 8

                                    Button {
                                        objectName: hostRow.expanded ? "favoriteButton" : ""
                                        text: hostRow.favorite ? qsTr("★ Unfavorite") : qsTr("☆ Favorite")
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: backend.toggleFavorite(hostRow.ip)
                                    }

                                    Button {
                                        text: qsTr("Copy IP")
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: backend.copyText(hostRow.ip)
                                    }

                                    Button {
                                        visible: hostRow.hasMac
                                        text: qsTr("Copy MAC")
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: backend.copyText(hostRow.mac)
                                    }

                                    Button {
                                        visible: hostRow.hasMac
                                        text: qsTr("Wake-on-LAN")
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: backend.sendWakeOnLan(hostRow.mac)
                                    }

                                    Item { Layout.fillWidth: true }
                                }
                            }
                        }
                    }
                }

                // Empty state message so the pane is never blank.
                Label {
                    objectName: "emptyStateLabel"
                    anchors.centerIn: parent
                    width: Math.min(parent.width - 64, 520)
                    visible: hostList.count === 0
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.Wrap
                    color: win.mutedColor
                    font.pixelSize: 16
                    text: {
                        if (backend.scanning)
                            return qsTr("Scanning %1… (%2/%3)")
                                .arg(backend.targetRange)
                                .arg(backend.scannedCount)
                                .arg(backend.totalCount)
                        if (backend.favoritesOnly && backend.filterText.length === 0)
                            return qsTr("No favorite hosts yet — press S to save a host")
                        if (backend.aliveCount > 0 || backend.favoriteCount > 0)
                            return qsTr("No hosts match your filter")
                        return qsTr("Press Space or click Scan to discover devices on your LAN")
                    }
                }
            }

            // Bottom status bar.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 34
                color: win.surfaceColor

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    height: 1
                    color: win.borderColor
                    opacity: 0.45
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 12

                    Label {
                        objectName: "statusLabel"
                        Layout.fillWidth: true
                        text: win.formattedStatus()
                        color: backend.lastError.length > 0 ? win.errorColor : win.mutedColor
                        horizontalAlignment: Text.AlignLeft
                        elide: Text.ElideRight
                        font.pixelSize: 12
                    }

                    Label {
                        text: qsTr("? Shortcuts")
                        color: win.mutedColor
                        font.pixelSize: 12
                    }
                }
            }
        }
    }

    // Keyboard shortcuts overlay.
    Popup {
        id: help
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Repeater {
                model: [
                    { keys: "Space", action: qsTr("Start or stop scan") },
                    { keys: "/", action: qsTr("Focus filter") },
                    { keys: "Up / Down", action: qsTr("Move selection") },
                    { keys: "Enter", action: qsTr("Expand or collapse host") },
                    { keys: "S", action: qsTr("Toggle favorite on selected host") },
                    { keys: "F", action: qsTr("Show favorites only") },
                    { keys: "P", action: qsTr("Manage scan profiles and ports") },
                    { keys: "W", action: qsTr("Send Wake-on-LAN to selected host") },
                    { keys: "C", action: qsTr("Copy selected IP address") },
                    { keys: "Ctrl+E", action: qsTr("Export results to CSV") },
                    { keys: "?", action: qsTr("Show or hide shortcuts") },
                    { keys: "Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 84
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                    }
                    Label { text: modelData.action }
                }
            }
        }
    }

    // Scan profiles and custom TCP port list dialog.
    Dialog {
        id: profilesDialog
        objectName: "profilesDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Scan Profiles & Ports")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        onOpened: {
            profileNameField.text = backend.activeProfile
            profileRangeField.text = backend.targetRange
            profilePortsField.text = backend.customPorts
            profilePortsField.forceActiveFocus()
        }

        ColumnLayout {
            implicitWidth: 460
            spacing: 12
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                visible: backend.profileNames.length > 0
                text: qsTr("Saved profiles")
                color: win.mutedColor
                font.bold: true
                font.pixelSize: 12
            }

            ColumnLayout {
                visible: backend.profileNames.length > 0
                Layout.fillWidth: true
                spacing: 4

                Repeater {
                    model: backend.profileNames
                    delegate: RowLayout {
                        required property string modelData
                        Layout.fillWidth: true
                        spacing: 8

                        Button {
                            id: profileItemButton
                            Layout.fillWidth: true
                            text: modelData
                            highlighted: backend.activeProfile === modelData
                            Material.roundedScale: theme.radius
                            onClicked: {
                                backend.selectProfile(modelData)
                                profileNameField.text = backend.activeProfile
                                profileRangeField.text = backend.targetRange
                                profilePortsField.text = backend.customPorts
                            }
                            contentItem: Label {
                                text: profileItemButton.text
                                font: profileItemButton.font
                                color: profileItemButton.highlighted ? theme.accentForeground : theme.foreground
                                horizontalAlignment: Text.AlignLeft
                                verticalAlignment: Text.AlignVCenter
                                elide: Text.ElideRight
                            }
                        }

                        Button {
                            text: qsTr("Delete")
                            Material.roundedScale: theme.radius
                            onClicked: backend.deleteProfile(modelData)
                        }
                    }
                }
            }

            TextField {
                id: profileNameField
                objectName: "profileNameField"
                Layout.fillWidth: true
                placeholderText: qsTr("Profile name (e.g. Homelab)")
                selectByMouse: true
            }

            TextField {
                id: profileRangeField
                objectName: "profileRangeField"
                Layout.fillWidth: true
                placeholderText: qsTr("Target range (e.g. 192.168.1.0/24)")
                selectByMouse: true
            }

            TextField {
                id: profilePortsField
                objectName: "profilePortsField"
                Layout.fillWidth: true
                placeholderText: qsTr("TCP ports (e.g. 80, 443, 22, 8006, Forgejo:3000)")
                selectByMouse: true
                onAccepted: {
                    backend.customPorts = profilePortsField.text
                    profilesDialog.close()
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Button {
                    text: qsTr("Reset defaults")
                    Material.roundedScale: theme.radius
                    onClicked: {
                        backend.resetDefaultPorts()
                        profilePortsField.text = backend.customPorts
                    }
                }

                Item { Layout.fillWidth: true }

                Button {
                    text: qsTr("Apply ports")
                    Material.roundedScale: theme.radius
                    onClicked: {
                        backend.targetRange = profileRangeField.text
                        backend.customPorts = profilePortsField.text
                        profilesDialog.close()
                    }
                }

                Button {
                    id: saveProfileButton
                    objectName: "saveProfileButton"
                    text: qsTr("Save profile")
                    highlighted: true
                    enabled: profileNameField.text.trim().length > 0
                    Material.roundedScale: theme.radius
                    onClicked: {
                        if (backend.saveProfile(profileNameField.text, profileRangeField.text, profilePortsField.text))
                            profilesDialog.close()
                    }
                    contentItem: Label {
                        text: saveProfileButton.text
                        font: saveProfileButton.font
                        color: saveProfileButton.enabled ? theme.accentForeground : win.mutedColor
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    text: qsTr("Close")
                    Material.roundedScale: theme.radius
                    onClicked: profilesDialog.close()
                }
            }
        }
    }
}
