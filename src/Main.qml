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
    title: "Sweep"
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property bool typing: rangeField.activeFocus || filterField.activeFocus || sipReflectorField.activeFocus || profilesDialog.opened || modulesDialog.opened || printDialog.opened || auditFindingsDialog.opened
    readonly property bool showMacColumn: win.width >= 860
    readonly property bool showVendorColumn: win.width >= 660
    readonly property color surfaceColor: theme.colors.lighter_background || theme.background
    readonly property color altRowColor: Qt.alpha(theme.foreground, theme.light ? 0.055 : 0.065)
    readonly property color borderColor: theme.colors.selection || theme.foreground
    readonly property color mutedColor: Qt.alpha(theme.foreground, 0.72)
    readonly property color errorColor: theme.colors.red || theme.colors.color1 || "#f38ba8"
    readonly property color onlineColor: theme.colors.green || theme.colors.color2 || theme.accent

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

    function focusHostByIp(ip) {
        if (!ip || ip.length === 0)
            return
        function findIndex() {
            for (let i = 0; i < backend.hosts.count; ++i) {
                const h = backend.hosts.get(i)
                if (h && h.ip === ip)
                    return i
            }
            return -1
        }
        let idx = findIndex()
        if (idx < 0 && backend.filterText.length > 0) {
            backend.filterText = ""
            idx = findIndex()
        }
        if (idx >= 0) {
            hostList.currentIndex = idx
            win.expandedIp = ip
            hostList.positionViewAtIndex(idx, ListView.Contain)
        }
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
        if (backend.noticeKind === "printed")
            return qsTr("Sent audit report to %1").arg(backend.noticeArg)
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
        if (backend.noticeKind === "baselineReset")
            return qsTr("Baseline cleared for this network")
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
        sequence: "M"
        enabled: !win.typing && !help.opened
        onActivated: modulesDialog.open()
    }
    Shortcut {
        sequence: "Ctrl+E"
        enabled: !help.opened && (backend.aliveCount > 0 || backend.hosts.count > 0)
        onActivated: backend.exportCsv()
    }
    Shortcut {
        sequence: "Ctrl+J"
        enabled: !help.opened && (backend.aliveCount > 0 || backend.hosts.count > 0)
        onActivated: backend.exportJson()
    }
    Shortcut {
        sequence: "Ctrl+Shift+P"
        enabled: !help.opened && (backend.aliveCount > 0 || backend.hosts.count > 0)
        onActivated: backend.exportPdf()
    }
    Shortcut {
        sequence: "Ctrl+P"
        enabled: !help.opened && (backend.aliveCount > 0 || backend.hosts.count > 0)
        onActivated: {
            backend.refreshPrinters()
            printDialog.open()
        }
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
                        placeholderText: qsTr("Target ranges (e.g. 192.168.1.0/24, 10.10.0.10)")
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
                        visible: backend.detectedSubnets.length > 0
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
                        text: qsTr("Export ▾")
                        enabled: backend.aliveCount > 0 || backend.hosts.count > 0
                        Material.roundedScale: theme.radius
                        focusPolicy: Qt.NoFocus
                        onClicked: exportMenu.open()

                        Menu {
                            id: exportMenu
                            objectName: "exportMenu"
                            x: win.rightToLeft ? 0 : exportButton.width - width
                            y: exportButton.height + 4
                            width: 340
                            background: Rectangle {
                                color: theme.background
                                border.color: win.borderColor
                                radius: theme.radius
                            }

                            MenuItem {
                                objectName: "exportSummaryItem"
                                implicitHeight: 48
                                onTriggered: backend.exportCsv("summary")
                                contentItem: ColumnLayout {
                                    spacing: 2
                                    LayoutMirroring.enabled: win.rightToLeft
                                    LayoutMirroring.childrenInherit: true
                                    Label {
                                        text: qsTr("1. Quick Summary (.csv)")
                                        font.bold: true
                                        font.pixelSize: 13
                                        color: theme.foreground
                                    }
                                    Label {
                                        text: qsTr("IP, Status, Hostname, MAC, Vendor, Ping")
                                        font.pixelSize: 11
                                        color: win.mutedColor
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                            }

                            MenuItem {
                                objectName: "exportStandardItem"
                                implicitHeight: 48
                                onTriggered: backend.exportCsv("standard")
                                contentItem: ColumnLayout {
                                    spacing: 2
                                    LayoutMirroring.enabled: win.rightToLeft
                                    LayoutMirroring.childrenInherit: true
                                    Label {
                                        text: qsTr("2. Standard Scan (.csv)")
                                        font.bold: true
                                        font.pixelSize: 13
                                        color: theme.foreground
                                    }
                                    Label {
                                        text: qsTr("+ Workgroup, New/Favorite, Services & Banners")
                                        font.pixelSize: 11
                                        color: win.mutedColor
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                            }

                            MenuItem {
                                objectName: "exportDiagnosticsItem"
                                implicitHeight: 48
                                onTriggered: backend.exportCsv("diagnostics")
                                contentItem: ColumnLayout {
                                    spacing: 2
                                    LayoutMirroring.enabled: win.rightToLeft
                                    LayoutMirroring.childrenInherit: true
                                    Label {
                                        text: qsTr("3. Network Diagnostics (.csv)")
                                        font.bold: true
                                        font.pixelSize: 13
                                        color: theme.foreground
                                    }
                                    Label {
                                        text: qsTr("+ Duplicate IP Conflicts & Loopbacks")
                                        font.pixelSize: 11
                                        color: win.mutedColor
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                            }

                            MenuItem {
                                objectName: "exportFullAuditItem"
                                implicitHeight: 48
                                onTriggered: backend.exportJson("full")
                                contentItem: ColumnLayout {
                                    spacing: 2
                                    LayoutMirroring.enabled: win.rightToLeft
                                    LayoutMirroring.childrenInherit: true
                                    Label {
                                        text: qsTr("4. Full LAN Audit (.json)")
                                        font.bold: true
                                        font.pixelSize: 13
                                        color: theme.accent
                                    }
                                    Label {
                                        text: qsTr("+ LAN context, Hardware/OS, Interfaces, LLDP & SIP ALG")
                                        font.pixelSize: 11
                                        color: win.mutedColor
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                            }

                            MenuSeparator {}

                            MenuItem {
                                objectName: "exportPdfItem"
                                implicitHeight: 48
                                onTriggered: backend.exportPdf()
                                contentItem: ColumnLayout {
                                    spacing: 2
                                    LayoutMirroring.enabled: win.rightToLeft
                                    LayoutMirroring.childrenInherit: true
                                    Label {
                                        text: qsTr("5. Audit Report (.pdf)")
                                        font.bold: true
                                        font.pixelSize: 13
                                        color: theme.foreground
                                    }
                                    Label {
                                        text: qsTr("Printable executive PDF with Wave 1 & Wave 2 findings")
                                        font.pixelSize: 11
                                        color: win.mutedColor
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                            }

                            MenuItem {
                                objectName: "printAuditItem"
                                implicitHeight: 48
                                onTriggered: {
                                    backend.refreshPrinters()
                                    printDialog.open()
                                }
                                contentItem: ColumnLayout {
                                    spacing: 2
                                    LayoutMirroring.enabled: win.rightToLeft
                                    LayoutMirroring.childrenInherit: true
                                    Label {
                                        text: qsTr("Print Audit Report…")
                                        font.bold: true
                                        font.pixelSize: 13
                                        color: theme.foreground
                                    }
                                    Label {
                                        text: qsTr("Send formatted audit report to a printer or PDF")
                                        font.pixelSize: 11
                                        color: win.mutedColor
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                            }
                        }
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

                Button {
                    id: modulesButton
                    objectName: "modulesButton"
                    text: qsTr("Modules")
                    Material.roundedScale: theme.radius
                    focusPolicy: Qt.NoFocus
                    onClicked: modulesDialog.open()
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
                    Layout.fillWidth: true
                    Layout.minimumWidth: 140
                    Layout.preferredWidth: 260
                    Layout.maximumWidth: 280
                    text: backend.sipReflectorHost
                    placeholderText: qsTr("SIP reflector host/IP (UDP 5060)")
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
                        required property bool hasDuplicateIp
                        required property string duplicateSummary
                        required property string duplicateTimestamp
                        required property string duplicateMethod
                        required property bool hasLoopbacks
                        required property var loopbacks
                        required property string loopbackSummary
                        required property bool hasHardwareInfo
                        required property string hardwareOs
                        required property string modelSerial
                        required property string uptime
                        required property string location
                        required property string interfacesSummary
                        required property var lldpNeighbors
                        required property string lldpSummary
                        required property string tlsSummary
                        required property string smbSummary
                        required property string ipv6Summary
                        required property string switchPort
                        required property bool hasAuditWarning

                        readonly property bool selected: ListView.isCurrentItem
                        readonly property bool expanded: win.expandedIp === ip

                        width: ListView.view.width
                        height: rowColumn.implicitHeight + 12
                        radius: Math.min(4, theme.radius)
                        color: selected ? win.borderColor : (index % 2 === 1 ? win.altRowColor : "transparent")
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

                                        Rectangle {
                                            visible: hostRow.hasDuplicateIp
                                            Layout.preferredWidth: dupBadgeLabel.implicitWidth + 10
                                            Layout.preferredHeight: 18
                                            radius: Math.min(3, theme.radius)
                                            color: Qt.alpha(win.errorColor, 0.22)
                                            border.width: 1
                                            border.color: win.errorColor

                                            Label {
                                                id: dupBadgeLabel
                                                anchors.centerIn: parent
                                                text: qsTr("DUP IP")
                                                color: win.errorColor
                                                font.pixelSize: 10
                                                font.bold: true
                                            }
                                        }

                                        Rectangle {
                                            visible: hostRow.hasLoopbacks
                                            Layout.preferredWidth: loBadgeLabel.implicitWidth + 10
                                            Layout.preferredHeight: 18
                                            radius: Math.min(3, theme.radius)
                                            color: Qt.alpha(theme.accent, 0.18)
                                            border.width: 1
                                            border.color: theme.accent

                                            Label {
                                                id: loBadgeLabel
                                                anchors.centerIn: parent
                                                text: qsTr("LO")
                                                color: theme.accent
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

                                Rectangle {
                                    visible: hostRow.hasDuplicateIp
                                    Layout.fillWidth: true
                                    implicitHeight: dupDetailLabel.implicitHeight + 12
                                    radius: Math.min(4, theme.radius)
                                    color: Qt.alpha(win.errorColor, 0.14)
                                    border.width: 1
                                    border.color: win.errorColor

                                    Label {
                                        id: dupDetailLabel
                                        anchors.fill: parent
                                        anchors.margins: 6
                                        wrapMode: Text.Wrap
                                        color: win.errorColor
                                        font.pixelSize: 12
                                        text: qsTr("Duplicate IP conflict (%1): %2 — %3")
                                            .arg(hostRow.duplicateMethod)
                                            .arg(hostRow.duplicateSummary)
                                            .arg(hostRow.duplicateTimestamp)
                                    }
                                }

                                ColumnLayout {
                                    visible: hostRow.hasLoopbacks
                                    Layout.fillWidth: true
                                    spacing: 2

                                    Label {
                                        text: qsTr("Loopback interfaces:")
                                        color: win.mutedColor
                                        font.pixelSize: 12
                                        font.bold: true
                                    }

                                    Repeater {
                                        model: hostRow.loopbacks
                                        delegate: Label {
                                            required property var modelData
                                            Layout.fillWidth: true
                                            wrapMode: Text.Wrap
                                            font.family: "monospace"
                                            font.pixelSize: 12
                                            color: theme.foreground
                                            text: modelData.summary + " [" + modelData.source + "]"
                                        }
                                    }
                                }

                                ColumnLayout {
                                    visible: hostRow.hasHardwareInfo
                                    Layout.fillWidth: true
                                    spacing: 2

                                    Label {
                                        visible: hostRow.hardwareOs.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        color: win.mutedColor
                                        font.pixelSize: 12
                                        text: qsTr("Hardware / OS: %1").arg(hostRow.hardwareOs)
                                    }

                                    Label {
                                        visible: hostRow.modelSerial.length > 0 || hostRow.uptime.length > 0 || hostRow.location.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        color: win.mutedColor
                                        font.pixelSize: 12
                                        text: {
                                            var parts = []
                                            if (hostRow.modelSerial.length > 0)
                                                parts.push(hostRow.modelSerial)
                                            if (hostRow.uptime.length > 0)
                                                parts.push(qsTr("Uptime: %1").arg(hostRow.uptime))
                                            if (hostRow.location.length > 0)
                                                parts.push(qsTr("Location: %1").arg(hostRow.location))
                                            return parts.join("  ·  ")
                                        }
                                    }

                                    Label {
                                        visible: hostRow.interfacesSummary.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: win.mutedColor
                                        text: qsTr("Interfaces: %1").arg(hostRow.interfacesSummary)
                                    }

                                    Label {
                                        visible: hostRow.lldpSummary.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: theme.accent
                                        text: qsTr("LLDP: %1").arg(hostRow.lldpSummary)
                                    }
                                }

                                ColumnLayout {
                                    visible: hostRow.tlsSummary.length > 0 || hostRow.smbSummary.length > 0 || hostRow.ipv6Summary.length > 0 || hostRow.switchPort.length > 0
                                    Layout.fillWidth: true
                                    spacing: 2

                                    Label {
                                        visible: hostRow.tlsSummary.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: hostRow.hasAuditWarning ? win.errorColor : win.mutedColor
                                        text: qsTr("TLS: %1").arg(hostRow.tlsSummary)
                                    }

                                    Label {
                                        visible: hostRow.smbSummary.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: win.mutedColor
                                        text: qsTr("SMB: %1").arg(hostRow.smbSummary)
                                    }

                                    Label {
                                        visible: hostRow.ipv6Summary.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: win.mutedColor
                                        text: qsTr("IPv6: %1").arg(hostRow.ipv6Summary)
                                    }

                                    Label {
                                        visible: hostRow.switchPort.length > 0
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.family: "monospace"
                                        font.pixelSize: 12
                                        color: theme.accent
                                        text: qsTr("Switch port: %1").arg(hostRow.switchPort)
                                    }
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
                        objectName: "auditFindingsStatusLabel"
                        visible: backend.auditFindingCount > 0
                        text: {
                            const lang = translator.language
                            void lang
                            return qsTr("%Ln audit findings", "", backend.auditFindingCount)
                        }
                        color: theme.accent
                        font.bold: true
                        font.pixelSize: 12
                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: auditFindingsDialog.open()
                        }
                    }

                    Label {
                        objectName: "duplicateStatusLabel"
                        visible: backend.duplicateCount > 0
                        text: {
                            const lang = translator.language
                            void lang
                            return qsTr("%Ln duplicate IPs", "", backend.duplicateCount)
                        }
                        color: win.errorColor
                        font.bold: true
                        font.pixelSize: 12
                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: backend.filterText = (backend.filterText === "duplicate" ? "" : "duplicate")
                        }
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
                    { keys: "M", action: qsTr("Configure scan modules and SNMP") },
                    { keys: "W", action: qsTr("Send Wake-on-LAN to selected host") },
                    { keys: "C", action: qsTr("Copy selected IP address") },
                    { keys: "Ctrl+E", action: qsTr("Export results to CSV") },
                    { keys: "Ctrl+J", action: qsTr("Export full LAN report to JSON") },
                    { keys: "Ctrl+Shift+P", action: qsTr("Export network audit to PDF") },
                    { keys: "Ctrl+P", action: qsTr("Print network audit report") },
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
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 11
                text: qsTr("Save named presets of target ranges and custom TCP ports for quick reuse.")
            }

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
                placeholderText: qsTr("Target ranges (e.g. 192.168.1.0/24, 10.10.0.10)")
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

    // Scan modules (Duplicate IP & Loopback Detection) and SNMP credentials dialog.
    Dialog {
        id: modulesDialog
        objectName: "modulesDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Scan Modules & SNMP")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        ColumnLayout {
            implicitWidth: 500
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            ScrollView {
                Layout.preferredWidth: 500
                Layout.maximumWidth: 500
                Layout.preferredHeight: Math.min(modulesCol.implicitHeight, Math.max(260, win.height - 200))
                clip: true
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                ColumnLayout {
                    id: modulesCol
                    width: 484
                    spacing: 6
                    LayoutMirroring.enabled: win.rightToLeft
                    LayoutMirroring.childrenInherit: true

                Label {
                    text: qsTr("Network Audit Waves")
                    color: win.mutedColor
                    font.bold: true
                    font.pixelSize: 12
                }

                CheckBox {
                    objectName: "auditWave1CheckBox"
                    text: qsTr("Wave 1 Audit — Security Posture & Baseline Drift")
                    checked: backend.auditWave1
                    onToggled: backend.auditWave1 = checked
                }

                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: win.mutedColor
                    font.pixelSize: 11
                    text: qsTr("Audits TLS certificates (expiry, self-signed, legacy TLS), SSH/FTP/SMB2 banners & signing, UDP DNS/NTP, IPv6 neighbors, baseline drift, and risk findings.")
                }

                CheckBox {
                    objectName: "auditWave2CheckBox"
                    text: qsTr("Wave 2 Audit — Infrastructure & Switch Deep Dive")
                    checked: backend.auditWave2
                    onToggled: backend.auditWave2 = checked
                }

                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: win.mutedColor
                    font.pixelSize: 11
                    text: qsTr("Checks gateway & DNS health, probes for rogue DHCP servers, and walks SNMP switch CAM (port-to-MAC), VLANs, routing tables, and CDP neighbors.")
                }

                CheckBox {
                    objectName: "freshScanCheckBox"
                    text: qsTr("Fresh scan (ignore saved baseline)")
                    checked: backend.freshScan
                    onToggled: backend.freshScan = checked
                }

                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: win.mutedColor
                    font.pixelSize: 11
                    text: qsTr("Baselines are automatically scoped per network (gateway MAC + subnet). Enable fresh scan for a clean report with no drift alerts.")
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8

                    Label {
                        Layout.fillWidth: true
                        color: win.mutedColor
                        font.pixelSize: 11
                        text: backend.currentBaselineCount > 0
                            ? qsTr("Saved baseline for this network: %Ln hosts", "", backend.currentBaselineCount)
                            : qsTr("No saved baseline for this network")
                    }

                    Button {
                        objectName: "resetBaselineButton"
                        text: qsTr("Reset baseline")
                        enabled: backend.currentBaselineCount > 0
                        flat: true
                        Material.roundedScale: theme.radius
                        onClicked: backend.resetCurrentBaseline()
                    }
                }

                Label {
                    text: qsTr("Duplicate IP Detection")
                    color: win.mutedColor
                    font.bold: true
                    font.pixelSize: 12
                }

            Label {
                Layout.fillWidth: true
                Layout.maximumWidth: 480
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 11
                text: qsTr("Flags multiple MACs claiming the same IPv4. Passive ARP and MAC flapping run automatically; Active ARP sends raw probes (uses CAP_NET_RAW if granted).")
            }

            CheckBox {
                objectName: "dupIpCheckBox"
                text: qsTr("Detect duplicate IPv4 addresses (ARP / flapping / SNMP)")
                checked: backend.detectDuplicateIps
                onToggled: backend.detectDuplicateIps = checked
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                CheckBox {
                    text: qsTr("Active ARP probes")
                    enabled: backend.detectDuplicateIps
                    checked: backend.activeArpProbe
                    onToggled: backend.activeArpProbe = checked
                }

                CheckBox {
                    text: qsTr("ICMP broadcast probe")
                    enabled: backend.detectDuplicateIps
                    checked: backend.icmpBroadcastProbe
                    onToggled: backend.icmpBroadcastProbe = checked
                }
            }

            Label {
                text: qsTr("Loopback Detection")
                color: win.mutedColor
                font.bold: true
                font.pixelSize: 12
            }

            Label {
                Layout.fillWidth: true
                Layout.maximumWidth: 480
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 11
                text: qsTr("Discovers internal loopbacks (lo, lo0, Loopback0) via SNMP IF-MIB or locally. Enable SSH fallback to query remote Linux/router hosts over key-based SSH.")
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                CheckBox {
                    objectName: "loopbackCheckBox"
                    text: qsTr("Detect loopback interfaces (SNMP / local)")
                    checked: backend.detectLoopbacks
                    onToggled: backend.detectLoopbacks = checked
                }

                CheckBox {
                    text: qsTr("SSH fallback")
                    enabled: backend.detectLoopbacks
                    checked: backend.loopbackSshFallback
                    onToggled: backend.loopbackSshFallback = checked
                }
            }

            TextField {
                visible: backend.detectLoopbacks && backend.loopbackSshFallback
                Layout.fillWidth: true
                text: backend.sshUsername
                placeholderText: qsTr("SSH username (optional)")
                selectByMouse: true
                onTextEdited: backend.sshUsername = text
            }

            Label {
                visible: backend.detectLoopbacks && backend.loopbackSshFallback
                Layout.fillWidth: true
                Layout.maximumWidth: 480
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 11
                text: qsTr("Leave blank to use your current Linux username. Uses non-interactive key auth (BatchMode=yes).")
            }

            Label {
                text: qsTr("SNMP Credentials (Optional)")
                color: win.mutedColor
                font.bold: true
                font.pixelSize: 12
            }

            CheckBox {
                text: qsTr("Collect hardware, OS, interfaces & LLDP inventory (SNMP)")
                checked: backend.collectSnmpInventory
                onToggled: backend.collectSnmpInventory = checked
            }

            ComboBox {
                id: snmpVersionCombo
                objectName: "snmpVersionCombo"
                Layout.fillWidth: true
                Material.roundedScale: theme.radius
                model: [qsTr("SNMP disabled"), "SNMPv2c", "SNMPv3"]
                currentIndex: backend.snmpVersion === "2c" ? 1 : (backend.snmpVersion === "3" ? 2 : 0)
                onActivated: {
                    backend.snmpVersion = currentIndex === 1 ? "2c" : (currentIndex === 2 ? "3" : "none")
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.maximumWidth: 480
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 11
                text: backend.snmpVersion === "2c"
                    ? qsTr("Enter the read-only community string configured on your router, switch, or host (commonly \"public\").")
                    : backend.snmpVersion === "3"
                        ? qsTr("Enter the device's USM read-only username. Choose SHA/SHA256/MD5 + passphrase for authNoPriv, or leave auth blank for noAuthNoPriv.")
                        : qsTr("Optional. Add read-only SNMP credentials to walk switch/router ARP tables and query remote loopback interfaces.")
            }

            TextField {
                visible: backend.snmpVersion === "2c"
                Layout.fillWidth: true
                text: backend.snmpCommunity
                placeholderText: qsTr("SNMPv2c community string (e.g. public)")
                selectByMouse: true
                onTextEdited: backend.snmpCommunity = text
            }

            TextField {
                visible: backend.snmpVersion === "3"
                Layout.fillWidth: true
                text: backend.snmpUsername
                placeholderText: qsTr("SNMPv3 username")
                selectByMouse: true
                onTextEdited: backend.snmpUsername = text
            }

            RowLayout {
                visible: backend.snmpVersion === "3"
                Layout.fillWidth: true
                spacing: 8

                ComboBox {
                    Layout.preferredWidth: 140
                    Material.roundedScale: theme.radius
                    model: [qsTr("No auth"), "SHA", "SHA256", "MD5"]
                    currentIndex: {
                        const p = backend.snmpAuthProtocol.toUpperCase()
                        if (p === "SHA" || p === "SHA1") return 1
                        if (p === "SHA256") return 2
                        if (p === "MD5") return 3
                        return 0
                    }
                    onActivated: backend.snmpAuthProtocol = currentIndex === 0 ? "" : currentText
                }

                TextField {
                    Layout.fillWidth: true
                    text: backend.snmpAuthPassphrase
                    echoMode: TextInput.Password
                    placeholderText: qsTr("SNMPv3 auth passphrase (optional)")
                    selectByMouse: true
                    onTextEdited: backend.snmpAuthPassphrase = text
                }
            }

                }
            }

            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                Button {
                    text: qsTr("Close")
                    Material.roundedScale: theme.radius
                    onClicked: modulesDialog.close()
                }
            }
        }
    }

    // Print / Save PDF dialog for the full network audit report (with optional local branding).
    Dialog {
        id: printDialog
        objectName: "printDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Print & Brand Audit Report")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        ColumnLayout {
            implicitWidth: 500
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                Layout.maximumWidth: 500
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 12
                text: qsTr("Add optional branding (stored locally on this machine) before printing or saving the executive PDF audit report.")
            }

            Label {
                text: qsTr("Report Branding (Optional)")
                color: win.mutedColor
                font.bold: true
                font.pixelSize: 12
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                TextField {
                    objectName: "brandCompanyField"
                    Layout.fillWidth: true
                    text: backend.brandCompany
                    placeholderText: qsTr("Company / Organization")
                    selectByMouse: true
                    onTextEdited: backend.brandCompany = text
                }

                TextField {
                    objectName: "brandClientField"
                    Layout.fillWidth: true
                    text: backend.brandClient
                    placeholderText: qsTr("Client / Site (this report only)")
                    selectByMouse: true
                    onTextEdited: backend.brandClient = text
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                TextField {
                    objectName: "brandPreparedByField"
                    Layout.fillWidth: true
                    text: backend.brandPreparedBy
                    placeholderText: qsTr("Prepared by (optional)")
                    selectByMouse: true
                    onTextEdited: backend.brandPreparedBy = text
                }

                TextField {
                    objectName: "brandContactField"
                    Layout.fillWidth: true
                    text: backend.brandContact
                    placeholderText: qsTr("Contact / Website (optional)")
                    selectByMouse: true
                    onTextEdited: backend.brandContact = text
                }
            }

            TextField {
                objectName: "brandFooterField"
                Layout.fillWidth: true
                text: backend.brandFooter
                placeholderText: qsTr("Footer / Confidentiality note (optional)")
                selectByMouse: true
                onTextEdited: backend.brandFooter = text
            }

            Label {
                text: qsTr("Printer")
                color: win.mutedColor
                font.bold: true
                font.pixelSize: 12
            }

            ComboBox {
                id: printerCombo
                objectName: "printerCombo"
                Layout.fillWidth: true
                Material.roundedScale: theme.radius
                enabled: backend.availablePrinters.length > 0
                model: backend.availablePrinters.length > 0
                    ? backend.availablePrinters
                    : [qsTr("No system printers detected")]
                currentIndex: {
                    if (backend.availablePrinters.length === 0)
                        return 0
                    const idx = backend.availablePrinters.indexOf(backend.defaultPrinter)
                    return idx >= 0 ? idx : 0
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Button {
                    objectName: "clearBrandingButton"
                    text: qsTr("Clear branding")
                    flat: true
                    enabled: backend.brandCompany.length > 0
                        || backend.brandClient.length > 0
                        || backend.brandPreparedBy.length > 0
                        || backend.brandContact.length > 0
                        || backend.brandFooter.length > 0
                    Material.roundedScale: theme.radius
                    onClicked: backend.clearBranding()
                }

                Item { Layout.fillWidth: true }

                Button {
                    objectName: "printDialogPdfButton"
                    text: qsTr("Save as PDF…")
                    Material.roundedScale: theme.radius
                    onClicked: {
                        printDialog.close()
                        backend.exportPdf()
                    }
                }

                Button {
                    text: qsTr("Close")
                    Material.roundedScale: theme.radius
                    onClicked: printDialog.close()
                }

                Button {
                    objectName: "printDialogConfirmButton"
                    text: qsTr("Print")
                    highlighted: true
                    enabled: backend.availablePrinters.length > 0
                    Material.roundedScale: theme.radius
                    onClicked: {
                        if (backend.printAuditReport(printerCombo.currentText))
                            printDialog.close()
                    }
                }
            }
        }
    }

    // Audit Findings dialog listing all prioritized network & host findings.
    Dialog {
        id: auditFindingsDialog
        objectName: "auditFindingsDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        title: qsTr("Audit Findings")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        ColumnLayout {
            implicitWidth: 560
            spacing: 12
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                color: win.mutedColor
                font.pixelSize: 12
                text: backend.auditFindings.length > 0
                    ? qsTr("Prioritized security, drift, and infrastructure findings from the latest scan. Click a host finding to jump to that device.")
                    : qsTr("No audit findings reported.")
            }

            Flickable {
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(420, Math.max(80, findingsCol.implicitHeight + 8))
                contentWidth: width
                contentHeight: findingsCol.implicitHeight
                clip: true
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                ColumnLayout {
                    id: findingsCol
                    width: parent.width - 12
                    spacing: 8
                    LayoutMirroring.enabled: win.rightToLeft
                    LayoutMirroring.childrenInherit: true

                    Repeater {
                        model: backend.auditFindings
                        delegate: Rectangle {
                            id: findingCard
                            required property var modelData
                            readonly property bool isCritical: modelData.severity === "critical"
                            readonly property bool isWarning: modelData.severity === "warning"
                            readonly property bool hasHost: modelData.hostIp && modelData.hostIp.length > 0
                            readonly property color badgeColor: isCritical
                                ? win.errorColor
                                : (isWarning ? (theme.colors.yellow || theme.accent) : theme.accent)

                            Layout.fillWidth: true
                            implicitHeight: findingContent.implicitHeight + 16
                            radius: Math.max(4, theme.radius)
                            color: win.altRowColor
                            border.width: 1
                            border.color: isCritical ? Qt.alpha(win.errorColor, 0.55) : Qt.alpha(win.borderColor, 0.6)

                            MouseArea {
                                anchors.fill: parent
                                enabled: findingCard.hasHost
                                cursorShape: findingCard.hasHost ? Qt.PointingHandCursor : Qt.ArrowCursor
                                onClicked: {
                                    const ip = findingCard.modelData.hostIp
                                    auditFindingsDialog.close()
                                    win.focusHostByIp(ip)
                                }
                            }

                            ColumnLayout {
                                id: findingContent
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.top: parent.top
                                anchors.margins: 8
                                spacing: 4
                                LayoutMirroring.enabled: win.rightToLeft
                                LayoutMirroring.childrenInherit: true

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 8

                                    Rectangle {
                                        implicitHeight: 20
                                        implicitWidth: sevLabel.implicitWidth + 12
                                        radius: 4
                                        color: Qt.alpha(findingCard.badgeColor, 0.22)
                                        border.width: 1
                                        border.color: findingCard.badgeColor
                                        Label {
                                            id: sevLabel
                                            anchors.centerIn: parent
                                            text: findingCard.modelData.severity.toUpperCase()
                                            color: findingCard.badgeColor
                                            font.bold: true
                                            font.pixelSize: 10
                                        }
                                    }

                                    Label {
                                        Layout.fillWidth: true
                                        text: findingCard.modelData.title
                                        color: theme.foreground
                                        font.bold: true
                                        font.pixelSize: 13
                                        wrapMode: Text.Wrap
                                    }

                                    Label {
                                        visible: findingCard.hasHost
                                        text: findingCard.modelData.hostIp
                                        color: theme.accent
                                        font.family: "monospace"
                                        font.bold: true
                                        font.pixelSize: 12
                                    }
                                }

                                Label {
                                    Layout.fillWidth: true
                                    visible: findingCard.modelData.detail && findingCard.modelData.detail.length > 0
                                    text: findingCard.modelData.detail
                                    color: win.mutedColor
                                    font.pixelSize: 12
                                    wrapMode: Text.Wrap
                                }
                            }
                        }
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Button {
                    text: qsTr("Save as PDF…")
                    enabled: backend.aliveCount > 0 || backend.hosts.count > 0
                    Material.roundedScale: theme.radius
                    onClicked: {
                        auditFindingsDialog.close()
                        backend.exportPdf()
                    }
                }

                Item { Layout.fillWidth: true }

                Button {
                    text: qsTr("Close")
                    Material.roundedScale: theme.radius
                    onClicked: auditFindingsDialog.close()
                }
            }
        }
    }
}
