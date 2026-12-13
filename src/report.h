#pragma once

#include "hostmodel.h"
#include "inventory.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

namespace omalanscan {

// Progressive export detail levels shared by the GUI Export menu and CLI.
enum class ExportLevel {
    Summary,     // Level 1: IP, Status, Hostname, MAC, Vendor, Ping
    Standard,    // Level 2: + Workgroup, New, Favorite, Services & Banners
    Diagnostics, // Level 3: + Duplicate IP conflicts & Loopback interfaces
    Full,        // Level 4: + LAN context, SIP ALG, Hardware/OS, Interfaces & LLDP
};

// Parses "summary", "standard", "diagnostics", or "full" (case-insensitive).
// Defaults to ExportLevel::Full when empty or unrecognized (sets *ok accordingly).
ExportLevel parseExportLevel(const QString &name, bool *ok = nullptr);

// Scan-level metadata bundled into unified JSON and CSV exports.
struct ReportContext {
    QString appVersion = QStringLiteral("0.2.0");
    QString generatedAt; // ISO-8601 UTC (auto-populated if empty)
    QString range;
    int totalTargets = 0;
    bool activeArpAvailable = false;
    QString sipReflectorHost;
    QString sipAlgStatus; // "", "off", "on", "timeout"
    LanContextInfo lanContext;
};

// RFC 4180 CSV field escaping.
QString escapeCsvField(const QString &value);

// Builds a CSV report at the requested detail level (6, 11, 15, or 21 columns).
QByteArray buildComprehensiveCsv(const QVector<HostRecord> &hosts,
                                 ExportLevel level = ExportLevel::Full);

// Builds the unified JSON report at the requested detail level.
QJsonObject buildUnifiedReportJson(const ReportContext &context,
                                   const QVector<HostRecord> &hosts,
                                   ExportLevel level = ExportLevel::Full);

} // namespace omalanscan
