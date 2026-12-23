#pragma once

#include "audit.h"
#include "hostmodel.h"
#include "inventory.h"
#include "snmp.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

namespace sweep {

// Progressive export detail levels shared by the GUI Export menu and CLI.
enum class ExportLevel {
    Summary,     // Level 1: IP, Status, Hostname, MAC, Vendor, Ping
    Standard,    // Level 2: + Workgroup, New, Favorite, Services & Banners
    Diagnostics, // Level 3: + Duplicate IP conflicts & Loopback interfaces
    Full,        // Level 4: + LAN context, SIP ALG, Hardware/OS, Interfaces, LLDP & Wave 1/2 Audit
};

// Parses "summary", "standard", "diagnostics", or "full" (case-insensitive).
// Defaults to ExportLevel::Full when empty or unrecognized (sets *ok accordingly).
ExportLevel parseExportLevel(const QString &name, bool *ok = nullptr);

// Optional report branding stored locally on the user's machine (never hardcoded in Git).
struct ReportBranding {
    QString companyName;
    QString preparedBy;
    QString contactInfo;
    QString clientName; // Per-report client/site label (session-only; never carried to other clients)
    QString footerNote; // Optional confidentiality / classification line

    bool isEmpty() const {
        return companyName.trimmed().isEmpty()
            && preparedBy.trimmed().isEmpty()
            && contactInfo.trimmed().isEmpty()
            && clientName.trimmed().isEmpty()
            && footerNote.trimmed().isEmpty();
    }
};

// Canonical SNMP version label for report provenance ("v2c", "v3", or "none").
QString formatSnmpVersionLabel(SnmpVersion version);

// Scan-level metadata bundled into unified JSON, CSV, PDF, and Print audit reports.
struct ReportContext {
    QString appVersion = QStringLiteral("1.1.1");
    QString generatedAt; // ISO-8601 UTC (auto-populated if empty)
    QString range;
    int totalTargets = 0;
    bool activeArpAvailable = false;
    QString sipReflectorHost;
    QString sipAlgStatus; // "", "off", "on", "timeout"
    LanContextInfo lanContext;
    AuditProvenance provenance;
    AuditDriftSummary drift;
    QVector<Ipv6Neighbor> ipv6Neighbors;
    Wave2InfrastructureAudit wave2;
    QVector<AuditFinding> findings; // Auto-evaluated if empty when building reports
    ReportBranding branding;
};

// RFC 4180 CSV field escaping.
QString escapeCsvField(const QString &value);

// Builds a CSV report at the requested detail level (6, 11, 15, or 25 columns).
QByteArray buildComprehensiveCsv(const QVector<HostRecord> &hosts,
                                 ExportLevel level = ExportLevel::Full);

// Builds the unified Schema v2 JSON report at the requested detail level.
QJsonObject buildUnifiedReportJson(const ReportContext &context,
                                   const QVector<HostRecord> &hosts,
                                   ExportLevel level = ExportLevel::Full);

// Builds a print-ready HTML executive network audit report (for PDF export and CUPS printing).
QString buildAuditReportHtml(const ReportContext &context,
                             const QVector<HostRecord> &hosts);

} // namespace sweep
