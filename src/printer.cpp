#include "printer.h"

#include <QBuffer>
#include <QMarginsF>
#include <QPageLayout>
#include <QPageSize>
#include <QPdfWriter>
#include <QPrinter>
#include <QPrinterInfo>
#include <QSaveFile>
#include <QTextDocument>

namespace sweep {

QStringList availablePrinters() {
    return QPrinterInfo::availablePrinterNames();
}

QString defaultPrinterName() {
    const QPrinterInfo info = QPrinterInfo::defaultPrinter();
    return info.isNull() ? QString() : info.printerName();
}

bool exportAuditPdfToFile(const QString &html,
                          const QString &filePath,
                          QString *errorOut) {
    if (filePath.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("Output PDF path is empty.");
        return false;
    }

    QBuffer buffer;
    if (!buffer.open(QIODevice::WriteOnly)) {
        if (errorOut) *errorOut = QStringLiteral("Failed to allocate PDF buffer.");
        return false;
    }

    QPdfWriter writer(&buffer);
    writer.setTitle(QStringLiteral("Sweep Network Audit Report"));
    writer.setCreator(QStringLiteral("Sweep"));
    writer.setResolution(150);
    writer.setPageLayout(QPageLayout(
        QPageSize(QPageSize::Letter),
        QPageLayout::Landscape,
        QMarginsF(12.0, 12.0, 12.0, 12.0),
        QPageLayout::Millimeter));

    QTextDocument doc;
    doc.setHtml(html);
    doc.setPageSize(writer.pageLayout().paintRectPixels(writer.resolution()).size());
    doc.print(&writer);
    buffer.close();

    const QByteArray pdfBytes = buffer.data();
    if (pdfBytes.size() < 32 || !pdfBytes.startsWith("%PDF-")) {
        if (errorOut) *errorOut = QStringLiteral("PDF rendering produced invalid output.");
        return false;
    }

    QSaveFile out(filePath);
    out.setDirectWriteFallback(false);
    if (!out.open(QIODevice::WriteOnly)) {
        if (errorOut) *errorOut = out.errorString();
        return false;
    }
    if (out.write(pdfBytes) != pdfBytes.size() || !out.commit()) {
        if (errorOut) *errorOut = out.errorString();
        return false;
    }
    return true;
}

bool printAuditToPrinter(const QString &html,
                         const QString &printerName,
                         QString *errorOut) {
    const QString requested = printerName.trimmed();
    QPrinterInfo info = requested.isEmpty()
        ? QPrinterInfo::defaultPrinter()
        : QPrinterInfo::printerInfo(requested);

    if (info.isNull()) {
        if (!requested.isEmpty()) {
            if (errorOut) {
                *errorOut = QStringLiteral("Printer '%1' not found.").arg(requested);
            }
            return false;
        }
        const QStringList all = QPrinterInfo::availablePrinterNames();
        if (all.isEmpty()) {
            if (errorOut) {
                *errorOut = QStringLiteral("No printers configured. Use Save as PDF instead.");
            }
            return false;
        }
        info = QPrinterInfo::printerInfo(all.first());
    }

    QPrinter printer(info, QPrinter::HighResolution);
    printer.setDocName(QStringLiteral("Sweep Network Audit Report"));
    printer.setPageLayout(QPageLayout(
        QPageSize(QPageSize::Letter),
        QPageLayout::Landscape,
        QMarginsF(12.0, 12.0, 12.0, 12.0),
        QPageLayout::Millimeter));

    if (!printer.isValid()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Printer '%1' is unavailable.").arg(info.printerName());
        }
        return false;
    }

    QTextDocument doc;
    doc.setHtml(html);
    doc.print(&printer);
    return true;
}

} // namespace sweep
