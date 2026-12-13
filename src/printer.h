#pragma once

#include <QString>
#include <QStringList>

namespace omalanscan {

// Returns CUPS/system printer names currently available on this host.
QStringList availablePrinters();

// Returns the system default printer name, or empty if none is configured.
QString defaultPrinterName();

// Renders an HTML audit report to a PDF file atomically via QPdfWriter + QSaveFile.
bool exportAuditPdfToFile(const QString &html,
                          const QString &filePath,
                          QString *errorOut = nullptr);

// Prints an HTML audit report directly to the named CUPS/system printer (or default if empty).
bool printAuditToPrinter(const QString &html,
                         const QString &printerName,
                         QString *errorOut = nullptr);

} // namespace omalanscan
