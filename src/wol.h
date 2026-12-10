#pragma once

#include <QByteArray>
#include <QString>
#include <QtGlobal>

namespace omalanscan {

// Builds a standard 102-byte Wake-on-LAN magic packet:
// 6 bytes of 0xFF followed by 16 repetitions of the 6-byte target MAC address.
// Returns an empty QByteArray if the MAC address is invalid or all-zero.
QByteArray buildWakeOnLanPacket(const QString &mac);

// Broadcasts a Wake-on-LAN magic packet over UDP (default 255.255.255.255:9).
// On failure, populates errorOut (when non-null) and returns false.
bool sendWakeOnLan(const QString &mac, const QString &broadcastIp = QStringLiteral("255.255.255.255"),
                   quint16 port = 9, QString *errorOut = nullptr);

} // namespace omalanscan
