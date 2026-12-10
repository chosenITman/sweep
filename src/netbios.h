#pragma once

#include <QByteArray>
#include <QString>
#include <QtGlobal>

#include <optional>

namespace omalanscan {

// Host identity returned by an RFC 1002 NetBIOS NBSTAT (UDP port 137) query.
struct NetBiosInfo {
    QString hostName;
    QString workgroup;
};

// Builds a 50-byte NetBIOS Node Status Request (NBSTAT) for the wildcard name "*".
QByteArray buildNetBiosStatusRequest(quint16 transactionId = 0x1337);

// Decodes a NetBIOS NBSTAT UDP response packet.
// If expectedTransactionId != 0, rejects packets whose transaction ID does not match.
bool parseNetBiosStatusResponse(const QByteArray &packet, quint16 expectedTransactionId, NetBiosInfo *out);

// Sends a native UDP NBSTAT query to <ipv4HostOrder>:137 with a non-blocking socket
// and bounded poll() timeout. Safe to call from worker threads.
std::optional<NetBiosInfo> queryNetBiosName(quint32 ipv4HostOrder, int timeoutMs = 400);

} // namespace omalanscan
