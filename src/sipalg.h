#pragma once

#include <QByteArray>
#include <QString>
#include <atomic>
#include <cstdint>

namespace sweep {

enum class SipAlgStatus {
    Off,      // Echoed payload matches sent local IP & port (no SIP ALG rewrite)
    On,       // Echoed payload was modified by NAT / SIP ALG
    Timeout   // No reply within timeout or unreachable
};

// Constructs a minimal mock SIP OPTIONS request with SDP carrying localIp/localPort
// in Via, Contact, and SDP c=IN IP4 headers.
QByteArray buildSipOptionsPayload(const QString &localIp,
                                  uint16_t localPort,
                                  const QString &reflectorIp,
                                  uint16_t reflectorPort = 5060);

// Compares echoed raw bytes against sent SIP OPTIONS payload.
SipAlgStatus evaluateSipAlgReply(const QByteArray &sentPayload,
                                 const QByteArray &receivedPayload);

// Sends a raw UDP SIP OPTIONS packet to reflectorHost:reflectorPort and waits up
// to timeoutMs (default 2000 ms) for an exact echo reply.
SipAlgStatus checkSipAlg(const QString &reflectorHost,
                         uint16_t reflectorPort = 5060,
                         int timeoutMs = 2000,
                         const std::atomic<bool> *cancel = nullptr);

}  // namespace sweep
