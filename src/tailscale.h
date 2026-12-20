#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtGlobal>

namespace sweep {

struct TailscalePeer {
    QString ip;
    quint32 ipValue = 0;
    QString hostname;
    QString os;
    bool online = false;
    bool isSelf = false;
};

// Returns true if a target token explicitly requests the local Tailscale tailnet
// ("tailscale", "100.*", or "100.64.0.0/10").
bool isTailscaleTargetToken(const QString &token);

// Returns true if an IPv4 address falls inside RFC 6598 / Tailscale CGNAT space (100.64.0.0/10).
bool isTailscaleIpv4(quint32 ipHostOrder);

// Default Unix domain socket path for tailscaled's LocalAPI.
QString defaultTailscaleSocketPath();

// Lightweight check whether tailscaled's local Unix socket exists.
bool isTailscaleSocketAvailable(const QString &socketPath = {});

// Pure parser for tailscaled's /localapi/v0/status JSON response.
bool parseTailscaleStatusJson(const QByteArray &jsonBytes,
                              QVector<TailscalePeer> *outPeers,
                              QString *errorOut = nullptr);

// Queries tailscaled natively over its Unix domain socket (QLocalSocket) without
// invoking any external CLI tool.
bool queryTailscalePeers(QVector<TailscalePeer> *outPeers,
                         QString *errorOut = nullptr,
                         const QString &socketPath = {},
                         int timeoutMs = 1500);

} // namespace sweep
