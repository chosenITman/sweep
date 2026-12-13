#include "hostmodel.h"

#include <QStringList>

#include <algorithm>

namespace omalanscan {

bool HostRecord::hasService(const QString &serviceName) const {
    for (const ServiceInfo &svc : services) {
        if (svc.name.compare(serviceName, Qt::CaseInsensitive) == 0) {
            return true;
        }
    }
    return false;
}

QString HostRecord::serviceSummary() const {
    QStringList names;
    names.reserve(services.size());
    for (const ServiceInfo &svc : services) {
        names.append(svc.name);
    }
    return names.join(QStringLiteral(", "));
}

QString HostRecord::serviceDetailsSummary() const {
    QStringList parts;
    parts.reserve(services.size());
    for (const ServiceInfo &svc : services) {
        if (!svc.detail.isEmpty()) {
            parts.append(QStringLiteral("%1:%2 (%3)").arg(svc.name).arg(svc.port).arg(svc.detail));
        } else if (svc.port > 0) {
            parts.append(QStringLiteral("%1:%2").arg(svc.name).arg(svc.port));
        } else {
            parts.append(svc.name);
        }
    }
    return parts.join(QStringLiteral("; "));
}

QString HostRecord::duplicateSummary() const {
    if (!hasDuplicateIp || duplicateMacs.isEmpty()) {
        return {};
    }
    QStringList parts;
    parts.reserve(duplicateMacs.size());
    for (const MacVendorEntry &entry : duplicateMacs) {
        if (!entry.vendor.isEmpty()) {
            parts.append(QStringLiteral("%1 (%2)").arg(entry.mac, entry.vendor));
        } else {
            parts.append(entry.mac);
        }
    }
    return parts.join(QStringLiteral(" vs "));
}

QString HostRecord::loopbackSummary() const {
    if (loopbacks.isEmpty()) {
        return {};
    }
    QStringList parts;
    parts.reserve(loopbacks.size());
    for (const LoopbackInterface &iface : loopbacks) {
        QStringList addrs;
        for (const LoopbackAddress &a : iface.addresses) {
            if (!a.netmask.isEmpty()) {
                addrs.append(a.netmask.startsWith(QLatin1Char('/'))
                                 ? (a.address + a.netmask)
                                 : QStringLiteral("%1/%2").arg(a.address, a.netmask));
            } else {
                addrs.append(a.address);
            }
        }
        const QString addrText = addrs.isEmpty() ? QStringLiteral("no IP") : addrs.join(QStringLiteral(", "));
        parts.append(QStringLiteral("%1 (%2): %3").arg(iface.name, iface.status, addrText));
    }
    return parts.join(QStringLiteral("; "));
}

QString HostRecord::modelSerialSummary() const {
    QStringList parts;
    if (!systemInfo.model.isEmpty()) {
        parts.append(systemInfo.model);
    }
    if (!systemInfo.serialNumber.isEmpty()) {
        parts.append(QStringLiteral("S/N %1").arg(systemInfo.serialNumber));
    }
    return parts.join(QStringLiteral(" · "));
}

QString HostRecord::interfacesSummary() const {
    if (interfaces.isEmpty()) {
        return {};
    }
    int upCount = 0;
    QStringList activeDetails;
    for (const NetworkInterfaceSummary &iface : interfaces) {
        if (iface.operStatus == QLatin1String("up")) {
            ++upCount;
            if (activeDetails.size() < 6) {
                QString item = iface.name.isEmpty() ? QStringLiteral("if%1").arg(iface.ifIndex) : iface.name;
                if (iface.speedMbps > 0) {
                    item.append(iface.speedMbps >= 1000 && iface.speedMbps % 1000 == 0
                                    ? QStringLiteral(" %1G").arg(iface.speedMbps / 1000)
                                    : QStringLiteral(" %1M").arg(iface.speedMbps));
                }
                activeDetails.append(item);
            }
        }
    }
    QString summary = QStringLiteral("%1 total (%2 up)").arg(interfaces.size()).arg(upCount);
    if (!activeDetails.isEmpty()) {
        summary.append(QStringLiteral(": ") + activeDetails.join(QStringLiteral(", ")));
        if (upCount > activeDetails.size()) {
            summary.append(QStringLiteral("…"));
        }
    }
    return summary;
}

QString HostRecord::lldpSummary() const {
    if (lldpNeighbors.isEmpty()) {
        return {};
    }
    QStringList parts;
    parts.reserve(lldpNeighbors.size());
    for (const LldpNeighbor &n : lldpNeighbors) {
        const QString remote = !n.remoteSysName.isEmpty() ? n.remoteSysName : n.remoteChassisId;
        const QString rPort = !n.remotePortDesc.isEmpty() ? n.remotePortDesc : n.remotePortId;
        if (!rPort.isEmpty()) {
            parts.append(QStringLiteral("%1 -> %2 (%3)").arg(n.localPort, remote, rPort));
        } else {
            parts.append(QStringLiteral("%1 -> %2").arg(n.localPort, remote));
        }
    }
    return parts.join(QStringLiteral("; "));
}

QString HostRecord::tlsSummary() const {
    if (tlsCerts.isEmpty()) {
        return {};
    }
    QStringList parts;
    for (const TlsCertInfo &c : tlsCerts) {
        QString s = QStringLiteral(":%1 %2 CN=%3").arg(c.port).arg(c.tlsProtocol, c.subjectCn);
        if (c.expired) {
            s += QStringLiteral(" [EXPIRED]");
        } else if (c.expiringSoon) {
            s += QStringLiteral(" [%1d left]").arg(c.daysUntilExpiry);
        } else if (c.daysUntilExpiry > 0) {
            s += QStringLiteral(" (%1d)").arg(c.daysUntilExpiry);
        }
        if (c.selfSigned) {
            s += QStringLiteral(" [self-signed]");
        }
        parts.append(s);
    }
    return parts.join(QStringLiteral("; "));
}

QString HostRecord::smbSummary() const {
    if (smbInfo.dialect.isEmpty()) {
        return {};
    }
    return QStringLiteral("%1 (signing %2)")
        .arg(smbInfo.dialect,
             smbInfo.signingRequired ? QStringLiteral("required")
                                     : (smbInfo.signingEnabled ? QStringLiteral("optional") : QStringLiteral("off")));
}

QString HostRecord::ipv6Summary() const {
    return ipv6Addresses.join(QStringLiteral(", "));
}

bool HostRecord::hasAuditWarning() const {
    if (hasDuplicateIp) {
        return true;
    }
    for (const TlsCertInfo &c : tlsCerts) {
        if (c.expired || c.expiringSoon || c.legacyTls) {
            return true;
        }
    }
    if (!smbInfo.dialect.isEmpty() && !smbInfo.signingRequired) {
        return true;
    }
    for (const ServiceInfo &s : services) {
        if (s.port == 23 || s.port == 21) {
            return true;
        }
    }
    return false;
}

HostModel::HostModel(QObject *parent)
    : QAbstractListModel(parent) {}

int HostModel::rowCount(const QModelIndex &parent) const {
    return parent.isValid() ? 0 : m_hosts.size();
}

QVariantList HostModel::servicesToVariantList(const QVector<ServiceInfo> &services) {
    QVariantList list;
    list.reserve(services.size());
    for (const ServiceInfo &svc : services) {
        QVariantMap map;
        map.insert(QStringLiteral("name"), svc.name);
        map.insert(QStringLiteral("port"), svc.port);
        map.insert(QStringLiteral("detail"), svc.detail);
        list.append(map);
    }
    return list;
}

QVariantList HostModel::duplicateMacsToVariantList(const QVector<MacVendorEntry> &macs) {
    QVariantList list;
    list.reserve(macs.size());
    for (const MacVendorEntry &entry : macs) {
        QVariantMap map;
        map.insert(QStringLiteral("mac"), entry.mac);
        map.insert(QStringLiteral("vendor"), entry.vendor);
        map.insert(QStringLiteral("source"), entry.source);
        list.append(map);
    }
    return list;
}

QVariantList HostModel::loopbacksToVariantList(const QVector<LoopbackInterface> &loopbacks) {
    QVariantList list;
    list.reserve(loopbacks.size());
    for (const LoopbackInterface &iface : loopbacks) {
        QVariantMap map;
        map.insert(QStringLiteral("ifIndex"), iface.ifIndex);
        map.insert(QStringLiteral("name"), iface.name);
        map.insert(QStringLiteral("status"), iface.status);
        map.insert(QStringLiteral("source"), iface.source);

        QVariantList addrList;
        QStringList summaryParts;
        for (const LoopbackAddress &a : iface.addresses) {
            QVariantMap am;
            am.insert(QStringLiteral("address"), a.address);
            am.insert(QStringLiteral("netmask"), a.netmask);
            addrList.append(am);
            summaryParts.append(a.netmask.isEmpty()
                                    ? a.address
                                    : (a.netmask.startsWith(QLatin1Char('/'))
                                           ? (a.address + a.netmask)
                                           : QStringLiteral("%1/%2").arg(a.address, a.netmask)));
        }
        map.insert(QStringLiteral("addresses"), addrList);
        map.insert(QStringLiteral("summary"),
                   QStringLiteral("%1 (%2): %3")
                       .arg(iface.name,
                            iface.status,
                            summaryParts.isEmpty() ? QStringLiteral("no IP") : summaryParts.join(QStringLiteral(", "))));
        list.append(map);
    }
    return list;
}

QVariantList HostModel::lldpToVariantList(const QVector<LldpNeighbor> &neighbors) {
    QVariantList list;
    list.reserve(neighbors.size());
    for (const LldpNeighbor &n : neighbors) {
        QVariantMap map;
        map.insert(QStringLiteral("localPort"), n.localPort);
        map.insert(QStringLiteral("remoteSysName"), n.remoteSysName);
        map.insert(QStringLiteral("remotePortId"), n.remotePortId);
        map.insert(QStringLiteral("remotePortDesc"), n.remotePortDesc);
        map.insert(QStringLiteral("remoteChassisId"), n.remoteChassisId);
        map.insert(QStringLiteral("remoteSysDesc"), n.remoteSysDesc);
        const QString remote = !n.remoteSysName.isEmpty() ? n.remoteSysName : n.remoteChassisId;
        const QString rPort = !n.remotePortDesc.isEmpty() ? n.remotePortDesc : n.remotePortId;
        map.insert(QStringLiteral("summary"),
                   rPort.isEmpty()
                       ? QStringLiteral("%1 -> %2").arg(n.localPort, remote)
                       : QStringLiteral("%1 -> %2 (%3)").arg(n.localPort, remote, rPort));
        list.append(map);
    }
    return list;
}

QVariant HostModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= m_hosts.size()) {
        return {};
    }

    const HostRecord &host = m_hosts.at(index.row());
    switch (role) {
    case IpRole:
        return host.ip;
    case IpValueRole:
        return host.ipValue;
    case HostnameRole:
        return host.hostname;
    case MacRole:
        return host.mac;
    case VendorRole:
        return host.vendor;
    case WorkgroupRole:
        return host.workgroup;
    case LatencyMsRole:
        return host.latencyMs;
    case ServicesRole:
        return servicesToVariantList(host.services);
    case ServiceSummaryRole:
        return host.serviceSummary();
    case HasHttpRole:
        return host.hasService(QStringLiteral("HTTP"));
    case HasHttpsRole:
        return host.hasService(QStringLiteral("HTTPS"));
    case HasSshRole:
        return host.hasService(QStringLiteral("SSH"));
    case HasRdpRole:
        return host.hasService(QStringLiteral("RDP"));
    case HasSmbRole:
        return host.hasService(QStringLiteral("SMB"));
    case HasVncRole:
        return host.hasService(QStringLiteral("VNC"));
    case HasFtpRole:
        return host.hasService(QStringLiteral("FTP"));
    case HasMacRole:
        return !host.mac.isEmpty();
    case OnlineRole:
        return host.online;
    case FavoriteRole:
        return host.favorite;
    case NewlyDiscoveredRole:
        return host.newlyDiscovered;
    case HasDuplicateIpRole:
        return host.hasDuplicateIp;
    case DuplicateMacsRole:
        return duplicateMacsToVariantList(host.duplicateMacs);
    case DuplicateSummaryRole:
        return host.duplicateSummary();
    case DuplicateTimestampRole:
        return host.duplicateTimestamp;
    case DuplicateMethodRole:
        return host.duplicateMethod;
    case HasLoopbacksRole:
        return !host.loopbacks.isEmpty();
    case LoopbacksRole:
        return loopbacksToVariantList(host.loopbacks);
    case LoopbackSummaryRole:
        return host.loopbackSummary();
    case HasHardwareInfoRole:
        return !host.systemInfo.isEmpty() || !host.interfaces.isEmpty() || !host.lldpNeighbors.isEmpty();
    case HardwareOsRole:
        return host.systemInfo.sysDescr;
    case ModelSerialRole:
        return host.modelSerialSummary();
    case UptimeRole:
        return host.systemInfo.uptimeFormatted;
    case LocationRole:
        return host.systemInfo.sysLocation;
    case InterfacesSummaryRole:
        return host.interfacesSummary();
    case LldpNeighborsRole:
        return lldpToVariantList(host.lldpNeighbors);
    case LldpSummaryRole:
        return host.lldpSummary();
    case TlsSummaryRole:
        return host.tlsSummary();
    case SmbSummaryRole:
        return host.smbSummary();
    case Ipv6SummaryRole:
        return host.ipv6Summary();
    case SwitchPortRole:
        return host.switchPortSummary;
    case HasAuditWarningRole:
        return host.hasAuditWarning();
    default:
        return {};
    }
}

QHash<int, QByteArray> HostModel::roleNames() const {
    return {
        {IpRole, "ip"},
        {IpValueRole, "ipValue"},
        {HostnameRole, "hostname"},
        {MacRole, "mac"},
        {VendorRole, "vendor"},
        {WorkgroupRole, "workgroup"},
        {LatencyMsRole, "latencyMs"},
        {ServicesRole, "services"},
        {ServiceSummaryRole, "serviceSummary"},
        {HasHttpRole, "hasHttp"},
        {HasHttpsRole, "hasHttps"},
        {HasSshRole, "hasSsh"},
        {HasRdpRole, "hasRdp"},
        {HasSmbRole, "hasSmb"},
        {HasVncRole, "hasVnc"},
        {HasFtpRole, "hasFtp"},
        {HasMacRole, "hasMac"},
        {OnlineRole, "online"},
        {FavoriteRole, "favorite"},
        {NewlyDiscoveredRole, "newlyDiscovered"},
        {HasDuplicateIpRole, "hasDuplicateIp"},
        {DuplicateMacsRole, "duplicateMacs"},
        {DuplicateSummaryRole, "duplicateSummary"},
        {DuplicateTimestampRole, "duplicateTimestamp"},
        {DuplicateMethodRole, "duplicateMethod"},
        {HasLoopbacksRole, "hasLoopbacks"},
        {LoopbacksRole, "loopbacks"},
        {LoopbackSummaryRole, "loopbackSummary"},
        {HasHardwareInfoRole, "hasHardwareInfo"},
        {HardwareOsRole, "hardwareOs"},
        {ModelSerialRole, "modelSerial"},
        {UptimeRole, "uptime"},
        {LocationRole, "location"},
        {InterfacesSummaryRole, "interfacesSummary"},
        {LldpNeighborsRole, "lldpNeighbors"},
        {LldpSummaryRole, "lldpSummary"},
        {TlsSummaryRole, "tlsSummary"},
        {SmbSummaryRole, "smbSummary"},
        {Ipv6SummaryRole, "ipv6Summary"},
        {SwitchPortRole, "switchPort"},
        {HasAuditWarningRole, "hasAuditWarning"},
    };
}

void HostModel::clear() {
    if (m_hosts.isEmpty()) {
        return;
    }
    beginResetModel();
    m_hosts.clear();
    endResetModel();
    emit countChanged();
}

void HostModel::upsertHost(const HostRecord &record) {
    auto it = std::lower_bound(m_hosts.begin(), m_hosts.end(), record.ipValue,
                               [](const HostRecord &lhs, quint32 ipVal) { return lhs.ipValue < ipVal; });
    const int row = static_cast<int>(std::distance(m_hosts.begin(), it));

    if (it != m_hosts.end() && it->ipValue == record.ipValue) {
        HostRecord &existing = *it;
        if (!record.ip.isEmpty()) {
            existing.ip = record.ip;
        }
        if (!record.hostname.isEmpty()) {
            existing.hostname = record.hostname;
        }
        if (!record.mac.isEmpty()) {
            existing.mac = record.mac;
        }
        if (!record.vendor.isEmpty()) {
            existing.vendor = record.vendor;
        }
        if (!record.workgroup.isEmpty()) {
            existing.workgroup = record.workgroup;
        }
        if (record.latencyMs >= 0 && (existing.latencyMs < 0 || record.latencyMs < existing.latencyMs)) {
            existing.latencyMs = record.latencyMs;
        }
        if (record.online) {
            existing.online = true;
            existing.newlyDiscovered = record.newlyDiscovered;
        }
        if (record.favorite) {
            existing.favorite = true;
        }
        if (!record.services.isEmpty()) {
            existing.services = record.services;
        }
        if (record.hasDuplicateIp) {
            existing.hasDuplicateIp = true;
            existing.duplicateMacs = record.duplicateMacs;
            existing.duplicateTimestamp = record.duplicateTimestamp;
            existing.duplicateMethod = record.duplicateMethod;
        }
        if (!record.loopbacks.isEmpty()) {
            existing.loopbacks = record.loopbacks;
        }
        if (!record.systemInfo.isEmpty()) {
            existing.systemInfo = record.systemInfo;
        }
        if (!record.interfaces.isEmpty()) {
            existing.interfaces = record.interfaces;
        }
        if (!record.lldpNeighbors.isEmpty()) {
            existing.lldpNeighbors = record.lldpNeighbors;
        }
        if (!record.tlsCerts.isEmpty()) {
            existing.tlsCerts = record.tlsCerts;
        }
        if (!record.smbInfo.dialect.isEmpty()) {
            existing.smbInfo = record.smbInfo;
        }
        if (!record.ipv6Addresses.isEmpty()) {
            existing.ipv6Addresses = record.ipv6Addresses;
        }
        if (!record.switchPortSummary.isEmpty()) {
            existing.switchPortSummary = record.switchPortSummary;
        }
        const QModelIndex idx = index(row);
        emit dataChanged(idx, idx);
        return;
    }

    beginInsertRows(QModelIndex(), row, row);
    m_hosts.insert(row, record);
    endInsertRows();
    emit countChanged();
}

bool HostModel::setFavoriteFlag(const QString &ip, bool favorite, bool removeIfOffline) {
    for (int i = 0; i < m_hosts.size(); ++i) {
        if (m_hosts.at(i).ip != ip) {
            continue;
        }
        if (!favorite && removeIfOffline && !m_hosts.at(i).online) {
            beginRemoveRows(QModelIndex(), i, i);
            m_hosts.removeAt(i);
            endRemoveRows();
            emit countChanged();
            return true;
        }
        if (m_hosts.at(i).favorite != favorite) {
            m_hosts[i].favorite = favorite;
            const QModelIndex idx = index(i);
            emit dataChanged(idx, idx, {FavoriteRole});
        }
        return true;
    }
    return false;
}

std::optional<HostRecord> HostModel::hostAt(int row) const {
    if (row < 0 || row >= m_hosts.size()) {
        return std::nullopt;
    }
    return m_hosts.at(row);
}

std::optional<HostRecord> HostModel::hostByIp(const QString &ip) const {
    for (const HostRecord &host : m_hosts) {
        if (host.ip == ip) {
            return host;
        }
    }
    return std::nullopt;
}

HostFilterModel::HostFilterModel(QObject *parent)
    : QSortFilterProxyModel(parent) {
    connect(this, &QAbstractItemModel::rowsInserted, this, &HostFilterModel::countChanged);
    connect(this, &QAbstractItemModel::rowsRemoved, this, &HostFilterModel::countChanged);
    connect(this, &QAbstractItemModel::modelReset, this, &HostFilterModel::countChanged);
    connect(this, &QAbstractItemModel::layoutChanged, this, &HostFilterModel::countChanged);
}

void HostFilterModel::setFilterText(const QString &text) {
    if (m_filterText == text) {
        return;
    }
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    m_filterText = text;
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    m_filterText = text;
    invalidateFilter();
#endif
    emit filterTextChanged();
    emit countChanged();
}

void HostFilterModel::setFavoritesOnly(bool enabled) {
    if (m_favoritesOnly == enabled) {
        return;
    }
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    m_favoritesOnly = enabled;
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    m_favoritesOnly = enabled;
    invalidateFilter();
#endif
    emit favoritesOnlyChanged();
    emit countChanged();
}

bool HostFilterModel::filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const {
    const QAbstractItemModel *src = sourceModel();
    if (!src) {
        return true;
    }

    const QModelIndex idx = src->index(sourceRow, 0, sourceParent);
    if (m_favoritesOnly && !src->data(idx, HostModel::FavoriteRole).toBool()) {
        return false;
    }

    const QString needle = m_filterText.trimmed();
    if (needle.isEmpty()) {
        return true;
    }

    const auto matches = [&](int role) {
        return src->data(idx, role).toString().contains(needle, Qt::CaseInsensitive);
    };

    if (needle.compare(QStringLiteral("new"), Qt::CaseInsensitive) == 0
        && src->data(idx, HostModel::NewlyDiscoveredRole).toBool()) {
        return true;
    }
    if ((needle.compare(QStringLiteral("duplicate"), Qt::CaseInsensitive) == 0
         || needle.compare(QStringLiteral("dup"), Qt::CaseInsensitive) == 0
         || needle.compare(QStringLiteral("conflict"), Qt::CaseInsensitive) == 0)
        && src->data(idx, HostModel::HasDuplicateIpRole).toBool()) {
        return true;
    }
    if ((needle.compare(QStringLiteral("loopback"), Qt::CaseInsensitive) == 0
         || needle.compare(QStringLiteral("lo"), Qt::CaseInsensitive) == 0)
        && src->data(idx, HostModel::HasLoopbacksRole).toBool()) {
        return true;
    }
    if ((needle.compare(QStringLiteral("audit"), Qt::CaseInsensitive) == 0
         || needle.compare(QStringLiteral("risk"), Qt::CaseInsensitive) == 0
         || needle.compare(QStringLiteral("warning"), Qt::CaseInsensitive) == 0)
        && src->data(idx, HostModel::HasAuditWarningRole).toBool()) {
        return true;
    }

    return matches(HostModel::IpRole) || matches(HostModel::HostnameRole)
        || matches(HostModel::MacRole) || matches(HostModel::VendorRole)
        || matches(HostModel::WorkgroupRole) || matches(HostModel::ServiceSummaryRole)
        || matches(HostModel::DuplicateSummaryRole) || matches(HostModel::LoopbackSummaryRole)
        || matches(HostModel::HardwareOsRole) || matches(HostModel::ModelSerialRole)
        || matches(HostModel::LocationRole) || matches(HostModel::LldpSummaryRole)
        || matches(HostModel::TlsSummaryRole) || matches(HostModel::SmbSummaryRole)
        || matches(HostModel::Ipv6SummaryRole) || matches(HostModel::SwitchPortRole);
}

QVariantMap HostFilterModel::get(int proxyRow) const {
    QVariantMap out;
    if (proxyRow < 0 || proxyRow >= rowCount()) {
        return out;
    }
    const QModelIndex idx = index(proxyRow, 0);
    const auto names = roleNames();
    for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
        out.insert(QString::fromUtf8(it.value()), data(idx, it.key()));
    }
    return out;
}

} // namespace omalanscan
