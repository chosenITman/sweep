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
        if (!record.services.isEmpty()) {
            existing.services = record.services;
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

bool HostFilterModel::filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const {
    const QString needle = m_filterText.trimmed();
    if (needle.isEmpty()) {
        return true;
    }

    const QAbstractItemModel *src = sourceModel();
    if (!src) {
        return true;
    }

    const QModelIndex idx = src->index(sourceRow, 0, sourceParent);
    const auto matches = [&](int role) {
        return src->data(idx, role).toString().contains(needle, Qt::CaseInsensitive);
    };

    return matches(HostModel::IpRole) || matches(HostModel::HostnameRole)
        || matches(HostModel::MacRole) || matches(HostModel::VendorRole)
        || matches(HostModel::WorkgroupRole) || matches(HostModel::ServiceSummaryRole);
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
