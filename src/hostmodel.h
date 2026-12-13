#pragma once

#include "audit.h"
#include "dupdetect.h"
#include "inventory.h"
#include "loopback.h"

#include <QAbstractListModel>
#include <QSortFilterProxyModel>
#include <QString>
#include <QVariantList>
#include <QVariantMap>
#include <QVector>
#include <QtGlobal>

#include <optional>

namespace omalanscan {

// A single responsive network service detected on a host.
struct ServiceInfo {
    QString name;   // e.g. "HTTP", "HTTPS", "SSH", "RDP", "SMB", "VNC", "FTP"
    quint16 port = 0;
    QString detail; // Optional banner or HTTP page title
};

// Complete discovered state for a single IPv4 host on the LAN.
struct HostRecord {
    quint32 ipValue = 0; // Host byte order, used for numeric IP sorting.
    QString ip;
    QString hostname;
    QString mac;
    QString vendor;
    QString workgroup;
    int latencyMs = -1; // -1 if discovered via ARP/TCP without RTT sample.
    bool online = true;
    bool favorite = false;
    bool newlyDiscovered = false;
    QVector<ServiceInfo> services;
    bool hasDuplicateIp = false;
    QVector<MacVendorEntry> duplicateMacs;
    QString duplicateTimestamp;
    QString duplicateMethod;
    QVector<LoopbackInterface> loopbacks;
    SnmpSystemInfo systemInfo;
    QVector<NetworkInterfaceSummary> interfaces;
    QVector<LldpNeighbor> lldpNeighbors;
    QVector<TlsCertInfo> tlsCerts;
    SmbAuditInfo smbInfo;
    QStringList ipv6Addresses;
    QString switchPortSummary;

    bool hasService(const QString &serviceName) const;
    QString serviceSummary() const;
    QString serviceDetailsSummary() const;
    QString duplicateSummary() const;
    QString loopbackSummary() const;
    QString modelSerialSummary() const;
    QString interfacesSummary() const;
    QString lldpSummary() const;
    QString tlsSummary() const;
    QString smbSummary() const;
    QString ipv6Summary() const;
    bool hasAuditWarning() const;
};

// QAbstractListModel storing discovered hosts sorted ascending by IPv4 address.
// Upserts merge partial data from discovery, ARP, DNS/NetBIOS, and service probes.
class HostModel : public QAbstractListModel {
    Q_OBJECT

public:
    enum Roles {
        IpRole = Qt::UserRole + 1,
        IpValueRole,
        HostnameRole,
        MacRole,
        VendorRole,
        WorkgroupRole,
        LatencyMsRole,
        ServicesRole,
        ServiceSummaryRole,
        HasHttpRole,
        HasHttpsRole,
        HasSshRole,
        HasRdpRole,
        HasSmbRole,
        HasVncRole,
        HasFtpRole,
        HasMacRole,
        OnlineRole,
        FavoriteRole,
        NewlyDiscoveredRole,
        HasDuplicateIpRole,
        DuplicateMacsRole,
        DuplicateSummaryRole,
        DuplicateTimestampRole,
        DuplicateMethodRole,
        HasLoopbacksRole,
        LoopbacksRole,
        LoopbackSummaryRole,
        HasHardwareInfoRole,
        HardwareOsRole,
        ModelSerialRole,
        UptimeRole,
        LocationRole,
        InterfacesSummaryRole,
        LldpNeighborsRole,
        LldpSummaryRole,
        TlsSummaryRole,
        SmbSummaryRole,
        Ipv6SummaryRole,
        SwitchPortRole,
        HasAuditWarningRole,
    };

    explicit HostModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    void clear();
    void upsertHost(const HostRecord &record);
    bool setFavoriteFlag(const QString &ip, bool favorite, bool removeIfOffline = false);

    const QVector<HostRecord> &records() const { return m_hosts; }
    std::optional<HostRecord> hostAt(int row) const;
    std::optional<HostRecord> hostByIp(const QString &ip) const;

signals:
    void countChanged();

private:
    static QVariantList servicesToVariantList(const QVector<ServiceInfo> &services);
    static QVariantList duplicateMacsToVariantList(const QVector<MacVendorEntry> &macs);
    static QVariantList loopbacksToVariantList(const QVector<LoopbackInterface> &loopbacks);
    static QVariantList lldpToVariantList(const QVector<LldpNeighbor> &neighbors);

    QVector<HostRecord> m_hosts;
};

// Case-insensitive proxy filter over HostModel matching IP, hostname, MAC,
// vendor, workgroup, and detected service names.
class HostFilterModel : public QSortFilterProxyModel {
    Q_OBJECT
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterTextChanged)
    Q_PROPERTY(bool favoritesOnly READ favoritesOnly WRITE setFavoritesOnly NOTIFY favoritesOnlyChanged)
    Q_PROPERTY(int count READ count NOTIFY countChanged)

public:
    explicit HostFilterModel(QObject *parent = nullptr);

    QString filterText() const { return m_filterText; }
    void setFilterText(const QString &text);
    bool favoritesOnly() const { return m_favoritesOnly; }
    void setFavoritesOnly(bool enabled);
    int count() const { return rowCount(); }

    Q_INVOKABLE QVariantMap get(int proxyRow) const;

signals:
    void filterTextChanged();
    void favoritesOnlyChanged();
    void countChanged();

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const override;

private:
    QString m_filterText;
    bool m_favoritesOnly = false;
};

} // namespace omalanscan

Q_DECLARE_METATYPE(omalanscan::ServiceInfo)
Q_DECLARE_METATYPE(omalanscan::HostRecord)
