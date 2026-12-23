#include "snmp.h"

#include "arp.h"

#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <QStringList>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace sweep {

namespace {

constexpr quint8 kTagInteger = 0x02;
constexpr quint8 kTagOctetString = 0x04;
constexpr quint8 kTagNull = 0x05;
constexpr quint8 kTagOid = 0x06;
constexpr quint8 kTagSequence = 0x30;
constexpr quint8 kTagIpAddress = 0x40;
constexpr quint8 kTagCounter32 = 0x41;
constexpr quint8 kTagGauge32 = 0x42;
constexpr quint8 kTagTimeTicks = 0x43;
constexpr quint8 kTagCounter64 = 0x46;

constexpr quint8 kPduGetRequest = 0xA0;
constexpr quint8 kPduGetNextRequest = 0xA1;
constexpr quint8 kPduResponse = 0xA2;
constexpr quint8 kPduReport = 0xA8;

QByteArray encodeTlv(quint8 tag, const QByteArray &value) {
    QByteArray out;
    out.reserve(1 + 5 + value.size());
    out.append(static_cast<char>(tag));
    out.append(encodeBerLength(value.size()));
    out.append(value);
    return out;
}

QByteArray encodeBerInt(qint64 value) {
    // Minimal two's-complement big-endian representation per X.690 §8.3.2.
    const quint64 uval = static_cast<quint64>(value);
    quint8 raw[8];
    for (int i = 0; i < 8; ++i) {
        raw[i] = static_cast<quint8>((uval >> ((7 - i) * 8)) & 0xFFU);
    }

    int start = 0;
    while (start < 7) {
        if (raw[start] == 0x00U && (raw[start + 1] & 0x80U) == 0U) {
            ++start;
        } else if (raw[start] == 0xFFU && (raw[start + 1] & 0x80U) != 0U) {
            ++start;
        } else {
            break;
        }
    }

    QByteArray bytes;
    bytes.reserve(8 - start);
    for (int i = start; i < 8; ++i) {
        bytes.append(static_cast<char>(raw[i]));
    }
    return encodeTlv(kTagInteger, bytes);
}

bool decodeBerTlv(const QByteArray &data, qsizetype &pos, quint8 *tagOut, QByteArray *valueOut) {
    if (pos >= data.size()) {
        return false;
    }
    const quint8 tag = static_cast<quint8>(data.at(pos++));
    qsizetype len = 0;
    if (!decodeBerLength(data, pos, len)) {
        return false;
    }
    if (len < 0 || pos + len > data.size()) {
        return false;
    }
    if (tagOut) {
        *tagOut = tag;
    }
    if (valueOut) {
        *valueOut = data.mid(pos, len);
    }
    pos += len;
    return true;
}

bool decodeBerInt(const QByteArray &bytes, bool isSigned, qint64 *out) {
    if (bytes.isEmpty()) {
        return false;
    }
    const bool validLen = (bytes.size() <= 8)
        || (!isSigned && bytes.size() == 9 && static_cast<unsigned char>(bytes.at(0)) == 0);
    if (!validLen) {
        return false;
    }
    quint64 uval = 0;
    if (isSigned && (static_cast<quint8>(bytes.at(0)) & 0x80U) != 0U) {
        uval = ~quint64(0);
    }
    for (qsizetype i = 0; i < bytes.size(); ++i) {
        uval = (uval << 8) | static_cast<quint8>(bytes.at(i));
    }
    *out = static_cast<qint64>(uval);
    return true;
}

QVector<quint32> splitOidParts(const QString &dottedOid, bool *okOut) {
    QVector<quint32> parts;
    const QString trimmed = dottedOid.trimmed();
    const QStringList tokens = trimmed.split('.', Qt::SkipEmptyParts);
    if (tokens.size() < 2) {
        if (okOut) {
            *okOut = false;
        }
        return {};
    }
    parts.reserve(tokens.size());
    for (const QString &tok : tokens) {
        bool ok = false;
        const quint32 v = tok.toUInt(&ok);
        if (!ok) {
            if (okOut) {
                *okOut = false;
            }
            return {};
        }
        parts.append(v);
    }
    if (okOut) {
        *okOut = true;
    }
    return parts;
}

bool authAlgorithmInfo(const QString &proto,
                       QCryptographicHash::Algorithm *hashAlgo,
                       int *macTruncLen) {
    const QString upper = proto.trimmed().toUpper();
    if (upper == QLatin1String("MD5")) {
        *hashAlgo = QCryptographicHash::Md5;
        *macTruncLen = 12;
        return true;
    }
    if (upper == QLatin1String("SHA") || upper == QLatin1String("SHA1") || upper == QLatin1String("SHA-1")) {
        *hashAlgo = QCryptographicHash::Sha1;
        *macTruncLen = 12;
        return true;
    }
    if (upper == QLatin1String("SHA256") || upper == QLatin1String("SHA-256")) {
        *hashAlgo = QCryptographicHash::Sha256;
        *macTruncLen = 24;
        return true;
    }
    return false;
}

QByteArray encodeVarBindList(const QVector<QString> &oids) {
    QByteArray vbs;
    for (const QString &oid : oids) {
        const QByteArray encodedOid = encodeSnmpOid(oid);
        if (encodedOid.isEmpty()) {
            continue;
        }
        QByteArray vbContent = encodedOid;
        vbContent.append(encodeTlv(kTagNull, {}));
        vbs.append(encodeTlv(kTagSequence, vbContent));
    }
    return encodeTlv(kTagSequence, vbs);
}

bool parsePdu(quint8 pduTag, const QByteArray &pduBytes, SnmpResponse *resp) {
    resp->pduTag = pduTag;
    qsizetype pos = 0;

    quint8 tag = 0;
    QByteArray val;
    if (!decodeBerTlv(pduBytes, pos, &tag, &val) || tag != kTagInteger) {
        return false;
    }
    qint64 reqId = 0;
    if (!decodeBerInt(val, true, &reqId)) {
        return false;
    }
    resp->requestId = static_cast<qint32>(reqId);

    if (!decodeBerTlv(pduBytes, pos, &tag, &val) || tag != kTagInteger) {
        return false;
    }
    qint64 errStatus = 0;
    if (!decodeBerInt(val, true, &errStatus)) {
        return false;
    }
    resp->errorStatus = static_cast<int>(errStatus);

    if (!decodeBerTlv(pduBytes, pos, &tag, &val) || tag != kTagInteger) {
        return false;
    }
    qint64 errIndex = 0;
    if (!decodeBerInt(val, true, &errIndex)) {
        return false;
    }
    resp->errorIndex = static_cast<int>(errIndex);

    QByteArray vbListBytes;
    if (!decodeBerTlv(pduBytes, pos, &tag, &vbListBytes) || tag != kTagSequence) {
        return false;
    }

    qsizetype vbPos = 0;
    while (vbPos < vbListBytes.size()) {
        QByteArray vbBytes;
        if (!decodeBerTlv(vbListBytes, vbPos, &tag, &vbBytes) || tag != kTagSequence) {
            return false;
        }
        qsizetype itemPos = 0;
        quint8 oidTag = 0;
        QByteArray oidRaw;
        if (!decodeBerTlv(vbBytes, itemPos, &oidTag, &oidRaw) || oidTag != kTagOid) {
            return false;
        }
        QString dottedOid;
        if (!decodeSnmpOid(oidRaw, &dottedOid)) {
            return false;
        }

        quint8 valTag = 0;
        QByteArray valRaw;
        if (!decodeBerTlv(vbBytes, itemPos, &valTag, &valRaw)) {
            return false;
        }

        SnmpVarBind vb;
        vb.oid = dottedOid;
        vb.value.tag = valTag;
        vb.value.bytesValue = valRaw;
        if (valTag == kTagInteger) {
            decodeBerInt(valRaw, true, &vb.value.intValue);
        } else if (valTag == kTagCounter32 || valTag == kTagGauge32 || valTag == kTagTimeTicks
                   || valTag == kTagCounter64) {
            decodeBerInt(valRaw, false, &vb.value.intValue);
        } else if (valTag == kTagOid) {
            decodeSnmpOid(valRaw, &vb.value.oidValue);
        }
        resp->varBinds.append(std::move(vb));
    }
    return true;
}

bool udpExchange(int fd,
                 const sockaddr_in &dest,
                 const QByteArray &request,
                 int timeoutMs,
                 qint32 expectedReqId,
                 bool allowZeroReportReqId,
                 SnmpResponse *respOut,
                 const std::atomic<bool> *cancel) {
    ssize_t sent = -1;
    do {
        sent = ::sendto(fd,
                        request.constData(),
                        static_cast<size_t>(request.size()),
                        0,
                        reinterpret_cast<const sockaddr *>(&dest),
                        sizeof(dest));
    } while (sent < 0 && errno == EINTR);
    if (sent != request.size()) {
        return false;
    }

    using SteadyClock = std::chrono::steady_clock;
    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(50, timeoutMs));
    while (!cancel || !cancel->load()) {
        const auto now = SteadyClock::now();
        if (now >= deadline) {
            break;
        }
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remaining <= 0) {
            break;
        }

        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int ready = ::poll(&pfd, 1, std::min(remaining, 100));
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (ready == 0) {
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return false;
        }
        if ((pfd.revents & POLLIN) == 0) {
            continue;
        }

        char buf[8192];
        sockaddr_in from {};
        socklen_t fromLen = sizeof(from);
        const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0,
                                     reinterpret_cast<sockaddr *>(&from), &fromLen);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            continue;
        }
        if (fromLen < static_cast<socklen_t>(sizeof(from))
            || from.sin_family != AF_INET
            || from.sin_addr.s_addr != dest.sin_addr.s_addr
            || from.sin_port != dest.sin_port) {
            continue;
        }

        const SnmpResponse parsed = parseSnmpResponse(QByteArray(buf, static_cast<qsizetype>(n)));
        if (!parsed.ok) {
            continue;
        }
        const bool reqIdMatches = (parsed.requestId == expectedReqId)
            || (allowZeroReportReqId && parsed.pduTag == kPduReport && parsed.requestId == 0);
        if (!reqIdMatches) {
            continue;
        }

        if (respOut) {
            *respOut = parsed;
        }
        return true;
    }
    return false;
}

QByteArray buildSnmpV3RequestWithKey(quint8 pduTag,
                                     qint32 msgId,
                                     qint32 requestId,
                                     const QByteArray &engineId,
                                     qint32 engineBoots,
                                     qint32 engineTime,
                                     const SnmpCredentials &creds,
                                     const QVector<QString> &oids,
                                     const QByteArray *precomputedKey) {
    QCryptographicHash::Algorithm algo = QCryptographicHash::Sha1;
    int macLen = 0;
    const bool useAuth = !engineId.isEmpty() && !creds.username.isEmpty()
        && !creds.authPassphrase.isEmpty()
        && authAlgorithmInfo(creds.authProtocol, &algo, &macLen);

    // msgFlags: bit 0 = authFlag, bit 2 = reportableFlag.
    const quint8 flags = static_cast<quint8>((useAuth ? 0x01U : 0x00U) | 0x04U);
    QByteArray globalData;
    globalData.append(encodeBerInt(msgId));
    globalData.append(encodeBerInt(65507)); // msgMaxSize
    globalData.append(encodeTlv(kTagOctetString, QByteArray(1, static_cast<char>(flags))));
    globalData.append(encodeBerInt(3)); // USM security model = 3
    const QByteArray headerSeq = encodeTlv(kTagSequence, globalData);

    const QByteArray zeroAuthPlaceholder = useAuth ? QByteArray(macLen, '\x00') : QByteArray();

    auto assemblePacket = [&](const QByteArray &authParamBytes) {
        QByteArray usmBody;
        usmBody.append(encodeTlv(kTagOctetString, engineId));
        usmBody.append(encodeBerInt(engineBoots));
        usmBody.append(encodeBerInt(engineTime));
        usmBody.append(encodeTlv(kTagOctetString, engineId.isEmpty() ? QByteArray() : creds.username.toUtf8()));
        usmBody.append(encodeTlv(kTagOctetString, authParamBytes));
        usmBody.append(encodeTlv(kTagOctetString, {})); // privParameters (noPriv)
        const QByteArray usmSeq = encodeTlv(kTagSequence, usmBody);
        const QByteArray secParamsOctet = encodeTlv(kTagOctetString, usmSeq);

        QByteArray pduBody;
        pduBody.append(encodeBerInt(requestId));
        pduBody.append(encodeBerInt(0));
        pduBody.append(encodeBerInt(0));
        pduBody.append(encodeVarBindList(oids));

        QByteArray scopedBody;
        scopedBody.append(encodeTlv(kTagOctetString, engineId)); // contextEngineID
        scopedBody.append(encodeTlv(kTagOctetString, {}));       // contextName
        scopedBody.append(encodeTlv(pduTag, pduBody));
        const QByteArray scopedPdu = encodeTlv(kTagSequence, scopedBody);

        QByteArray whole;
        whole.append(encodeBerInt(3)); // SNMPv3
        whole.append(headerSeq);
        whole.append(secParamsOctet);
        whole.append(scopedPdu);
        return encodeTlv(kTagSequence, whole);
    };

    QByteArray packet = assemblePacket(zeroAuthPlaceholder);
    if (!useAuth) {
        return packet;
    }

    const QByteArray localizedKey = (precomputedKey && !precomputedKey->isEmpty())
        ? *precomputedKey
        : localizeSnmpV3Key(creds.authPassphrase, engineId, creds.authProtocol);
    if (localizedKey.isEmpty()) {
        return {};
    }
    const QByteArray hmac = QMessageAuthenticationCode::hash(packet, localizedKey, algo).left(macLen);
    return assemblePacket(hmac);
}

} // namespace

QString SnmpValue::asString() const {
    if (tag == kTagIpAddress) {
        return asIpAddress();
    }
    if (tag == kTagInteger || tag == kTagCounter32 || tag == kTagGauge32
        || tag == kTagTimeTicks || tag == kTagCounter64) {
        return QString::number(intValue);
    }
    if (tag == kTagOid) {
        return oidValue;
    }
    if (tag == kTagOctetString) {
        return QString::fromUtf8(bytesValue).trimmed();
    }
    return {};
}

QString SnmpValue::asIpAddress() const {
    if (bytesValue.size() != 4) {
        return {};
    }
    return QStringLiteral("%1.%2.%3.%4")
        .arg(static_cast<quint8>(bytesValue.at(0)))
        .arg(static_cast<quint8>(bytesValue.at(1)))
        .arg(static_cast<quint8>(bytesValue.at(2)))
        .arg(static_cast<quint8>(bytesValue.at(3)));
}

QString SnmpValue::asMacAddress() const {
    if (bytesValue.size() == 6) {
        const QString raw = QStringLiteral("%1:%2:%3:%4:%5:%6")
                                .arg(static_cast<quint8>(bytesValue.at(0)), 2, 16, QChar('0'))
                                .arg(static_cast<quint8>(bytesValue.at(1)), 2, 16, QChar('0'))
                                .arg(static_cast<quint8>(bytesValue.at(2)), 2, 16, QChar('0'))
                                .arg(static_cast<quint8>(bytesValue.at(3)), 2, 16, QChar('0'))
                                .arg(static_cast<quint8>(bytesValue.at(4)), 2, 16, QChar('0'))
                                .arg(static_cast<quint8>(bytesValue.at(5)), 2, 16, QChar('0'));
        return normalizeMac(raw);
    }
    return normalizeMac(QString::fromLatin1(bytesValue));
}

QByteArray encodeBerLength(qsizetype length) {
    QByteArray out;
    if (length < 0x80) {
        out.append(static_cast<char>(length));
        return out;
    }
    char tmp[8];
    int count = 0;
    qsizetype v = length;
    while (v > 0) {
        tmp[count++] = static_cast<char>(v & 0xFF);
        v >>= 8;
    }
    out.append(static_cast<char>(0x80 | count));
    for (int i = count - 1; i >= 0; --i) {
        out.append(tmp[i]);
    }
    return out;
}

bool decodeBerLength(const QByteArray &data, qsizetype &pos, qsizetype &lengthOut) {
    if (pos >= data.size()) {
        return false;
    }
    const quint8 first = static_cast<quint8>(data.at(pos++));
    if ((first & 0x80U) == 0) {
        lengthOut = first;
        return true;
    }
    const int numOctets = first & 0x7FU;
    if (numOctets == 0 || numOctets > 4 || pos + numOctets > data.size()) {
        return false;
    }
    qsizetype len = 0;
    for (int i = 0; i < numOctets; ++i) {
        len = (len << 8) | static_cast<quint8>(data.at(pos++));
    }
    lengthOut = len;
    return true;
}

QByteArray encodeSnmpOid(const QString &dottedOid) {
    bool ok = false;
    const QVector<quint32> parts = splitOidParts(dottedOid, &ok);
    if (!ok || parts.size() < 2 || parts.at(0) > 2 || (parts.at(0) < 2 && parts.at(1) >= 40)) {
        return {};
    }

    QByteArray body;
    body.append(static_cast<char>(parts.at(0) * 40U + parts.at(1)));
    for (int i = 2; i < parts.size(); ++i) {
        quint32 val = parts.at(i);
        char chunks[5];
        int count = 0;
        chunks[count++] = static_cast<char>(val & 0x7FU);
        val >>= 7;
        while (val > 0) {
            chunks[count++] = static_cast<char>((val & 0x7FU) | 0x80U);
            val >>= 7;
        }
        for (int j = count - 1; j >= 0; --j) {
            body.append(chunks[j]);
        }
    }
    return encodeTlv(kTagOid, body);
}

bool decodeSnmpOid(const QByteArray &valueBytes, QString *dottedOut) {
    if (valueBytes.isEmpty()) {
        return false;
    }
    const quint8 first = static_cast<quint8>(valueBytes.at(0));
    quint32 c0 = 0;
    quint32 c1 = 0;
    if (first < 40) {
        c0 = 0;
        c1 = first;
    } else if (first < 80) {
        c0 = 1;
        c1 = first - 40;
    } else {
        c0 = 2;
        c1 = first - 80;
    }

    QStringList parts;
    parts.append(QString::number(c0));
    parts.append(QString::number(c1));

    qsizetype i = 1;
    while (i < valueBytes.size()) {
        quint32 val = 0;
        bool terminated = false;
        int shiftSteps = 0;
        while (i < valueBytes.size()) {
            const quint8 b = static_cast<quint8>(valueBytes.at(i++));
            if (++shiftSteps > 5) {
                return false;
            }
            val = (val << 7) | (b & 0x7FU);
            if ((b & 0x80U) == 0) {
                terminated = true;
                break;
            }
        }
        if (!terminated) {
            return false;
        }
        parts.append(QString::number(val));
    }

    if (dottedOut) {
        *dottedOut = parts.join('.');
    }
    return true;
}

bool oidHasPrefix(const QString &oid, const QString &prefix) {
    if (oid == prefix) {
        return true;
    }
    return oid.startsWith(prefix + QLatin1Char('.'));
}

int compareOids(const QString &lhs, const QString &rhs) {
    bool okL = false;
    bool okR = false;
    const QVector<quint32> a = splitOidParts(lhs, &okL);
    const QVector<quint32> b = splitOidParts(rhs, &okR);
    if (!okL || !okR) {
        return lhs.compare(rhs);
    }
    const int n = std::min(a.size(), b.size());
    for (int i = 0; i < n; ++i) {
        if (a.at(i) != b.at(i)) {
            return a.at(i) < b.at(i) ? -1 : 1;
        }
    }
    if (a.size() == b.size()) {
        return 0;
    }
    return a.size() < b.size() ? -1 : 1;
}

QByteArray localizeSnmpV3Key(const QString &passphrase,
                             const QByteArray &engineId,
                             const QString &authProtocol) {
    QCryptographicHash::Algorithm algo = QCryptographicHash::Sha1;
    int truncLen = 0;
    if (passphrase.isEmpty() || !authAlgorithmInfo(authProtocol, &algo, &truncLen)) {
        return {};
    }

    const QByteArray pw = passphrase.toUtf8();
    // RFC 3414 §2.6: hash 1,048,576 bytes of repeated passphrase -> Ku.
    QCryptographicHash kuHash(algo);
    constexpr qsizetype kOneMegabyte = 1048576;
    QByteArray chunk;
    chunk.reserve(4096 + pw.size());
    while (chunk.size() < 4096) {
        chunk.append(pw);
    }
    qsizetype remaining = kOneMegabyte;
    while (remaining > 0) {
        const qsizetype step = std::min<qsizetype>(remaining, chunk.size());
        kuHash.addData(QByteArrayView(chunk.constData(), step));
        remaining -= step;
    }
    const QByteArray ku = kuHash.result();
    if (engineId.isEmpty()) {
        return ku;
    }

    // Kul = H(Ku || engineId || Ku).
    QCryptographicHash kulHash(algo);
    kulHash.addData(ku);
    kulHash.addData(engineId);
    kulHash.addData(ku);
    return kulHash.result();
}

QByteArray buildSnmpV2cRequest(quint8 pduTag,
                               qint32 requestId,
                               const QString &community,
                               const QVector<QString> &oids) {
    QByteArray pduBody;
    pduBody.append(encodeBerInt(requestId));
    pduBody.append(encodeBerInt(0)); // error-status
    pduBody.append(encodeBerInt(0)); // error-index
    pduBody.append(encodeVarBindList(oids));

    QByteArray msgBody;
    msgBody.append(encodeBerInt(1)); // SNMPv2c == version 1
    msgBody.append(encodeTlv(kTagOctetString, community.toUtf8()));
    msgBody.append(encodeTlv(pduTag, pduBody));
    return encodeTlv(kTagSequence, msgBody);
}

QByteArray buildSnmpV3Request(quint8 pduTag,
                              qint32 msgId,
                              qint32 requestId,
                              const QByteArray &engineId,
                              qint32 engineBoots,
                              qint32 engineTime,
                              const SnmpCredentials &creds,
                              const QVector<QString> &oids) {
    return buildSnmpV3RequestWithKey(pduTag, msgId, requestId,
                                     engineId, engineBoots, engineTime,
                                     creds, oids, nullptr);
}

SnmpResponse parseSnmpResponse(const QByteArray &packet) {
    SnmpResponse resp;
    qsizetype pos = 0;
    quint8 tag = 0;
    QByteArray msgSeq;
    if (!decodeBerTlv(packet, pos, &tag, &msgSeq) || tag != kTagSequence) {
        return resp;
    }

    qsizetype mPos = 0;
    QByteArray verBytes;
    if (!decodeBerTlv(msgSeq, mPos, &tag, &verBytes) || tag != kTagInteger) {
        return resp;
    }
    qint64 version = -1;
    if (!decodeBerInt(verBytes, true, &version)) {
        return resp;
    }
    resp.version = static_cast<int>(version);

    if (version == 0 || version == 1) {
        // SNMPv1 / SNMPv2c: community + PDU.
        QByteArray community;
        if (!decodeBerTlv(msgSeq, mPos, &tag, &community) || tag != kTagOctetString) {
            return resp;
        }
        quint8 pduTag = 0;
        QByteArray pduBytes;
        if (!decodeBerTlv(msgSeq, mPos, &pduTag, &pduBytes)) {
            return resp;
        }
        if (pduTag != kPduResponse && pduTag != kPduReport) {
            return resp;
        }
        resp.ok = parsePdu(pduTag, pduBytes, &resp);
        return resp;
    }

    if (version == 3) {
        // SNMPv3: msgGlobalData + msgSecurityParameters (OCTET STRING containing USM SEQUENCE) + ScopedPDU.
        QByteArray globalData;
        if (!decodeBerTlv(msgSeq, mPos, &tag, &globalData) || tag != kTagSequence) {
            return resp;
        }

        QByteArray secParamsOctet;
        if (!decodeBerTlv(msgSeq, mPos, &tag, &secParamsOctet) || tag != kTagOctetString) {
            return resp;
        }
        qsizetype sPos = 0;
        QByteArray usmSeq;
        if (decodeBerTlv(secParamsOctet, sPos, &tag, &usmSeq) && tag == kTagSequence) {
            qsizetype uPos = 0;
            QByteArray rawVal;
            if (decodeBerTlv(usmSeq, uPos, &tag, &rawVal) && tag == kTagOctetString) {
                resp.engineId = rawVal;
            }
            if (decodeBerTlv(usmSeq, uPos, &tag, &rawVal) && tag == kTagInteger) {
                qint64 boots = 0;
                if (decodeBerInt(rawVal, true, &boots)) {
                    resp.engineBoots = static_cast<qint32>(boots);
                }
            }
            if (decodeBerTlv(usmSeq, uPos, &tag, &rawVal) && tag == kTagInteger) {
                qint64 timeVal = 0;
                if (decodeBerInt(rawVal, true, &timeVal)) {
                    resp.engineTime = static_cast<qint32>(timeVal);
                }
            }
        }

        QByteArray scopedPdu;
        if (!decodeBerTlv(msgSeq, mPos, &tag, &scopedPdu) || tag != kTagSequence) {
            // Encrypted ScopedPDU (OCTET STRING) is not decoded when authPriv is used.
            return resp;
        }
        qsizetype scPos = 0;
        QByteArray ctxEngine;
        QByteArray ctxName;
        if (!decodeBerTlv(scopedPdu, scPos, &tag, &ctxEngine) || tag != kTagOctetString) {
            return resp;
        }
        if (!decodeBerTlv(scopedPdu, scPos, &tag, &ctxName) || tag != kTagOctetString) {
            return resp;
        }
        quint8 pduTag = 0;
        QByteArray pduBytes;
        if (!decodeBerTlv(scopedPdu, scPos, &pduTag, &pduBytes)) {
            return resp;
        }
        if (pduTag != kPduResponse && pduTag != kPduReport) {
            return resp;
        }
        resp.ok = parsePdu(pduTag, pduBytes, &resp);
        return resp;
    }

    return resp;
}

QVector<SnmpVarBind> snmpGet(quint32 targetIpv4,
                             const QVector<QString> &oids,
                             const SnmpCredentials &creds,
                             QString *errorOut,
                             const std::atomic<bool> *cancel) {
    QVector<SnmpVarBind> results;
    if (!creds.isConfigured() || oids.isEmpty() || (cancel && cancel->load())) {
        return results;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to create UDP socket for SNMP");
        }
        return results;
    }

    sockaddr_in dest {};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(creds.port ? creds.port : 161);
    dest.sin_addr.s_addr = htonl(targetIpv4);

    QByteArray v3EngineId;
    QByteArray v3LocalizedKey;
    qint32 v3EngineBoots = 0;
    qint32 v3EngineTime = 0;
    qint32 reqId = 2001;
    qint32 msgId = 6001;

    if (creds.version == SnmpVersion::V3) {
        const qint32 discReqId = reqId++;
        const QByteArray discReq = buildSnmpV3RequestWithKey(
            kPduGetRequest, msgId++, discReqId, {}, 0, 0, creds, {}, nullptr);
        SnmpResponse discResp;
        if (!udpExchange(fd, dest, discReq, creds.timeoutMs, discReqId, true, &discResp, cancel)) {
            ::close(fd);
            if (errorOut) {
                *errorOut = QStringLiteral("SNMPv3 engine discovery timed out");
            }
            return results;
        }
        if (!discResp.ok || discResp.engineId.isEmpty()) {
            ::close(fd);
            if (errorOut) {
                *errorOut = QStringLiteral("SNMPv3 engine discovery returned invalid response");
            }
            return results;
        }
        v3EngineId = discResp.engineId;
        v3EngineBoots = discResp.engineBoots;
        v3EngineTime = discResp.engineTime;
        if (!creds.authPassphrase.isEmpty()) {
            v3LocalizedKey = localizeSnmpV3Key(creds.authPassphrase, v3EngineId, creds.authProtocol);
        }
    }

    QByteArray req;
    if (creds.version == SnmpVersion::V2c) {
        req = buildSnmpV2cRequest(kPduGetRequest, reqId, creds.community, oids);
    } else {
        req = buildSnmpV3RequestWithKey(kPduGetRequest, msgId, reqId,
                                        v3EngineId, v3EngineBoots, v3EngineTime,
                                        creds, oids,
                                        v3LocalizedKey.isEmpty() ? nullptr : &v3LocalizedKey);
    }

    SnmpResponse parsed;
    if (!req.isEmpty() && udpExchange(fd, dest, req, creds.timeoutMs, reqId, false, &parsed, cancel)) {
        if (parsed.ok && parsed.pduTag != kPduReport && parsed.errorStatus == 0) {
            for (const SnmpVarBind &vb : parsed.varBinds) {
                if (!vb.value.isEndOfMib()) {
                    results.append(vb);
                }
            }
        }
    } else if (errorOut) {
        *errorOut = QStringLiteral("SNMP GetRequest timed out");
    }

    ::close(fd);
    return results;
}

QVector<SnmpVarBind> snmpWalk(quint32 targetIpv4,
                              const QString &rootOid,
                              const SnmpCredentials &creds,
                              QString *errorOut,
                              const std::atomic<bool> *cancel) {
    QVector<SnmpVarBind> results;
    if (!creds.isConfigured() || rootOid.trimmed().isEmpty()) {
        return results;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to create UDP socket for SNMP");
        }
        return results;
    }

    sockaddr_in dest {};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(creds.port ? creds.port : 161);
    dest.sin_addr.s_addr = htonl(targetIpv4);

    QByteArray v3EngineId;
    QByteArray v3LocalizedKey;
    qint32 v3EngineBoots = 0;
    qint32 v3EngineTime = 0;
    qint32 reqId = 1001;
    qint32 msgId = 5001;

    if (creds.version == SnmpVersion::V3) {
        // RFC 3414 engine ID discovery via empty-user GetRequest.
        const qint32 discReqId = reqId++;
        const QByteArray discReq = buildSnmpV3RequestWithKey(
            kPduGetRequest, msgId++, discReqId, {}, 0, 0, creds, {}, nullptr);
        SnmpResponse discResp;
        if (!udpExchange(fd, dest, discReq, creds.timeoutMs, discReqId, true, &discResp, cancel)) {
            ::close(fd);
            if (errorOut) {
                *errorOut = QStringLiteral("SNMPv3 engine discovery timed out");
            }
            return results;
        }
        if (!discResp.ok || discResp.engineId.isEmpty()) {
            ::close(fd);
            if (errorOut) {
                *errorOut = QStringLiteral("SNMPv3 engine discovery returned invalid response");
            }
            return results;
        }
        v3EngineId = discResp.engineId;
        v3EngineBoots = discResp.engineBoots;
        v3EngineTime = discResp.engineTime;
        if (!creds.authPassphrase.isEmpty()) {
            v3LocalizedKey = localizeSnmpV3Key(creds.authPassphrase, v3EngineId, creds.authProtocol);
        }
    }

    QString currentOid = rootOid.trimmed();
    const int maxRows = std::max(1, creds.maxWalkRows);

    for (int step = 0; step < maxRows && (!cancel || !cancel->load()); ++step) {
        const qint32 curReqId = reqId++;
        QByteArray req;
        if (creds.version == SnmpVersion::V2c) {
            req = buildSnmpV2cRequest(kPduGetNextRequest, curReqId, creds.community, {currentOid});
        } else {
            req = buildSnmpV3RequestWithKey(kPduGetNextRequest, msgId++, curReqId,
                                            v3EngineId, v3EngineBoots, v3EngineTime,
                                            creds, {currentOid},
                                            v3LocalizedKey.isEmpty() ? nullptr : &v3LocalizedKey);
        }
        if (req.isEmpty()) {
            break;
        }

        SnmpResponse parsed;
        if (!udpExchange(fd, dest, req, creds.timeoutMs, curReqId, false, &parsed, cancel)) {
            if (step == 0 && errorOut) {
                *errorOut = QStringLiteral("SNMP request timed out");
            }
            break;
        }

        if (!parsed.ok || parsed.pduTag == kPduReport || parsed.errorStatus != 0 || parsed.varBinds.isEmpty()) {
            break;
        }

        const SnmpVarBind &vb = parsed.varBinds.first();
        if (vb.value.isEndOfMib()) {
            break;
        }
        if (!oidHasPrefix(vb.oid, rootOid)) {
            break;
        }
        // Guard against misbehaving agents that fail to advance the OID monotonically.
        if (compareOids(vb.oid, currentOid) <= 0) {
            break;
        }

        results.append(vb);
        currentOid = vb.oid;
    }

    ::close(fd);
    return results;
}

} // namespace sweep
