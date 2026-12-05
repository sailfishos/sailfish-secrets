/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */
#include "webauthnserver_p.h"
#include <QtCore/QCryptographicHash>
#include <QtCore/QDir>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QSaveFile>
#include <QtCore/QStandardPaths>
#include <QtCore/QtEndian>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdio>

using namespace Sailfish::Secrets::Daemon::ApiImpl;

namespace {
const int MaximumMessage = 65536;

QByteArray decode(const QJsonValue &value)
{
    if (!value.isString()) return QByteArray();
    const QByteArray text = value.toString().toLatin1();
    const QByteArray bytes = QByteArray::fromBase64(text);
    return bytes.toBase64() == text ? bytes : QByteArray();
}

QString encode(const QByteArray &value)
{
    return QString::fromLatin1(value.toBase64());
}

bool protectedFile(const QByteArray &path, struct stat *info)
{
    return ::stat(path.constData(), info) == 0 && S_ISREG(info->st_mode)
            && info->st_uid == 0 && !(info->st_mode & (S_IWGRP | S_IWOTH));
}

bool browserPeer(QLocalSocket *socket)
{
    struct ucred peer;
    socklen_t size = sizeof(peer);
    if (::getsockopt(socket->socketDescriptor(), SOL_SOCKET, SO_PEERCRED,
                     &peer, &size) || size != sizeof(peer) || peer.uid != ::getuid()) return false;
    const QByteArray executable = QFile::encodeName(QFileInfo(
                QStringLiteral("/proc/%1/exe").arg(peer.pid)).symLinkTarget());
    struct stat browser, process;
    const QByteArray path("/usr/bin/sailfish-browser");
    if (!protectedFile(path, &browser) || !protectedFile(executable, &process)) return false;
    if (executable == path) return true;
    if (executable != "/usr/libexec/mapplauncherd/booster-browser") return false;
    QFile maps(QStringLiteral("/proc/%1/maps").arg(peer.pid));
    if (!maps.open(QIODevice::ReadOnly)) return false;
    for (const QByteArray &line : maps.readAll().split('\n')) {
        unsigned int deviceMajor = 0, deviceMinor = 0;
        unsigned long long inode = 0;
        char permissions[5] = {};
        int offset = 0;
        if (::sscanf(line.constData(), "%*lx-%*lx %4s %*lx %x:%x %llu %n",
                     permissions, &deviceMajor, &deviceMinor, &inode, &offset) == 4
                && permissions[0] == 'r' && permissions[1] == '-' && permissions[2] == 'x'
                && deviceMajor == major(browser.st_dev) && deviceMinor == minor(browser.st_dev)
                && inode == browser.st_ino && line.mid(offset) == path) return true;
    }
    return false;
}

QString credentialRoot()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
            + QStringLiteral("/system/privileged/Secrets/webauthn");
}

QByteArray cborBytes(const QByteArray &bytes)
{
    QByteArray result;
    const int size = bytes.size();
    if (size < 24) result.append(char(0x40 + size));
    else if (size < 256) { result.append(char(0x58)); result.append(char(size)); }
    else { result.append(char(0x59)); result.append(char(size >> 8)); result.append(char(size)); }
    return result + bytes;
}
}

WebAuthnServer::WebAuthnServer(Sailfish::Crypto::KeyMintOperationExtension *provider,
                             QObject *parent)
    : QObject(parent), m_key(provider), m_broker(this), m_server(this)
{
    m_timeout.setSingleShot(true);
    m_timeout.setInterval(120000);
    connect(&m_timeout, &QTimer::timeout, this, [this]() { fail(); });
    connect(&m_server, &QLocalServer::newConnection, this, &WebAuthnServer::acceptConnection);
    connect(&m_broker, &DeviceLockBrokerClient::connected, this, [this]() {
        m_broker.subscribeLifecycle();
        m_broker.getState();
    });
    connect(&m_broker, &DeviceLockBrokerClient::unavailable, this, [this]() {
        m_state = DeviceLockBrokerClient::State();
        fail();
    });
    connect(&m_broker, &DeviceLockBrokerClient::stateChanged, this,
            [this](const DeviceLockBrokerClient::State &state) {
        if (state.secureUserId != m_state.secureUserId
                || state.identityEpoch != m_state.identityEpoch
                || state.flags & DeviceLockBrokerClient::DeviceLocked) fail();
        m_state = state;
    });
    connect(&m_broker, &DeviceLockBrokerClient::lifecycleEvent, this,
            [this](DeviceLockBrokerClient::LifecycleEvent, quint32, quint64,
                   const QByteArray &, const QByteArray &) {
        m_state = DeviceLockBrokerClient::State();
        fail();
        m_broker.getState();
    });
    connect(&m_broker, &DeviceLockBrokerClient::authenticationCompleted,
            this, &WebAuthnServer::authenticated);
}

WebAuthnServer::~WebAuthnServer()
{
    cancel();
}

bool WebAuthnServer::start()
{
    const QString runtime = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    const QString directory = runtime + QStringLiteral("/sailfishsecretsd");
    if (runtime.isEmpty() || !QDir().mkpath(directory)) return false;
    const QString path = directory + QStringLiteral("/webauthn");
    struct stat info;
    if (::lstat(QFile::encodeName(path).constData(), &info) == 0) {
        if (!S_ISSOCK(info.st_mode) || info.st_uid != ::getuid()
                || !QLocalServer::removeServer(path)) return false;
    }
    m_server.setSocketOptions(QLocalServer::UserAccessOption);
    if (!m_server.listen(path)) return false;
    m_broker.connectToBroker();
    return true;
}

bool WebAuthnServer::available()
{
    const quint32 required = DeviceLockBrokerClient::SecurityCodeEnabled
            | DeviceLockBrokerClient::GatekeeperSelected | DeviceLockBrokerClient::IdentityValid
            | DeviceLockBrokerClient::BootstrapAllowed;
    return m_state.status == DeviceLockBrokerClient::Ok
            && m_state.sailfishUserId == ::getuid() && m_state.secureUserId
            && m_state.identityEpoch.size() == 16 && (m_state.flags & required) == required
            && !(m_state.flags & DeviceLockBrokerClient::DeviceLocked)
            && (m_state.supportedMethods & DeviceLockBrokerClient::Pin) && m_key.available();
}

void WebAuthnServer::acceptConnection()
{
    while (m_server.hasPendingConnections()) {
        QLocalSocket *socket = m_server.nextPendingConnection();
        if (m_socket || !browserPeer(socket)) {
            socket->abort(); socket->deleteLater(); continue;
        }
        m_socket = socket;
        socket->setReadBufferSize(MaximumMessage + 4);
        connect(socket, &QLocalSocket::readyRead, this, &WebAuthnServer::processRequest);
        connect(socket, &QLocalSocket::disconnected, this, [this, socket]() {
            if (m_socket == socket) cancel();
            socket->deleteLater();
        });
        m_timeout.start();
    }
}

void WebAuthnServer::processRequest()
{
    if (!m_socket) return;
    if (m_requested) { fail(); return; }
    m_input += m_socket->readAll();
    if (m_input.size() < 4) return;
    const quint32 size = qFromLittleEndian<quint32>(
                reinterpret_cast<const uchar *>(m_input.constData()));
    if (!size || size > MaximumMessage || m_input.size() > int(size + 4)) { fail(); return; }
    if (m_input.size() != int(size + 4)) return;
    m_requested = true;
    const QJsonDocument document = QJsonDocument::fromJson(m_input.mid(4));
    const QJsonObject request = document.object();
    if (!document.isObject() || request.value(QStringLiteral("v")).toInt() != 1) { fail(); return; }
    const QString operation = request.value(QStringLiteral("op")).toString();
    if (operation == QStringLiteral("available")) {
        reply(QJsonObject{{QStringLiteral("available"), available()}}); return;
    }
    if (!available()) { fail(); return; }
    m_create = operation == QStringLiteral("create");
    if (!m_create && operation != QStringLiteral("get")) { fail(); return; }
    const QString rp = request.value(QStringLiteral("rp")).toString();
    m_hash = decode(request.value(QStringLiteral("hash")));
    const QJsonValue list = request.value(QStringLiteral("ids"));
    if (rp.isEmpty() || rp.size() > 253 || rp.contains(QChar(0)) || m_hash.size() != 32
            || !list.isArray() || list.toArray().size() > 64) { fail(); return; }
    m_rpHash = QCryptographicHash::hash(rp.toUtf8(), QCryptographicHash::Sha256);
    m_sid = m_state.secureUserId;
    m_epoch = m_state.identityEpoch;
    for (const QJsonValue &value : list.toArray()) {
        const QByteArray id = decode(value);
        if (id.isEmpty() || id.size() > 1023) { fail(); return; }
        const QByteArray key = load(id);
        if (!key.isEmpty() && m_key.validate(key, m_sid, m_rpHash + id + m_epoch)) {
            m_id = id; m_blob = key; break;
        }
    }
    m_excluded = m_create && !m_blob.isEmpty();
    if (m_create && !m_excluded) {
        m_id.resize(32);
        if (RAND_bytes(reinterpret_cast<unsigned char *>(m_id.data()), m_id.size()) != 1
                || !m_key.generate(m_sid, m_rpHash + m_id + m_epoch, &m_blob, &m_publicKey)) { fail(); return; }
        m_generated = true;
    }
    if (m_blob.isEmpty() || !m_key.validate(m_blob, m_sid, m_rpHash + m_id + m_epoch)
            || !m_key.begin(m_blob, m_sid, m_rpHash + m_id + m_epoch, &m_handle) || !m_handle) { fail(); return; }
    m_authentication = m_broker.authenticate(m_handle);
    if (!m_authentication) fail();
}

QString WebAuthnServer::credentialPath(const QByteArray &id) const
{
    if (id.size() != 32 || m_epoch.size() != 16) return QString();
    return credentialRoot() + QLatin1Char('/') + QString::fromLatin1(m_epoch.toHex())
            + QLatin1Char('/') + QString::fromLatin1(m_rpHash.toHex())
            + QLatin1Char('/') + QString::fromLatin1(id.toHex());
}

QByteArray WebAuthnServer::load(const QByteArray &id) const
{
    const QString path = credentialPath(id);
    if (path.isEmpty()) return QByteArray();
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return QByteArray();
    struct stat info;
    QFile file;
    if (::fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_uid != ::getuid()
            || info.st_size <= 0 || info.st_size > MaximumMessage
            || !file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd); return QByteArray();
    }
    return file.readAll();
}

bool WebAuthnServer::store()
{
    const QString path = credentialPath(m_id);
    const QString directory = QFileInfo(path).absolutePath();
    if (path.isEmpty() || !QDir().mkpath(directory)
            || !QFile::setPermissions(directory, QFileDevice::ReadOwner
                                     | QFileDevice::WriteOwner | QFileDevice::ExeOwner)) return false;
    QSaveFile file(path);
    return file.open(QIODevice::WriteOnly)
            && file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
            && file.write(m_blob) == m_blob.size() && file.commit();
}

void WebAuthnServer::authenticated(quint64 requestId,
                                  const DeviceLockBrokerClient::AuthenticationResult &result)
{
    if (!m_socket || !m_authentication || requestId != m_authentication) return;
    m_authentication = 0;
    if (result.status != DeviceLockBrokerClient::Ok || result.actualMethod != DeviceLockBrokerClient::Pin
            || result.challenge != m_handle || result.secureUserId != m_sid
            || result.identityEpoch != m_epoch || !available()) { fail(); return; }
    QByteArray authData = m_rpHash;
    authData.append(char(m_create && !m_excluded ? 0x45 : 0x05));
    authData.append(QByteArray(4, 0));
    if (m_create && !m_excluded) {
        authData.append(QByteArray(16, 0));
        authData.append(char(0)); authData.append(char(m_id.size()));
        authData.append(m_id); authData.append(m_publicKey);
    }
    QByteArray signature;
    const quint64 handle = m_handle;
    m_handle = 0;
    if (!m_key.finish(handle, m_sid, result.serializedHardwareAuthToken, authData + m_hash, &signature)) {
        m_key.abort(handle); fail(); return;
    }
    if (m_excluded) { fail(QStringLiteral("InvalidStateError")); return; }
    QJsonObject response{{QStringLiteral("id"), encode(m_id)}};
    if (m_create) {
        if (!store()) { fail(); return; }
        QByteArray attestation = QByteArray::fromHex("a363666d74646e6f6e656761747453746d74a0686175746844617461");
        attestation += cborBytes(authData);
        response.insert(QStringLiteral("attestation"), encode(attestation));
        m_generated = false;
    } else {
        response.insert(QStringLiteral("authData"), encode(authData));
        response.insert(QStringLiteral("signature"), encode(signature));
    }
    reply(response);
}

void WebAuthnServer::reply(const QJsonObject &result)
{
    if (!m_socket) return;
    QLocalSocket *socket = m_socket;
    m_socket.clear();
    const QByteArray data = QJsonDocument(result).toJson(QJsonDocument::Compact);
    const quint32 size = qToLittleEndian(quint32(data.size()));
    socket->write(reinterpret_cast<const char *>(&size), sizeof(size));
    socket->write(data);
    socket->disconnectFromServer();
    cancel();
}

void WebAuthnServer::fail(const QString &error)
{
    if (m_socket) reply(QJsonObject{{QStringLiteral("error"), error}});
    else cancel();
}

void WebAuthnServer::cancel()
{
    m_timeout.stop();
    if (m_authentication) {
        const quint64 authentication = m_authentication;
        m_authentication = 0;
        m_broker.cancel(authentication);
    }
    if (m_handle) { m_key.abort(m_handle); m_handle = 0; }
    if (m_generated && !m_blob.isEmpty()) m_key.remove(m_blob);
    if (m_socket) { QLocalSocket *socket = m_socket; m_socket.clear(); socket->abort(); }
    m_input.clear(); m_id.clear(); m_blob.clear(); m_publicKey.clear();
    m_hash.clear(); m_rpHash.clear(); m_epoch.clear();
    m_sid = 0; m_create = false; m_generated = false; m_excluded = false; m_requested = false;
}
