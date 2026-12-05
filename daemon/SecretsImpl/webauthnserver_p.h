/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */
#ifndef SAILFISHSECRETS_WEBAUTHNSERVER_P_H
#define SAILFISHSECRETS_WEBAUTHNSERVER_P_H

#include "devicelockbrokerclient_p.h"
#include "webauthnkey_p.h"
#include <QtCore/QJsonObject>
#include <QtCore/QPointer>
#include <QtCore/QTimer>
#include <QtNetwork/QLocalServer>
#include <QtNetwork/QLocalSocket>

namespace Sailfish { namespace Secrets { namespace Daemon { namespace ApiImpl {

class WebAuthnServer : public QObject
{
    Q_OBJECT
public:
    explicit WebAuthnServer(Sailfish::Crypto::KeyMintOperationExtension *provider,
                            QObject *parent = Q_NULLPTR);
    ~WebAuthnServer();
    bool start();

private:
    bool available();
    void acceptConnection();
    void processRequest();
    void reply(const QJsonObject &result);
    void fail(const QString &error = QStringLiteral("NotAllowedError"));
    void cancel();
    void authenticated(quint64 requestId,
                       const DeviceLockBrokerClient::AuthenticationResult &result);
    QString credentialPath(const QByteArray &id) const;
    QByteArray load(const QByteArray &id) const;
    bool store();

    WebAuthnKey m_key;
    DeviceLockBrokerClient m_broker;
    DeviceLockBrokerClient::State m_state;
    QLocalServer m_server;
    QPointer<QLocalSocket> m_socket;
    QTimer m_timeout;
    QByteArray m_input;
    QByteArray m_id;
    QByteArray m_blob;
    QByteArray m_publicKey;
    QByteArray m_hash;
    QByteArray m_rpHash;
    QByteArray m_epoch;
    quint64 m_sid = 0;
    quint64 m_handle = 0;
    quint64 m_authentication = 0;
    bool m_create = false;
    bool m_generated = false;
    bool m_excluded = false;
    bool m_requested = false;
};

} } } }
#endif
