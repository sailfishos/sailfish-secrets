/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */
#ifndef SAILFISHSECRETS_WEBAUTHNKEY_P_H
#define SAILFISHSECRETS_WEBAUTHNKEY_P_H

#include <QtCore/QByteArray>
#include <QtCore/QtGlobal>

namespace Sailfish { namespace Crypto { class KeyMintOperationExtension; } }

namespace Sailfish { namespace Secrets { namespace Daemon { namespace ApiImpl {

class WebAuthnKey
{
public:
    explicit WebAuthnKey(Sailfish::Crypto::KeyMintOperationExtension *provider);
    bool available() const;
    bool generate(quint64 secureUserId, const QByteArray &binding,
                  QByteArray *opaque, QByteArray *cosePublicKey);
    bool validate(const QByteArray &opaque, quint64 secureUserId,
                  const QByteArray &binding) const;
    bool begin(const QByteArray &opaque, quint64 secureUserId, const QByteArray &binding,
               quint64 *operationHandle);
    bool finish(quint64 operationHandle, quint64 secureUserId, const QByteArray &hardwareAuthToken,
                const QByteArray &data, QByteArray *signature);
    void abort(quint64 operationHandle);
    void remove(const QByteArray &opaque);

private:
    Sailfish::Crypto::KeyMintOperationExtension *m_provider;
};

} } } }

#endif
