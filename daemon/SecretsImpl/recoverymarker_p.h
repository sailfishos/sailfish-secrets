/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#ifndef SAILFISHSECRETS_RECOVERYMARKER_P_H
#define SAILFISHSECRETS_RECOVERYMARKER_P_H

#include <QtCore/QByteArray>
#include <QtCore/QString>

namespace Sailfish {
namespace Secrets {
namespace Daemon {
namespace ApiImpl {

class RecoveryMarker
{
public:
    struct Identity {
        quint32 sailfishUserId = 0;
        quint64 secureUserId = 0;
        QByteArray identityEpoch;
    };

    static QString path();
    static QString bootId();
    static bool read(Identity *identity, const QString &markerPath = QString());
    static bool matches(const Identity &identity,
                        const QString &markerPath = QString());
    static bool write(const Identity &identity,
                      const QString &markerPath = QString());
    static bool clear(const QString &markerPath = QString());
};

} // namespace ApiImpl
} // namespace Daemon
} // namespace Secrets
} // namespace Sailfish

#endif // SAILFISHSECRETS_RECOVERYMARKER_P_H
