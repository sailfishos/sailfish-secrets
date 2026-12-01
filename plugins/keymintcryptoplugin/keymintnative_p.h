/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */
#ifndef SAILFISHCRYPTO_KEYMINTNATIVE_P_H
#define SAILFISHCRYPTO_KEYMINTNATIVE_P_H
#include "Crypto/key.h"
#include <QtCore/QHash>
#include <QtCore/QMutex>
#include <QtCore/QElapsedTimer>
#include <QtCore/QFuture>

namespace Sailfish { namespace Crypto { namespace Daemon { namespace Plugins {
struct KeyMintNativeSession {
    quint64 owner = 0;
    quint64 handle = 0;
    CryptoManager::Operation operation = CryptoManager::OperationUnknown;
    CryptoManager::BlockMode mode = CryptoManager::BlockModeUnknown;
    CryptoManager::SignaturePadding padding = CryptoManager::SignaturePaddingNone;
    CryptoManager::DigestFunction digest = CryptoManager::DigestUnknown;
    Key key;
    QByteArray pending;
    bool started = false;
    QElapsedTimer activity;
};
class KeyMintNativeState {
public:
    QMutex mutex;
    QFuture<void> expiry;
    quint32 nextToken = 0;
    QHash<quint32, KeyMintNativeSession> sessions;
};
} } } }
#endif
