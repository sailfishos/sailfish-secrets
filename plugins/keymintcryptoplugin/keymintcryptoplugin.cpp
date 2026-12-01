/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "keymintcryptoplugin.h"
#include "keymintbinderclient_p.h"
#include "keymintnative_p.h"
#include <QtCore/QTimer>
#include <QtConcurrent/QtConcurrentRun>
#include <openssl/crypto.h>

using namespace Sailfish::Crypto;
using namespace Sailfish::Crypto::Daemon::Plugins;

namespace {

Result masterKeyResult(const KeyMintBinderClient::CallResult &result,
                       Result::ErrorCode keyMintError)
{
    if (result.succeeded()) {
        return Result(Result::Succeeded);
    }
    if (!result.transportSucceeded) {
        return Result(result.keyMintError == -68
                      ? Result::CryptoManagerNotInitializedError
                      : Result::DaemonError,
                      result.errorMessage);
    }
    return Result(keyMintError, result.errorMessage);
}

Result keyMintResult(const KeyMintBinderClient::CallResult &result,
                     qint32 *keyMintError)
{
    if (keyMintError) {
        *keyMintError = result.keyMintError;
    }
    if (result.transportSucceeded) {
        return Result(Result::Succeeded);
    }
    return Result(result.keyMintError == -68
                  ? Result::CryptoManagerNotInitializedError
                  : Result::DaemonError,
                  result.errorMessage);
}

} // namespace

KeyMintCryptoPlugin::KeyMintCryptoPlugin(QObject *parent)
    : QObject(parent)
    , m_client(new KeyMintBinderClient)
    , m_native(new KeyMintNativeState)
{
    QTimer *expiry = new QTimer(this);
    connect(expiry, &QTimer::timeout, this, [this] {
        if (!m_native->expiry.isRunning()) {
            m_native->expiry = QtConcurrent::run(this, &KeyMintCryptoPlugin::expireCipherSessions);
        }
    });
    expiry->start(60000);
}

KeyMintCryptoPlugin::~KeyMintCryptoPlugin()
{
    m_native->expiry.waitForFinished();
    for (KeyMintNativeSession &session : m_native->sessions) {
        if (session.handle) m_client->abort(session.handle);
        if (!session.pending.isEmpty()) OPENSSL_cleanse(session.pending.data(), session.pending.size());
    }
    delete m_native;
    delete m_client;
}

QString KeyMintCryptoPlugin::displayName() const
{
    return QStringLiteral("Android KeyMint");
}

QString KeyMintCryptoPlugin::name() const
{
    return QStringLiteral("org.sailfishos.crypto.plugin.crypto.keymint");
}

int KeyMintCryptoPlugin::version() const
{
    return 1;
}

Result KeyMintCryptoPlugin::providerCapabilities(ProviderInfo::Capabilities *capabilities)
{
    *capabilities = ProviderInfo::None;
    const Result result = masterKeyResult(m_client->available(), Result::CryptoManagerNotInitializedError);
    if (result.code() == Result::Succeeded) {
        // The native API exposes opaque keys. It does not yet enforce a
        // requested hardware security level or per-use authentication.
        *capabilities = ProviderInfo::NonExportableKeys;
    }
    return result;
}

bool KeyMintCryptoPlugin::canStoreKeys() const
{
    // Opaque KeyMint blobs are stored by the owning client.
    return false;
}

CryptoPlugin::EncryptionType KeyMintCryptoPlugin::encryptionType() const
{
    // The operation extension reports the active backend security level.
    // This generic plugin API does not advertise hardware-backed operations.
    return CryptoPlugin::SoftwareEncryption;
}

Result KeyMintCryptoPlugin::beginCreateMasterKey(
        const QByteArray &rootKey,
        quint32 sailfishUserId,
        quint64 secureUserId,
        const QByteArray &identityEpoch,
        quint64 *challenge,
        QByteArray *operationContext)
{
    return masterKeyResult(m_client->beginCreateMasterKey(
                               rootKey, sailfishUserId, secureUserId,
                               identityEpoch, challenge, operationContext),
                           Result::CryptoPluginKeyGenerationError);
}

Result KeyMintCryptoPlugin::finishCreateMasterKey(
        const QByteArray &operationContext,
        const QByteArray &serializedHardwareAuthToken,
        QByteArray *serializedEnvelope)
{
    return masterKeyResult(m_client->finishCreateMasterKey(
                               operationContext, serializedHardwareAuthToken,
                               serializedEnvelope),
                           Result::CryptoPluginKeyGenerationError);
}

Result KeyMintCryptoPlugin::beginOpenMasterKey(
        const QByteArray &serializedEnvelope,
        quint64 *challenge,
        QByteArray *operationContext)
{
    return masterKeyResult(m_client->beginOpenMasterKey(
                               serializedEnvelope, challenge, operationContext),
                           Result::CryptoPluginDecryptionError);
}

Result KeyMintCryptoPlugin::finishOpenMasterKey(
        const QByteArray &operationContext,
        const QByteArray &serializedHardwareAuthToken,
        QByteArray *rootKey)
{
    return masterKeyResult(m_client->finishOpenMasterKey(
                               operationContext, serializedHardwareAuthToken,
                               rootKey),
                           Result::CryptoPluginDecryptionError);
}

Result KeyMintCryptoPlugin::keyMintOneShot(
        quint32 operation,
        const QByteArray &request,
        qint32 *keyMintError,
        QByteArray *response)
{
    return keyMintResult(m_client->oneShot(operation, request, response),
                         keyMintError);
}

Result KeyMintCryptoPlugin::keyMintBegin(
        const QByteArray &request,
        qint32 *keyMintError,
        quint64 *operationHandle,
        QByteArray *response)
{
    return keyMintResult(m_client->begin(request, operationHandle, response),
                         keyMintError);
}

Result KeyMintCryptoPlugin::keyMintUpdate(
        quint64 operationHandle,
        const QByteArray &request,
        qint32 *keyMintError,
        QByteArray *response)
{
    return keyMintResult(m_client->update(operationHandle, request, response),
                         keyMintError);
}

Result KeyMintCryptoPlugin::keyMintFinish(
        quint64 operationHandle,
        const QByteArray &request,
        qint32 *keyMintError,
        QByteArray *response)
{
    return keyMintResult(m_client->finish(operationHandle, request, response),
                         keyMintError);
}

Result KeyMintCryptoPlugin::keyMintAbort(
        quint64 operationHandle,
        qint32 *keyMintError)
{
    return keyMintResult(m_client->abort(operationHandle), keyMintError);
}

Result KeyMintCryptoPlugin::keyMintDeviceLocked(
        bool passwordOnly,
        qint32 *keyMintError)
{
    return keyMintResult(m_client->deviceLocked(passwordOnly), keyMintError);
}

Result KeyMintCryptoPlugin::keyMintSetAuthenticationState(
        quint64 secureUserId,
        quint64 fingerprintAuthenticatorId,
        qint32 *keyMintError)
{
    return keyMintResult(m_client->setAuthenticationState(
                             secureUserId, fingerprintAuthenticatorId),
                         keyMintError);
}
