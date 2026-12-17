/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "masterkeycontroller_p.h"

#include "CryptoImpl/crypto_p.h"
#include "SecretsImpl/secrets_p.h"
#include "logging_p.h"

#include "Crypto/Plugins/extensionplugins.h"

#include <QtCore/QDir>
#include <QtCore/QStandardPaths>
#include <QtCore/QTimer>

#if defined(HAS_NEMO_NOTIFICATIONS)
#include <notification.h>
#endif

#include <openssl/crypto.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {

QString secretsRootPath()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
            + QStringLiteral("/system/privileged/Secrets");
}

bool resultSucceeded(const Sailfish::Crypto::Result &result)
{
    return result.code() == Sailfish::Crypto::Result::Succeeded;
}

} // namespace

using namespace Sailfish::Secrets::Daemon::ApiImpl;

MasterKeyController::MasterKeyController(
        SecretsRequestQueue *secrets,
        Sailfish::Crypto::Daemon::ApiImpl::CryptoRequestQueue *crypto,
        bool autotestMode,
        QObject *parent)
    : QObject(parent)
    , m_secrets(secrets)
    , m_crypto(crypto)
    , m_store(secretsRootPath(), autotestMode)
    , m_broker(this)
    , m_masterKey(Q_NULLPTR)
    , m_keyMint(Q_NULLPTR)
    , m_haveState(false)
    , m_sessionUnlocked(false)
    , m_internalLock(false)
    , m_interactiveAuthentication(false)
    , m_passiveRetryCount(0)
    , m_reconnectScheduled(false)
    , m_pendingOperation(NoPendingOperation)
    , m_pendingChallenge(0)
    , m_bootstrapRequestId(0)
#if defined(HAS_NEMO_NOTIFICATIONS)
    , m_recoveryNotification(Q_NULLPTR)
#endif
{
    m_passiveRetryTimer.setSingleShot(true);
    m_passiveRetryTimer.setInterval(1000);
    connect(&m_passiveRetryTimer, &QTimer::timeout,
            this, &MasterKeyController::rearmPassiveBootstrap);
    connect(&m_broker, &DeviceLockBrokerClient::connected,
            this, &MasterKeyController::brokerConnected);
    connect(&m_broker, &DeviceLockBrokerClient::unavailable,
            this, &MasterKeyController::brokerUnavailable);
    connect(&m_broker, &DeviceLockBrokerClient::stateChanged,
            this, &MasterKeyController::brokerStateChanged);
    connect(&m_broker, &DeviceLockBrokerClient::authenticationCompleted,
            this, &MasterKeyController::brokerAuthenticationCompleted);
    connect(&m_broker, &DeviceLockBrokerClient::lifecycleEvent,
            this, &MasterKeyController::brokerLifecycleEvent);
    connect(&m_broker, &DeviceLockBrokerClient::commandCompleted,
            this, &MasterKeyController::brokerCommandCompleted);
    connect(m_secrets, &SecretsRequestQueue::masterKeyLocked,
            this, &MasterKeyController::sessionExplicitlyLocked);
}

MasterKeyController::~MasterKeyController()
{
    disconnect(m_secrets, &SecretsRequestQueue::masterKeyLocked,
               this, &MasterKeyController::sessionExplicitlyLocked);
    abortPendingOperation();
    if (m_sessionUnlocked) {
        m_secrets->lockPlugins();
    }
    if (!m_secrets->masterLocked()) {
        m_secrets->lockMasterKey();
    }
    clearPendingRoot();
}

bool MasterKeyController::start(QString *errorMessage)
{
    m_secrets->setKeyMintManaged(true);
    findKeyMintProvider();
    QString keyMintLockError;
    if (!m_keyMintDeviceLock.startup(&keyMintLockError)) {
        qCWarning(lcSailfishSecretsDaemon)
                << "Unable to establish the startup KeyMint lock state:"
                << keyMintLockError;
    }

    if (!m_store.prepare(errorMessage) || !restoreReset(errorMessage)) {
        return false;
    }
    RecoveryMarker::Identity previousIdentity;
    if (!RecoveryMarker::read(&previousIdentity)) {
        // Notifications may outlive the daemon, or even the preceding boot.
        dismissRecoveryNotification();
    }
    m_broker.connectToBroker();
    return true;
}

bool MasterKeyController::findKeyMintProvider()
{
    const QMap<QString, Sailfish::Crypto::CryptoPlugin *> plugins = m_crypto->plugins();
    for (Sailfish::Crypto::CryptoPlugin *plugin : plugins) {
        QObject *provider = dynamic_cast<QObject *>(plugin);
        if (!provider) {
            continue;
        }
        Sailfish::Crypto::MasterKeyPluginExtension *masterKey
                = qobject_cast<Sailfish::Crypto::MasterKeyPluginExtension *>(provider);
        Sailfish::Crypto::KeyMintOperationExtension *keyMint
                = qobject_cast<Sailfish::Crypto::KeyMintOperationExtension *>(provider);
        if (masterKey && keyMint) {
            m_masterKey = masterKey;
            m_keyMint = keyMint;
            m_keyMintDeviceLock.setProvider(keyMint);
            return true;
        }
    }
    qCWarning(lcSailfishSecretsDaemon) << "No KeyMint master-key provider is available";
    return false;
}

void MasterKeyController::brokerConnected()
{
    m_reconnectScheduled = false;
    m_broker.subscribeLifecycle();
    m_broker.getState();
}

void MasterKeyController::brokerUnavailable()
{
    QString keyMintLockError;
    if (!m_keyMintDeviceLock.brokerUnavailable(&keyMintLockError)) {
        qCWarning(lcSailfishSecretsDaemon)
                << "Unable to propagate broker loss to KeyMint:"
                << keyMintLockError;
    }
    m_haveState = false;
    dismissRecoveryNotification();
    lockSession();
    if (!m_reconnectScheduled) {
        m_reconnectScheduled = true;
        QTimer::singleShot(5000, this,
                           &MasterKeyController::retryBrokerConnection);
    }
}

void MasterKeyController::retryBrokerConnection()
{
    m_reconnectScheduled = false;
    m_broker.connectToBroker();
}

void MasterKeyController::brokerStateChanged(
        const DeviceLockBrokerClient::State &state)
{
    const quint32 lockFlags = DeviceLockBrokerClient::DeviceLocked
            | DeviceLockBrokerClient::PinRequired;
    const bool lockAsserted = m_haveState
            && (state.flags & ~m_state.flags & lockFlags);
    if (lockAsserted) {
        // HIDL deviceLocked aborts pending hardware operations. Cancel their
        // broker challenges too, then create a fresh operation below.
        abortPendingOperation();
    }
    bool identityChanged = false;
    QString keyMintLockError;
    const bool keyMintLockUpdated = m_keyMintDeviceLock.stateChanged(
                state, &identityChanged, &keyMintLockError);
    m_state = state;
    m_haveState = true;
    if (identityChanged || (stateCanBootstrap() && !recoveryMarkerMatchesStore())) {
        RecoveryMarker::clear();
        dismissRecoveryNotification();
    }
    if (!keyMintLockUpdated) {
        qCWarning(lcSailfishSecretsDaemon)
                << "Unable to propagate the device-lock state to KeyMint:"
                << keyMintLockError;
    }
    if (!keyMintLockUpdated || identityChanged
            || (m_sessionUnlocked && !stateCanBootstrap())) {
        lockSession();
    }
    processState();
}

bool MasterKeyController::stateCanBootstrap() const
{
    const quint32 required = DeviceLockBrokerClient::SecurityCodeEnabled
            | DeviceLockBrokerClient::GatekeeperSelected
            | DeviceLockBrokerClient::IdentityValid
            | DeviceLockBrokerClient::BootstrapAllowed;
    return m_haveState && m_state.status == DeviceLockBrokerClient::Ok
            && (m_state.flags & required) == required
            && m_state.sailfishUserId != 0
            && m_state.secureUserId != 0
            && m_state.identityEpoch.size() == MasterKeyEnvelope::IdentityEpochSize;
}

void MasterKeyController::processState()
{
    if (!stateCanBootstrap() || m_sessionUnlocked
            || m_pendingOperation != NoPendingOperation || !m_masterKey) {
        return;
    }

    QByteArray resetTransaction;
    QString resetError;
    MasterKeyStore::ResetReason resetReason = MasterKeyStore::CredentialRemovalReset;
    const MasterKeyStore::ResetStage resetStage = m_store.resetStage(
                &resetTransaction, &resetError, &resetReason);
    if (!resetError.isEmpty()) {
        qCWarning(lcSailfishSecretsDaemon) << resetError;
        return;
    }
    if (resetStage == MasterKeyStore::LifecycleAcknowledged
            && resetReason == MasterKeyStore::IdentityInvalidationReset) {
        // A usable Gatekeeper identity is available again. Identity invalidation
        // has no Removed event to complete its transaction.
        if (!m_store.finishReset(&resetError)) {
            qCWarning(lcSailfishSecretsDaemon) << resetError;
            return;
        }
    } else if (resetStage != MasterKeyStore::NoReset
            && resetReason != MasterKeyStore::AlphaMigrationReset) {
        return;
    }

    MasterKeyEnvelope envelope;
    QString error;
    if (!m_store.load(&envelope, &error)) {
        qCWarning(lcSailfishSecretsDaemon) << error;
        return;
    }
    if (envelope.isValid()) {
        if (envelope.sailfishUserId != m_state.sailfishUserId
                || envelope.secureUserId != m_state.secureUserId
                || envelope.identityEpoch != m_state.identityEpoch) {
            qCWarning(lcSailfishSecretsDaemon)
                    << "Refusing a Secrets master key for a different Gatekeeper identity";
            return;
        }
        beginOpenMasterKey(envelope);
    } else {
        beginCreateMasterKey();
    }
}

void MasterKeyController::beginCreateMasterKey()
{
    RecoveryMarker::clear();
    dismissRecoveryNotification();
    QByteArray rootKey = MasterKeyDerivation::randomRootKey();
    if (rootKey.size() != 32 || !setPendingRoot(rootKey)) {
        MasterKeyDerivation::clear(&rootKey);
        return;
    }
    MasterKeyDerivation::clear(&rootKey);

    quint64 challenge = 0;
    QByteArray context;
    const QByteArray rootView = QByteArray::fromRawData(
                m_pendingRoot.constData(), m_pendingRoot.size());
    const Sailfish::Crypto::Result result = m_masterKey->beginCreateMasterKey(
                rootView, m_state.sailfishUserId, m_state.secureUserId,
                m_state.identityEpoch, &challenge, &context);
    if (!resultSucceeded(result) || challenge == 0 || context.isEmpty()) {
        qCWarning(lcSailfishSecretsDaemon)
                << "KeyMint cannot create the Secrets master key:" << result.errorMessage();
        abortPendingOperation();
        return;
    }
    m_pendingOperation = CreateMasterKeyOperation;
    m_pendingChallenge = challenge;
    m_pendingContext = context;
    m_bootstrapRequestId = m_broker.registerBootstrap(challenge);
    if (!m_bootstrapRequestId) {
        abortPendingOperation();
        return;
    }
}

void MasterKeyController::beginOpenMasterKey(const MasterKeyEnvelope &envelope)
{
    quint64 challenge = 0;
    QByteArray context;
    const Sailfish::Crypto::Result result = m_masterKey->beginOpenMasterKey(
                envelope.serialize(), &challenge, &context);
    if (!resultSucceeded(result) || challenge == 0 || context.isEmpty()) {
        qCWarning(lcSailfishSecretsDaemon)
                << "KeyMint cannot open the Secrets master key:" << result.errorMessage();
        abortPendingOperation();
        return;
    }
    m_pendingOperation = OpenMasterKeyOperation;
    m_pendingChallenge = challenge;
    m_pendingContext = context;
    m_bootstrapRequestId = m_broker.registerBootstrap(challenge);
    if (!m_bootstrapRequestId) {
        abortPendingOperation();
        return;
    }
    offerRecoveryNotification();
}

void MasterKeyController::brokerCommandCompleted(quint64 requestId, qint32 status)
{
    if (requestId == m_bootstrapRequestId
            && status != DeviceLockBrokerClient::Accepted) {
        qCWarning(lcSailfishSecretsDaemon)
                << "DeviceLock rejected Secrets bootstrap authentication:" << status;
        m_bootstrapRequestId = 0;
        const bool interactive = m_interactiveAuthentication;
        m_interactiveAuthentication = false;
        abortPendingOperation();
        if (interactive) {
            rearmPassiveBootstrap();
        } else if ((status == DeviceLockBrokerClient::Busy
                    || status == DeviceLockBrokerClient::Unavailable)
                   && recoveryMarkerMatchesStore() && ++m_passiveRetryCount <= 3) {
            m_passiveRetryTimer.start();
        }
        return;
    }
    if (m_lifecycleAcknowledgements.contains(requestId)) {
        if (status != DeviceLockBrokerClient::Ok) {
            qCWarning(lcSailfishSecretsDaemon)
                    << "DeviceLock rejected a Secrets lifecycle acknowledgement:" << status;
        }
        m_lifecycleAcknowledgements.remove(requestId);
    }
}

void MasterKeyController::brokerAuthenticationCompleted(
        quint64 requestId,
        const DeviceLockBrokerClient::AuthenticationResult &authentication)
{
    if (requestId != m_bootstrapRequestId
            || m_pendingOperation == NoPendingOperation) {
        return;
    }
    m_bootstrapRequestId = 0;
    const bool interactive = m_interactiveAuthentication;
    m_interactiveAuthentication = false;
    if (authentication.status != DeviceLockBrokerClient::Ok
            || authentication.actualMethod != DeviceLockBrokerClient::Pin
            || authentication.challenge != m_pendingChallenge
            || authentication.secureUserId != m_state.secureUserId
            || authentication.identityEpoch != m_state.identityEpoch) {
        abortPendingOperation();
        if (interactive) {
            rearmPassiveBootstrap();
        }
        return;
    }

    if (m_pendingOperation == CreateMasterKeyOperation) {
        QByteArray serializedEnvelope;
        const Sailfish::Crypto::Result result = m_masterKey->finishCreateMasterKey(
                    m_pendingContext, authentication.serializedHardwareAuthToken,
                    &serializedEnvelope);
        MasterKeyEnvelope envelope;
        QString error;
        if (!resultSucceeded(result)
                || !MasterKeyEnvelope::deserialize(serializedEnvelope, &envelope)
                || envelope.sailfishUserId != m_state.sailfishUserId
                || envelope.secureUserId != m_state.secureUserId
                || envelope.identityEpoch != m_state.identityEpoch
                || !m_store.store(envelope, &error)) {
            qCWarning(lcSailfishSecretsDaemon)
                    << "Unable to commit the KeyMint Secrets master key"
                    << result.errorMessage() << error;
            abortPendingOperation();
            return;
        }
        const QByteArray rootView = QByteArray::fromRawData(
                    m_pendingRoot.constData(), m_pendingRoot.size());
        if (!unlockWithRoot(rootView, envelope)) {
            abortPendingOperation();
            return;
        }
        m_pendingChallenge = 0;
    } else {
        QByteArray rootKey;
        const Sailfish::Crypto::Result result = m_masterKey->finishOpenMasterKey(
                    m_pendingContext, authentication.serializedHardwareAuthToken,
                    &rootKey);
        MasterKeyEnvelope envelope;
        QString error;
        const bool loaded = m_store.load(&envelope, &error);
        const bool unlocked = resultSucceeded(result) && rootKey.size() == 32
                && loaded && envelope.isValid()
                && unlockWithRoot(rootKey, envelope);
        MasterKeyDerivation::clear(&rootKey);
        if (!unlocked) {
            qCWarning(lcSailfishSecretsDaemon)
                    << "Unable to open the KeyMint Secrets master key"
                    << result.errorMessage() << error;
            abortPendingOperation();
            if (interactive) {
                rearmPassiveBootstrap();
            }
            return;
        }
        m_pendingChallenge = 0;
    }
    abortPendingOperation();
    dismissRecoveryNotification();
}

bool MasterKeyController::recoveryMarkerMatchesStore() const
{
    RecoveryMarker::Identity identity;
    identity.sailfishUserId = m_state.sailfishUserId;
    identity.secureUserId = m_state.secureUserId;
    identity.identityEpoch = m_state.identityEpoch;
    return RecoveryMarker::matches(identity);
}

void MasterKeyController::offerRecoveryNotification()
{
#if defined(HAS_NEMO_NOTIFICATIONS)
    if (m_pendingOperation != OpenMasterKeyOperation || m_sessionUnlocked
            || !m_masterKey || !stateCanBootstrap() || !recoveryMarkerMatchesStore()) {
        return;
    }
    QByteArray transaction;
    QString error;
    MasterKeyStore::ResetReason reason = MasterKeyStore::CredentialRemovalReset;
    if (m_store.resetStage(&transaction, &error, &reason) != MasterKeyStore::NoReset
            || !error.isEmpty()) {
        return;
    }
    if (m_recoveryNotification) {
        return;
    }
    const QList<QObject *> existing = Notification::notificationsByCategory(
                QStringLiteral("x-sailfish.secrets.recovery"));
    // Recreate stale notifications: Lipstick does not update their app icon,
    // and callback-free actions are not restored by Nemo Notifications.
    for (QObject *object : existing) {
        Notification *notification = qobject_cast<Notification *>(object);
        if (notification) {
            notification->close();
        }
        delete object;
    }
    m_recoveryNotification = new Notification(this);
    m_recoveryNotification->setCategory(
                QStringLiteral("x-sailfish.secrets.recovery"));
    m_recoveryNotification->setAppName(
                //: Notification application name for the Secrets recovery notification
                //% "Device security"
                qtTrId("sailfish_secrets-no-recovery_appname"));
    m_recoveryNotification->setAppIcon(QStringLiteral("icon-launcher-lock"));
    m_recoveryNotification->setSummary(
                //: Notification summary shown when protected app data is locked after a restart
                //% "Protected data is locked"
                qtTrId("sailfish_secrets-no-recovery_summary"));
    m_recoveryNotification->setBody(
                //: Notification body inviting the user to unlock protected app data
                //% "Tap to unlock with your device security code."
                qtTrId("sailfish_secrets-no-recovery_body"));
    // Match the priority and feedback of the device lock expiry warning.
    m_recoveryNotification->setUrgency(Notification::Critical);
    m_recoveryNotification->setHintValue(QStringLiteral("x-nemo-priority"), 125);
    m_recoveryNotification->setHintValue(QStringLiteral("x-nemo-feedback"),
                                         QStringLiteral("general_warning"));
    m_recoveryNotification->setHintValue(QStringLiteral("x-nemo-user-removable"), false);
    m_recoveryNotification->setResident(true);
    m_recoveryNotification->setExpireTimeout(0);
    m_recoveryNotification->setRemoteActions(QVariantList()
                << Notification::remoteAction(QStringLiteral("default"), QString())
                << Notification::remoteAction(QStringLiteral("dismiss"),
                    //: Dismiss the warning without unlocking protected app data
                    //% "Dismiss"
                    qtTrId("sailfish_secrets-bt-dismiss_recovery")));
    Notification *notification = m_recoveryNotification;
    connect(notification, &Notification::actionInvoked, notification,
            [notification](const QString &action) {
        if (action == QStringLiteral("dismiss")) {
            // Keep the object so passive recovery won't post the warning again.
            notification->close();
        }
    });
    connect(m_recoveryNotification, &Notification::clicked,
            this, &MasterKeyController::recoveryNotificationClicked,
            Qt::UniqueConnection);
    m_recoveryNotification->publish();
#endif
}

void MasterKeyController::dismissRecoveryNotification()
{
#if defined(HAS_NEMO_NOTIFICATIONS)
    Notification *notification = m_recoveryNotification;
    m_recoveryNotification = Q_NULLPTR;
    if (notification) {
        notification->close();
        notification->deleteLater();
    } else {
        const QList<QObject *> existing = Notification::notificationsByCategory(
                    QStringLiteral("x-sailfish.secrets.recovery"));
        for (QObject *object : existing) {
            Notification *previous = qobject_cast<Notification *>(object);
            if (previous) {
                previous->close();
            }
            delete object;
        }
    }
#endif
}

void MasterKeyController::recoveryNotificationClicked()
{
    beginInteractiveRecovery();
}

void MasterKeyController::beginInteractiveRecovery()
{
    if (m_interactiveAuthentication || !recoveryMarkerMatchesStore()) {
        return;
    }
    m_passiveRetryCount = 0;
    m_passiveRetryTimer.stop();
    // A previous passive registration may have failed while another native
    // authentication was active. A new tap must be able to try again.
    if (m_pendingOperation == NoPendingOperation) {
        processState();
    }
    if (m_pendingOperation != OpenMasterKeyOperation
            || !m_pendingChallenge || !stateCanBootstrap()) {
        return;
    }
    const quint64 passiveRequestId = m_bootstrapRequestId;
    m_bootstrapRequestId = 0;
    m_interactiveAuthentication = true;
    if (passiveRequestId) {
        m_broker.cancel(passiveRequestId);
    }
    m_bootstrapRequestId = m_broker.authenticate(m_pendingChallenge);
    if (!m_bootstrapRequestId) {
        m_interactiveAuthentication = false;
        abortPendingOperation();
        rearmPassiveBootstrap();
    }
}

void MasterKeyController::rearmPassiveBootstrap()
{
    if (!stateCanBootstrap() || m_sessionUnlocked || !m_masterKey
            || m_pendingOperation != NoPendingOperation) {
        return;
    }
    processState();
}

bool MasterKeyController::unlockWithRoot(
        const QByteArray &rootKey,
        const MasterKeyEnvelope &envelope)
{
    if (!m_secrets->initializeFromKeyMintRoot(rootKey, envelope)
            || !m_secrets->initializePlugins()) {
        lockSession();
        return false;
    }
    m_sessionUnlocked = true;

    RecoveryMarker::Identity identity;
    identity.sailfishUserId = envelope.sailfishUserId;
    identity.secureUserId = envelope.secureUserId;
    identity.identityEpoch = envelope.identityEpoch;
    RecoveryMarker::write(identity);
    m_passiveRetryCount = 0;

    return true;
}

void MasterKeyController::brokerLifecycleEvent(
        DeviceLockBrokerClient::LifecycleEvent event,
        quint32 sailfishUserId,
        quint64 secureUserId,
        const QByteArray &identityEpoch,
        const QByteArray &transactionId)
{
    Q_UNUSED(sailfishUserId)
    Q_UNUSED(secureUserId)
    Q_UNUSED(identityEpoch)

    QString keyMintLockError;
    if (!m_keyMintDeviceLock.lifecycleEvent(event, &keyMintLockError)) {
        qCWarning(lcSailfishSecretsDaemon)
                << "Unable to propagate a device-lock lifecycle event to KeyMint:"
                << keyMintLockError;
        lockSession();
    }

    if (event == DeviceLockBrokerClient::RemovePending
            || event == DeviceLockBrokerClient::IdentityInvalidated) {
        RecoveryMarker::clear();
        dismissRecoveryNotification();
        QString error;
        const MasterKeyStore::ResetReason reason
                = event == DeviceLockBrokerClient::RemovePending
                ? MasterKeyStore::CredentialRemovalReset
                : MasterKeyStore::IdentityInvalidationReset;
        if (!performReset(transactionId, reason, event, &error)) {
            qCWarning(lcSailfishSecretsDaemon) << "Secrets reset failed:" << error;
        }
        return;
    }
    if (event == DeviceLockBrokerClient::Removed) {
        m_removedTransactionId = transactionId;
        lockSession();
        QByteArray resetTransaction;
        QString error;
        MasterKeyStore::ResetReason reason = MasterKeyStore::CredentialRemovalReset;
        const MasterKeyStore::ResetStage stage = m_store.resetStage(
                    &resetTransaction, &error, &reason);
        if (error.isEmpty() && stage == MasterKeyStore::LifecycleAcknowledged
                && reason == MasterKeyStore::CredentialRemovalReset
                && resetTransaction == transactionId) {
            if (!m_store.finishReset(&error)) {
                qCWarning(lcSailfishSecretsDaemon)
                        << "Unable to finish the removed credential reset:" << error;
            }
        }
        return;
    }
    if (event == DeviceLockBrokerClient::UserChanged) {
        RecoveryMarker::clear();
        dismissRecoveryNotification();
        lockSession();
    }
    m_broker.getState();
}

bool MasterKeyController::performReset(
        const QByteArray &transactionId,
        MasterKeyStore::ResetReason reason,
        DeviceLockBrokerClient::LifecycleEvent event,
        QString *errorMessage)
{
    if (reason == MasterKeyStore::CredentialRemovalReset
            && m_removedTransactionId != transactionId) {
        m_removedTransactionId.clear();
    }
    if (!m_store.beginReset(transactionId, errorMessage, reason)) {
        return false;
    }
    return resumeReset(event, true, errorMessage);
}

bool MasterKeyController::restoreReset(QString *errorMessage)
{
    QByteArray transactionId;
    MasterKeyStore::ResetReason reason = MasterKeyStore::CredentialRemovalReset;
    const MasterKeyStore::ResetStage stage = m_store.resetStage(
                &transactionId, errorMessage, &reason);
    if (errorMessage && !errorMessage->isEmpty()) {
        return false;
    }
    if (stage == MasterKeyStore::NoReset) {
        return true;
    }
    const DeviceLockBrokerClient::LifecycleEvent event
            = reason == MasterKeyStore::IdentityInvalidationReset
            ? DeviceLockBrokerClient::IdentityInvalidated
            : DeviceLockBrokerClient::RemovePending;
    return resumeReset(event, false, errorMessage);
}

bool MasterKeyController::resumeReset(
        DeviceLockBrokerClient::LifecycleEvent event,
        bool acknowledgeBroker,
        QString *errorMessage)
{
    QByteArray transactionId;
    MasterKeyStore::ResetReason reason = MasterKeyStore::CredentialRemovalReset;
    MasterKeyStore::ResetStage stage = m_store.resetStage(
                &transactionId, errorMessage, &reason);
    if (errorMessage && !errorMessage->isEmpty()) {
        return false;
    }
    if (stage == MasterKeyStore::NoReset) {
        return true;
    }

    RecoveryMarker::clear();
    dismissRecoveryNotification();
    if (stage == MasterKeyStore::ResetStarted) {
        lockSession();
        if (!m_store.deleteForReset(errorMessage)) {
            return false;
        }
        stage = MasterKeyStore::StorageDeleted;
    }
    quint64 generation = 0;
    if (stage == MasterKeyStore::StorageDeleted) {
        if (!m_store.commitResetGeneration(&generation, errorMessage)) {
            return false;
        }
        stage = MasterKeyStore::GenerationCommitted;
    } else {
        generation = m_store.generation(errorMessage);
        if (errorMessage && !errorMessage->isEmpty()) {
            return false;
        }
    }
    if (stage == MasterKeyStore::GenerationCommitted) {
        if (!m_store.acknowledgeReset(errorMessage)) {
            return false;
        }
        stage = MasterKeyStore::LifecycleAcknowledged;
    }

    if (reason == MasterKeyStore::AlphaMigrationReset
            && stage >= MasterKeyStore::LifecycleAcknowledged) {
        if (!m_store.finishReset(errorMessage)) {
            return false;
        }
        return true;
    }
    if (acknowledgeBroker
            && reason == MasterKeyStore::CredentialRemovalReset
            && event == DeviceLockBrokerClient::RemovePending
            && stage >= MasterKeyStore::LifecycleAcknowledged) {
        sendLifecycleAcknowledgement(transactionId,
                                     DeviceLockBrokerClient::RemovePending);
    }
    return true;
}

void MasterKeyController::sendLifecycleAcknowledgement(
        const QByteArray &transactionId,
        DeviceLockBrokerClient::LifecycleEvent event)
{
    const quint64 requestId = m_broker.acknowledgeLifecycle(transactionId, event);
    if (requestId) {
        m_lifecycleAcknowledgements.insert(requestId);
    }
}

void MasterKeyController::lockSession()
{
    dismissRecoveryNotification();
    abortPendingOperation();
    if (m_sessionUnlocked && !m_secrets->lockPlugins()) {
        qCWarning(lcSailfishSecretsDaemon) << "Unable to close every Secrets database";
    }
    m_sessionUnlocked = false;
    if (!m_secrets->masterLocked()) {
        m_internalLock = true;
        m_secrets->lockMasterKey();
        m_internalLock = false;
    }
}

void MasterKeyController::sessionExplicitlyLocked()
{
    if (m_internalLock) {
        return;
    }
    RecoveryMarker::clear();
    dismissRecoveryNotification();
    m_sessionUnlocked = false;
    abortPendingOperation();
}

void MasterKeyController::abortPendingOperation()
{
    m_interactiveAuthentication = false;
    m_passiveRetryTimer.stop();
    if (m_bootstrapRequestId) {
        m_broker.cancel(m_bootstrapRequestId);
    }
    if (m_pendingChallenge && m_keyMint) {
        qint32 keyMintError = 0;
        m_keyMint->keyMintAbort(m_pendingChallenge, &keyMintError);
    }
    m_pendingOperation = NoPendingOperation;
    m_pendingChallenge = 0;
    m_bootstrapRequestId = 0;
    MasterKeyDerivation::clear(&m_pendingContext);
    clearPendingRoot();
}

bool MasterKeyController::setPendingRoot(const QByteArray &rootKey)
{
    clearPendingRoot();
    if (rootKey.size() != 32) {
        return false;
    }
    m_pendingRoot = rootKey;
    if (::mlock(m_pendingRoot.data(), m_pendingRoot.size()) != 0) {
        qCWarning(lcSailfishSecretsDaemon)
                << "Unable to mlock a pending Secrets master key";
    }
    return true;
}

void MasterKeyController::clearPendingRoot()
{
    if (!m_pendingRoot.isEmpty()) {
        OPENSSL_cleanse(m_pendingRoot.data(), m_pendingRoot.size());
        ::munlock(m_pendingRoot.data(), m_pendingRoot.size());
        m_pendingRoot.clear();
    }
}
