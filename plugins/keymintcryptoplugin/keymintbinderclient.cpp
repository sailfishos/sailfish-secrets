/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "keymintbinderclient_p.h"

#include <gbinder.h>

#include <QtCore/QMutex>
#include <QtCore/QMutexLocker>
#include <QtCore/QtEndian>

#include <cstring>
#include <limits>

using namespace Sailfish::Crypto::Daemon::Plugins;

namespace {

const char KeyMintService[] =
        "android.hardware.security.keymint.IKeyMintDevice/default";
const char KeyMintInterface[] =
        "android.hardware.security.keymint.IKeyMintDevice";
const char BinderDevice[] = "/dev/binder";

const quint32 ProtocolVersion = 1;
const quint32 MaximumBlobSize = 1024 * 1024;

enum KeyMintError {
    KmOk = 0,
    KmInvalidUserId = -15,
    KmUnsupportedKeyFormat = -17,
    KmKeyUserNotAuthenticated = -26,
    KmInvalidOperationHandle = -28,
    KmTooManyOperations = -31,
    KmInvalidKeyBlob = -33,
    KmInvalidArgument = -38,
    KmUnsupportedTag = -39,
    KmConcurrentAccessConflict = -47,
    KmSecureHardwareCommunicationFailed = -49,
    KmAttestationChallengeMissing = -63,
    KmNotConfigured = -64,
    KmHardwareTypeUnavailable = -68,
    KmUnimplemented = -100,
    KmUnknownError = -1000
};

enum DeviceTransaction {
    GetHardwareInfoTransaction = 1,
    AddRngEntropyTransaction = 2,
    GenerateKeyTransaction = 3,
    ImportKeyTransaction = 4,
    ImportWrappedKeyTransaction = 5,
    UpgradeKeyTransaction = 6,
    DeleteKeyTransaction = 7,
    DeleteAllKeysTransaction = 8,
    DestroyAttestationIdsTransaction = 9,
    BeginTransaction = 10,
    DeviceLockedTransaction = 11,
    EarlyBootEndedTransaction = 12,
    ConvertStorageKeyTransaction = 13,
    GetKeyCharacteristicsTransaction = 14
};

enum AppSupportOperation {
    CapabilitiesOperation = 1,
    GenerateOperation = 2,
    ImportOperation = 3,
    ExportOperation = 4,
    CharacteristicsOperation = 5,
    DeleteOperation = 6,
    DeleteAllOperation = 7,
    BeginOperation = 8,
    UpdateOperation = 9,
    FinishOperation = 10,
    AbortOperation = 11,
    AddEntropyOperation = 12,
    UpgradeOperation = 13,
    AttestOperation = 14,
    ImportWrappedOperation = 15
};

enum BinderException {
    ExceptionNone = 0,
    ExceptionServiceSpecific = -8,
    ExceptionHasReplyHeader = -128
};

// android.hardware.security.keymint.SecurityLevel.  KEYSTORE (100) is not a
// KeyMint hardware implementation and must never be advertised to AppSupport
// as one.
enum KeyMintSecurityLevel {
    SecurityLevelSoftware = 0,
    SecurityLevelTrustedEnvironment = 1,
    SecurityLevelStrongBox = 2
};

template<typename T>
void appendLittleEndian(QByteArray *output, T value)
{
    const T encoded = qToLittleEndian(value);
    output->append(reinterpret_cast<const char *>(&encoded), sizeof(encoded));
}

QByteArray serializeCapabilitiesResponse(qint32 securityLevel)
{
    // AKS Capabilities response v1 is exactly two little-endian u32 values:
    // protocol version at offset 0 and KeyMint SecurityLevel at offset 4.
    if (securityLevel != SecurityLevelSoftware
            && securityLevel != SecurityLevelTrustedEnvironment
            && securityLevel != SecurityLevelStrongBox) {
        return QByteArray();
    }
    QByteArray response;
    appendLittleEndian(&response, ProtocolVersion);
    appendLittleEndian(&response, quint32(securityLevel));
    return response;
}

class Cursor
{
public:
    explicit Cursor(const QByteArray &data)
        : m_data(data), m_offset(0) {}

    template<typename T>
    bool take(T *value)
    {
        if (!value || remaining() < static_cast<int>(sizeof(T))) {
            return false;
        }
        *value = qFromLittleEndian<T>(
                    reinterpret_cast<const uchar *>(m_data.constData() + m_offset));
        m_offset += sizeof(T);
        return true;
    }

    bool takeBlob(QByteArray *blob, quint32 maximumSize = MaximumBlobSize)
    {
        quint32 size = 0;
        if (!blob || !take(&size) || size > maximumSize
                || remaining() < static_cast<int>(size)) {
            return false;
        }
        *blob = m_data.mid(m_offset, static_cast<int>(size));
        m_offset += size;
        return true;
    }

    bool takeBytes(int size, QByteArray *bytes)
    {
        if (!bytes || size < 0 || remaining() < size) {
            return false;
        }
        *bytes = m_data.mid(m_offset, size);
        m_offset += size;
        return true;
    }

    int remaining() const { return m_data.size() - m_offset; }
    bool atEnd() const { return m_offset == m_data.size(); }

private:
    const QByteArray m_data;
    int m_offset;
};

void appendByteArray(GBinderWriter *writer, const QByteArray &bytes)
{
    if (bytes.isEmpty()) {
        gbinder_writer_append_int32(writer, 0);
    } else {
        gbinder_writer_append_byte_array(
                    writer,
                    reinterpret_cast<const guint8 *>(bytes.constData()),
                    bytes.size());
    }
}

bool startParcelable(GBinderReader *reader, gsize *end, bool *nonNull)
{
    guint32 present = 0;
    if (!reader || !end || !nonNull
            || !gbinder_reader_read_uint32(reader, &present) || present > 1) {
        return false;
    }
    *nonNull = present != 0;
    if (!*nonNull) {
        *end = gbinder_reader_bytes_read(reader);
        return true;
    }
    guint32 size = 0;
    if (!gbinder_reader_read_uint32(reader, &size) || size < sizeof(size)
            || size - sizeof(size) > gbinder_reader_bytes_remaining(reader)) {
        return false;
    }
    *end = gbinder_reader_bytes_read(reader) + size - sizeof(size);
    return true;
}

bool finishParcelable(GBinderReader *reader, gsize end)
{
    return reader && gbinder_reader_bytes_read(reader) == end;
}

} // namespace

KeyMintBinderClient::CallResult::CallResult(
        bool succeeded,
        qint32 error,
        const QString &message)
    : transportSucceeded(succeeded)
    , keyMintError(error)
    , errorMessage(message)
{
}

bool KeyMintBinderClient::CallResult::succeeded() const
{
    return transportSucceeded && keyMintError == KmOk;
}

class KeyMintBinderClient::Private
{
public:
    Private()
        : serviceManager(Q_NULLPTR)
        , remote(Q_NULLPTR)
        , client(Q_NULLPTR)
        , brokerSecureUserId(0)
        , activeFingerprintAuthenticatorId(0)
    {
    }

    ~Private()
    {
        QMutexLocker locker(&mutex);
        clearService();
        if (serviceManager) {
            gbinder_servicemanager_unref(serviceManager);
        }
    }

    CallResult ensureClient()
    {
        if (client && remote && !gbinder_remote_object_is_dead(remote)) {
            return CallResult(true, KmOk);
        }
        clearService();
        if (!serviceManager) {
            serviceManager = gbinder_servicemanager_new(BinderDevice);
        }
        GBinderRemoteObject *service = serviceManager
                ? gbinder_servicemanager_get_service_sync(serviceManager, KeyMintService, Q_NULLPTR)
                : Q_NULLPTR;
        if (!service) {
            return CallResult(false, KmHardwareTypeUnavailable,
                              QStringLiteral("AIDL KeyMint service is unavailable"));
        }
        // Service-manager results are autoreleased; retain our own reference.
        remote = gbinder_remote_object_ref(service);
        client = gbinder_client_new(remote, KeyMintInterface);
        if (!client) {
            clearService();
            return CallResult(false, KmHardwareTypeUnavailable,
                              QStringLiteral("Unable to create AIDL KeyMint client"));
        }
        return CallResult(true, KmOk);
    }

    void clearService()
    {
        if (client) {
            gbinder_client_unref(client);
            client = Q_NULLPTR;
        }
        if (remote) {
            gbinder_remote_object_unref(remote);
            remote = Q_NULLPTR;
        }
    }

    CallResult transact(GBinderClient *target,
                        quint32 transaction,
                        GBinderLocalRequest *request,
                        GBinderRemoteReply **reply,
                        GBinderReader *reader)
    {
        if (!target || !request || !reply || !reader) {
            return CallResult(false, KmInvalidArgument,
                              QStringLiteral("Invalid Binder transaction"));
        }
        *reply = Q_NULLPTR;
        int binderStatus = 0;
        *reply = gbinder_client_transact_sync_reply(
                    target, transaction, request, &binderStatus);
        if (!*reply) {
            return CallResult(false, KmSecureHardwareCommunicationFailed,
                              QStringLiteral("AIDL KeyMint Binder transaction failed (%1)")
                              .arg(binderStatus));
        }
        gbinder_remote_reply_init_reader(*reply, reader);
        gint32 exception = ExceptionNone;
        if (!gbinder_reader_read_int32(reader, &exception)) {
            return CallResult(false, KmSecureHardwareCommunicationFailed,
                              QStringLiteral("AIDL KeyMint reply has no status"));
        }
        if (exception == ExceptionHasReplyHeader) {
            gint32 size = 0;
            if (!gbinder_reader_read_int32(reader, &size) || size < 4
                    || (size - 4) % 4 != 0) {
                return CallResult(false, KmSecureHardwareCommunicationFailed,
                                  QStringLiteral("Invalid Binder reply header"));
            }
            for (int remaining = size - 4; remaining; remaining -= 4) {
                if (!gbinder_reader_read_int32(reader, Q_NULLPTR)) {
                    return CallResult(false, KmSecureHardwareCommunicationFailed,
                                      QStringLiteral("Truncated Binder reply header"));
                }
            }
            exception = ExceptionNone;
        }
        if (exception == ExceptionNone) {
            return CallResult(true, KmOk);
        }
        if (!gbinder_reader_skip_string16(reader)) {
            return CallResult(false, KmSecureHardwareCommunicationFailed,
                              QStringLiteral("Invalid KeyMint exception message"));
        }
        gint32 stackTraceSize = 0;
        if (!gbinder_reader_read_int32(reader, &stackTraceSize)
                || stackTraceSize != 0) {
            return CallResult(false, KmSecureHardwareCommunicationFailed,
                              QStringLiteral("Unsupported KeyMint exception payload"));
        }
        if (exception == ExceptionServiceSpecific) {
            gint32 keyMintError = KmUnknownError;
            if (!gbinder_reader_read_int32(reader, &keyMintError)) {
                return CallResult(false, KmSecureHardwareCommunicationFailed,
                                  QStringLiteral("KeyMint exception has no error code"));
            }
            return CallResult(true, keyMintError,
                              QStringLiteral("KeyMint error %1").arg(keyMintError));
        }
        return CallResult(false, KmUnknownError,
                          QStringLiteral("Unexpected KeyMint exception %1").arg(exception));
    }

    CallResult deviceCall(quint32 transaction,
                          GBinderLocalRequest *request,
                          GBinderRemoteReply **reply,
                          GBinderReader *reader)
    {
        const CallResult ready = ensureClient();
        if (!ready.succeeded()) {
            return ready;
        }
        return transact(client, transaction, request, reply, reader);
    }

    static CallResult parseFailure(const QString &what)
    {
        return CallResult(false, KmSecureHardwareCommunicationFailed,
                          QStringLiteral("Malformed KeyMint %1 reply").arg(what));
    }

    CallResult getHardwareInfo(qint32 *securityLevel)
    {
        if (!securityLevel) {
            return CallResult(false, KmInvalidArgument,
                              QStringLiteral("Missing KeyMint security-level output"));
        }
        const CallResult ready = ensureClient();
        if (!ready.succeeded()) {
            return ready;
        }
        GBinderLocalRequest *request = gbinder_client_new_request(client);
        if (!request) {
            return CallResult(false, KmUnknownError,
                              QStringLiteral("Unable to allocate getHardwareInfo request"));
        }

        GBinderRemoteReply *reply = Q_NULLPTR;
        GBinderReader reader;
        CallResult result = transact(client, GetHardwareInfoTransaction,
                                     request, &reply, &reader);
        qint32 parsedSecurityLevel = -1;
        if (result.succeeded()) {
            gsize hardwareInfoEnd = 0;
            bool nonNull = false;
            gint32 versionNumber = 0;
            gboolean timestampTokenRequired = false;
            if (!startParcelable(&reader, &hardwareInfoEnd, &nonNull)
                    || !nonNull
                    || !gbinder_reader_read_int32(&reader, &versionNumber)
                    || !gbinder_reader_read_int32(&reader, &parsedSecurityLevel)
                    || !gbinder_reader_skip_string16(&reader)
                    || !gbinder_reader_skip_string16(&reader)
                    || !gbinder_reader_read_bool(&reader,
                                                 &timestampTokenRequired)
                    || !finishParcelable(&reader, hardwareInfoEnd)
                    || !gbinder_reader_at_end(&reader)) {
                result = parseFailure(QStringLiteral("getHardwareInfo"));
            } else if (serializeCapabilitiesResponse(parsedSecurityLevel).isEmpty()) {
                result = CallResult(false, KmHardwareTypeUnavailable,
                                    QStringLiteral("Unsupported KeyMint security level %1")
                                    .arg(parsedSecurityLevel));
            }
        }
        if (reply) {
            gbinder_remote_reply_unref(reply);
        }
        gbinder_local_request_unref(request);
        if (result.succeeded()) {
            *securityLevel = parsedSecurityLevel;
        }
        return result;
    }

    CallResult addEntropy(const QByteArray &entropy)
    {
        const CallResult ready = ensureClient();
        if (!ready.succeeded()) {
            return ready;
        }
        GBinderLocalRequest *request = gbinder_client_new_request(client);
        if (!request) {
            return CallResult(false, KmUnknownError,
                              QStringLiteral("Unable to allocate entropy request"));
        }
        GBinderWriter writer;
        gbinder_local_request_init_writer(request, &writer);
        appendByteArray(&writer, entropy);
        GBinderRemoteReply *reply = Q_NULLPTR;
        GBinderReader reader;
        CallResult result = transact(client, AddRngEntropyTransaction,
                                     request, &reply, &reader);
        if (result.succeeded() && !gbinder_reader_at_end(&reader)) {
            result = parseFailure(QStringLiteral("addRngEntropy"));
        }
        if (reply) {
            gbinder_remote_reply_unref(reply);
        }
        gbinder_local_request_unref(request);
        return result;
    }

    QMutex mutex;
    GBinderServiceManager *serviceManager;
    GBinderRemoteObject *remote;
    GBinderClient *client;
    quint64 brokerSecureUserId;
    quint64 activeFingerprintAuthenticatorId;
};

KeyMintBinderClient::KeyMintBinderClient()
    : d(new Private)
{
}

KeyMintBinderClient::~KeyMintBinderClient()
{
    delete d;
}

KeyMintBinderClient::CallResult KeyMintBinderClient::oneShot(
        quint32 operation,
        const QByteArray &request,
        QByteArray *response)
{
    QMutexLocker locker(&d->mutex);
    if (!response) {
        return CallResult(true, KmInvalidArgument);
    }
    response->clear();
    Cursor cursor(request);

    if (operation == CapabilitiesOperation) {
        if (!cursor.atEnd()) {
            return CallResult(true, KmInvalidArgument);
        }
        qint32 securityLevel = -1;
        const CallResult result = d->getHardwareInfo(&securityLevel);
        if (result.succeeded()) {
            *response = serializeCapabilitiesResponse(securityLevel);
        }
        return result;
    }
    if (operation == DeleteAllOperation) {
        // AppSupport deletion is intentionally scoped to records owned by the
        // calling instance.  Calling KeyMint deleteAllKeys here would also
        // invalidate the Sailfish Secrets master key.
        return CallResult(true, KmUnimplemented,
                          QStringLiteral("Global KeyMint deletion is prohibited"));
    }
    if (operation == AddEntropyOperation) {
        QByteArray entropy;
        if (!cursor.takeBlob(&entropy) || !cursor.atEnd()) {
            return CallResult(true, KmInvalidArgument);
        }
        return d->addEntropy(entropy);
    }
    if (operation == AttestOperation) {
        // A generation-time certificate chain is not an attestation response
        // for a later request and challenge.  Do not return stale certificates
        // until the AIDL attestKey transaction is implemented end to end.
        return CallResult(true, KmUnimplemented,
                          QStringLiteral("KeyMint attestation is not implemented"));
    }
    return CallResult(true, KmUnimplemented);
}

KeyMintBinderClient::CallResult KeyMintBinderClient::deviceLocked(
        bool passwordOnly)
{
    QMutexLocker locker(&d->mutex);
    const CallResult ready = d->ensureClient();
    if (!ready.succeeded()) {
        return ready;
    }
    GBinderLocalRequest *request = gbinder_client_new_request(d->client);
    if (!request) {
        return CallResult(false, KmUnknownError,
                          QStringLiteral("Unable to allocate deviceLocked request"));
    }
    GBinderWriter writer;
    gbinder_local_request_init_writer(request, &writer);
    gbinder_writer_append_bool(&writer, passwordOnly);
    // TEE KeyMint uses its own clock.  A nullable TimeStampToken must be
    // absent; fabricating a zero-filled parcelable would be a different wire
    // value and could weaken monotonic lock-time handling.
    gbinder_writer_append_null_parcelable(&writer);

    GBinderRemoteReply *reply = Q_NULLPTR;
    GBinderReader reader;
    CallResult result = d->transact(d->client, DeviceLockedTransaction,
                                    request, &reply, &reader);
    if (result.succeeded() && !gbinder_reader_at_end(&reader)) {
        result = Private::parseFailure(QStringLiteral("deviceLocked"));
    }
    if (reply) {
        gbinder_remote_reply_unref(reply);
    }
    gbinder_local_request_unref(request);
    return result;
}

KeyMintBinderClient::CallResult KeyMintBinderClient::setAuthenticationState(
        quint64 secureUserId,
        quint64 fingerprintAuthenticatorId)
{
    QMutexLocker locker(&d->mutex);
    if (!secureUserId && fingerprintAuthenticatorId) {
        return CallResult(true, KmInvalidArgument,
                          QStringLiteral("Fingerprint identity has no Gatekeeper SID"));
    }
    if (d->brokerSecureUserId != secureUserId
            || d->activeFingerprintAuthenticatorId
                    != fingerprintAuthenticatorId) {
        d->brokerSecureUserId = secureUserId;
        d->activeFingerprintAuthenticatorId = fingerprintAuthenticatorId;
    }
    return CallResult(true, KmOk);
}
