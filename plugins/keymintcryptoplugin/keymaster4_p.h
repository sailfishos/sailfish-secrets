/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * BSD 3-Clause License, see LICENSE.
 */

// Private wire adapter, included after the shared KeyMint value types.
// android.hardware.keymaster@4.0 uses the same key tags and error codes,
// but HIDL vectors and operation handles instead of AIDL parcelables/objects.
namespace Keymaster4 {

typedef KeyMintBinderClient::CallResult Result;
const char Service[] = "android.hardware.keymaster@4.0::IKeymasterDevice/default";
const char Interface[] = "android.hardware.keymaster@4.0::IKeymasterDevice";
enum Transaction { GetHardwareInfo = 1, AddEntropy = 5, Generate = 6, Import = 7,
                   ImportWrapped = 8, GetCharacteristics = 9, Export = 10,
                   Upgrade = 12, Delete = 13, Begin = 16, Update = 17, Finish = 18,
                   Abort = 19 };
const qint32 InvalidInputLength = -21;
const qint32 X509KeyFormat = 0;
const int MaximumEntropySize = 2048;
const quint32 ApplicationIdTag = 0x90000259U;
const quint32 ApplicationDataTag = 0x900002bcU;

struct WireParameter {
    quint32 tag;
    quint32 padding;
    quint64 scalar;
    GBinderHidlVec blob;
};
struct WireCharacteristics {
    GBinderHidlVec software;
    GBinderHidlVec hardware;
};
struct WireAuthToken {
    quint64 challenge;
    quint64 userId;
    quint64 authenticatorId;
    quint32 authenticatorType;
    quint32 padding;
    quint64 timestamp;
    GBinderHidlVec mac;
};
struct WireVerificationToken {
    quint64 challenge;
    quint64 timestamp;
    GBinderHidlVec parameters;
    quint32 securityLevel;
    quint32 padding;
    GBinderHidlVec mac;
};
static_assert(sizeof(WireParameter) == 32, "Keymaster parameter ABI");
static_assert(offsetof(WireParameter, blob) == 16, "Keymaster blob ABI");
static_assert(sizeof(WireCharacteristics) == 32, "Keymaster characteristics ABI");
static_assert(sizeof(WireAuthToken) == 56, "Keymaster auth token ABI");
static_assert(offsetof(WireAuthToken, mac) == 40, "Keymaster auth MAC ABI");
static_assert(sizeof(WireVerificationToken) == 56, "Keymaster verification ABI");

Result malformed(const char *field = "payload")
{
    return Result(false, KmSecureHardwareCommunicationFailed,
                  QStringLiteral("Malformed HIDL Keymaster response: %1").arg(QLatin1String(field)));
}

class Call {
public:
    GBinderLocalRequest *request;
    GBinderRemoteReply *reply;
    GBinderWriter writer;
    GBinderReader reader;
    explicit Call(GBinderClient *client)
        : request(gbinder_client_new_request(client)), reply(Q_NULLPTR)
    {
        if (request) gbinder_local_request_init_writer(request, &writer);
    }
    ~Call()
    {
        if (reply) gbinder_remote_reply_unref(reply);
        if (request) gbinder_local_request_unref(request);
    }
    Result run(GBinderClient *client, quint32 code)
    {
        if (!request) return Result(false, KmUnknownError);
        int status = 0;
        reply = gbinder_client_transact_sync_reply(client, code, request, &status);
        if (!reply || status) return Result(false, KmSecureHardwareCommunicationFailed,
                QStringLiteral("HIDL Keymaster transaction failed (%1)").arg(status));
        gbinder_remote_reply_init_reader(reply, &reader);
        gint32 transport = 0, error = 0;
        if (!gbinder_reader_read_int32(&reader, &transport) || transport
                || !gbinder_reader_read_int32(&reader, &error)) return malformed();
        return Result(true, error, error ? QStringLiteral("Keymaster error %1").arg(error)
                                         : QString());
    }
private:
    Q_DISABLE_COPY(Call)
};

Result getHardwareInfo(GBinderClient *client, qint32 *securityLevel)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    int status = 0;
    call.reply = gbinder_client_transact_sync_reply(client, GetHardwareInfo,
                                                   call.request, &status);
    if (!call.reply || status) return Result(false, KmSecureHardwareCommunicationFailed,
            QStringLiteral("HIDL Keymaster hardware-info transaction failed (%1)").arg(status));
    gbinder_remote_reply_init_reader(call.reply, &call.reader);
    gint32 transport = 0, level = -1;
    // Unlike the key operations, getHardwareInfo has no Keymaster error field.
    if (!gbinder_reader_read_int32(&call.reader, &transport) || transport
            || !gbinder_reader_read_int32(&call.reader, &level)
            || !gbinder_reader_skip_hidl_string(&call.reader)
            || !gbinder_reader_skip_hidl_string(&call.reader)
            || !gbinder_reader_at_end(&call.reader)) return malformed("hardware info");
    if (serializeCapabilitiesResponse(level).isEmpty()) {
        return Result(false, KmHardwareTypeUnavailable,
                      QStringLiteral("Unsupported Keymaster security level %1").arg(level));
    }
    *securityLevel = level;
    return Result(true, KmOk);
}

void setBlob(GBinderWriter *writer, GBinderHidlVec *vec, const QByteArray &bytes)
{
    vec->count = bytes.size();
    if (!bytes.isEmpty()) {
        void *data = gbinder_writer_malloc(writer, bytes.size());
        memcpy(data, bytes.constData(), bytes.size());
        vec->data.ptr = data;
    }
}

void writeChild(GBinderWriter *writer, const GBinderHidlVec &vec,
                guint index, guint offset, gsize elementSize = 1)
{
    const GBinderParent parent = { index, offset };
    gbinder_writer_append_buffer_object_with_parent(writer, vec.data.ptr,
                                                    vec.count * elementSize, &parent);
}

void writeBytes(GBinderWriter *writer, const QByteArray &bytes)
{
    GBinderHidlVec *vec = gbinder_writer_new0(writer, GBinderHidlVec);
    setBlob(writer, vec, bytes);
    const guint index = gbinder_writer_append_buffer_object(writer, vec, sizeof(*vec));
    writeChild(writer, *vec, index, 0);
}

void writeParams(GBinderWriter *writer, const QVector<Parameter> &params)
{
    GBinderHidlVec *vec = gbinder_writer_new0(writer, GBinderHidlVec);
    WireParameter *items = params.isEmpty() ? Q_NULLPTR :
            static_cast<WireParameter *>(gbinder_writer_malloc0(
                writer, params.size() * sizeof(WireParameter)));
    vec->count = params.size();
    vec->data.ptr = items;
    for (int i = 0; i < params.size(); ++i) {
        items[i].tag = params[i].tag;
        if (params[i].valueTag == ValueBlob) setBlob(writer, &items[i].blob, params[i].blob);
        else items[i].scalar = params[i].scalar;
    }
    const guint root = gbinder_writer_append_buffer_object(writer, vec, sizeof(*vec));
    const GBinderParent parent = { root, 0 };
    const guint array = gbinder_writer_append_buffer_object_with_parent(
                writer, items, vec->count * sizeof(*items), &parent);
    for (int i = 0; i < params.size(); ++i)
        writeChild(writer, items[i].blob, array,
                   i * sizeof(*items) + offsetof(WireParameter, blob));
}

WireAuthToken makeAuthToken(const HardwareAuthToken &token)
{
    WireAuthToken wire = {};
    if (token.present) {
        wire.challenge = token.challenge;
        wire.userId = token.userId;
        wire.authenticatorId = token.authenticatorId;
        // HIDL struct fields are host-order; only the signed legacy byte
        // serialization uses network-order type and timestamp.
        wire.authenticatorType = token.authenticatorType;
        wire.timestamp = token.timestamp;
    }
    return wire;
}

void writeToken(GBinderWriter *writer, const HardwareAuthToken &token)
{
    WireAuthToken *wire = gbinder_writer_new0(writer, WireAuthToken);
    *wire = makeAuthToken(token);
    if (token.present) setBlob(writer, &wire->mac, token.mac);
    const guint index = gbinder_writer_append_buffer_object(writer, wire, sizeof(*wire));
    writeChild(writer, wire->mac, index, offsetof(WireAuthToken, mac));
}

void writeEmptyVerification(GBinderWriter *writer)
{
    // A single TEE needs no cross-Keymaster verification token. An empty MAC
    // is the HIDL contract's explicit absent-token representation.
    WireVerificationToken *wire = gbinder_writer_new0(writer, WireVerificationToken);
    const guint index = gbinder_writer_append_buffer_object(writer, wire, sizeof(*wire));
    writeChild(writer, wire->parameters, index, offsetof(WireVerificationToken, parameters));
    writeChild(writer, wire->mac, index, offsetof(WireVerificationToken, mac));
}

// AOSP emits canonical null child objects without adding them to Binder's
// object-offset table. libgbinder therefore leaves these bytes unread.
struct NullBufferObject {
    quint32 type;
    quint32 flags;
    quintptr buffer;
    quintptr length;
    quintptr parent;
    quintptr parentOffset;
};
static_assert(sizeof(NullBufferObject) == 8 + 4 * sizeof(quintptr), "Binder buffer ABI");

bool isNullChild(const void *data, gsize size, quintptr parentOffset)
{
    if (!data || size < sizeof(NullBufferObject)) return false;
    NullBufferObject object;
    memcpy(&object, data, sizeof(object));
    const quint32 pointerType = (quint32('p') << 24) | (quint32('t') << 16)
            | (quint32('*') << 8) | 0x85;
    // parent is an object-table index, never dereferenced here. Its value
    // varies with preceding nonempty vectors; the field offset must match.
    return object.type == pointerType && object.flags == 1
            && !object.buffer && !object.length && object.parentOffset == parentOffset;
}

bool consumeNullChild(GBinderReader *reader, quintptr parentOffset)
{
    gsize size = 0;
    const char *data = static_cast<const char *>(gbinder_reader_get_data(reader, &size));
    const gsize offset = gbinder_reader_bytes_read(reader);
    if (offset > size || !isNullChild(data ? data + offset : Q_NULLPTR,
                                    size - offset, parentOffset)) return false;
    GBinderReader probe = *reader;
    for (guint i = 0; i < sizeof(NullBufferObject) / sizeof(guint32); ++i) {
        guint32 ignored;
        if (!gbinder_reader_read_uint32(&probe, &ignored)) return false;
    }
    *reader = probe;
    return true;
}

bool readChild(GBinderReader *reader, const GBinderHidlVec &vec,
               gsize elementSize, guint maximum, const void **data, quintptr parentOffset = 0)
{
    if (vec.count > maximum) return false;
    if (!vec.data.ptr) {
        if (vec.count) return false;
        // Some HIDL peers omit a null child, others write an explicit empty
        // buffer object. Probe without consuming the following nonempty child.
        GBinderReader probe = *reader;
        GBinderBuffer *empty = gbinder_reader_read_buffer(&probe);
        if (empty && !empty->size && !empty->data) *reader = probe;
        else if (!empty) {
            // Indexed null objects may have advanced the reader already.
            if (gbinder_reader_bytes_read(&probe) != gbinder_reader_bytes_read(reader))
                *reader = probe;
            else
                consumeNullChild(reader, parentOffset);
        }
        if (empty) gbinder_buffer_free(empty);
        *data = Q_NULLPTR;
        return true;
    }
    GBinderBuffer *buffer = gbinder_reader_read_buffer(reader);
    const bool valid = buffer
            ? buffer->size == vec.count * elementSize && buffer->data == vec.data.ptr
            : !vec.count && !vec.data.ptr;
    *data = valid && buffer ? buffer->data : Q_NULLPTR;
    if (buffer) gbinder_buffer_free(buffer);
    return valid;
}

bool readBytes(GBinderReader *reader, QByteArray *bytes)
{
    const GBinderHidlVec *vec = gbinder_reader_read_hidl_struct(reader, GBinderHidlVec);
    const void *data = Q_NULLPTR;
    if (!vec || !readChild(reader, *vec, 1, MaximumBlobSize, &data)) return false;
    *bytes = QByteArray(static_cast<const char *>(data), vec->count);
    return true;
}

bool readParamChild(GBinderReader *reader, const GBinderHidlVec &vec,
                    QVector<Parameter> *params, QString *diagnostic = Q_NULLPTR,
                    quintptr parentOffset = 0)
{
    const void *data = Q_NULLPTR;
    if (!readChild(reader, vec, sizeof(WireParameter), MaximumParameters, &data, parentOffset)) {
        if (diagnostic) *diagnostic = QStringLiteral("parameter array (%1 entries)").arg(vec.count);
        return false;
    }
    const WireParameter *items = static_cast<const WireParameter *>(data);
    QVector<Parameter> parsed;
    for (guint i = 0; i < vec.count; ++i) {
        const void *blob = Q_NULLPTR;
        if (!readChild(reader, items[i].blob, 1, MaximumBlobSize, &blob,
                       i * sizeof(WireParameter) + offsetof(WireParameter, blob))) {
            if (diagnostic) *diagnostic = QStringLiteral("blob at index %1, tag %2, size %3")
                    .arg(i).arg(items[i].tag, 0, 16).arg(items[i].blob.count);
            return false;
        }
        const quint32 type = items[i].tag & 0xf0000000U;
        quint64 scalar = items[i].scalar;
        if (canonicalType(items[i].tag) == 1) scalar &= 0xff;
        else if (canonicalType(items[i].tag) == 2) scalar &= 0xffffffffU;
        Parameter parameter = (type == 0x90000000U || type == 0x80000000U)
                ? blobParameter(items[i].tag, QByteArray(
                    static_cast<const char *>(blob), items[i].blob.count))
                : scalarParameter(items[i].tag, scalar);
        if (parameter.valueTag == ValueInvalid) {
            if (diagnostic) *diagnostic = QStringLiteral("unsupported tag %1 at index %2")
                    .arg(items[i].tag, 0, 16).arg(i);
            return false;
        }
        parsed.append(parameter);
    }
    *params = parsed;
    return true;
}

bool readParams(GBinderReader *reader, QVector<Parameter> *params)
{
    const GBinderHidlVec *vec = gbinder_reader_read_hidl_struct(reader, GBinderHidlVec);
    return vec && readParamChild(reader, *vec, params);
}

Result deleteKey(GBinderClient *client, const QByteArray &blob);

Result exportPublicKey(GBinderClient *client, const QByteArray &keyBlob,
                       const QByteArray &applicationId, const QByteArray &applicationData,
                       QByteArray *publicKey)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    gbinder_writer_append_int32(&call.writer, X509KeyFormat);
    writeBytes(&call.writer, keyBlob);
    writeBytes(&call.writer, applicationId);
    writeBytes(&call.writer, applicationData);
    const Result result = call.run(client, Export);
    if (result.succeeded() && (!readBytes(&call.reader, publicKey) || publicKey->isEmpty()
                              || !gbinder_reader_at_end(&call.reader))) {
        return malformed("exported public key");
    }
    return result;
}

void writeCreationParams(GBinderWriter *writer, const QVector<Parameter> &params)
{
    QVector<Parameter> supported;
    supported.reserve(params.size());
    for (const Parameter &parameter : params) {
        // KeyMint needs dates for its certificates. Keymaster exports the
        // public key separately and has no certificate validity tags.
        if (parameter.tag != TagCertificateNotBefore && parameter.tag != TagCertificateNotAfter)
            supported.append(parameter);
    }
    writeParams(writer, supported);
}

Result readCreation(GBinderClient *client, GBinderReader *reader,
                    const QVector<Parameter> &params, KeyCreation *creation)
{
    KeyCreation parsed;
    if (!readBytes(reader, &parsed.key.rawBlob) || parsed.key.rawBlob.isEmpty())
        return malformed("created key blob");

    // Retire the new key if the reply or its public component cannot be read.
    const auto fail = [&](const QString &field) {
        deleteKey(client, parsed.key.rawBlob);
        return Result(false, KmSecureHardwareCommunicationFailed,
                      QStringLiteral("Malformed HIDL Keymaster response: %1").arg(field));
    };
    const WireCharacteristics *c = gbinder_reader_read_hidl_struct(reader, WireCharacteristics);
    if (!c) return fail(QStringLiteral("characteristics struct"));
    QString detail;
    if (!readParamChild(reader, c->software, &parsed.characteristics.software, &detail))
        return fail(QStringLiteral("software characteristics: %1").arg(detail));
    if (!readParamChild(reader, c->hardware, &parsed.characteristics.hardware, &detail,
                        offsetof(WireCharacteristics, hardware)))
        return fail(QStringLiteral("hardware characteristics: %1").arg(detail));
    if (!gbinder_reader_at_end(reader)) return fail(QStringLiteral("trailing characteristics"));

    bool asymmetric = false;
    QByteArray applicationId;
    QByteArray applicationData;
    const auto inspectAlgorithm = [&asymmetric](const QVector<Parameter> &parameters) {
        for (const Parameter &parameter : parameters) {
            if (parameter.tag == TagAlgorithm
                    && (parameter.scalar == 1 || parameter.scalar == 3)) {
                asymmetric = true;
            }
        }
    };
    inspectAlgorithm(parsed.characteristics.hardware);
    inspectAlgorithm(parsed.characteristics.software);
    for (const Parameter &parameter : params) {
        if (parameter.tag == ApplicationIdTag)
            applicationId = parameter.blob;
        else if (parameter.tag == ApplicationDataTag)
            applicationData = parameter.blob;
    }
    if (asymmetric) {
        const Result result = exportPublicKey(client, parsed.key.rawBlob, applicationId,
                                             applicationData, &parsed.key.publicKey);
        if (!result.succeeded()) {
            deleteKey(client, parsed.key.rawBlob);
            return result;
        }
    }
    *creation = parsed;
    return Result(true, KmOk);
}

Result generate(GBinderClient *client, const QVector<Parameter> &params, KeyCreation *creation)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeCreationParams(&call.writer, params);
    const Result result = call.run(client, Generate);
    return result.succeeded() ? readCreation(client, &call.reader, params, creation) : result;
}

Result importKey(GBinderClient *client, const QVector<Parameter> &params, qint32 format,
                 const QByteArray &keyData, KeyCreation *creation)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeCreationParams(&call.writer, params);
    gbinder_writer_append_int32(&call.writer, format);
    writeBytes(&call.writer, keyData);
    const Result result = call.run(client, Import);
    return result.succeeded() ? readCreation(client, &call.reader, params, creation) : result;
}

Result importWrappedKey(GBinderClient *client, const QByteArray &wrappedKey,
                        const QByteArray &wrappingKey, const QByteArray &maskingKey,
                        const QVector<Parameter> &params, quint64 passwordSid,
                        quint64 biometricSid, KeyCreation *creation)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeBytes(&call.writer, wrappedKey);
    writeBytes(&call.writer, wrappingKey);
    writeBytes(&call.writer, maskingKey);
    writeParams(&call.writer, params);
    gbinder_writer_append_int64(&call.writer, passwordSid);
    gbinder_writer_append_int64(&call.writer, biometricSid);
    const Result result = call.run(client, ImportWrapped);
    return result.succeeded() ? readCreation(client, &call.reader, params, creation) : result;
}

Result upgradeKey(GBinderClient *client, const QByteArray &keyBlob,
                  const QVector<Parameter> &params, QByteArray *upgradedBlob)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeBytes(&call.writer, keyBlob);
    writeParams(&call.writer, params);
    const Result result = call.run(client, Upgrade);
    if (result.succeeded()
            && (!readBytes(&call.reader, upgradedBlob)
                || !gbinder_reader_at_end(&call.reader))) {
        return malformed("upgraded key blob");
    }
    // Keymaster 4 returns an empty blob when the key is already up to date.
    if (result.succeeded() && upgradedBlob->isEmpty()) {
        *upgradedBlob = keyBlob;
    }
    return result;
}

Result keyCharacteristics(GBinderClient *client, const QByteArray &keyBlob,
                          const QByteArray &applicationId, const QByteArray &applicationData,
                          Characteristics *characteristics)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeBytes(&call.writer, keyBlob);
    writeBytes(&call.writer, applicationId);
    writeBytes(&call.writer, applicationData);
    const Result result = call.run(client, GetCharacteristics);
    if (!result.succeeded()) return result;
    const WireCharacteristics *wire =
            gbinder_reader_read_hidl_struct(&call.reader, WireCharacteristics);
    if (!wire || !characteristics) return malformed("key characteristics");
    Characteristics parsed;
    QString detail;
    if (!readParamChild(&call.reader, wire->software, &parsed.software, &detail)
            || !readParamChild(&call.reader, wire->hardware, &parsed.hardware, &detail,
                               offsetof(WireCharacteristics, hardware))
            || !gbinder_reader_at_end(&call.reader)) {
        return malformed("key characteristics");
    }
    *characteristics = parsed;
    return Result(true, KmOk);
}

Result addEntropy(GBinderClient *client, const QByteArray &entropy)
{
    if (entropy.size() > MaximumEntropySize) return Result(true, InvalidInputLength);
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeBytes(&call.writer, entropy);
    const Result result = call.run(client, AddEntropy);
    return result.succeeded() && !gbinder_reader_at_end(&call.reader) ? malformed() : result;
}

Result deleteKey(GBinderClient *client, const QByteArray &blob)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    writeBytes(&call.writer, blob);
    Result result = call.run(client, Delete);
    return result.succeeded() && !gbinder_reader_at_end(&call.reader) ? malformed() : result;
}

Result begin(GBinderClient *client, qint32 purpose, const QByteArray &blob,
             const QVector<Parameter> &params, const HardwareAuthToken &token,
             quint64 *handle, QVector<Parameter> *output)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    gbinder_writer_append_int32(&call.writer, purpose);
    writeBytes(&call.writer, blob);
    writeParams(&call.writer, params);
    writeToken(&call.writer, token);
    Result result = call.run(client, Begin);
    guint64 parsedHandle = 0;
    if (result.succeeded()) {
        if (!readParams(&call.reader, output)
                || !gbinder_reader_read_uint64(&call.reader, &parsedHandle)
                || !parsedHandle || !gbinder_reader_at_end(&call.reader)) return malformed();
        *handle = parsedHandle;
    }
    return result;
}

Result operate(GBinderClient *client, quint64 handle, bool finish,
               const QVector<Parameter> &params, const QByteArray &input,
               const QByteArray &signature, const HardwareAuthToken &token,
               QByteArray *output)
{
    QByteArray combined;
    int offset = 0;
    const QVector<Parameter> emptyParams;
    do {
        Call call(client);
        if (!call.request) return Result(false, KmUnknownError);
        gbinder_writer_append_int64(&call.writer, static_cast<gint64>(handle));
        // The HAL applies operation parameters on the first update only.
        // Repeating AAD after any input has been consumed would be invalid.
        writeParams(&call.writer, offset ? emptyParams : params);
        const int remaining = input.size() - offset;
        const QByteArray part = QByteArray::fromRawData(input.constData() + offset, remaining);
        writeBytes(&call.writer, part);
        if (finish) writeBytes(&call.writer, signature);
        writeToken(&call.writer, token);
        writeEmptyVerification(&call.writer);
        const Result result = call.run(client, finish ? Finish : Update);
        if (!result.succeeded()) return result;

        guint32 consumed = remaining;
        QVector<Parameter> outputParams;
        QByteArray generated;
        if ((!finish && (!gbinder_reader_read_uint32(&call.reader, &consumed)
                         || consumed > quint32(remaining) || (!consumed && remaining)))
                || !readParams(&call.reader, &outputParams)
                || !readBytes(&call.reader, &generated)
                || generated.size() > int(MaximumBlobSize) - combined.size()
                || !gbinder_reader_at_end(&call.reader)) return malformed();

        combined.append(generated);
        offset += consumed;
    } while (offset < input.size());
    *output = combined;
    return Result(true, KmOk);
}

Result abort(GBinderClient *client, quint64 handle)
{
    Call call(client);
    if (!call.request) return Result(false, KmUnknownError);
    gbinder_writer_append_int64(&call.writer, static_cast<gint64>(handle));
    Result result = call.run(client, Abort);
    return result.succeeded() && !gbinder_reader_at_end(&call.reader) ? malformed() : result;
}

} // namespace Keymaster4
