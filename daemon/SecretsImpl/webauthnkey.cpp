/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */
#include "webauthnkey_p.h"

#include "Crypto/Plugins/extensionplugins.h"

#include <QtCore/QtEndian>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>

using Sailfish::Crypto::KeyMintOperationExtension;

namespace {
const quint32 Capabilities = 1, Generate = 2, Export = 4, Characteristics = 5;
const quint32 Delete = 6;
const quint32 AlgorithmEc = 3, CurveP256 = 1, DigestSha256 = 4;
const quint32 PurposeSign = 2, AuthPassword = 1;
const quint32 TagPurpose = 0x20000001U, TagAlgorithm = 0x10000002U;
const quint32 TagKeySize = 0x30000003U, TagDigest = 0x20000005U;
const quint32 TagEcCurve = 0x1000000aU, TagUserSecureId = 0xa00001f6U;
const quint32 TagUserAuthType = 0x100001f8U, TagNoAuthRequired = 0x700001f7U;
const quint32 TagAuthTimeout = 0x300001f9U, TagOrigin = 0x100002beU;
const quint32 TagApplicationId = 0x90000259U, TagApplicationData = 0x900002bcU;
const quint32 SecuritySoftware = 0, SecurityTee = 1, SecurityStrongBox = 2;
const quint32 ProtocolVersion = 1, MaxBlob = 64 * 1024, MaxParams = 64;

void put(QByteArray *out, quint32 value)
{
    const quint32 v = qToLittleEndian(value);
    out->append(reinterpret_cast<const char *>(&v), sizeof(v));
}
void put64(QByteArray *out, quint64 value)
{
    const quint64 v = qToLittleEndian(value);
    out->append(reinterpret_cast<const char *>(&v), sizeof(v));
}
void blob(QByteArray *out, const QByteArray &value)
{
    put(out, quint32(value.size()));
    out->append(value);
}
bool take(const QByteArray &in, int *offset, quint32 *value)
{
    if (!offset || !value || *offset < 0 || in.size() - *offset < 4) return false;
    *value = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(in.constData() + *offset));
    *offset += 4;
    return true;
}
bool take64(const QByteArray &in, int *offset, quint64 *value)
{
    if (!offset || !value || *offset < 0 || in.size() - *offset < 8) return false;
    *value = qFromLittleEndian<quint64>(reinterpret_cast<const uchar *>(in.constData() + *offset));
    *offset += 8;
    return true;
}
bool takeBlob(const QByteArray &in, int *offset, QByteArray *value)
{
    quint32 size = 0;
    if (!take(in, offset, &size) || size > MaxBlob || *offset < 0
            || in.size() - *offset < int(size)) return false;
    *value = in.mid(*offset, int(size));
    *offset += int(size);
    return true;
}
quint32 typeFor(quint32 tag)
{
    switch (tag & 0xf0000000U) {
    case 0x70000000U: return 1;
    case 0x10000000U: case 0x20000000U: case 0x30000000U: return 2;
    case 0x50000000U: case 0x60000000U: case 0xa0000000U: return 3;
    case 0x80000000U: case 0x90000000U: return 4;
    default: return 0;
    }
}
void parameter(QByteArray *out, quint32 tag, quint64 value)
{
    put(out, tag); put(out, typeFor(tag)); put64(out, value); put(out, 0);
}
void parameterBlob(QByteArray *out, quint32 tag, const QByteArray &value)
{
    put(out, tag); put(out, typeFor(tag)); put64(out, 0); blob(out, value);
}
QByteArray authSet(quint64 sid, const QByteArray &binding)
{
    QByteArray result;
    put(&result, ProtocolVersion);
    put(&result, 8);
    parameter(&result, TagPurpose, PurposeSign);
    parameter(&result, TagAlgorithm, AlgorithmEc);
    parameter(&result, TagKeySize, 256);
    parameter(&result, TagDigest, DigestSha256);
    parameter(&result, TagEcCurve, CurveP256);
    // Secrets authorises each operation through the trusted Gatekeeper broker.
    // Do not require Gatekeeper and KeyMint to share a hardware HAT secret.
    parameter(&result, TagNoAuthRequired, 1);
    parameterBlob(&result, TagApplicationId, binding.left(32));
    QByteArray identity = binding.mid(32);
    put64(&identity, sid);
    parameterBlob(&result, TagApplicationData, identity);
    return result;
}
QByteArray signParameters(const QByteArray &binding, quint64 sid)
{
    QByteArray result;
    put(&result, ProtocolVersion);
    put(&result, 3);
    parameter(&result, TagDigest, DigestSha256);
    parameterBlob(&result, TagApplicationId, binding.left(32));
    QByteArray identity = binding.mid(32);
    put64(&identity, sid);
    parameterBlob(&result, TagApplicationData, identity);
    return result;
}
QByteArray cborUInt(quint64 v)
{
    QByteArray out;
    if (v < 24) out.append(char(v));
    else if (v <= 0xff) { out.append(char(24)); out.append(char(v)); }
    else { out.append(char(25)); out.append(char(v >> 8)); out.append(char(v)); }
    return out;
}
QByteArray cborInt(qint64 v)
{
    if (v >= 0) return cborUInt(quint64(v));
    QByteArray result = cborUInt(quint64(-1 - v));
    result[0] = char(0x20 | (quint8(result.at(0)) & 0x1f));
    return result;
}
QByteArray cborBytes(const QByteArray &v)
{
    QByteArray out = cborUInt(v.size());
    out[0] = char(quint8(out.at(0)) | 0x40);
    return out + v;
}
QByteArray publicCose(const QByteArray &der)
{
    const unsigned char *position = reinterpret_cast<const unsigned char *>(der.constData());
    EVP_PKEY *key = d2i_PUBKEY(Q_NULLPTR, &position, der.size());
    if (!key || position != reinterpret_cast<const unsigned char *>(der.constData()) + der.size()
            || EVP_PKEY_base_id(key) != EVP_PKEY_EC) {
        EVP_PKEY_free(key);
        return QByteArray();
    }
    EC_KEY *ec = EVP_PKEY_get1_EC_KEY(key);
    EVP_PKEY_free(key);
    if (!ec || !EC_KEY_get0_group(ec)
            || EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) != NID_X9_62_prime256v1) {
        EC_KEY_free(ec);
        return QByteArray();
    }
    const EC_POINT *point = EC_KEY_get0_public_key(ec);
    BIGNUM *x = BN_new(), *y = BN_new();
    QByteArray xb(32, 0), yb(32, 0);
    const bool ok = point && x && y && EC_KEY_check_key(ec) == 1
            && EC_POINT_get_affine_coordinates_GFp(EC_KEY_get0_group(ec), point, x, y, Q_NULLPTR)
            && BN_num_bytes(x) <= 32 && BN_num_bytes(y) <= 32;
    if (ok) {
        BN_bn2bin(x, reinterpret_cast<unsigned char *>(xb.data() + 32 - BN_num_bytes(x)));
        BN_bn2bin(y, reinterpret_cast<unsigned char *>(yb.data() + 32 - BN_num_bytes(y)));
    }
    BN_free(x);
    BN_free(y);
    EC_KEY_free(ec);
    if (!ok) return QByteArray();
    QByteArray result(1, char(0xa5));
    result += cborUInt(1) + cborUInt(2);
    result += cborUInt(3) + cborInt(-7);
    result += cborInt(-1) + cborUInt(1);
    result += cborInt(-2) + cborBytes(xb);
    result += cborInt(-3) + cborBytes(yb);
    return result;
}
bool characteristicsValid(const QByteArray &serialized)
{
    int offset = 0;
    quint32 version = 0;
    QByteArray hardware, software;
    if (!take(serialized, &offset, &version) || version != ProtocolVersion
            || !takeBlob(serialized, &offset, &hardware)
            || !takeBlob(serialized, &offset, &software)
            || offset != serialized.size()) return false;
    quint32 enforced = 0;
    auto parse = [&](const QByteArray &set) {
        int position = 0;
        quint32 version = 0, count = 0;
        if (!take(set, &position, &version) || version != ProtocolVersion
                || !take(set, &position, &count) || count > MaxParams) return false;
        for (quint32 i = 0; i < count; ++i) {
            quint32 tag = 0, type = 0;
            quint64 value = 0;
            QByteArray data;
            if (!take(set, &position, &tag) || !take(set, &position, &type)
                    || !take64(set, &position, &value) || !takeBlob(set, &position, &data)
                    || !typeFor(tag) || type != typeFor(tag)
                    || (type != 4 && !data.isEmpty()) || (type == 4 && value)
                    || (type == 1 && value != 1) || (type == 2 && value > 0xffffffffULL)) return false;
            quint32 bit = 0;
            quint64 expected = 0;
            switch (tag) {
            case TagUserSecureId: case TagUserAuthType: case TagAuthTimeout: return false;
            case TagAlgorithm: bit = 1; expected = AlgorithmEc; break;
            case TagEcCurve: bit = 2; expected = CurveP256; break;
            case TagDigest: bit = 4; expected = DigestSha256; break;
            case TagPurpose: bit = 8; expected = PurposeSign; break;
            case TagNoAuthRequired: bit = 16; expected = 1; break;
            case TagKeySize: bit = 64; expected = 256; break;
            case TagOrigin: bit = 128; expected = 0; break;
            default: break;
            }
            if (bit) {
                if (value != expected || (enforced & bit)) return false;
                enforced |= bit;
            }
        }
        return position == set.size();
    };
    return parse(hardware) && parse(software) && enforced == 223;
}

bool brokerProofValid(const QByteArray &hat, quint64 handle, quint64 sid)
{
    int offset = 0;
    quint32 version = 0, type = 0;
    quint64 challenge = 0, user = 0, authenticator = 0, timestamp = 0;
    // The trusted broker verifies the PIN. These checks bind its result to
    // this operation and identity; they do not authenticate the HAT's MAC.
    return take(hat, &offset, &version) && version <= 1
            && take64(hat, &offset, &challenge) && handle && challenge == handle
            && take64(hat, &offset, &user) && sid && user == sid
            && take64(hat, &offset, &authenticator)
            && take(hat, &offset, &type) && type == AuthPassword
            && take64(hat, &offset, &timestamp) && timestamp
            && hat.size() - offset == 32;
}

bool succeeded(const Sailfish::Crypto::Result &result, qint32 error)
{
    return result.code() == Sailfish::Crypto::Result::Succeeded && error == 0;
}

QByteArray emptyParameters()
{
    QByteArray result;
    put(&result, ProtocolVersion);
    put(&result, 0);
    return result;
}
}

namespace Sailfish { namespace Secrets { namespace Daemon { namespace ApiImpl {

WebAuthnKey::WebAuthnKey(KeyMintOperationExtension *provider) : m_provider(provider) {}

bool WebAuthnKey::available() const
{
    if (!m_provider) return false;
    QByteArray response;
    qint32 error = -1;
    const auto result = m_provider->keyMintOneShot(Capabilities, QByteArray(), &error, &response);
    int offset = 0;
    quint32 version = 0, level = 0;
    return succeeded(result, error) && take(response, &offset, &version) && version == ProtocolVersion
            && take(response, &offset, &level) && offset == response.size()
            && (level == SecuritySoftware || level == SecurityTee || level == SecurityStrongBox);
}

bool WebAuthnKey::generate(quint64 sid, const QByteArray &binding,
                          QByteArray *opaque, QByteArray *cose)
{
    if (!opaque || !cose || !available() || !sid || binding.size() != 80) return false;
    opaque->clear();
    cose->clear();
    QByteArray request, response;
    blob(&request, authSet(sid, binding));
    qint32 error = -1;
    const auto result = m_provider->keyMintOneShot(Generate, request, &error, &response);
    if (!succeeded(result, error)) return false;
    int offset = 0;
    QByteArray key, characteristics;
    if (!takeBlob(response, &offset, &key) || key.isEmpty()
            || !takeBlob(response, &offset, &characteristics) || offset != response.size()
            || !characteristicsValid(characteristics)) {
        remove(key);
        return false;
    }
    request.clear();
    put(&request, 0);
    blob(&request, key);
    blob(&request, binding.left(32));
    QByteArray identity = binding.mid(32);
    put64(&identity, sid);
    blob(&request, identity);
    const auto exported = m_provider->keyMintOneShot(Export, request, &error, &response);
    offset = 0;
    QByteArray der;
    if (!succeeded(exported, error) || !takeBlob(response, &offset, &der)
            || offset != response.size() || (*cose = publicCose(der)).isEmpty()) {
        remove(key);
        return false;
    }
    *opaque = key;
    return true;
}

bool WebAuthnKey::validate(const QByteArray &opaque, quint64 sid, const QByteArray &binding) const
{
    if (!available() || opaque.isEmpty() || !sid || binding.size() != 80) return false;
    QByteArray request, response;
    blob(&request, opaque);
    blob(&request, binding.left(32));
    QByteArray identity = binding.mid(32);
    put64(&identity, sid);
    blob(&request, identity);
    qint32 error = -1;
    const auto result = m_provider->keyMintOneShot(Characteristics, request, &error, &response);
    return succeeded(result, error) && characteristicsValid(response);
}

bool WebAuthnKey::begin(const QByteArray &opaque, quint64 sid, const QByteArray &binding, quint64 *handle)
{
    if (!m_provider || !handle || !sid || opaque.isEmpty() || binding.size() != 80) return false;
    *handle = 0;
    QByteArray request, response;
    put(&request, PurposeSign);
    blob(&request, opaque);
    blob(&request, signParameters(binding, sid));
    put(&request, 0);
    qint32 error = -1;
    const auto result = m_provider->keyMintBegin(request, &error, handle, &response);
    if (!succeeded(result, error) || !*handle) {
        if (*handle) abort(*handle);
        *handle = 0;
        return false;
    }
    return true;
}

bool WebAuthnKey::finish(quint64 handle, quint64 sid, const QByteArray &hat,
                        const QByteArray &data, QByteArray *signature)
{
    if (!m_provider || !signature || data.isEmpty() || data.size() > 4096) return false;
    signature->clear();
    if (!brokerProofValid(hat, handle, sid)) return false;
    QByteArray request, response;
    blob(&request, emptyParameters());
    blob(&request, data);
    blob(&request, QByteArray());
    // The broker response is checked above; its HAT need not be verifiable by
    // this KeyMint backend. Authentication is enforced by WebAuthnServer.
    put(&request, 0);
    blob(&request, QByteArray());
    qint32 error = -1;
    const auto result = m_provider->keyMintFinish(handle, request, &error, &response);
    int offset = 0;
    QByteArray ignored, output;
    if (!succeeded(result, error) || !takeBlob(response, &offset, &ignored)
            || !takeBlob(response, &offset, &output) || offset != response.size()
            || output.isEmpty() || output.size() > 80) return false;
    *signature = output;
    return true;
}

void WebAuthnKey::abort(quint64 handle)
{
    if (m_provider && handle) {
        qint32 error = -1;
        m_provider->keyMintAbort(handle, &error);
    }
}

void WebAuthnKey::remove(const QByteArray &opaque)
{
    if (m_provider && !opaque.isEmpty()) {
        QByteArray request, response;
        blob(&request, opaque);
        qint32 error = -1;
        m_provider->keyMintOneShot(Delete, request, &error, &response);
    }
}
} } } }
