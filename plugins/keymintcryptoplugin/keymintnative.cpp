/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */
#include "keymintcryptoplugin.h"
#include "keymintbinderclient_p.h"
#include "keymintnative_p.h"
#include <QtCore/QtEndian>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>

using namespace Sailfish::Crypto;
using namespace Sailfish::Crypto::Daemon::Plugins;
typedef CryptoManager CM;

namespace {
// This adapter uses the same bounded wire format as the operation extension.
const quint32 Purpose = 0x20000001, Algorithm = 0x10000002, KeySize = 0x30000003;
const quint32 BlockMode = 0x20000004, Digest = 0x20000005, Padding = 0x20000006;
const quint32 Nonce = 0x900003e9, AssociatedData = 0x900003e8, MacLength = 0x300003eb;
const int MaximumBufferedData = 16 * 1024 * 1024;

Result unsupported(const char *message = "Operation is not supported by KeyMint")
{ return Result(Result::OperationNotSupportedError, QString::fromLatin1(message)); }
Result failure(Result::ErrorCode code, const char *message)
{ return Result(code, QString::fromLatin1(message)); }
Result backendResult(const KeyMintBinderClient::CallResult &r, Result::ErrorCode code)
{
    if (r.succeeded()) return Result(Result::Succeeded);
    return Result(r.transportSucceeded ? code : Result::DaemonError,
                  QStringLiteral("KeyMint error %1: %2").arg(r.keyMintError).arg(r.errorMessage));
}
template<typename T> void append(QByteArray *out, T value)
{
    const T little = qToLittleEndian(value);
    out->append(reinterpret_cast<const char *>(&little), sizeof(little));
}
void blob(QByteArray *out, const QByteArray &value)
{ append(out, quint32(value.size())); out->append(value); }
bool takeBlob(QByteArray *in, QByteArray *out)
{
    if (in->size() < 4) return false;
    quint32 length = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(in->constData()));
    if (length > quint32(in->size() - 4)) return false;
    *out = in->mid(4, length); in->remove(0, length + 4); return true;
}
struct Parameters {
    QByteArray entries;
    quint32 count = 0;
    void add(quint32 tag, quint64 value = 0, const QByteArray &data = QByteArray()) {
        const quint32 high = tag >> 28;
        append(&entries, tag);
        append(&entries, quint32(high == 7 ? 1 : high == 5 || high == 6 || high == 10 ? 3 : high == 8 || high == 9 ? 4 : 2));
        append(&entries, value); blob(&entries, data); ++count;
    }
    QByteArray encoded() const {
        QByteArray result; append(&result, quint32(1)); append(&result, count);
        return result + entries;
    }
};
int algorithm(CM::Algorithm a)
{ return a == CM::AlgorithmAes ? 32 : a == CM::AlgorithmRsa ? 1 : a == CM::AlgorithmEc ? 3 : -1; }
int digest(CM::DigestFunction d)
{
    switch (d) {
    case CM::DigestSha1: return 2;
    case CM::DigestSha2_224: return 3;
    case CM::DigestSha256: return 4;
    case CM::DigestSha2_384: return 5;
    case CM::DigestSha512: return 6;
    default: return -1;
    }
}
const EVP_MD *evpDigest(CM::DigestFunction d)
{
    switch (d) {
    case CM::DigestSha1: return EVP_sha1();
    case CM::DigestSha2_224: return EVP_sha224();
    case CM::DigestSha256: return EVP_sha256();
    case CM::DigestSha2_384: return EVP_sha384();
    case CM::DigestSha512: return EVP_sha512();
    default: return Q_NULLPTR;
    }
}
int blockMode(CM::BlockMode m)
{ return m == CM::BlockModeEcb ? 1 : m == CM::BlockModeCbc ? 2 : m == CM::BlockModeCtr ? 3 : m == CM::BlockModeGcm ? 32 : -1; }
int ivSize(CM::BlockMode m)
{ return m == CM::BlockModeEcb ? 0 : m == CM::BlockModeGcm ? 12 : m == CM::BlockModeCbc || m == CM::BlockModeCtr ? 16 : -1; }
int signaturePadding(CM::Algorithm a, CM::SignaturePadding p)
{
    if (a == CM::AlgorithmEc) return p == CM::SignaturePaddingNone ? 1 : -1;
    if (a == CM::AlgorithmRsa) {
        if (p == CM::SignaturePaddingRsaPkcs1) return 5;
        if (p == CM::SignaturePaddingRsaPss) return 3;
    }
    return -1;
}
QByteArray publicPem(EVP_PKEY *key)
{
    BIO *bio = BIO_new(BIO_s_mem());
    QByteArray result;
    if (bio && PEM_write_bio_PUBKEY(bio, key) == 1) {
        char *data = Q_NULLPTR; const long size = BIO_get_mem_data(bio, &data);
        result = QByteArray(data, int(size));
    }
    BIO_free(bio); return result;
}
EVP_PKEY *readPublic(const Key &key)
{
    BIO *bio = BIO_new_mem_buf(key.publicKey().constData(), key.publicKey().size());
    EVP_PKEY *pkey = bio ? PEM_read_bio_PUBKEY(bio, Q_NULLPTR, Q_NULLPTR, Q_NULLPTR) : Q_NULLPTR;
    BIO_free(bio); return pkey;
}
void cleanse(QByteArray *data)
{ if (!data->isEmpty()) OPENSSL_cleanse(data->data(), data->size()); data->clear(); }

Result creationParameters(const Key &key, Parameters *params)
{
    const int alg = algorithm(key.algorithm());
    if (alg < 0) return unsupported("Supported key algorithms are AES, RSA and EC");
    params->add(Algorithm, alg); params->add(KeySize, key.size());
    // Native access control belongs to the Secrets storage/authentication layer.
    // Private material remains opaque, but this API does not carry a HAT.
    params->add(0x700001f7, 1); // NO_AUTH_REQUIRED
    const CM::Operation operations[] = {CM::OperationEncrypt, CM::OperationDecrypt, CM::OperationSign, CM::OperationVerify};
    for (int i = 0; i < 4; ++i) {
        if (key.operations().testFlag(operations[i])) params->add(Purpose, i);
    }
    if (alg == 32) {
        if (key.size() != 128 && key.size() != 192 && key.size() != 256) return unsupported("Unsupported AES key size");
        if (key.operations() & ~(CM::OperationEncrypt | CM::OperationDecrypt)) return unsupported("AES keys support encryption and decryption");
        for (int mode : {1, 2, 3, 32}) params->add(BlockMode, mode);
        params->add(Padding, 1); params->add(Padding, 64);
        params->add(0x70000007, 1); // CALLER_NONCE: the native API supplies an IV.
        params->add(0x30000008, 128); // MIN_MAC_LENGTH
    } else {
        for (int d : {2, 3, 4, 5, 6}) params->add(Digest, d);
        if (alg == 1) {
            for (int p : {1, 2, 3, 4, 5}) params->add(Padding, p);
        } else if (key.operations() & ~(CM::OperationSign | CM::OperationVerify)) {
            return unsupported("EC keys support signing and verification");
        }
    }
    if (!key.operations()) return unsupported("No key operations requested");
    return Result(Result::Succeeded);
}
Result createKey(KeyMintBinderClient *client, const Key &model, const Parameters &params,
                 const QByteArray &importData, Key *out)
{
    QByteArray request, response, opaque, characteristics;
    if (!importData.isEmpty()) append(&request, quint32(1)); // PKCS8
    blob(&request, params.encoded());
    if (!importData.isEmpty()) blob(&request, importData);
    Result r = backendResult(client->oneShot(importData.isEmpty() ? 2 : 3, request, &response),
                            importData.isEmpty() ? Result::CryptoPluginKeyGenerationError : Result::CryptoPluginKeyImportError);
    if (r.code() != Result::Succeeded) return r;
    if (!takeBlob(&response, &opaque) || !takeBlob(&response, &characteristics) || !response.isEmpty())
        return failure(Result::SerializationError, "Invalid KeyMint key response");
    Key result(model); result.setPrivateKey(QByteArray()); result.setSecretKey(QByteArray()); result.setPublicKey(QByteArray());
    if (model.algorithm() == CM::AlgorithmAes) result.setSecretKey(opaque);
    else {
        request.clear(); append(&request, quint32(0)); blob(&request, opaque); blob(&request, QByteArray()); blob(&request, QByteArray());
        r = backendResult(client->oneShot(4, request, &response), Result::CryptoPluginKeyGenerationError);
        QByteArray der;
        if (r.code() == Result::Succeeded && takeBlob(&response, &der) && response.isEmpty()) {
            const unsigned char *ptr = reinterpret_cast<const unsigned char *>(der.constData());
            EVP_PKEY *pub = d2i_PUBKEY(Q_NULLPTR, &ptr, der.size());
            if (pub) { result.setPublicKey(publicPem(pub)); EVP_PKEY_free(pub); }
        }
        if (result.publicKey().isEmpty()) {
            request.clear(); blob(&request, opaque); client->oneShot(6, request, &response);
            return failure(Result::CryptoPluginKeyGenerationError, "Unable to export KeyMint public key");
        }
        result.setPrivateKey(opaque);
    }
    result.setOrigin(importData.isEmpty() ? Key::OriginDevice : Key::OriginImported);
    *out = result; return Result(Result::Succeeded);
}

Result updateOperation(KeyMintBinderClient *client, quint64 handle, const QByteArray &data,
                       const Parameters &params, QByteArray *output)
{
    int offset = 0;
    do {
        const QByteArray part = data.mid(offset, 65536);
        QByteArray request, response, ignored, generated;
        blob(&request, params.encoded()); blob(&request, part);
        append(&request, quint32(0)); blob(&request, QByteArray());
        Result r = backendResult(client->update(handle, request, &response), Result::CryptoPluginCipherSessionError);
        if (r.code() != Result::Succeeded) return r;
        if (response.size() < 4) return failure(Result::SerializationError, "Invalid KeyMint update response");
        quint32 consumed = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(response.constData())); response.remove(0, 4);
        if (consumed > quint32(part.size()) || (!part.isEmpty() && !consumed)
                || !takeBlob(&response, &ignored) || !takeBlob(&response, &generated) || !response.isEmpty())
            return failure(Result::SerializationError, "Invalid KeyMint update result");
        output->append(generated); offset += consumed;
    } while (offset < data.size());
    return Result(Result::Succeeded);
}
} // namespace

Result KeyMintCryptoPlugin::generateRandomData(quint64, const QString &engine, quint64 count,
                                               const QVariantMap &, QByteArray *out)
{
    if (!out || count > quint64(MaximumBufferedData)) return failure(Result::CryptoPluginRandomDataError, "Invalid random output size");
    if (!engine.isEmpty() && engine != QStringLiteral("default") && engine != QStringLiteral("/dev/urandom")) return unsupported("Unsupported random engine");
    out->resize(int(count));
    if (count && RAND_bytes(reinterpret_cast<unsigned char *>(out->data()), int(count)) != 1) {
        out->clear(); return failure(Result::CryptoPluginRandomDataError, "System random generation failed");
    }
    return Result(Result::Succeeded);
}
Result KeyMintCryptoPlugin::seedRandomDataGenerator(quint64, const QString &engine, const QByteArray &seed,
                                                    double, const QVariantMap &)
{
    if (!engine.isEmpty() && engine != QStringLiteral("default") && engine != QStringLiteral("/dev/urandom")) return unsupported("Unsupported random engine");
    if (seed.isEmpty() || seed.size() > 1024 * 1024) return failure(Result::CryptoPluginRandomDataError, "Invalid entropy input size");
    QByteArray request, response; blob(&request, seed);
    Result r = backendResult(m_client->oneShot(12, request, &response), Result::CryptoPluginRandomDataError);
    if (r.code() == Result::Succeeded) RAND_add(seed.constData(), seed.size(), 0.0);
    return r;
}
Result KeyMintCryptoPlugin::generateInitializationVector(CM::Algorithm alg, CM::BlockMode mode, int size,
                                                         const QVariantMap &custom, QByteArray *out)
{
    if (alg != CM::AlgorithmAes || (size != 128 && size != 192 && size != 256) || ivSize(mode) < 0) return unsupported("Unsupported IV configuration");
    return generateRandomData(0, QString(), ivSize(mode), custom, out);
}
Result KeyMintCryptoPlugin::generateKey(const Key &model, const KeyPairGenerationParameters &pair,
                                        const KeyDerivationParameters &derive, const QVariantMap &, Key *out)
{
    if (!out) return failure(Result::CryptoPluginKeyGenerationError, "Missing output key");
    if (derive.isValid()) return unsupported("Key derivation is not supported by KeyMint");
    Key key(model); Parameters params;
    if (key.algorithm() == CM::AlgorithmRsa) {
        if (!pair.isValid() || pair.keyPairType() != KeyPairGenerationParameters::KeyPairRsa) return unsupported("RSA generation parameters are required");
        RsaKeyPairGenerationParameters rsa(pair);
        if (rsa.numberPrimes() != 2) return unsupported("Multiprime RSA is not supported");
        key.setSize(rsa.modulusLength()); params.add(0x500000c8, rsa.publicExponent());
    } else if (key.algorithm() == CM::AlgorithmEc) {
        if (!pair.isValid() || pair.keyPairType() != KeyPairGenerationParameters::KeyPairEc) return unsupported("EC generation parameters are required");
        EcKeyPairGenerationParameters ec(pair); int curve = -1, bits = 0;
        switch (ec.ellipticCurve()) {
        case CM::CurveNistP224: curve = 0; bits = 224; break;
        case CM::CurveNistP256: curve = 1; bits = 256; break;
        case CM::CurveNistP384: curve = 2; bits = 384; break;
        case CM::CurveNistP521: curve = 3; bits = 521; break;
        default: return unsupported("Unsupported EC curve");
        }
        key.setSize(bits); params.add(0x1000000a, curve);
    } else if (pair.isValid()) return unsupported("Unexpected key-pair parameters");
    Result r = creationParameters(key, &params);
    return r.code() == Result::Succeeded ? createKey(m_client, key, params, QByteArray(), out) : r;
}

namespace {
struct Password { const QByteArray &value; bool requested = false; explicit Password(const QByteArray &p) : value(p) {} };
int passwordCallback(char *out, int size, int, void *ctx)
{
    Password *p = static_cast<Password *>(ctx); p->requested = true;
    const int count = qMin(size, p->value.size()); memcpy(out, p->value.constData(), count); return count;
}
}
Result KeyMintCryptoPlugin::importKey(const QByteArray &data, const QByteArray &passphrase,
                                      const QVariantMap &, Key *out)
{
    if (!out || data.isEmpty() || data.size() > 1024 * 1024) return failure(Result::CryptoPluginKeyImportError, "Invalid key input");
    Password password(passphrase); BIO *bio = BIO_new_mem_buf(data.constData(), data.size());
    EVP_PKEY *pkey = bio ? PEM_read_bio_PrivateKey(bio, Q_NULLPTR, passwordCallback, &password) : Q_NULLPTR;
    BIO_free(bio); bool isPrivate = pkey;
    if (!pkey && password.requested) return failure(Result::CryptoPluginIncorrectPassphrase, "Incorrect key passphrase");
    if (!pkey) {
        bio = BIO_new_mem_buf(data.constData(), data.size());
        pkey = bio ? PEM_read_bio_PUBKEY(bio, Q_NULLPTR, passwordCallback, &password) : Q_NULLPTR; BIO_free(bio);
    }
    if (!pkey) return failure(Result::CryptoPluginKeyImportError, "Expected a PEM RSA or EC key");
    const int type = EVP_PKEY_base_id(pkey);
    if (type != EVP_PKEY_RSA && type != EVP_PKEY_EC) { EVP_PKEY_free(pkey); return unsupported("Only RSA and EC key import is supported"); }
    Key model; model.setAlgorithm(type == EVP_PKEY_RSA ? CM::AlgorithmRsa : CM::AlgorithmEc);
    model.setSize(EVP_PKEY_bits(pkey)); model.setOrigin(Key::OriginImported); model.setPublicKey(publicPem(pkey));
    model.setOperations(CM::OperationVerify | (type == EVP_PKEY_RSA ? CM::OperationEncrypt : CM::OperationUnknown));
    if (!isPrivate) { EVP_PKEY_free(pkey); *out = model; return Result(Result::Succeeded); }
    model.setOperations(model.operations() | CM::OperationSign | (type == EVP_PKEY_RSA ? CM::OperationDecrypt : CM::OperationUnknown));
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(pkey); EVP_PKEY_free(pkey);
    QByteArray der;
    if (info) {
        int size = i2d_PKCS8_PRIV_KEY_INFO(info, Q_NULLPTR);
        if (size > 0) { der.resize(size); unsigned char *ptr = reinterpret_cast<unsigned char *>(der.data()); i2d_PKCS8_PRIV_KEY_INFO(info, &ptr); }
        PKCS8_PRIV_KEY_INFO_free(info);
    }
    if (der.isEmpty()) return failure(Result::CryptoPluginKeyImportError, "Unable to encode private key");
    Parameters params; Result r = creationParameters(model, &params);
    if (r.code() == Result::Succeeded) r = createKey(m_client, model, params, der, out);
    cleanse(&der); return r;
}
Result KeyMintCryptoPlugin::generateAndStoreKey(const Key &, const KeyPairGenerationParameters &,
                                                const KeyDerivationParameters &, const QVariantMap &, Key *) { return unsupported("Use a Secrets storage plugin to store opaque KeyMint keys"); }
Result KeyMintCryptoPlugin::importAndStoreKey(const QByteArray &, const Key &, const QByteArray &, const QVariantMap &, Key *) { return unsupported("Use a Secrets storage plugin to store opaque KeyMint keys"); }
Result KeyMintCryptoPlugin::storedKey(const Key::Identifier &, Key::Components, const QVariantMap &, Key *) { return unsupported("KeyMint is not a storage plugin"); }
Result KeyMintCryptoPlugin::storedKeyIdentifiers(const QString &, const QVariantMap &, QVector<Key::Identifier> *) { return unsupported("KeyMint is not a storage plugin"); }

Result KeyMintCryptoPlugin::calculateDigest(const QByteArray &data, CM::SignaturePadding padding,
                                            CM::DigestFunction function, const QVariantMap &, QByteArray *out)
{
    if (padding != CM::SignaturePaddingNone) return unsupported("Digest calculation does not accept signature padding");
    const EVP_MD *md = evpDigest(function);
    if (!md) return failure(Result::DigestNotSupportedError, "Unsupported digest");
    if (!out) return failure(Result::CryptoPluginDigestError, "Missing digest output");
    out->resize(EVP_MAX_MD_SIZE); unsigned int size = 0;
    if (EVP_Digest(data.constData(), data.size(), reinterpret_cast<unsigned char *>(out->data()), &size, md, Q_NULLPTR) != 1) {
        out->clear(); return failure(Result::CryptoPluginDigestError, "Digest calculation failed");
    }
    out->resize(int(size)); return Result(Result::Succeeded);
}
Result KeyMintCryptoPlugin::verify(const QByteArray &signature, const QByteArray &data, const Key &key,
                                   CM::SignaturePadding padding, CM::DigestFunction function,
                                   const QVariantMap &, CM::VerificationStatus *status)
{
    if (!status) return failure(Result::CryptoPluginVerificationError, "Missing verification output");
    *status = CM::VerificationStatusUnknown;
    if (!key.operations().testFlag(CM::OperationVerify)) return unsupported("Key does not permit verification");
    const EVP_MD *md = evpDigest(function); const int pad = signaturePadding(key.algorithm(), padding);
    if (!md || pad < 0) return unsupported("Unsupported signature digest or padding");
    EVP_PKEY *pkey = readPublic(key);
    if (!pkey) return failure(Result::EmptyPublicKeyError, "Invalid PEM public key");
    const int expected = key.algorithm() == CM::AlgorithmRsa ? EVP_PKEY_RSA : EVP_PKEY_EC;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); EVP_PKEY_CTX *pctx = Q_NULLPTR;
    bool ready = EVP_PKEY_base_id(pkey) == expected && ctx && EVP_DigestVerifyInit(ctx, &pctx, md, Q_NULLPTR, pkey) == 1;
    if (ready && expected == EVP_PKEY_RSA) {
        ready = EVP_PKEY_CTX_set_rsa_padding(pctx, pad == 3 ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING) > 0;
        if (ready && pad == 3) ready = EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, EVP_MD_size(md)) > 0;
    }
    int verified = -1;
    if (ready) ready = EVP_DigestVerifyUpdate(ctx, data.constData(), data.size()) == 1;
    if (ready) verified = EVP_DigestVerifyFinal(ctx, reinterpret_cast<const unsigned char *>(signature.constData()), signature.size());
    EVP_MD_CTX_free(ctx); EVP_PKEY_free(pkey);
    if (!ready) return failure(Result::CryptoPluginVerificationError, "Unable to initialise signature verification");
    // Malformed signatures, as well as well-formed mismatches, fail verification.
    *status = verified == 1 ? CM::VerificationSucceeded : CM::VerificationFailed;
    return Result(Result::Succeeded);
}

void KeyMintCryptoPlugin::expireCipherSessions()
{
    QMutexLocker lock(&m_native->mutex);
    for (auto it = m_native->sessions.begin(); it != m_native->sessions.end();) {
        if (it->activity.elapsed() >= 60000) {
            if (it->handle) m_client->abort(it->handle);
            cleanse(&it->pending);
            it = m_native->sessions.erase(it);
        } else ++it;
    }
}

Result KeyMintCryptoPlugin::initializeCipherSession(quint64 owner, const QByteArray &iv, const Key &key,
        CM::Operation operation, CM::BlockMode mode, CM::EncryptionPadding encPadding,
        CM::SignaturePadding sigPadding, CM::DigestFunction function, const QVariantMap &, quint32 *token)
{
    if (!token) return failure(Result::CryptoPluginCipherSessionError, "Missing session output");
    *token = 0;
    if (!key.operations().testFlag(operation)) return unsupported("Key does not permit the requested operation");
    Parameters params; int purpose = -1;
    switch (operation) {
    case CM::OperationEncrypt: purpose = 0; break;
    case CM::OperationDecrypt: purpose = 1; break;
    case CM::OperationSign: purpose = 2; break;
    case CM::OperationVerify: purpose = 3; break;
    default: return unsupported("Unsupported cipher operation");
    }
    if (purpose < 2) {
        if (key.algorithm() == CM::AlgorithmRsa && operation == CM::OperationDecrypt) {
            if (!iv.isEmpty() || mode != CM::BlockModeUnknown) return unsupported("RSA does not use a block mode or IV");
            int pad = encPadding == CM::EncryptionPaddingNone ? 1
                    : encPadding == CM::EncryptionPaddingRsaPkcs1 ? 4
                    : encPadding == CM::EncryptionPaddingRsaOaep || encPadding == CM::EncryptionPaddingRsaOaepMgf1 ? 2 : -1;
            if (pad < 0) return unsupported("Unsupported RSA encryption padding");
            params.add(Padding, pad);
            if (pad == 2) params.add(Digest, 2); // Native RSA OAEP uses SHA-1.
        } else {
        if (key.algorithm() != CM::AlgorithmAes) return unsupported("Cipher sessions require AES for encryption");
        if (blockMode(mode) < 0) return failure(Result::BlockModeNotSupportedError, "Unsupported AES mode");
        if (iv.size() != ivSize(mode)) return failure(Result::InvalidInitializationVectorError, "Incorrect AES IV length");
        if (encPadding != CM::EncryptionPaddingNone && encPadding != CM::EncryptionPaddingPkcs7)
            return failure(Result::EncryptionPaddingNotSupportedError, "Unsupported AES padding");
        if ((mode == CM::BlockModeGcm || mode == CM::BlockModeCtr) && encPadding != CM::EncryptionPaddingNone)
            return failure(Result::EncryptionPaddingNotSupportedError, "CTR and GCM require no padding");
        params.add(BlockMode, blockMode(mode)); params.add(Padding, encPadding == CM::EncryptionPaddingNone ? 1 : 64);
        if (!iv.isEmpty()) params.add(Nonce, 0, iv);
        if (mode == CM::BlockModeGcm) params.add(MacLength, 128);
        }
    } else {
        if (!iv.isEmpty()) return failure(Result::InvalidInitializationVectorError, "Signatures do not use an IV");
        const int pad = signaturePadding(key.algorithm(), sigPadding);
        if (pad < 0 || digest(function) < 0) return unsupported("Unsupported signature configuration");
        params.add(Digest, digest(function));
        if (key.algorithm() == CM::AlgorithmRsa) params.add(Padding, pad);
        if (operation == CM::OperationVerify && key.publicKey().isEmpty()) return failure(Result::EmptyPublicKeyError, "Missing public key");
    }
    expireCipherSessions();
    QMutexLocker lock(&m_native->mutex);
    int owned = 0;
    for (const KeyMintNativeSession &existing : m_native->sessions) owned += existing.owner == owner;
    if (owned >= 4) return failure(Result::CryptoPluginCipherSessionError, "Too many active cipher sessions for this client");
    if (m_native->sessions.size() >= 32) return failure(Result::CryptoPluginCipherSessionError, "Too many active cipher sessions");
    KeyMintNativeSession session;
    session.activity.start();
    session.owner = owner; session.operation = operation; session.mode = mode;
    session.padding = sigPadding; session.digest = function;
    if (operation == CM::OperationVerify) {
        session.key = key; session.key.setPrivateKey(QByteArray()); session.key.setSecretKey(QByteArray());
    } else {
        const QByteArray opaque = key.algorithm() == CM::AlgorithmAes ? key.secretKey() : key.privateKey();
        if (!opaque.startsWith("SFKMKEY1")) return failure(Result::CryptoPluginCipherSessionError, "Expected an opaque KeyMint key");
        QByteArray request, response; append(&request, quint32(purpose)); blob(&request, opaque);
        blob(&request, params.encoded()); append(&request, quint32(0));
        Result r = backendResult(m_client->begin(request, &session.handle, &response), Result::CryptoPluginCipherSessionError);
        if (r.code() != Result::Succeeded) return r;
    }
    do { ++m_native->nextToken; } while (!m_native->nextToken || m_native->sessions.contains(m_native->nextToken));
    *token = m_native->nextToken; m_native->sessions.insert(*token, session);
    return Result(Result::Succeeded);
}
Result KeyMintCryptoPlugin::updateCipherSessionAuthentication(quint64 owner, const QByteArray &data,
        const QVariantMap &, quint32 token)
{
    expireCipherSessions();
    QMutexLocker lock(&m_native->mutex);
    auto it = m_native->sessions.find(token);
    if (it == m_native->sessions.end() || it->owner != owner) return failure(Result::CryptoPluginInvalidCipherSessionToken, "Unknown cipher session");
    if (it->mode != CM::BlockModeGcm || it->started) return failure(Result::CryptoPluginCipherSessionError, "AAD must precede GCM data");
    it->activity.restart();
    Parameters params; params.add(AssociatedData, 0, data); QByteArray ignored;
    Result r = updateOperation(m_client, it->handle, QByteArray(), params, &ignored);
    if (r.code() != Result::Succeeded) { m_client->abort(it->handle); cleanse(&it->pending); m_native->sessions.erase(it); }
    return r;
}
Result KeyMintCryptoPlugin::updateCipherSession(quint64 owner, const QByteArray &data,
        const QVariantMap &, quint32 token, QByteArray *out)
{
    if (!out) return failure(Result::CryptoPluginCipherSessionError, "Missing cipher output");
    out->clear(); expireCipherSessions(); QMutexLocker lock(&m_native->mutex);
    auto it = m_native->sessions.find(token);
    if (it == m_native->sessions.end() || it->owner != owner) return failure(Result::CryptoPluginInvalidCipherSessionToken, "Unknown cipher session");
    it->activity.restart(); it->started = true;
    Result r(Result::Succeeded); QByteArray generated;
    if (it->operation == CM::OperationVerify) generated = data;
    else r = updateOperation(m_client, it->handle, data, Parameters(), &generated);
    if (r.code() == Result::Succeeded) {
        if (it->operation == CM::OperationVerify || it->operation == CM::OperationDecrypt) {
            if (generated.size() > MaximumBufferedData - it->pending.size()) r = failure(Result::CryptoPluginCipherSessionError, "Cipher session buffer limit exceeded");
            else it->pending.append(generated);
            if (it->operation == CM::OperationDecrypt) cleanse(&generated);
        } else *out = generated;
    }
    if (r.code() != Result::Succeeded) { if (it->handle) m_client->abort(it->handle); cleanse(&it->pending); m_native->sessions.erase(it); }
    return r;
}
Result KeyMintCryptoPlugin::finalizeCipherSession(quint64 owner, const QByteArray &data,
        const QVariantMap &custom, quint32 token, QByteArray *out, CM::VerificationStatus *status)
{
    if (!out || !status) return failure(Result::CryptoPluginCipherSessionError, "Missing final cipher output");
    out->clear(); *status = CM::VerificationStatusUnknown;
    expireCipherSessions();
    QMutexLocker lock(&m_native->mutex);
    auto it = m_native->sessions.find(token);
    if (it == m_native->sessions.end() || it->owner != owner) return failure(Result::CryptoPluginInvalidCipherSessionToken, "Unknown cipher session");
    KeyMintNativeSession session = it.value(); m_native->sessions.erase(it);
    if (session.operation == CM::OperationVerify) return verify(data, session.pending, session.key, session.padding, session.digest, custom, status);
    QByteArray request, response, ignored, generated;
    blob(&request, Parameters().encoded());
    // The final data for GCM decryption is the detached authentication tag.
    if (session.operation == CM::OperationDecrypt && session.mode == CM::BlockModeGcm && data.size() != 16) {
        m_client->abort(session.handle); cleanse(&session.pending);
        return failure(Result::InvalidAuthenticationTagError, "GCM requires a 128-bit tag");
    }
    blob(&request, data); blob(&request, QByteArray()); append(&request, quint32(0)); blob(&request, QByteArray());
    const KeyMintBinderClient::CallResult result = m_client->finish(session.handle, request, &response);
    if (!result.succeeded()) {
        m_client->abort(session.handle); cleanse(&session.pending);
        if (result.transportSucceeded && result.keyMintError == -30 && session.operation == CM::OperationDecrypt && session.mode == CM::BlockModeGcm) {
            *status = CM::VerificationFailed; return Result(Result::Succeeded);
        }
        return backendResult(result, Result::CryptoPluginCipherSessionError);
    }
    if (!takeBlob(&response, &ignored) || !takeBlob(&response, &generated) || !response.isEmpty()) {
        cleanse(&session.pending); return failure(Result::SerializationError, "Invalid KeyMint finish response");
    }
    *out = session.pending + generated;
    if (session.operation == CM::OperationDecrypt && session.mode == CM::BlockModeGcm) *status = CM::VerificationSucceeded;
    return Result(Result::Succeeded);
}
Result KeyMintCryptoPlugin::sign(const QByteArray &data, const Key &key, CM::SignaturePadding padding,
        CM::DigestFunction function, const QVariantMap &custom, QByteArray *out)
{
    if (!out) return failure(Result::CryptoPluginSigningError, "Missing signature output");
    out->clear(); quint32 token; QByteArray generated; CM::VerificationStatus status;
    Result r = initializeCipherSession(0, QByteArray(), key, CM::OperationSign, CM::BlockModeUnknown,
                CM::EncryptionPaddingNone, padding, function, custom, &token);
    if (r.code() != Result::Succeeded) return r;
    r = updateCipherSession(0, data, custom, token, &generated);
    if (r.code() == Result::Succeeded) r = finalizeCipherSession(0, QByteArray(), custom, token, out, &status);
    return r;
}
Result KeyMintCryptoPlugin::encrypt(const QByteArray &data, const QByteArray &iv, const Key &key,
        CM::BlockMode mode, CM::EncryptionPadding padding, const QByteArray &aad,
        const QVariantMap &custom, QByteArray *out, QByteArray *tag)
{
    if (!out || !tag) return failure(Result::CryptoPluginEncryptionError, "Missing encryption output");
    out->clear(); tag->clear(); quint32 token; QByteArray first, last; CM::VerificationStatus status;
    if (!aad.isEmpty() && mode != CM::BlockModeGcm) return unsupported("AAD requires GCM");
    if (key.algorithm() == CM::AlgorithmRsa) {
        if (!key.operations().testFlag(CM::OperationEncrypt)) return unsupported("Key does not permit encryption");
        if (!iv.isEmpty() || mode != CM::BlockModeUnknown || !aad.isEmpty()) return unsupported("RSA does not use an IV or AAD");
        int pad = padding == CM::EncryptionPaddingNone ? RSA_NO_PADDING
                : padding == CM::EncryptionPaddingRsaPkcs1 ? RSA_PKCS1_PADDING
                : padding == CM::EncryptionPaddingRsaOaep || padding == CM::EncryptionPaddingRsaOaepMgf1 ? RSA_PKCS1_OAEP_PADDING : -1;
        if (pad < 0) return unsupported("Unsupported RSA encryption padding");
        EVP_PKEY *pub = readPublic(key);
        EVP_PKEY_CTX *ctx = pub && EVP_PKEY_base_id(pub) == EVP_PKEY_RSA ? EVP_PKEY_CTX_new(pub, Q_NULLPTR) : Q_NULLPTR;
        size_t size = 0;
        bool ok = ctx && EVP_PKEY_encrypt_init(ctx) > 0 && EVP_PKEY_CTX_set_rsa_padding(ctx, pad) > 0
                && EVP_PKEY_encrypt(ctx, Q_NULLPTR, &size, reinterpret_cast<const unsigned char *>(data.constData()), data.size()) > 0;
        if (ok) {
            out->resize(int(size));
            ok = EVP_PKEY_encrypt(ctx, reinterpret_cast<unsigned char *>(out->data()), &size,
                                 reinterpret_cast<const unsigned char *>(data.constData()), data.size()) > 0;
            if (ok) out->resize(int(size));
        }
        EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(pub);
        if (!ok) { out->clear(); return failure(Result::CryptoPluginEncryptionError, "RSA encryption failed"); }
        return Result(Result::Succeeded);
    }
    Result r = initializeCipherSession(0, iv, key, CM::OperationEncrypt, mode, padding, CM::SignaturePaddingNone, CM::DigestUnknown, custom, &token);
    if (r.code() != Result::Succeeded) return r;
    if (!aad.isEmpty()) r = updateCipherSessionAuthentication(0, aad, custom, token);
    if (r.code() == Result::Succeeded) r = updateCipherSession(0, data, custom, token, &first);
    if (r.code() == Result::Succeeded) r = finalizeCipherSession(0, QByteArray(), custom, token, &last, &status);
    if (r.code() != Result::Succeeded) return r;
    *out = first + last;
    if (mode == CM::BlockModeGcm) {
        if (out->size() < 16) { out->clear(); return failure(Result::CryptoPluginEncryptionError, "Missing GCM tag"); }
        *tag = out->right(16); out->chop(16);
    }
    return r;
}
Result KeyMintCryptoPlugin::decrypt(const QByteArray &data, const QByteArray &iv, const Key &key,
        CM::BlockMode mode, CM::EncryptionPadding padding, const QByteArray &aad, const QByteArray &tag,
        const QVariantMap &custom, QByteArray *out, CM::VerificationStatus *status)
{
    if (!out || !status) return failure(Result::CryptoPluginDecryptionError, "Missing decryption output");
    out->clear(); *status = CM::VerificationStatusUnknown;
    if (mode != CM::BlockModeGcm && (!tag.isEmpty() || !aad.isEmpty())) return unsupported("Authentication data requires GCM");
    quint32 token; QByteArray ignored;
    Result r = initializeCipherSession(0, iv, key, CM::OperationDecrypt, mode, padding, CM::SignaturePaddingNone, CM::DigestUnknown, custom, &token);
    if (r.code() != Result::Succeeded) return r;
    if (!aad.isEmpty()) r = updateCipherSessionAuthentication(0, aad, custom, token);
    if (r.code() == Result::Succeeded) r = updateCipherSession(0, data, custom, token, &ignored);
    if (r.code() == Result::Succeeded) r = finalizeCipherSession(0, tag, custom, token, out, status);
    return r;
}
