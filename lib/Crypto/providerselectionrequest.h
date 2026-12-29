/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#ifndef LIBSAILFISHCRYPTO_PROVIDERSELECTIONREQUEST_H
#define LIBSAILFISHCRYPTO_PROVIDERSELECTIONREQUEST_H

#include "Crypto/providerinfo.h"
#include "Crypto/request.h"

#include <QtCore/QScopedPointer>
#include <QtCore/QVector>

class QDBusPendingCallWatcher;

namespace Sailfish {

namespace Crypto {

class ProviderSelectionRequestPrivate;

/*
 * Set a manager and, optionally, a provider name and required capabilities.
 * Start the request and read the outputs when status is Finished. ListProviders
 * returns all discovered providers and the subset of available providers that
 * satisfy the filters. SelectProvider additionally requires exactly one match.
 *
 * On success, use selectedProviderName as the cryptoPluginName in a subsequent
 * crypto request. On ambiguity, choose a provider from matchingProviders and
 * repeat the request with its name and the original capability requirements.
 */
class SAILFISH_CRYPTO_API ProviderSelectionRequest : public Request
{
    Q_OBJECT
    Q_PROPERTY(Mode mode READ mode WRITE setMode NOTIFY modeChanged)
    Q_PROPERTY(QString providerName READ providerName WRITE setProviderName NOTIFY providerNameChanged)
    Q_PROPERTY(Sailfish::Crypto::ProviderInfo::Capabilities requiredCapabilities READ requiredCapabilities WRITE setRequiredCapabilities NOTIFY requiredCapabilitiesChanged)
    Q_PROPERTY(QVector<Sailfish::Crypto::ProviderInfo> providers READ providers NOTIFY providersChanged)
    Q_PROPERTY(QVector<Sailfish::Crypto::ProviderInfo> matchingProviders READ matchingProviders NOTIFY matchingProvidersChanged)
    Q_PROPERTY(QString selectedProviderName READ selectedProviderName NOTIFY selectedProviderNameChanged)

public:
    enum Mode {
        ListProviders,
        SelectProvider
    };
    Q_ENUM(Mode)

    explicit ProviderSelectionRequest(QObject *parent = Q_NULLPTR);
    ~ProviderSelectionRequest();

    Mode mode() const;
    void setMode(Mode mode);

    QString providerName() const;
    void setProviderName(const QString &name);

    Sailfish::Crypto::ProviderInfo::Capabilities requiredCapabilities() const;
    void setRequiredCapabilities(Sailfish::Crypto::ProviderInfo::Capabilities capabilities);

    QVector<Sailfish::Crypto::ProviderInfo> providers() const;
    QVector<Sailfish::Crypto::ProviderInfo> matchingProviders() const;
    QString selectedProviderName() const;

    Sailfish::Crypto::Request::Status status() const Q_DECL_OVERRIDE;
    Sailfish::Crypto::Result result() const Q_DECL_OVERRIDE;

    QVariantMap customParameters() const Q_DECL_OVERRIDE;
    void setCustomParameters(const QVariantMap &params) Q_DECL_OVERRIDE;

    Sailfish::Crypto::CryptoManager *manager() const Q_DECL_OVERRIDE;
    void setManager(Sailfish::Crypto::CryptoManager *manager) Q_DECL_OVERRIDE;

    void startRequest() Q_DECL_OVERRIDE;
    void waitForFinished() Q_DECL_OVERRIDE;

Q_SIGNALS:
    void modeChanged();
    void providerNameChanged();
    void requiredCapabilitiesChanged();
    void providersChanged();
    void matchingProvidersChanged();
    void selectedProviderNameChanged();

private:
    void invalidateSelection();
    void finishReply(QDBusPendingCallWatcher *watcher);
    void finish(const Result &result);

    QScopedPointer<ProviderSelectionRequestPrivate> const d_ptr;
    Q_DECLARE_PRIVATE(ProviderSelectionRequest)
};

} // namespace Crypto

} // namespace Sailfish

#endif // LIBSAILFISHCRYPTO_PROVIDERSELECTIONREQUEST_H
