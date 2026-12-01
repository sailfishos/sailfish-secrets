/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "Crypto/providerselectionrequest.h"

#include "Crypto/cryptomanager_p.h"
#include "Crypto/serialization_p.h"

#include <QtCore/QPointer>
#include <QtDBus/QDBusPendingCallWatcher>
#include <QtDBus/QDBusPendingReply>

namespace Sailfish {

namespace Crypto {

class ProviderSelectionRequestPrivate
{
public:
    QPointer<CryptoManager> m_manager;
    QVariantMap m_customParameters;
    QString m_providerName;
    ProviderInfo::Capabilities m_requiredCapabilities;
    QVector<ProviderInfo> m_providers;
    QVector<ProviderInfo> m_matchingProviders;
    QString m_selectedProviderName;
    QScopedPointer<QDBusPendingCallWatcher> m_watcher;
    ProviderSelectionRequest::Mode m_mode = ProviderSelectionRequest::ListProviders;
    Request::Status m_status = Request::Inactive;
    Result m_result;
};

/*!
  \class ProviderSelectionRequest
  \brief Discovers native crypto providers and selects a unique match.
  \inmodule SailfishCrypto
  \inheaderfile Crypto/providerselectionrequest.h

  Set providerName to restrict selection to an exact provider name. Set
  requiredCapabilities to require all the specified flags. Providers with
  unknown capabilities can match only when no capabilities are required.

  The default ListProviders mode returns the full list and all matches. In
  SelectProvider mode, more than one match gives AmbiguousProviderError and
  no match gives ProviderNotFoundError. Both lists remain available in either
  case. On successful selection, assign selectedProviderName to the
  cryptoPluginName of a GenerateKeyRequest or GenerateStoredKeyRequest to
  request key generation from that provider.

  Discovery covers standalone crypto providers. Combined crypto/storage
  providers remain available through PluginInfoRequest. Capability flags describe
  key protection, not supported algorithms or storage options; an unsupported
  operation can still fail after selecting a provider.

  This request uses the manager to discover providers. The customParameters
  property is available through Request and has no effect on discovery.
 */
ProviderSelectionRequest::ProviderSelectionRequest(QObject *parent)
    : Request(parent)
    , d_ptr(new ProviderSelectionRequestPrivate)
{
}

ProviderSelectionRequest::~ProviderSelectionRequest() = default;

/*!
  \enum Sailfish::Crypto::ProviderSelectionRequest::Mode
  \value ListProviders Return the full list and all available matches.
  \value SelectProvider Also return the name of the unique available match or report a selection error.
 */
ProviderSelectionRequest::Mode ProviderSelectionRequest::mode() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_mode;
}

void ProviderSelectionRequest::setMode(Mode mode)
{
    Q_D(ProviderSelectionRequest);
    if (d->m_status != Active && d->m_mode != mode) {
        d->m_mode = mode;
        invalidateSelection();
        emit modeChanged();
    }
}

QString ProviderSelectionRequest::providerName() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_providerName;
}

void ProviderSelectionRequest::setProviderName(const QString &name)
{
    Q_D(ProviderSelectionRequest);
    if (d->m_status != Active && d->m_providerName != name) {
        d->m_providerName = name;
        invalidateSelection();
        emit providerNameChanged();
    }
}

ProviderInfo::Capabilities ProviderSelectionRequest::requiredCapabilities() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_requiredCapabilities;
}

void ProviderSelectionRequest::setRequiredCapabilities(ProviderInfo::Capabilities capabilities)
{
    Q_D(ProviderSelectionRequest);
    if (d->m_status != Active && d->m_requiredCapabilities != capabilities) {
        d->m_requiredCapabilities = capabilities;
        invalidateSelection();
        emit requiredCapabilitiesChanged();
    }
}

QVector<ProviderInfo> ProviderSelectionRequest::providers() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_providers;
}

QVector<ProviderInfo> ProviderSelectionRequest::matchingProviders() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_matchingProviders;
}

QString ProviderSelectionRequest::selectedProviderName() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_selectedProviderName;
}

Request::Status ProviderSelectionRequest::status() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_status;
}

Result ProviderSelectionRequest::result() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_result;
}

QVariantMap ProviderSelectionRequest::customParameters() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_customParameters;
}

void ProviderSelectionRequest::setCustomParameters(const QVariantMap &params)
{
    Q_D(ProviderSelectionRequest);
    if (d->m_customParameters != params) {
        d->m_customParameters = params;
        emit customParametersChanged();
    }
}

CryptoManager *ProviderSelectionRequest::manager() const
{
    Q_D(const ProviderSelectionRequest);
    return d->m_manager.data();
}

void ProviderSelectionRequest::setManager(CryptoManager *manager)
{
    Q_D(ProviderSelectionRequest);
    if (d->m_status != Active && d->m_manager.data() != manager) {
        d->m_manager = manager;
        invalidateSelection();
        emit managerChanged();
    }
}

void ProviderSelectionRequest::invalidateSelection()
{
    Q_D(ProviderSelectionRequest);
    if (d->m_status == Finished) {
        d->m_providers.clear();
        d->m_matchingProviders.clear();
        d->m_selectedProviderName.clear();
        d->m_status = Inactive;
        emit statusChanged();
        emit providersChanged();
        emit matchingProvidersChanged();
        emit selectedProviderNameChanged();
    }
}

void ProviderSelectionRequest::startRequest()
{
    Q_D(ProviderSelectionRequest);
    if (d->m_status == Active || !d->m_manager) {
        return;
    }

    d->m_providers.clear();
    d->m_matchingProviders.clear();
    d->m_selectedProviderName.clear();
    d->m_status = Active;
    d->m_result = Result(Result::Pending);
    emit statusChanged();
    emit resultChanged();
    emit providersChanged();
    emit matchingProvidersChanged();
    emit selectedProviderNameChanged();

    const ProviderInfo::Capabilities knownCapabilities =
            ProviderInfo::ExportableKeys | ProviderInfo::NonExportableKeys
            | ProviderInfo::HardwareBackedKeys | ProviderInfo::PerUseAuthentication;
    if (d->m_requiredCapabilities & ~knownCapabilities) {
        finish(Result(Result::OperationNotSupportedError,
                      QStringLiteral("Unrecognised provider capability")));
        return;
    }

    if (!d->m_manager || !d->m_manager->isInitialized()) {
        finish(Result(Result::CryptoManagerNotInitializedError,
                      QStringLiteral("Crypto manager is not connected to the daemon")));
        return;
    }

    const QDBusPendingReply<Result, QVector<ProviderInfo> > reply =
            d->m_manager->d_ptr->getProviderInfo();
    QDBusPendingCallWatcher *watcher = new QDBusPendingCallWatcher(reply);
    d->m_watcher.reset(watcher);
    connect(watcher, &QDBusPendingCallWatcher::finished,
            this, &ProviderSelectionRequest::finishReply);
    if (watcher->isFinished()) {
        finishReply(watcher);
    }
}

void ProviderSelectionRequest::waitForFinished()
{
    Q_D(ProviderSelectionRequest);
    if (QDBusPendingCallWatcher *watcher = d->m_watcher.data()) {
        watcher->waitForFinished();
        finishReply(watcher);
    }
}

void ProviderSelectionRequest::finishReply(QDBusPendingCallWatcher *watcher)
{
    Q_D(ProviderSelectionRequest);
    if (d->m_watcher.data() != watcher || !watcher->isFinished()) {
        return;
    }
    d->m_watcher.take();
    const QDBusPendingReply<Result, QVector<ProviderInfo> > reply = *watcher;
    watcher->deleteLater();

    if (reply.isError()) {
        const QDBusError error = reply.error();
        finish(Result(error.type() == QDBusError::UnknownMethod
                      ? Result::OperationNotSupportedError : Result::DaemonError,
                      error.message()));
        return;
    }

    d->m_providers = reply.argumentAt<1>();
    const Result discoveryResult = reply.argumentAt<0>();
    if (discoveryResult.code() != Result::Succeeded) {
        finish(discoveryResult);
        return;
    }

    const QVector<ProviderInfo> &providers = d->m_providers;
    for (const ProviderInfo &provider : providers) {
        if (!provider.pluginInfo().statusFlags().testFlag(PluginInfo::Available)
                || (!d->m_providerName.isEmpty() && provider.name() != d->m_providerName)) {
            continue;
        }
        if (d->m_requiredCapabilities && (!provider.capabilitiesKnown()
                || (provider.capabilities() & d->m_requiredCapabilities) != d->m_requiredCapabilities)) {
            continue;
        }
        d->m_matchingProviders.append(provider);
    }

    if (d->m_mode == ListProviders) {
        finish(discoveryResult);
    } else if (d->m_matchingProviders.isEmpty()) {
        finish(Result(Result::ProviderNotFoundError,
                      QStringLiteral("No available crypto provider matches the request")));
    } else if (d->m_matchingProviders.size() > 1) {
        finish(Result(Result::AmbiguousProviderError,
                      QStringLiteral("Several available crypto providers match the request")));
    } else {
        d->m_selectedProviderName = d->m_matchingProviders.first().name();
        finish(discoveryResult);
    }
}

void ProviderSelectionRequest::finish(const Result &result)
{
    Q_D(ProviderSelectionRequest);
    d->m_result = result;
    d->m_status = Finished;
    emit statusChanged();
    emit resultChanged();
    emit providersChanged();
    emit matchingProvidersChanged();
    emit selectedProviderNameChanged();
}

} // namespace Crypto

} // namespace Sailfish
