/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#ifndef LIBSAILFISHCRYPTO_PROVIDERINFO_H
#define LIBSAILFISHCRYPTO_PROVIDERINFO_H

#include "Crypto/cryptoglobal.h"
#include "Crypto/plugininfo.h"

namespace Sailfish {

namespace Crypto {

class ProviderInfoPrivate;
class SAILFISH_CRYPTO_API ProviderInfo
{
    Q_GADGET
    Q_PROPERTY(Sailfish::Crypto::PluginInfo pluginInfo READ pluginInfo CONSTANT)
    Q_PROPERTY(QString name READ name CONSTANT)
    Q_PROPERTY(QString displayName READ displayName CONSTANT)
    Q_PROPERTY(bool capabilitiesKnown READ capabilitiesKnown CONSTANT)
    Q_PROPERTY(Capabilities capabilities READ capabilities CONSTANT)

public:
    // Protection capabilities for native private and symmetric keys.
    enum Capability {
        None = 0,
        ExportableKeys = 1 << 0,
        NonExportableKeys = 1 << 1,
        HardwareBackedKeys = 1 << 2,
        PerUseAuthentication = 1 << 3
    };
    Q_ENUM(Capability)
    Q_DECLARE_FLAGS(Capabilities, Capability)
    Q_FLAG(Capabilities)

    ProviderInfo(const PluginInfo &pluginInfo = PluginInfo(),
                 bool capabilitiesKnown = false,
                 Capabilities capabilities = None);
    ProviderInfo(const ProviderInfo &other);
    ~ProviderInfo();

    ProviderInfo &operator=(const ProviderInfo &other);

    PluginInfo pluginInfo() const;
    QString name() const;
    QString displayName() const;
    bool capabilitiesKnown() const;
    Capabilities capabilities() const;

private:
    QSharedDataPointer<ProviderInfoPrivate> d_ptr;
};

} // namespace Crypto

} // namespace Sailfish

Q_DECLARE_METATYPE(Sailfish::Crypto::ProviderInfo)
Q_DECLARE_TYPEINFO(Sailfish::Crypto::ProviderInfo, Q_MOVABLE_TYPE);
Q_DECLARE_METATYPE(Sailfish::Crypto::ProviderInfo::Capability)
Q_DECLARE_METATYPE(Sailfish::Crypto::ProviderInfo::Capabilities)
Q_DECLARE_OPERATORS_FOR_FLAGS(Sailfish::Crypto::ProviderInfo::Capabilities)

#endif // LIBSAILFISHCRYPTO_PROVIDERINFO_H
