/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "Crypto/providerinfo.h"

namespace Sailfish {

namespace Crypto {

class ProviderInfoPrivate : public QSharedData
{
public:
    ProviderInfoPrivate(const PluginInfo &pluginInfo, bool capabilitiesKnown,
                        ProviderInfo::Capabilities capabilities)
        : m_pluginInfo(pluginInfo)
        , m_capabilitiesKnown(capabilitiesKnown)
        , m_capabilities(capabilitiesKnown ? capabilities : ProviderInfo::Capabilities())
    {
    }

    PluginInfo m_pluginInfo;
    bool m_capabilitiesKnown;
    ProviderInfo::Capabilities m_capabilities;
};

/*!
  \class ProviderInfo
  \brief Describes a native crypto provider and its key protection capabilities.
  \inmodule SailfishCrypto
  \inheaderfile Crypto/providerinfo.h

  Capabilities describe what the provider can offer for native private and
  symmetric keys. Hardware backing and authentication for each key use are
  separate capabilities. Check capabilitiesKnown() before using the flags.
 */
ProviderInfo::ProviderInfo(const PluginInfo &pluginInfo, bool capabilitiesKnown,
                           Capabilities capabilities)
    : d_ptr(new ProviderInfoPrivate(pluginInfo, capabilitiesKnown, capabilities))
{
}

ProviderInfo::ProviderInfo(const ProviderInfo &other) = default;

ProviderInfo::~ProviderInfo() = default;

ProviderInfo &ProviderInfo::operator=(const ProviderInfo &other) = default;

/*!
  \enum Sailfish::Crypto::ProviderInfo::Capability
  \value None No capability flags.
  \value ExportableKeys Supports keys whose private or symmetric material can be exported.
  \value NonExportableKeys Supports keys whose private or symmetric material remains with the provider.
  \value HardwareBackedKeys Supports protecting key material with hardware-backed isolation.
  \value PerUseAuthentication Supports requiring authentication for each key use.
 */
PluginInfo ProviderInfo::pluginInfo() const
{
    return d_ptr->m_pluginInfo;
}

QString ProviderInfo::name() const
{
    return d_ptr->m_pluginInfo.name();
}

QString ProviderInfo::displayName() const
{
    return d_ptr->m_pluginInfo.displayName();
}

bool ProviderInfo::capabilitiesKnown() const
{
    return d_ptr->m_capabilitiesKnown;
}

ProviderInfo::Capabilities ProviderInfo::capabilities() const
{
    return d_ptr->m_capabilities;
}

} // namespace Crypto

} // namespace Sailfish
