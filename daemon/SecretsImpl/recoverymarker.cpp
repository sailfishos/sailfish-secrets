/*
 * Copyright (C) 2026 Jolla Mobile Ltd
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "recoverymarker_p.h"

#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QSaveFile>
#include <QtCore/QStandardPaths>

#include <sys/stat.h>
#include <unistd.h>

namespace {

const char MarkerVersion[] = "1";
const int MaximumMarkerSize = 128;

QString markerPath()
{
    const QString runtime = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    return runtime.isEmpty() ? QString() : QDir(runtime).absoluteFilePath(
                QStringLiteral("sailfishsecretsd/recovery-marker"));
}

QString currentBootId()
{
    QFile file(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    if (!file.open(QIODevice::ReadOnly)) {
        return QString();
    }
    const QString id = QString::fromLatin1(file.readAll()).trimmed();
    if (id.size() != 36) {
        return QString();
    }
    for (int i = 0; i < id.size(); ++i) {
        const QChar c = id.at(i);
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != QLatin1Char('-')) {
                return QString();
            }
        } else if (!c.isDigit() && (c.toLower() < QLatin1Char('a')
                                    || c.toLower() > QLatin1Char('f'))) {
            return QString();
        }
    }
    return id;
}

bool privateRegularFile(const QString &filePath)
{
    const QFileInfo info(filePath);
    return info.exists() && info.isFile() && !info.isSymLink()
            && info.ownerId() == static_cast<uint>(::getuid())
            && (info.permissions() & QFileDevice::Permissions(0x0077)) == 0;
}

bool privateDirectory(const QString &directoryPath)
{
    const QFileInfo info(directoryPath);
    return info.exists() && info.isDir() && !info.isSymLink()
            && info.ownerId() == static_cast<uint>(::getuid())
            && (info.permissions() & QFileDevice::Permissions(0x0077)) == 0;
}

} // namespace

using namespace Sailfish::Secrets::Daemon::ApiImpl;

QString RecoveryMarker::path()
{
    return markerPath();
}

QString RecoveryMarker::bootId()
{
    return currentBootId();
}

bool RecoveryMarker::read(Identity *identity, const QString &markerPathOverride)
{
    if (!identity) {
        return false;
    }
    const QString filePath = markerPathOverride.isEmpty() ? markerPath() : markerPathOverride;
    QFile file(filePath);
    if (!privateRegularFile(filePath) || QFileInfo(filePath).size() > MaximumMarkerSize
            || !file.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QString boot = currentBootId();
    if (boot.isEmpty()) {
        return false;
    }
    const QByteArray contents = file.read(MaximumMarkerSize + 1);
    if (contents.size() > MaximumMarkerSize || !file.atEnd()) {
        return false;
    }
    const QList<QByteArray> fields = contents.split('\n');
    if (fields.size() != 6 || !fields.at(5).isEmpty()
            || fields.at(0) != QByteArray(MarkerVersion)
            || fields.at(1) != boot
            || fields.at(2).isEmpty() || fields.at(3).isEmpty()
            || fields.at(4).size() != 32) {
        return false;
    }
    bool uidOk = false;
    bool sidOk = false;
    const quint32 uid = fields.at(2).toUInt(&uidOk);
    const quint64 sid = fields.at(3).toULongLong(&sidOk);
    const QByteArray epoch = QByteArray::fromHex(fields.at(4));
    if (!uidOk || !sidOk || uid == 0 || sid == 0 || epoch.size() != 16
            || fields.at(4) != epoch.toHex()) {
        return false;
    }
    identity->sailfishUserId = uid;
    identity->secureUserId = sid;
    identity->identityEpoch = epoch;
    return true;
}

bool RecoveryMarker::matches(const Identity &identity, const QString &markerPathOverride)
{
    Identity stored;
    return read(&stored, markerPathOverride)
            && stored.sailfishUserId == identity.sailfishUserId
            && stored.secureUserId == identity.secureUserId
            && stored.identityEpoch == identity.identityEpoch;
}

bool RecoveryMarker::write(const Identity &identity, const QString &markerPathOverride)
{
    const QString boot = currentBootId();
    const QString filePath = markerPathOverride.isEmpty() ? markerPath() : markerPathOverride;
    if (boot.isEmpty() || filePath.isEmpty() || identity.sailfishUserId == 0
            || identity.secureUserId == 0 || identity.identityEpoch.size() != 16) {
        return false;
    }
    QDir dir(QFileInfo(filePath).absolutePath());
    if (!dir.mkpath(dir.path())) {
        return false;
    }
    const QFileInfo directoryInfo(dir.path());
    if (directoryInfo.isSymLink()
            || directoryInfo.ownerId() != static_cast<uint>(::getuid())
            || QFileInfo(filePath).isSymLink()) {
        return false;
    }
    if (!privateDirectory(dir.path())) {
        if (!QFile::setPermissions(dir.path(), QFileDevice::ReadOwner
                                   | QFileDevice::WriteOwner
                                   | QFileDevice::ExeOwner)
                || !privateDirectory(dir.path())) {
            return false;
        }
    }
    QSaveFile file(filePath);
    if (!file.open(QIODevice::WriteOnly)) {
        return false;
    }
    if (!file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
        return false;
    }
    const QByteArray contents = QByteArray(MarkerVersion) + '\n'
            + boot.toLatin1() + '\n'
            + QByteArray::number(identity.sailfishUserId) + '\n'
            + QByteArray::number(identity.secureUserId) + '\n'
            + identity.identityEpoch.toHex() + '\n';
    if (file.write(contents) != contents.size() || !file.commit()) {
        return false;
    }
    return QFile::setPermissions(filePath, QFileDevice::ReadOwner
                                 | QFileDevice::WriteOwner)
            && privateRegularFile(filePath);
}

bool RecoveryMarker::clear(const QString &markerPathOverride)
{
    const QString filePath = markerPathOverride.isEmpty() ? markerPath() : markerPathOverride;
    return filePath.isEmpty() || !QFile::exists(filePath) || QFile::remove(filePath);
}
