/*
 * Copyright (C) 2017 Jolla Ltd.
 * Contact: Chris Adams <chris.adams@jollamobile.com>
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "applicationpermissions_p.h"
#include "logging_p.h"

#include <mapplauncherd/identitylookup.h>

#include <QtCore/QFileInfo>
#include <QtCore/QUrl>

#include <sys/types.h>
#include <sys/fsuid.h>
#include <errno.h>
#include <unistd.h>

namespace {
    QString readExactExeSymlink(pid_t pid)
    {
        const QByteArray path = QStringLiteral("/proc/%1/exe").arg(pid).toUtf8();
        QByteArray target(256, '\0');
        for (;;) {
            ssize_t size = readlink(path.constData(), target.data(), target.size());
            if (size < 0 && errno == EACCES) {
                // Invoker gives us a privileged effective/filesystem group, but
                // procfs requires the reader's filesystem group to match all of
                // an ordinary caller's gids. Use our real user group only for
                // this lookup, then restore this thread's filesystem credentials.
                const gid_t previous = setfsgid(getgid());
                size = readlink(path.constData(), target.data(), target.size());
                setfsgid(previous);
            }
            if (size < 0) {
                return QString();
            }
            if (size < target.size()) {
                target.truncate(static_cast<int>(size));
                return QString::fromUtf8(target);
            }
            if (target.size() >= 65536) {
                return QString();
            }
            target.resize(target.size() * 2);
        }
    }

    bool isBooster(const QString &executable)
    {
        return executable.startsWith(QStringLiteral("/usr/libexec/mapplauncherd/"));
    }

    QString boostedApplication(pid_t pid)
    {
        IdentityLookup::Result result;
        if (!IdentityLookup::lookup(pid, result)) {
            qCWarning(lcSailfishSecretsDaemon) << "Missing verified launch identity for pid" << pid;
            return QString();
        }
        const QString path = QString::fromStdString(result.path);
        // A shared interpreter does not identify the application it runs.
        if (path == QStringLiteral("/usr/bin/sailfish-qml") || isBooster(path)) {
            return QString();
        }
        return path;
    }

    QString ownerId(uid_t uid, gid_t gid, const QString &executable, const QString &application)
    {
        // Preserve the on-disk v1 format. The named booster hierarchy stored
        // the canonical application path in the last field.
        // Keep the chained arg() calls too. Qt reinterprets %2 in encoded
        // slashes during the last substitution, even for an empty path.
        return QString::fromLatin1("exact:v1;uid=%1;gid=%2;exe=%3;cgroup=%4")
                .arg(uid)
                .arg(gid)
                .arg(QString::fromLatin1(QUrl::toPercentEncoding(executable)))
                .arg(QString::fromLatin1(QUrl::toPercentEncoding(application)));
    }
}

QString Sailfish::Secrets::Daemon::ApiImpl::ApplicationPermissions::exactApplicationId(
        pid_t pid, QString *legacyOwner) const
{
    if (legacyOwner) {
        legacyOwner->clear();
    }
    if (pid <= 0) {
        return QString();
    }

    const QFileInfo processInfo(QStringLiteral("/proc/%1").arg(pid));
    const QString executable = readExactExeSymlink(pid);
    if (!processInfo.exists() || executable.isEmpty()
            || executable == QStringLiteral("/usr/bin/sailfish-qml")) {
        qCWarning(lcSailfishSecretsDaemon) << "Incomplete exact application identity for pid" << pid;
        return QString();
    }

    const uid_t uid = processInfo.ownerId();
    const gid_t gid = processInfo.groupId();
    QString application;
    if (isBooster(executable)) {
        application = boostedApplication(pid);
        if (application.isEmpty() || readExactExeSymlink(pid) != executable) {
            return QString();
        }
    } else if (legacyOwner) {
        // The generic booster execs the application. Older records can
        // contain that same executable in both fields. Never accept an
        // arbitrary inherited path or an empty field for a shared booster.
        *legacyOwner = ownerId(uid, gid, executable, executable);
    }
    return ownerId(uid, gid, executable, application);
}

QString Sailfish::Secrets::Daemon::ApiImpl::ApplicationPermissions::applicationId(pid_t pid) const
{
    if (pid == 0) {
        qCDebug(lcSailfishSecretsDaemon) << "zero pid, assuming privileged!";
        return platformApplicationId();
    }

    const QString executable = readExactExeSymlink(pid);
    return isBooster(executable) ? boostedApplication(pid) : executable;
}

bool Sailfish::Secrets::Daemon::ApiImpl::ApplicationPermissions::applicationIsPlatformApplication(pid_t pid) const
{
    // TODO: implement a real ACL?  This implementation just checks that the pid is privileged egid.

    if (pid == 0) {
        qCDebug(lcSailfishSecretsDaemon) << "zero pid, assuming privileged!";
        return true;
    }

    QFileInfo info(QString("/proc/%1").arg(pid));
    if (info.group() != "privileged" && info.group() != "disk" && info.owner() != "root") {
        return false;
    }

    return true;
}
