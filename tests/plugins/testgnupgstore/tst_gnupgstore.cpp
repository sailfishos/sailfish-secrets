/*
 * Copyright (C) 2026 Misja Hoebe.
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include <QtTest>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QElapsedTimer>
#include <QProcess>
#include <QTemporaryDir>

#include "Crypto/cryptomanager.h"
#include "Crypto/importstoredkeyrequest.h"
#include "Crypto/generatestoredkeyrequest.h"
#include "Crypto/storedkeyidentifiersrequest.h"
#include "Crypto/deletestoredkeyrequest.h"
#include "Crypto/signrequest.h"
#include "Crypto/verifyrequest.h"
#include "Crypto/encryptrequest.h"
#include "Crypto/decryptrequest.h"
#include "Crypto/keypairgenerationparameters.h"
#include "Crypto/key.h"
#include "Crypto/result.h"

using namespace Sailfish::Crypto;

#define OPENPGP_PLUGIN QStringLiteral("org.sailfishos.crypto.plugin.gnupg.openpgp.test")
#define DISCOVERY QStringLiteral("org.sailfishos.secrets.daemon.discovery")
#define TIMEOUT 60000

// Keys stored through the daemon by the GnuPG plugin, which names them
// itself: they are used by the reference the plugin returns, without a
// restart of the daemon.
//
// The test starts sailfishsecretsd in test mode in a home of its own,
// so that the GnuPG keyring written is never the user's. Run it under
// dbus-run-session, with no secrets daemon on the bus.
//
// The keys in data/ are synthetic: RSA 2048 with an RSA 2048 subkey,
// no passphrase, no expiry, made with gpg2 2.0.4 --batch --gen-key
// and exported with --armor --export-secret-keys; cd.asc holds two keys.
class tst_GnuPGStore : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();

    void importAndUse();
    void importAgainUnderSameName();
    void importSeveralKeys();
    void generateAndUse();

private:
    bool startDaemon();
    bool stopDaemon();
    Key::Identifier importKey(const QString &fileName, const QString &templateName);
    QVector<Key::Identifier> storedIdentifiers();
    void use(const Key::Identifier &identifier);
    void remove(const Key::Identifier &identifier);

    QScopedPointer<QTemporaryDir> m_home;
    QScopedPointer<QProcess> m_daemon;
    CryptoManager *m_manager = nullptr;
};

static bool discoveryRegistered()
{
    return QDBusConnection::sessionBus().interface()->isServiceRegistered(DISCOVERY);
}

// Identifiers compared by collection and name.
static bool listed(const QVector<Key::Identifier> &identifiers, const Key::Identifier &identifier)
{
    for (const Key::Identifier &i : identifiers) {
        if (i.collectionName() == identifier.collectionName() && i.name() == identifier.name())
            return true;
    }
    return false;
}

static Key keyTemplate(const QString &name)
{
    Key key;
    key.setIdentifier(Key::Identifier(name, QStringLiteral("import"), OPENPGP_PLUGIN));
    key.setOperations(CryptoManager::OperationSign | CryptoManager::OperationEncrypt);
    return key;
}

void tst_GnuPGStore::initTestCase()
{
    QVERIFY2(QDBusConnection::sessionBus().isConnected(), "no session bus");
    QVERIFY2(!discoveryRegistered(),
             "a secrets daemon is on this bus, run the test under dbus-run-session");

    // The daemon, gpg and this client derive their paths from these.
    m_home.reset(new QTemporaryDir);
    QVERIFY(m_home->isValid());
    qputenv("HOME", m_home->path().toLocal8Bit());
    qputenv("XDG_RUNTIME_DIR", m_home->path().toLocal8Bit());
    qunsetenv("XDG_DATA_HOME");
    qunsetenv("XDG_CONFIG_HOME");
    qunsetenv("XDG_CACHE_HOME");
    qunsetenv("GNUPGHOME");
    qunsetenv("GPG_AGENT_INFO");
    QVERIFY(startDaemon());
    m_manager = new CryptoManager(this);
}

void tst_GnuPGStore::cleanupTestCase()
{
    delete m_manager;
    m_manager = nullptr;
    if (m_daemon)
        QVERIFY(stopDaemon());
    m_home.reset();
}

bool tst_GnuPGStore::startDaemon()
{
    m_daemon.reset(new QProcess);
    m_daemon->setProcessChannelMode(QProcess::ForwardedChannels);
    m_daemon->start(QStringLiteral("/usr/bin/sailfishsecretsd"),
                    QStringList() << QStringLiteral("--test"));
    if (!m_daemon->waitForStarted())
        return false;
    // The daemon registers its discovery name before it listens on
    // its socket: wait until a connection to it succeeds.
    const QString address = QStringLiteral("unix:path=%1/sailfishsecretsd/p2pSocket")
        .arg(m_home->path());
    QElapsedTimer timer;
    timer.start();
    bool listening = false;
    while (!listening && timer.elapsed() < TIMEOUT
           && m_daemon->state() == QProcess::Running) {
        listening = QDBusConnection::connectToPeer(address, QStringLiteral("probe"))
            .isConnected();
        QDBusConnection::disconnectFromPeer(QStringLiteral("probe"));
        if (!listening)
            QTest::qWait(100);
    }
    return listening && discoveryRegistered();
}

bool tst_GnuPGStore::stopDaemon()
{
    m_daemon->terminate();
    const bool stopped = m_daemon->waitForFinished(TIMEOUT);
    m_daemon.reset();
    return stopped;
}

Key::Identifier tst_GnuPGStore::importKey(const QString &fileName, const QString &templateName)
{
    QFile file(fileName);
    if (!file.open(QIODevice::ReadOnly))
        return Key::Identifier();
    ImportStoredKeyRequest request;
    request.setManager(m_manager);
    request.setCryptoPluginName(OPENPGP_PLUGIN);
    request.setKeyTemplate(keyTemplate(templateName));
    request.setData(file.readAll());
    request.startRequest();
    request.waitForFinished();
    if (request.result().code() != Result::Succeeded) {
        qWarning() << "import failed:" << request.result().errorMessage();
        return Key::Identifier();
    }
    return request.importedKeyReference().identifier();
}

QVector<Key::Identifier> tst_GnuPGStore::storedIdentifiers()
{
    StoredKeyIdentifiersRequest request;
    request.setManager(m_manager);
    request.setStoragePluginName(OPENPGP_PLUGIN);
    request.startRequest();
    request.waitForFinished();
    if (request.result().code() != Result::Succeeded)
        qWarning() << "listing failed:" << request.result().errorMessage();
    return request.identifiers();
}

// Sign, verify, encrypt and decrypt by the given reference.
void tst_GnuPGStore::use(const Key::Identifier &identifier)
{
    const QByteArray plaintext("Test plaintext data");
    Key key;
    key.setIdentifier(identifier);

    SignRequest sr;
    sr.setManager(m_manager);
    sr.setKey(key);
    sr.setData(plaintext);
    sr.setDigestFunction(CryptoManager::DigestSha256);
    sr.setCryptoPluginName(OPENPGP_PLUGIN);
    sr.startRequest();
    sr.waitForFinished();
    QCOMPARE(sr.result().errorMessage(), QString());
    QCOMPARE(sr.result().code(), Result::Succeeded);

    VerifyRequest vr;
    vr.setManager(m_manager);
    vr.setKey(key);
    vr.setData(plaintext);
    vr.setSignature(sr.signature());
    vr.setDigestFunction(CryptoManager::DigestSha256);
    vr.setCryptoPluginName(OPENPGP_PLUGIN);
    vr.startRequest();
    vr.waitForFinished();
    QCOMPARE(vr.result().code(), Result::Succeeded);
    QCOMPARE(vr.verificationStatus(), CryptoManager::VerificationSucceeded);

    EncryptRequest er;
    er.setManager(m_manager);
    er.setKey(key);
    er.setData(plaintext);
    er.setCryptoPluginName(OPENPGP_PLUGIN);
    er.startRequest();
    er.waitForFinished();
    QCOMPARE(er.result().errorMessage(), QString());
    QCOMPARE(er.result().code(), Result::Succeeded);

    DecryptRequest dr;
    dr.setManager(m_manager);
    dr.setKey(key);
    dr.setData(er.ciphertext());
    dr.setCryptoPluginName(OPENPGP_PLUGIN);
    dr.startRequest();
    dr.waitForFinished();
    QCOMPARE(dr.result().code(), Result::Succeeded);
    QCOMPARE(dr.plaintext(), plaintext);
}

void tst_GnuPGStore::remove(const Key::Identifier &identifier)
{
    DeleteStoredKeyRequest request;
    request.setManager(m_manager);
    request.setIdentifier(identifier);
    request.startRequest();
    request.waitForFinished();
    QCOMPARE(request.result().errorMessage(), QString());
    QCOMPARE(request.result().code(), Result::Succeeded);
}

void tst_GnuPGStore::importAndUse()
{
    const Key::Identifier imported = importKey(QStringLiteral(":/data/a.asc"),
                                               QStringLiteral("importAndUse"));
    QVERIFY(imported.isValid());
    // The plugin names the key itself.
    QVERIFY(imported.collectionName() != QStringLiteral("import"));

    const QVector<Key::Identifier> stored = storedIdentifiers();
    QVERIFY(listed(stored, imported));
    QVERIFY(!listed(stored, keyTemplate(QStringLiteral("importAndUse")).identifier()));

    use(imported);
    if (QTest::currentTestFailed())
        return;
    remove(imported);
}

// The name of a template is not kept after a store, so it can be used
// again, here for the same key.
void tst_GnuPGStore::importAgainUnderSameName()
{
    const Key::Identifier first = importKey(QStringLiteral(":/data/b.asc"),
                                            QStringLiteral("importAgain"));
    QVERIFY(first.isValid());
    const Key::Identifier second = importKey(QStringLiteral(":/data/b.asc"),
                                             QStringLiteral("importAgain"));
    QVERIFY(second.isValid());
    QCOMPARE(second.collectionName(), first.collectionName());
    QCOMPARE(second.name(), first.name());

    use(second);
    if (QTest::currentTestFailed())
        return;
    remove(second);
}

// A file with two keys: both can be used at once.
void tst_GnuPGStore::importSeveralKeys()
{
    const QVector<Key::Identifier> before = storedIdentifiers();
    const Key::Identifier imported = importKey(QStringLiteral(":/data/cd.asc"),
                                               QStringLiteral("importSeveral"));
    QVERIFY(imported.isValid());

    // The first identifier listed for each new collection.
    QMap<QString, Key::Identifier> added;
    for (const Key::Identifier &identifier : storedIdentifiers()) {
        if (!listed(before, identifier) && !added.contains(identifier.collectionName()))
            added.insert(identifier.collectionName(), identifier);
    }
    QVERIFY(!listed(storedIdentifiers(), keyTemplate(QStringLiteral("importSeveral")).identifier()));
    QCOMPARE(added.size(), 2);
    QVERIFY(added.contains(imported.collectionName()));

    for (const Key::Identifier &identifier : added) {
        use(identifier);
        if (QTest::currentTestFailed())
            return;
        remove(identifier);
        if (QTest::currentTestFailed())
            return;
    }
}

void tst_GnuPGStore::generateAndUse()
{
    RsaKeyPairGenerationParameters rsa;
    rsa.setModulusLength(2048);
    KeyPairGenerationParameters kpg(rsa);
    QVariantMap parameters;
    parameters.insert(QStringLiteral("name"), QStringLiteral("Test key generated"));
    parameters.insert(QStringLiteral("email"), QStringLiteral("test-generated@example.org"));
    parameters.insert(QStringLiteral("emptyPassphrase"), true);
    kpg.setCustomParameters(parameters);

    GenerateStoredKeyRequest request;
    request.setManager(m_manager);
    request.setCryptoPluginName(OPENPGP_PLUGIN);
    request.setKeyTemplate(keyTemplate(QStringLiteral("generateAndUse")));
    request.setKeyPairGenerationParameters(kpg);
    request.startRequest();
    request.waitForFinished();
    QCOMPARE(request.result().errorMessage(), QString());
    QCOMPARE(request.result().code(), Result::Succeeded);
    const Key::Identifier generated = request.generatedKeyReference().identifier();
    QVERIFY(generated.collectionName() != QStringLiteral("import"));
    const QVector<Key::Identifier> stored = storedIdentifiers();
    QVERIFY(listed(stored, generated));
    QVERIFY(!listed(stored, keyTemplate(QStringLiteral("generateAndUse")).identifier()));

    use(generated);
    if (QTest::currentTestFailed())
        return;
    remove(generated);
}

QTEST_GUILESS_MAIN(tst_GnuPGStore)
#include "tst_gnupgstore.moc"
