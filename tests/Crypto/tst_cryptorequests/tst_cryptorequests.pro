TEMPLATE = app
TARGET = tst_cryptorequests
target.path = /opt/tests/Sailfish/Crypto/
include($$PWD/../../../lib/libsailfishcrypto.pri)
include($$PWD/../../../lib/libsailfishsecrets.pri)
QT += testlib dbus
CONFIG += rtti_off
HEADERS += $$PWD/../cryptotest.h
SOURCES += $$PWD/../cryptotest.cpp tst_cryptorequests.cpp
INSTALLS += target
