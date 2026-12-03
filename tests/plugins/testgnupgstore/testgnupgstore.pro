TEMPLATE = app
TARGET = tst_gnupgstore

SOURCES += tst_gnupgstore.cpp
RESOURCES += tst_gnupgstore.qrc

target.path = /opt/tests/Sailfish/Crypto/
include($$PWD/../../../lib/libsailfishcrypto.pri)
QT += testlib
INSTALLS += target
