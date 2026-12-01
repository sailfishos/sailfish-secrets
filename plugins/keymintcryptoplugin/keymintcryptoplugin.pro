TEMPLATE = lib
QT += concurrent
CONFIG += plugin hide_symbols link_pkgconfig
TARGET = sailfishcrypto-keymint
TARGET = $$qtLibraryTarget($$TARGET)

include($$PWD/../../common.pri)
include($$PWD/../../lib/libsailfishcryptopluginapi.pri)

PKGCONFIG += libgbinder libcrypto

HEADERS += \
    $$PWD/keymintbinderclient_p.h \
    $$PWD/keymaster4_p.h \
    $$PWD/keymintcryptoplugin.h \
    $$PWD/keymintnative_p.h

SOURCES += \
    $$PWD/keymintbinderclient.cpp \
    $$PWD/keymintcryptoplugin.cpp \
    $$PWD/keymintnative.cpp

target.path=$$[QT_INSTALL_LIBS]/Sailfish/Crypto/
INSTALLS += target
