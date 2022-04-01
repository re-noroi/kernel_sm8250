#!/bin/sh
# SPDX-License-Identifier: GPL-2.0

PKG="Qt5Core Qt5Gui Qt5Widgets"
PKG2="QtCore QtGui"

if [ -z "$(command -v ${HOSTPKG_CONFIG})" ]; then
	echo >&2 "*"
	echo >&2 "* 'make xconfig' requires '${HOSTPKG_CONFIG}'. Please install it."
	echo >&2 "*"
	exit 1
fi

if ${HOSTPKG_CONFIG} --exists $PKG; then
	echo cflags=\"-std=c++11 -fPIC $(${HOSTPKG_CONFIG} --cflags Qt5Core Qt5Gui Qt5Widgets)\"
	echo libs=\"$(${HOSTPKG_CONFIG} --libs $PKG)\"
	echo moc=\"$(${HOSTPKG_CONFIG} --variable=host_bins Qt5Core)/moc\"
	exit 0
fi

if ${HOSTPKG_CONFIG} --exists $PKG2; then
	echo cflags=\"$(${HOSTPKG_CONFIG} --cflags $PKG2)\"
	echo libs=\"$(${HOSTPKG_CONFIG} --libs $PKG2)\"
	echo moc=\"$(${HOSTPKG_CONFIG} --variable=moc_location QtCore)\"
	exit 0
fi

echo >&2 "*"
echo >&2 "* Could not find Qt via ${HOSTPKG_CONFIG}."
echo >&2 "* Please install either Qt 4.8 or 5.x. and make sure it's in PKG_CONFIG_PATH"
echo >&2 "*"
exit 1
