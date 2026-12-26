packages:=boost openssl libevent zeromq liboqs
native_packages := native_ccache native_b2

# Every node build needs the Seldon verifier. NO_SELDON=1 leaves it out, for the
# isolated Seldon lab or a build that gives configure its own archive.
ifeq ($(NO_SELDON),)
ifneq ($(filter x86_64_linux aarch64_linux x86_64_mingw32 x86_64_darwin aarch64_darwin,$(host_arch)_$(host_os)),)
packages += seldon
endif
endif

qt_native_packages = native_protobuf
ifeq ($(host_os),linux)
qt_native_packages += native_gperf
endif
# qt.mk depends on native_qt (moc, rcc, uic... for the build machine) when the
# target runs on another architecture or system: Windows, macOS, ARM. Without
# it here, make has no rule for native_qt.
ifneq ($(host_arch)_$(host_os),$(build_arch)_$(build_os))
qt_native_packages += native_qt
endif
qt_packages = protobuf

qt_x86_64_linux_packages:=qt expat dbus libxcb xcb_proto libXau xproto freetype fontconfig libxkbcommon libxcb_util libxcb_util_cursor libxcb_util_render libxcb_util_keysyms libxcb_util_image libxcb_util_wm libwayland wayland_protocols libffi
qt_i686_linux_packages:=$(qt_x86_64_linux_packages)
qt_arm_linux_packages:=$(qt_x86_64_linux_packages)
qt_aarch64_linux_packages:=$(qt_x86_64_linux_packages)

qt_darwin_packages=qt
qt_mingw32_packages=qt

wallet_packages=bdb
ifeq ($(WITH_SQLITE),1)
ifneq ($(host_os),mingw32)
wallet_packages += sqlite
endif
endif

upnp_packages=miniupnpc

# ZIP/.app packaging is provided by contrib/mac-cross/package.py. The old
# Python 2 DMG tools and pinned clang 11/cctools are not used by OSXCross.
ifneq ($(build_os),darwin)
darwin_packages = macos_availability
endif
