PACKAGE=qt
$(package)_version=6.8.6
$(package)_download_path=https://download.qt.io/archive/qt/6.8/$($(package)_version)/submodules
$(package)_suffix=everywhere-opensource-src-$($(package)_version).tar.xz
$(package)_file_name=qtbase-$($(package)_suffix)
$(package)_sha256_hash=6bfa041753e7106174ea0863c39e010f9adda2b49753896b47136fd752e7d893
$(package)_dependencies=openssl
$(package)_linux_dependencies=freetype fontconfig libxcb libxkbcommon libxcb_util libxcb_util_cursor libxcb_util_render libxcb_util_keysyms libxcb_util_image libxcb_util_wm libwayland wayland_protocols

# When cross-compiling, native_qt provides moc/rcc/uic/lrelease for the build
# host (QT_HOST_PATH below).  Not for x86_64 Linux → x86_64 Linux, whatever
# the triplet (the CI's x86_64-linux-gnu is not the builder's
# x86_64-pc-linux-gnu): the target tools run on the build machine.
# packages.mk lists native_qt under the same condition.
ifneq ($(host_arch)_$(host_os),$(build_arch)_$(build_os))
$(package)_dependencies += native_qt
endif
ifneq ($(build_os),darwin)
$(package)_darwin_dependencies = macos_availability
endif

$(package)_qttranslations_file_name=qttranslations-$($(package)_suffix)
$(package)_qttranslations_sha256_hash=f934894cf304a5eb5887dc2d84678dcff3e3ec10a891bdd1587f9705ac4effe5

$(package)_qttools_file_name=qttools-$($(package)_suffix)
$(package)_qttools_sha256_hash=f9d04ce3aada2230073ed914897553895234193f0a2947627ceb2dffd3c2677a

$(package)_qtwayland_file_name=qtwayland-$($(package)_suffix)
$(package)_qtwayland_sha256_hash=f4ec076338e37e06c2746eedcfef7a236014f4e9cbb9907ac4606895d09b808d

$(package)_extra_sources  = $($(package)_qttranslations_file_name)
$(package)_extra_sources += $($(package)_qttools_file_name)
$(package)_extra_sources += $($(package)_qtwayland_file_name)

# Windows target and toolchain for every Qt module built here (qtbase, qttools,
# qttranslations), not only qtbase: a module configured without them builds
# with the build machine's compiler against the Windows headers. Empty for
# other hosts, so their module builds are unchanged.
$(package)_toolchain_opts_mingw32 = -DCMAKE_SYSTEM_NAME=Windows \
  -DCMAKE_C_COMPILER=$(host)-gcc -DCMAKE_CXX_COMPILER=$(host)-g++ -DCMAKE_RC_COMPILER=$(host)-windres \
  -DCMAKE_FIND_ROOT_PATH=$(host_prefix) -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
  -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
  -DQT_HOST_PATH=$(build_prefix)

# Every Qt module must use the same Darwin target, not the Linux compiler.
$(package)_toolchain_opts_darwin = -DCMAKE_SYSTEM_NAME=Darwin \
  -DCMAKE_C_COMPILER=$(firstword $(host_CC)) \
  -DCMAKE_CXX_COMPILER=$(firstword $(host_CXX)) \
  -DCMAKE_OSX_SYSROOT=$(OSX_SDK) -DCMAKE_OSX_DEPLOYMENT_TARGET=$(OSX_MIN_VERSION) \
  -DCMAKE_OSX_ARCHITECTURES=$(if $(filter aarch64,$(host_arch)),arm64,$(host_arch))
ifneq ($(build_os),darwin)
$(package)_toolchain_opts_darwin += -DQT_HOST_PATH=$(build_prefix) \
  -DQT_NO_APPLE_SDK_AND_XCODE_CHECK=ON
endif

# Libraries in the .pc files written by postprocess below. The defaults are the
# Linux ones. Windows takes Qt's own lists from its .prl files (static MinGW
# build): Win32 system libraries instead of xcb and -ldl; the qwindows platform
# plugin is linked by configure (-lqwindows), so its system libraries go here.
$(package)_pc_core_libs = -lQt6Core -lQt6BundledPcre2 -lQt6BundledZLIB -ldl -lpthread
$(package)_pc_gui_libs = -lqxcb -lQt6XcbQpa -lQt6FbSupport -lQt6InputSupport -lQt6DeviceDiscoverySupport -lQt6Gui -lQt6BundledHarfbuzz -lQt6BundledLibpng -lxcb -lxcb-icccm -lxcb-image -lxcb-keysyms -lxcb-randr -lxcb-render -lxcb-render-util -lxcb-shape -lxcb-shm -lxcb-sync -lxcb-xfixes -lxcb-xkb -lxcb-xinput -lxcb-cursor -lxcb-ewmh -lxcb-util -lxkbcommon -lxkbcommon-x11 -lfontconfig -lfreetype -lexpat -lXau
$(package)_pc_network_libs = -lQt6Network -lssl -lcrypto
$(package)_pc_core_libs_mingw32 = -lQt6Core -lQt6BundledPcre2 -lQt6BundledZLIB -lsynchronization -lmpr -luserenv -ladvapi32 -lauthz -lkernel32 -lnetapi32 -lole32 -lshell32 -luser32 -luuid -lversion -lwinmm -lws2_32
$(package)_pc_gui_libs_mingw32 = -lQt6Gui -lQt6BundledHarfbuzz -lQt6BundledFreetype -lQt6BundledLibpng -ld3d11 -ldxgi -ldxguid -ld3d12 -ld3d9 -ld2d1 -ldwrite -lgdi32 -luxtheme -ldwmapi -limm32 -loleaut32 -lsetupapi -lshlwapi -lwinspool -lwtsapi32 -lshcore -lcomdlg32 -lruntimeobject
$(package)_pc_network_libs_mingw32 = -lQt6Network -ldnsapi -liphlpapi -lsecur32 -lwinhttp -lssl -lcrypto -lcrypt32 -lws2_32

# Qt is static and not a framework. Cocoa is imported and linked by configure.
# Keep system frameworks and compiler-rt support in the .pc metadata so every
# consumer gets a complete link without editing generated files afterwards.
$(package)_pc_core_libs_darwin = -lQt6Core -lQt6BundledPcre2 -lQt6BundledZLIB -lresolv -framework Foundation -framework CoreFoundation -framework IOKit -framework CoreServices -framework DiskArbitration
ifneq ($(build_os),darwin)
$(package)_pc_core_libs_darwin += -lmacos-availability
endif
$(package)_pc_gui_libs_darwin = -lQt6Gui -lQt6BundledHarfbuzz -lQt6BundledFreetype -lQt6BundledLibpng -framework AppKit -framework ApplicationServices -framework CoreGraphics -framework CoreText -framework CoreVideo -framework ImageIO -framework Metal -framework QuartzCore -framework IOSurface -framework Carbon -framework UniformTypeIdentifiers
$(package)_pc_network_libs_darwin = -lQt6Network -lssl -lcrypto -framework Security -framework SystemConfiguration -framework GSS

# native/bin links to this Qt's own tools (see postprocess), for builds that
# run them on the build machine; same condition as native_qt in packages.mk.
$(package)_native_tool_links = $(if $(filter $(host_arch)_$(host_os),$(build_arch)_$(build_os)),mkdir -p native/bin && ln -sf ../../libexec/moc native/bin/moc && ln -sf ../../libexec/rcc native/bin/rcc && ln -sf ../../libexec/uic native/bin/uic && ln -sf ../../bin/lrelease native/bin/lrelease && ln -sf ../../bin/lupdate native/bin/lupdate &&)

# Qt6 uses CMake instead of qmake.  All qmake -no-feature-* flags are replaced
# with -DQT_FEATURE_xxx=OFF equivalents.

define $(package)_set_vars
$(package)_config_opts_release = -DCMAKE_BUILD_TYPE=Release
$(package)_config_opts_debug   = -DCMAKE_BUILD_TYPE=Debug

# --- Core build settings ---
$(package)_config_opts += -DBUILD_SHARED_LIBS=OFF
$(package)_config_opts += -DCMAKE_INSTALL_PREFIX=$(host_prefix)
$(package)_config_opts += -DQT_BUILD_EXAMPLES=OFF
$(package)_config_opts += -DQT_BUILD_TESTS=OFF
$(package)_config_opts += -DQT_FEATURE_precompile_header=OFF

# --- OpenSSL: linked (not bundled) ---
$(package)_config_opts += -DINPUT_openssl=linked
$(package)_config_opts += -DOPENSSL_ROOT_DIR=$(host_prefix)
$(package)_config_opts += -DOPENSSL_USE_STATIC_LIBS=TRUE

# --- Bundled third-party libs (use Qt's copies, not system) ---
$(package)_config_opts += -DQT_FEATURE_system_zlib=OFF
$(package)_config_opts += -DQT_FEATURE_system_png=OFF
$(package)_config_opts += -DQT_FEATURE_system_jpeg=OFF
$(package)_config_opts += -DQT_FEATURE_system_pcre2=OFF
$(package)_config_opts += -DQT_FEATURE_system_harfbuzz=OFF

# --- Disable unused subsystems ---
$(package)_config_opts += -DQT_FEATURE_cups=OFF
$(package)_config_opts += -DQT_FEATURE_dbus=OFF
$(package)_config_opts += -DQT_FEATURE_egl=OFF
$(package)_config_opts += -DQT_FEATURE_eglfs=OFF
$(package)_config_opts += -DQT_FEATURE_gif=OFF
$(package)_config_opts += -DQT_FEATURE_glib=OFF
$(package)_config_opts += -DQT_FEATURE_icu=OFF
$(package)_config_opts += -DQT_FEATURE_ico=OFF
$(package)_config_opts += -DQT_FEATURE_kms=OFF
$(package)_config_opts += -DQT_FEATURE_linuxfb=OFF
$(package)_config_opts += -DQT_FEATURE_libudev=OFF
$(package)_config_opts += -DQT_FEATURE_mtdev=OFF
$(package)_config_opts += -DINPUT_opengl=no
$(package)_config_opts += -DQT_FEATURE_opengl=OFF
$(package)_config_opts += -DQT_FEATURE_openvg=OFF
$(package)_config_opts += -DQT_FEATURE_reduce_relocations=OFF
$(package)_config_opts += -DQT_FEATURE_sql=OFF
$(package)_config_opts += -DQT_FEATURE_system_proxies=OFF
$(package)_config_opts += -DQT_FEATURE_vulkan=OFF

# --- Disable unneeded widgets, dialogs, and network features ---
$(package)_config_opts += -DQT_FEATURE_colordialog=OFF
$(package)_config_opts += -DQT_FEATURE_concurrent=OFF
$(package)_config_opts += -DQT_FEATURE_dial=OFF
$(package)_config_opts += -DQT_FEATURE_fontcombobox=OFF
$(package)_config_opts += -DQT_FEATURE_image_heuristic_mask=OFF
$(package)_config_opts += -DQT_FEATURE_keysequenceedit=OFF
$(package)_config_opts += -DQT_FEATURE_lcdnumber=OFF
$(package)_config_opts += -DQT_FEATURE_networkdiskcache=OFF
$(package)_config_opts += -DQT_FEATURE_pdf=OFF
$(package)_config_opts += -DQT_FEATURE_printdialog=OFF
$(package)_config_opts += -DQT_FEATURE_printer=OFF
$(package)_config_opts += -DQT_FEATURE_printpreviewdialog=OFF
$(package)_config_opts += -DQT_FEATURE_printpreviewwidget=OFF
$(package)_config_opts += -DQT_FEATURE_sessionmanager=OFF
$(package)_config_opts += -DQT_FEATURE_syntaxhighlighter=OFF
$(package)_config_opts += -DQT_FEATURE_textodfwriter=OFF
$(package)_config_opts += -DQT_FEATURE_topleveldomain=OFF
$(package)_config_opts += -DQT_FEATURE_udpsocket=OFF
$(package)_config_opts += -DQT_FEATURE_undocommand=OFF
$(package)_config_opts += -DQT_FEATURE_undogroup=OFF
$(package)_config_opts += -DQT_FEATURE_undostack=OFF
$(package)_config_opts += -DQT_FEATURE_undoview=OFF
# QtUiTools, required to build lrelease for qttranslations, includes
# QtWidgets/qwizard.h even with Qt Designer disabled.
$(package)_config_opts += -DQT_FEATURE_xml=OFF

# --- Linux: XCB platform, system freetype/fontconfig, D-Bus runtime ---
# Qt can find optional host libraries through CMake even with an isolated
# PKG_CONFIG_LIBDIR. The static Qt .pc files above do not link those libraries.
$(package)_config_opts_linux += -DFEATURE_zstd=OFF -DFEATURE_brotli=OFF
$(package)_config_opts_linux += -DFEATURE_system_doubleconversion=OFF -DFEATURE_system_libb2=OFF
$(package)_config_opts_linux += -DQT_FEATURE_xcb=ON
$(package)_config_opts_linux += -DQT_FEATURE_xcb_xlib=OFF
$(package)_config_opts_linux += -DQT_FEATURE_xlib=OFF
$(package)_config_opts_linux += -DQT_FEATURE_system_freetype=ON
$(package)_config_opts_linux += -DQT_FEATURE_fontconfig=ON
$(package)_config_opts_linux += -DQT_FEATURE_opengl=OFF
$(package)_config_opts_linux += -DINPUT_dbus=runtime
# Enable the Wayland client feature in qtbase.  The actual platform plugin
# (qwayland-generic) is built from the qtwayland submodule in $(package)_build_cmds.
$(package)_config_opts_linux += -DQT_FEATURE_wayland_client=ON

# --- Linux cross-compilation (aarch64) ---
$(package)_config_opts_aarch64_linux += -DQT_HOST_PATH=$(build_prefix)
$(package)_config_opts_aarch64_linux += -DCMAKE_SYSTEM_NAME=Linux
$(package)_config_opts_aarch64_linux += -DCMAKE_SYSTEM_PROCESSOR=aarch64
$(package)_config_opts_aarch64_linux += -DCMAKE_C_COMPILER=$(host)-gcc
$(package)_config_opts_aarch64_linux += -DCMAKE_CXX_COMPILER=$(host)-g++

# --- macOS ---
$(package)_config_opts_darwin += -DFEATURE_framework=OFF
$(package)_config_opts_darwin += -DFEATURE_printsupport=OFF
$(package)_config_opts_darwin += $($(package)_toolchain_opts_darwin)
$(package)_config_opts_darwin += -DQT_FEATURE_dbus=OFF
$(package)_config_opts_darwin += -DQT_FEATURE_opengl=OFF
$(package)_config_opts_darwin += -DCMAKE_OSX_DEPLOYMENT_TARGET=$(OSX_MIN_VERSION)

# --- Windows (MinGW cross-compilation) ---
$(package)_config_opts_mingw32 += -DQT_FEATURE_dbus=OFF
$(package)_config_opts_mingw32 += -DQT_FEATURE_opengl=OFF
# The wallet does not print. -DQT_FEATURE_printer=OFF above sets Qt's internal
# result without evaluating the feature, so PrintSupport still builds its
# Windows backend, which needs QPrint, and fails. FEATURE_xxx is the variable
# Qt reads from the user: drop the whole module.
$(package)_config_opts_mingw32 += -DFEATURE_printsupport=OFF
$(package)_config_opts_mingw32 += $($(package)_toolchain_opts_mingw32)

$(package)_build_env  = QT_RCC_TEST=1
$(package)_build_env += QT_RCC_SOURCE_DATE_OVERRIDE=1
endef

define $(package)_fetch_cmds
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_download_file),$($(package)_file_name),$($(package)_sha256_hash)) && \
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_qttranslations_file_name),$($(package)_qttranslations_file_name),$($(package)_qttranslations_sha256_hash)) && \
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_qttools_file_name),$($(package)_qttools_file_name),$($(package)_qttools_sha256_hash)) && \
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_qtwayland_file_name),$($(package)_qtwayland_file_name),$($(package)_qtwayland_sha256_hash))
endef

define $(package)_extract_cmds
  mkdir -p $($(package)_extract_dir) && \
  echo "$($(package)_sha256_hash)  $($(package)_source)" > $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  echo "$($(package)_qttranslations_sha256_hash)  $($(package)_source_dir)/$($(package)_qttranslations_file_name)" >> $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  echo "$($(package)_qttools_sha256_hash)  $($(package)_source_dir)/$($(package)_qttools_file_name)" >> $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  echo "$($(package)_qtwayland_sha256_hash)  $($(package)_source_dir)/$($(package)_qtwayland_file_name)" >> $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  mkdir qtbase && \
  tar --no-same-owner --strip-components=1 -xf $($(package)_source) -C qtbase && \
  mkdir qttranslations && \
  tar --no-same-owner --strip-components=1 -xf $($(package)_source_dir)/$($(package)_qttranslations_file_name) -C qttranslations && \
  mkdir qttools && \
  tar --no-same-owner --strip-components=1 -xf $($(package)_source_dir)/$($(package)_qttools_file_name) -C qttools && \
  mkdir qtwayland && \
  tar --no-same-owner --strip-components=1 -xf $($(package)_source_dir)/$($(package)_qtwayland_file_name) -C qtwayland
endef

# Qt 6.8.6's XCB backend calls an OpenGL-only method in raster builds.
ifeq ($(host_os),linux)
$(package)_patches=qt-6.8.6-xcb-no-opengl.patch
define $(package)_preprocess_cmds
  patch -d qtbase -p1 < $($(package)_patch_dir)/qt-6.8.6-xcb-no-opengl.patch
endef
endif

# depends/hosts/linux.mk sets x86_64_linux_CXX="g++ -m64" — compiler + flag in one
# variable.  CMake requires CMAKE_CXX_COMPILER to be the bare executable; the
# extra flags must go into CMAKE_CXX_FLAGS.  Use GNU Make $(firstword) /
# $(wordlist) to split them at configure time.
define $(package)_config_cmds
  export PKG_CONFIG_SYSROOT_DIR=/ && \
  export PKG_CONFIG_LIBDIR=$(host_prefix)/lib/pkgconfig && \
  export PKG_CONFIG_PATH=$(host_prefix)/share/pkgconfig && \
  cmake -B qtbase/build -S qtbase \
    -GNinja \
    $($(package)_config_opts) \
    -DCMAKE_C_COMPILER="$(firstword $($(package)_cc))" \
    -DCMAKE_CXX_COMPILER="$(firstword $($(package)_cxx))" \
    -DCMAKE_C_FLAGS="$(wordlist 2,99,$($(package)_cc)) $($(package)_cflags) $($(package)_cppflags)" \
    -DCMAKE_CXX_FLAGS="$(wordlist 2,99,$($(package)_cxx)) $($(package)_cxxflags) $($(package)_cppflags)" \
    -DCMAKE_EXE_LINKER_FLAGS="$($(package)_ldflags)" \
    -DCMAKE_SHARED_LINKER_FLAGS="$($(package)_ldflags)"
endef

# Qt Tools probes WrapLibClang before it checks FEATURE_clang. Skip this
# optional parser to avoid importing partially installed system LLVM targets.
# Build order:
#   1. Build+locally-install qtbase    → $($(package)_extract_dir)/qt_install
#   2. Configure+build qttools         (needs Qt6 CMake config from step 1)
#   3. Install qttools                 → qt_install (provides lrelease for step 5)
#   4. Configure+build+install qtwayland on Linux (needs libwayland + wayland-protocols from host_prefix)
#   5. Configure+build qttranslations  (needs lrelease from step 3)
define $(package)_build_cmds
  ninja -j$(JOBS) -C qtbase/build && \
  cmake --install qtbase/build --prefix $($(package)_extract_dir)/qt_install && \
  cmake -B qttools/build -S qttools \
    -GNinja \
    $($(package)_toolchain_opts_$(host_os)) \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH=$($(package)_extract_dir)/qt_install \
    -DCMAKE_INSTALL_PREFIX=$($(package)_extract_dir)/qt_install \
    -DBUILD_SHARED_LIBS=OFF \
    -DQT_BUILD_EXAMPLES=OFF \
    -DQT_BUILD_TESTS=OFF \
    -DFEATURE_assistant=OFF \
    -DCMAKE_DISABLE_FIND_PACKAGE_WrapLibClang=ON \
    -DFEATURE_clang=OFF \
    -DFEATURE_clangcpp=OFF \
    -DFEATURE_designer=OFF \
    -DFEATURE_distancefieldgenerator=OFF \
    -DFEATURE_kmap2qmap=OFF \
    -DFEATURE_pixeltool=OFF \
    -DFEATURE_pkg_config=OFF \
    -DFEATURE_qev=OFF \
    -DFEATURE_qtattributionsscanner=OFF \
    -DFEATURE_qtdiag=OFF \
    -DFEATURE_qtplugininfo=OFF && \
  ninja -j$(JOBS) -C qttools/build && \
  cmake --install qttools/build --prefix $($(package)_extract_dir)/qt_install && \
  if [ "$(host_os)" = "linux" ]; then \
    export PKG_CONFIG_SYSROOT_DIR=/ ; \
    export PKG_CONFIG_LIBDIR=$(host_prefix)/lib/pkgconfig ; \
    export PKG_CONFIG_PATH=$(host_prefix)/share/pkgconfig ; \
    export PATH=$(host_prefix)/bin:$$$$PATH ; \
    cmake -B qtwayland/build -S qtwayland \
      -GNinja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_PREFIX_PATH="$($(package)_extract_dir)/qt_install;$(host_prefix)" \
      -DCMAKE_INSTALL_PREFIX=$($(package)_extract_dir)/qt_install \
      -DBUILD_SHARED_LIBS=OFF \
      -DQT_BUILD_EXAMPLES=OFF \
      -DQT_BUILD_TESTS=OFF \
      -DFEATURE_wayland_client=ON \
      -DFEATURE_wayland_server=OFF \
      -DFEATURE_wayland_compositor=OFF \
      -DFEATURE_wayland_compositor_quick=OFF \
      -DFEATURE_wayland_egl_client=OFF \
      -DFEATURE_opengl=OFF && \
    ninja -j$(JOBS) -C qtwayland/build && \
    cmake --install qtwayland/build --prefix $($(package)_extract_dir)/qt_install ; \
  fi && \
  cmake -B qttranslations/build -S qttranslations \
    -GNinja \
    $($(package)_toolchain_opts_$(host_os)) \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH=$($(package)_extract_dir)/qt_install \
    -DCMAKE_INSTALL_PREFIX=$($(package)_extract_dir)/qt_install && \
  ninja -j$(JOBS) -C qttranslations/build
endef

# Install all modules to the depends staging prefix.
# cmake --install --prefix overrides CMAKE_INSTALL_PREFIX without DESTDIR indirection.
# qtwayland is only staged on Linux (built conditionally in build_cmds).
define $(package)_stage_cmds
  cmake --install qtbase/build         --prefix $($(package)_staging_prefix_dir) && \
  cmake --install qttools/build        --prefix $($(package)_staging_prefix_dir) && \
  if [ -d qtwayland/build ]; then \
    cmake --install qtwayland/build    --prefix $($(package)_staging_prefix_dir) ; \
  fi && \
  cmake --install qttranslations/build --prefix $($(package)_staging_prefix_dir)
endef

# Qt6's cmake build does not emit usable pkg-config files and installs the
# host tools (moc/rcc/uic) under libexec/ instead of bin/.  Without these the
# top-level configure cannot detect Qt and neurai-qt is silently skipped.
# We patch both up here so any depends consumer (Docker, gitian, local) gets
# a fully wired Qt6 toolchain with no extra steps.
#
# Symlinks live in two places:
#   - bin/        : convenience for direct CLI use
#   - native/bin/ : where depends's config.site points $with_qt_bindir, so
#                   the top-level configure (AC_PATH_PROGS) finds the tools
#                   in native (host==build) Linux builds without
#                   --with-qt-bindir. Only there: a cross build's tools
#                   come from native_qt, which links them in native/bin
#                   itself, and these links would overwrite them.
#
# .pc files use $$$${pcfiledir} so they are relocatable: pkg-config resolves
# the prefix relative to the .pc file's own directory at lookup time.
# Four dollars are required because make expands the recipe twice: once via
# $(call ...) and again as a recipe line.
#
# The Libs lists are $(package)_pc_*_libs at the top of this file. On Linux,
# Qt6Gui.pc intentionally omits BundledFreetype (Qt links system freetype per
# QT_FEATURE_system_freetype=ON) and the xcb-glx/xinerama/xinput libs (not
# built by depends and not needed by our XCB plugin).
define $(package)_postprocess_cmds
  rm -rf lib/cmake/ && \
  rm -f lib/lib*.la lib/*.prl plugins/*/*.prl && \
  mkdir -p bin && \
  ln -sf ../libexec/moc bin/moc && \
  ln -sf ../libexec/rcc bin/rcc && \
  ln -sf ../libexec/uic bin/uic && \
  $($(package)_native_tool_links) \
  mkdir -p lib/pkgconfig && \
  printf '%s\n' \
    'prefix=$$$${pcfiledir}/../..' \
    'exec_prefix=$$$${prefix}' \
    'libdir=$$$${prefix}/lib' \
    'includedir=$$$${prefix}/include' \
    'bindir=$$$${prefix}/bin' \
    'libexecdir=$$$${prefix}/libexec' \
    '' \
    'Name: Qt6Core' \
    'Description: Qt6 Core module (static, generated by depends)' \
    'Version: $($(package)_version)' \
    'Libs: -L$$$${libdir} $(or $($(package)_pc_core_libs_$(host_os)),$($(package)_pc_core_libs))' \
    'Cflags: -I$$$${includedir} -I$$$${includedir}/QtCore -DQT_STATIC' \
    > lib/pkgconfig/Qt6Core.pc && \
  printf '%s\n' \
    'prefix=$$$${pcfiledir}/../..' \
    'exec_prefix=$$$${prefix}' \
    'libdir=$$$${prefix}/lib' \
    'includedir=$$$${prefix}/include' \
    'plugindir=$$$${prefix}/plugins' \
    '' \
    'Name: Qt6Gui' \
    'Description: Qt6 Gui module (static, generated by depends)' \
    'Version: $($(package)_version)' \
    'Requires: Qt6Core' \
    'Libs: -L$$$${libdir} -L$$$${plugindir}/platforms $(or $($(package)_pc_gui_libs_$(host_os)),$($(package)_pc_gui_libs))' \
    'Cflags: -I$$$${includedir} -I$$$${includedir}/QtGui -DQT_STATIC' \
    > lib/pkgconfig/Qt6Gui.pc && \
  printf '%s\n' \
    'prefix=$$$${pcfiledir}/../..' \
    'exec_prefix=$$$${prefix}' \
    'libdir=$$$${prefix}/lib' \
    'includedir=$$$${prefix}/include' \
    '' \
    'Name: Qt6Widgets' \
    'Description: Qt6 Widgets module (static, generated by depends)' \
    'Version: $($(package)_version)' \
    'Requires: Qt6Gui' \
    'Libs: -L$$$${libdir} -lQt6Widgets' \
    'Cflags: -I$$$${includedir} -I$$$${includedir}/QtWidgets -DQT_STATIC' \
    > lib/pkgconfig/Qt6Widgets.pc && \
  printf '%s\n' \
    'prefix=$$$${pcfiledir}/../..' \
    'exec_prefix=$$$${prefix}' \
    'libdir=$$$${prefix}/lib' \
    'includedir=$$$${prefix}/include' \
    '' \
    'Name: Qt6Network' \
    'Description: Qt6 Network module (static, generated by depends)' \
    'Version: $($(package)_version)' \
    'Requires: Qt6Core' \
    'Libs: -L$$$${libdir} $(or $($(package)_pc_network_libs_$(host_os)),$($(package)_pc_network_libs))' \
    'Cflags: -I$$$${includedir} -I$$$${includedir}/QtNetwork -DQT_STATIC' \
    > lib/pkgconfig/Qt6Network.pc && \
  printf '%s\n' \
    'prefix=$$$${pcfiledir}/../..' \
    'exec_prefix=$$$${prefix}' \
    'libdir=$$$${prefix}/lib' \
    'includedir=$$$${prefix}/include' \
    '' \
    'Name: Qt6Test' \
    'Description: Qt6 Test module (static, generated by depends)' \
    'Version: $($(package)_version)' \
    'Requires: Qt6Core' \
    'Libs: -L$$$${libdir} -lQt6Test' \
    'Cflags: -I$$$${includedir} -I$$$${includedir}/QtTest -DQT_STATIC' \
    > lib/pkgconfig/Qt6Test.pc && \
  printf '%s\n' \
    'prefix=$$$${pcfiledir}/../..' \
    'exec_prefix=$$$${prefix}' \
    'libdir=$$$${prefix}/lib' \
    'includedir=$$$${prefix}/include' \
    '' \
    'Name: Qt6PrintSupport' \
    'Description: Qt6 PrintSupport module (static, generated by depends)' \
    'Version: $($(package)_version)' \
    'Requires: Qt6Widgets' \
    'Libs: -L$$$${libdir} -lQt6PrintSupport' \
    'Cflags: -I$$$${includedir} -I$$$${includedir}/QtPrintSupport -DQT_STATIC' \
    > lib/pkgconfig/Qt6PrintSupport.pc && \
  if [ -f lib/libQt6WaylandClient.a ]; then \
    printf '%s\n' \
      'prefix=$$$${pcfiledir}/../..' \
      'exec_prefix=$$$${prefix}' \
      'libdir=$$$${prefix}/lib' \
      'includedir=$$$${prefix}/include' \
      'plugindir=$$$${prefix}/plugins' \
      '' \
      'Name: Qt6WaylandClient' \
      'Description: Qt6 WaylandClient module (static, generated by depends)' \
      'Version: $($(package)_version)' \
      'Requires: Qt6Gui' \
      'Libs: -L$$$${libdir} -L$$$${plugindir}/platforms -lqwayland-generic -lQt6WaylandClient -lwayland-client -lwayland-cursor -lxkbcommon' \
      'Cflags: -I$$$${includedir} -I$$$${includedir}/QtWaylandClient -DQT_STATIC' \
      > lib/pkgconfig/Qt6WaylandClient.pc ; \
  fi
endef
