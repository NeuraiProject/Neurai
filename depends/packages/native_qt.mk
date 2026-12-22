PACKAGE=native_qt

# Same source as qt.mk — only qtbase + qttools are needed.
# qttranslations is not required for the host-tools-only build.
$(package)_version=6.8.6
$(package)_download_path=https://download.qt.io/archive/qt/6.8/$($(package)_version)/submodules
$(package)_suffix=everywhere-opensource-src-$($(package)_version).tar.xz
$(package)_file_name=qtbase-$($(package)_suffix)
$(package)_sha256_hash=6bfa041753e7106174ea0863c39e010f9adda2b49753896b47136fd752e7d893

$(package)_qttools_file_name=qttools-$($(package)_suffix)
$(package)_qttools_sha256_hash=f9d04ce3aada2230073ed914897553895234193f0a2947627ceb2dffd3c2677a

$(package)_extra_sources = $($(package)_qttools_file_name)

# native_qt provides moc, rcc, uic, lrelease and lupdate for the BUILD HOST.
# It is required when cross-compiling Qt for a different target (macOS, Windows,
# aarch64) because Qt6 CMake mandates that host tools are native executables
# (QT_HOST_PATH).  For native Linux x86_64 → x86_64 builds it is not needed
# since the target Qt tools can run directly on the build machine.

define $(package)_fetch_cmds
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_download_file),$($(package)_file_name),$($(package)_sha256_hash)) && \
$(call fetch_file,$(package),$($(package)_download_path),$($(package)_qttools_file_name),$($(package)_qttools_file_name),$($(package)_qttools_sha256_hash))
endef

define $(package)_extract_cmds
  mkdir -p $($(package)_extract_dir) && \
  echo "$($(package)_sha256_hash)  $($(package)_source)" > $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  echo "$($(package)_qttools_sha256_hash)  $($(package)_source_dir)/$($(package)_qttools_file_name)" >> $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c $($(package)_extract_dir)/.$($(package)_file_name).hash && \
  mkdir qtbase && \
  tar --no-same-owner --strip-components=1 -xf $($(package)_source) -C qtbase && \
  mkdir qttools && \
  tar --no-same-owner --strip-components=1 -xf $($(package)_source_dir)/$($(package)_qttools_file_name) -C qttools
endef

define $(package)_preprocess_cmds
  : # intentionally empty — no patches needed for Qt 6.8.6
endef

# Minimal feature set: only what is required to build the host tools.
# No OpenSSL, XCB, DBus, fontconfig, or any target-specific subsystem.
# $(firstword) strips flags like -m64 from the compiler variable so CMake
# receives a bare executable name (same fix as qt.mk).
define $(package)_config_cmds
  cmake -B qtbase/build -S qtbase \
    -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=$(build_prefix) \
    -DCMAKE_C_COMPILER="$(firstword $($(package)_cc))" \
    -DCMAKE_CXX_COMPILER="$(firstword $($(package)_cxx))" \
    -DBUILD_SHARED_LIBS=OFF \
    -DQT_BUILD_EXAMPLES=OFF \
    -DQT_BUILD_TESTS=OFF \
    -DQT_FEATURE_pch=OFF \
    -DINPUT_openssl=no \
    -DQT_FEATURE_dbus=OFF \
    -DQT_FEATURE_egl=OFF \
    -DQT_FEATURE_eglfs=OFF \
    -DQT_FEATURE_glib=OFF \
    -DQT_FEATURE_icu=OFF \
    -DQT_FEATURE_kms=OFF \
    -DQT_FEATURE_linuxfb=OFF \
    -DQT_FEATURE_libudev=OFF \
    -DINPUT_opengl=no \
    -DQT_FEATURE_opengl=OFF \
    -DQT_FEATURE_sql=OFF \
    -DQT_FEATURE_vulkan=OFF \
    -DQT_FEATURE_xcb=OFF \
    -DQT_FEATURE_system_zlib=OFF \
    -DQT_FEATURE_system_png=OFF \
    -DQT_FEATURE_system_jpeg=OFF \
    -DQT_FEATURE_system_pcre2=OFF \
    -DQT_FEATURE_system_harfbuzz=OFF
endef

# Qt Tools probes WrapLibClang before it checks FEATURE_clang. Skip this
# optional parser to avoid importing partially installed system LLVM targets.
# Build order:
#   1. Build + locally install qtbase  → qt_install (provides CMake config for qttools)
#   2. Configure + build qttools       (needs lrelease/lupdate)
#   3. Install qttools                 → qt_install
define $(package)_build_cmds
  ninja -j$(JOBS) -C qtbase/build && \
  cmake --install qtbase/build --prefix $($(package)_extract_dir)/qt_install && \
  cmake -B qttools/build -S qttools \
    -GNinja \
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
  ninja -j$(JOBS) -C qttools/build
endef

define $(package)_stage_cmds
  cmake --install qtbase/build  --prefix $($(package)_staging_prefix_dir) && \
  cmake --install qttools/build --prefix $($(package)_staging_prefix_dir)
endef

# lib/cmake stays: the cross build finds Qt6HostInfo and the tools there
# through QT_HOST_PATH. moc, rcc and uic install to libexec/; the links put
# them in native/bin, next to lrelease and lupdate, where config.site points
# the node's configure (with_qt_bindir).
define $(package)_postprocess_cmds
  rm -rf lib/pkgconfig/ && \
  mkdir -p bin && \
  ln -sf ../libexec/moc bin/moc && \
  ln -sf ../libexec/rcc bin/rcc && \
  ln -sf ../libexec/uic bin/uic
endef
