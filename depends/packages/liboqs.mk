package=liboqs
$(package)_version=0.16.0
$(package)_download_path=https://github.com/open-quantum-safe/liboqs/archive/refs/tags
$(package)_file_name=$($(package)_version).tar.gz
$(package)_sha256_hash=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
$(package)_dependencies=

define $(package)_set_vars
$(package)_cmake_opts=-DCMAKE_BUILD_TYPE=Release
$(package)_cmake_opts+=-DBUILD_SHARED_LIBS=OFF
$(package)_cmake_opts+=-DOQS_BUILD_ONLY_LIB=ON
$(package)_cmake_opts+=-DOQS_MINIMAL_BUILD="SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87;KEM_ml_kem_768"
$(package)_cmake_opts+=-DOQS_USE_OPENSSL=OFF
$(package)_cmake_opts+=-DOQS_DIST_BUILD=ON
# Cross builds (which the macro below makes of every host build) leave it
# empty, and liboqs refuses an unknown processor.
$(package)_cmake_opts+=-DCMAKE_SYSTEM_PROCESSOR=$(host_arch)
endef

# $($(package)_cmake) passes the host compilers and flags, the install prefix
# and, when cross-compiling, CMAKE_SYSTEM_NAME. A bare `cmake` built the
# x86_64-w64-mingw32 library with the build machine's compiler (ELF objects).
define $(package)_config_cmds
  $($(package)_cmake) -G "Unix Makefiles" \
    $($(package)_cmake_opts) \
    .
endef

define $(package)_build_cmds
  $(MAKE) -j$(JOBS)
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install
endef
