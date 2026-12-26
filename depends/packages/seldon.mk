# Public Seldon v1 verifier, a Rust static library linked into the node.
# This package downloads a pinned Rust toolchain and the crates in Cargo.lock,
# checks every file and builds offline. Only the library reaches the prefix.
package=seldon
SELDON_CRATE_PATH ?= $(BASEDIR)/../contrib/privacypool/seldon

# The crate is part of this repository. A hash of its sources takes the place of
# a version, so that any change to them rebuilds the package.
$(package)_crate_files:=$(shell cd "$(SELDON_CRATE_PATH)" 2>/dev/null && find Cargo.toml Cargo.lock core ipa native src -type f \( -name 'Cargo.*' -o -name '*.rs' \) | LC_ALL=C sort)
ifeq ($($(package)_crate_files),)
$(error No Seldon crate in $(SELDON_CRATE_PATH). Set SELDON_CRATE_PATH, or NO_SELDON=1 to leave the verifier out)
endif
$(package)_version:=$(shell cd "$(SELDON_CRATE_PATH)" && $(build_SHA256SUM) $($(package)_crate_files) | $(build_SHA256SUM) | cut -c-$(HASH_LENGTH))
$(package)_lock_hash:=$(shell $(build_SHA256SUM) "$(SELDON_CRATE_PATH)/Cargo.lock" | cut -c-$(HASH_LENGTH))

$(package)_triple_x86_64_linux:=x86_64-unknown-linux-gnu
$(package)_triple_aarch64_linux:=aarch64-unknown-linux-gnu
$(package)_triple_x86_64_mingw32:=x86_64-pc-windows-gnu
$(package)_triple_x86_64_darwin:=x86_64-apple-darwin
$(package)_triple_aarch64_darwin:=aarch64-apple-darwin
$(package)_target:=$($(package)_triple_$(host_arch)_$(host_os))
$(package)_builder:=$($(package)_triple_$(build_arch)_$(build_os))

# Hashes from https://static.rust-lang.org/dist/channel-rust-1.97.0.toml, which
# the Rust release key signs. Update them all together with the version.
$(package)_rust_version:=1.97.0
$(package)_rustc_x86_64-unknown-linux-gnu:=0a8787303c88b018af61b5c53a0c7024d516d175e623eeab35a35eab11dbcad0
$(package)_rustc_aarch64-unknown-linux-gnu:=06a71688ee297515ebc6a815e42c779735c09423b0bed056e0896c80c7295399
$(package)_rustc_x86_64-apple-darwin:=c3c6f6cd95e4546306dfa4beb3cec23dedf10dd02e6e7d99b053bf418d453014
$(package)_rustc_aarch64-apple-darwin:=53e339f16382bb348566f648d01775797e038fdd6bfc6ddd8859c5a0eac09f68
$(package)_cargo_x86_64-unknown-linux-gnu:=5c5bc94af02797b699bb7d4e85b356192eab9fb50376053a1e6edf509fcf7129
$(package)_cargo_aarch64-unknown-linux-gnu:=71f0457abe8fdf9fc048009f867acc27b21e25c8e06a1a3e9a12c637833b6aab
$(package)_cargo_x86_64-apple-darwin:=36bb6ad46346198ba26999de079e77ec6bef50899fdb23461290e5e53fae0e95
$(package)_cargo_aarch64-apple-darwin:=ca46bbef082ff751c06807b29872b59c05296c3acd4da1a98fac6367bb8bb2c5
$(package)_rust-std_x86_64-unknown-linux-gnu:=0c43618128a7a6b96b0b04c04cf7b28dd52fb0991a74c9615fbd1a684ff88712
$(package)_rust-std_aarch64-unknown-linux-gnu:=b6a90dab26527f17e7e395e24b2d79976e30432c41feb073fe920d3b26b709a0
$(package)_rust-std_x86_64-pc-windows-gnu:=98e6ef703b003b1f7d75c3249a831f4ac07f0deb41b0e1dfe41054847ac2816f
$(package)_rust-std_x86_64-apple-darwin:=ce81039d2bd2fea90517b5f20264eff0ec46f89829bb5c9fb776f1762f5f2338
$(package)_rust-std_aarch64-apple-darwin:=df26b872f1bbcc5cd700eacb76231d6ba97aeda76ccd44f5b7de3db3757a38ee
ifeq ($($(package)_rustc_$($(package)_builder)),)
$(error No Rust toolchain for $(build_arch) $(build_os). Set NO_SELDON=1 to leave the verifier out)
endif

# Build scripts and procedural macros run on the build machine, so a cross build
# needs its standard library as well as the target's.
$(package)_components:=rustc:$($(package)_builder) cargo:$($(package)_builder) $(foreach triple,$(sort $($(package)_builder) $($(package)_target)),rust-std:$(triple))
$(package)_component_file=$(subst :,-$($(package)_rust_version)-,$(1)).tar.xz
$(package)_component_hash=$($(package)_$(subst :,_,$(1)))

# name/version/sha256 of every crate in Cargo.lock, for all platforms. Cargo
# resolves the whole file even when it compiles only a part of it.
$(package)_crates:=$(shell awk -F'"' '/^name = /{n=$$2} /^version = /{v=$$2} /^checksum = /{print n "/" v "/" $$2}' "$(SELDON_CRATE_PATH)/Cargo.lock")
$(package)_crates_url:=https://static.crates.io/crates

$(package)_download_path:=https://static.rust-lang.org/dist
$(package)_file_name:=$(call $(package)_component_file,$(firstword $($(package)_components)))
$(package)_sha256_hash:=$(call $(package)_component_hash,$(firstword $($(package)_components)))
$(package)_extra_sources:=$(foreach component,$(wordlist 2,9,$($(package)_components)),$(call $(package)_component_file,$(component)))
$(package)_extra_sources+=$(foreach crate,$($(package)_crates),crates/$(subst /,-,$(patsubst %/,%,$(dir $(crate)))).crate)

# The default stamp is named after file_name alone. These sources also depend on
# the target and on Cargo.lock.
define $(package)_set_vars
$(package)_fetched=$(SOURCES_PATH)/download-stamps/.stamp_fetched-$(package)-$($(package)_rust_version)-$($(package)_builder)-$($(package)_target)-$($(package)_lock_hash).hash
endef

# Shell variables for one entry of the crate list, held in $$crate.
define $(package)_split_crate
name=$$$${crate%%/*}; sha=$$$${crate##*/}; version=$$$${crate#*/}; version=$$$${version%/*}; file=$$$$name-$$$$version
endef

define $(package)_fetch_cmds
  $(foreach component,$($(package)_components),$(call fetch_file,$(package),$($(package)_download_path),$(call $(package)_component_file,$(component)),$(call $(package)_component_file,$(component)),$(call $(package)_component_hash,$(component))) &&) \
  mkdir -p $($(package)_source_dir)/crates && cd $($(package)_source_dir)/crates && \
  echo "Fetching $(words $($(package)_crates)) crates from $($(package)_crates_url)" && \
  for crate in $($(package)_crates); do \
    $($(package)_split_crate); \
    echo "$$$$sha  $$$$file.crate" | $(build_SHA256SUM) -c >/dev/null 2>&1 || \
    ( $(build_DOWNLOAD) "$$$$file.temp" --silent --show-error "$($(package)_crates_url)/$$$$name/$$$$file.crate" && \
      echo "$$$$sha  $$$$file.temp" | $(build_SHA256SUM) -c >/dev/null && \
      mv "$$$$file.temp" "$$$$file.crate" ) || \
    { echo "Cannot fetch crate $$$$file" >&2; exit 1; }; \
  done
endef

# The components unpack into one directory, as the Rust installer leaves them.
# Cargo accepts unpacked crates that carry the checksum of the original file.
define $(package)_extract_cmds
  mkdir -p rust vendor && \
  $(foreach component,$($(package)_components),( cd $($(package)_source_dir) && echo "$(call $(package)_component_hash,$(component))  $(call $(package)_component_file,$(component))" | $(build_SHA256SUM) -c ) && tar --no-same-owner --strip-components=2 -C rust -xf $($(package)_source_dir)/$(call $(package)_component_file,$(component)) $(basename $(basename $(call $(package)_component_file,$(component))))/$(patsubst rust-std:%,rust-std-%,$(patsubst cargo:%,cargo,$(patsubst rustc:%,rustc,$(component)))) &&) \
  for crate in $($(package)_crates); do \
    $($(package)_split_crate); \
    ( cd $($(package)_source_dir)/crates && echo "$$$$sha  $$$$file.crate" | $(build_SHA256SUM) -c >/dev/null ) && \
    tar --no-same-owner -C vendor -xzf "$($(package)_source_dir)/crates/$$$$file.crate" && \
    printf '{"files":{},"package":"%s"}' "$$$$sha" > "vendor/$$$$file/.cargo-checksum.json" || \
    { echo "Cannot unpack crate $$$$file" >&2; exit 1; }; \
  done && \
  ( cd "$(SELDON_CRATE_PATH)" && tar -cf - $($(package)_crate_files) ) | tar --no-same-owner -xf -
endef

define $(package)_preprocess_cmds
  mkdir -p .cargo && \
  printf '[source.crates-io]\nreplace-with = "vendored"\n[source.vendored]\ndirectory = "vendor"\n' > .cargo/config.toml
endef

# Settings of the user's own Rust setup must not reach the verifier. The remap
# keeps the build directory out of the library. Build scripts use the build
# machine's compiler. On ARM the curve crate also compiles assembly for the
# target.
define $(package)_build_cmds
  env -u CARGO_ENCODED_RUSTFLAGS -u CFLAGS -u CPPFLAGS \
    CARGO_HOME=$($(package)_extract_dir)/cargo-home \
    CARGO_TARGET_DIR=$($(package)_extract_dir)/target \
    RUSTC=$($(package)_extract_dir)/rust/bin/rustc RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER= \
    RUSTFLAGS=--remap-path-prefix=$($(package)_extract_dir)=/seldon \
    CC_$(subst -,_,$($(package)_builder))="$(build_CC)" \
    AR_$(subst -,_,$($(package)_builder))="$(build_AR)" \
    CC_$(subst -,_,$($(package)_target))="$($(package)_cc)" \
    AR_$(subst -,_,$($(package)_target))="$($(package)_ar)" \
    CARGO_TARGET_$(shell echo $($(package)_builder) | tr a-z- A-Z_)_LINKER="$(build_CC)" \
    $(if $(filter darwin,$(host_os)),MACOSX_DEPLOYMENT_TARGET=$(OSX_MIN_VERSION) SDKROOT=$(OSX_SDK)) \
    rust/bin/cargo build --frozen --release --lib --features public-network \
      --target $($(package)_target) --jobs $(JOBS)
endef

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/lib && \
  cp target/$($(package)_target)/release/libneurai_seldon.a $($(package)_staging_prefix_dir)/lib/
endef
