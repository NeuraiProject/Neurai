#!/usr/bin/env bash
# Build the public verifier for the same target as ./configure.
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.97.0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/seldon}"
case "${1:?Missing target}" in
    linux|linux-disable-wallet) triple=x86_64-unknown-linux-gnu ;;
    windows)
        triple=x86_64-pc-windows-gnu
        export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
        export AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar
        ;;
    macos|osx)
        case "${MAC_ARCH:-x86_64}" in
            x86_64) triple=x86_64-apple-darwin ;;
            arm64) triple=aarch64-apple-darwin ;;
            *) echo "Unsupported macOS architecture" >&2; exit 2 ;;
        esac
        export "CC_${triple//-/_}=${MAC_HOST:?Run mac_environment first}-clang"
        export "AR_${triple//-/_}=$MAC_HOST-ar"
        export SDKROOT="${OSX_SDK:?Missing macOS SDK}"
        ;;
    *) echo "Unsupported Seldon target: $1" >&2; exit 2 ;;
esac
cargo build --manifest-path contrib/privacypool/seldon/Cargo.toml \
    --locked --release --lib --features public-network --target "$triple" \
    --jobs "${JOBS:-2}" >&2
archive="$CARGO_TARGET_DIR/$triple/release/libneurai_seldon.a"
test -s "$archive"
printf '%s\n' "$archive"
