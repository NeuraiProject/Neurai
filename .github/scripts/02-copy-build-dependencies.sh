#!/usr/bin/env bash
set -euo pipefail

OS=${1:-}
GITHUB_WORKSPACE=${2:-}
JOBS=${JOBS:-2}

if [[ ! ${OS} || ! ${GITHUB_WORKSPACE} ]]; then
    echo "Error: Invalid options"
    echo "Usage: ${0} <operating system> <github workspace path>"
    exit 1
fi
echo "----------------------------------------"
echo "OS: ${OS}"
echo "----------------------------------------"

if [[ ${OS} == "arm32v7-disable-wallet" || ${OS} == "linux-disable-wallet" || ${OS} == "aarch64-disable-wallet" ]]; then
    OS=`echo ${OS} | cut -d"-" -f1`
fi

echo "----------------------------------------"
echo "Building Dependencies for ${OS}"
echo "----------------------------------------"

# Catch an unavailable source or a checksum mismatch before compiling Qt.
build_dependencies() {
    make "$@" download-one
    make -j"$JOBS" JOBS="$JOBS" "$@"
}

cd "$GITHUB_WORKSPACE/depends"
if [[ ${OS} == "windows" ]]; then
    build_dependencies HOST=x86_64-w64-mingw32
elif [[ ${OS} == "osx" ]]; then
    source "${GITHUB_WORKSPACE}/contrib/mac-cross/env.sh"
    mac_paths "$GITHUB_WORKSPACE"
    if [[ ! -x "$OSXCROSS_ROOT/bin/osxcross-conf" ]] || \
       { [[ "$MAC_ARCH" == arm64 ]] && ! compgen -G "$OSXCROSS_ROOT/bin/aarch64-apple-darwin*-clang++" >/dev/null; }; then
        "${GITHUB_WORKSPACE}/contrib/mac-cross/setup.sh"
    fi
    mac_environment "$GITHUB_WORKSPACE"
    build_dependencies HOST="$MAC_HOST" PREFIX="$MAC_DEPENDS_PREFIX" \
      OSXCROSS_ROOT="$OSXCROSS_ROOT" OSX_SDK="$OSX_SDK" \
      OSX_SDK_VERSION="$OSX_SDK_VERSION" OSX_MIN_VERSION="$OSX_MIN_VERSION"
elif [[ ${OS} == "linux" || ${OS} == "linux-disable-wallet" ]]; then
    build_dependencies HOST=x86_64-linux-gnu
elif [[ ${OS} == "arm32v7" || ${OS} == "arm32v7-disable-wallet" ]]; then
    build_dependencies HOST=arm-linux-gnueabihf
elif [[ ${OS} == "aarch64" || ${OS} == "aarch64-disable-wallet" ]]; then
    build_dependencies HOST=aarch64-linux-gnu
else
    echo "Unknown target: $OS" >&2
    exit 2
fi
