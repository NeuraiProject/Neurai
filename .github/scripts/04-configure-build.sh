#!/usr/bin/env bash

OS=${1}
GITHUB_WORKSPACE=${2}

if [[ ! ${OS} || ! ${GITHUB_WORKSPACE} ]]; then
    echo "Error: Invalid options"
    echo "Usage: ${0} <operating system> <github workspace path> <disable wallet (true | false)>"
    exit 1
fi

# Optional build tag announced in the user agent, e.g. NEURAI_BUILD_TAG=20261014-28d3403
BUILD_TAG_OPT=${NEURAI_BUILD_TAG:+--with-build-tag=${NEURAI_BUILD_TAG}}

if [[ ${OS} == "windows" ]]; then
    CONFIG_SITE=${GITHUB_WORKSPACE}/depends/x86_64-w64-mingw32/share/config.site ./configure --prefix=/ --disable-ccache --disable-maintainer-mode --disable-dependency-tracking --enable-reduce-exports --disable-bench --disable-tests --disable-gui-tests --enable-shared=no CFLAGS="-O2 -g0" CXXFLAGS="-O2 -g0" ${BUILD_TAG_OPT}
elif [[ ${OS} == "osx" ]]; then
    set -euo pipefail
    source "${GITHUB_WORKSPACE}/contrib/mac-cross/env.sh"
    mac_environment "$GITHUB_WORKSPACE"
    gui=qt6
    if [[ -n "${NO_QT:-}" ]]; then gui=no; fi
    tests=--enable-tests
    if [[ "${MAC_BUILD_TESTS:-yes}" == no ]]; then tests=--disable-tests; fi
    CONFIG_SITE="$MAC_DEPENDS_PREFIX/share/config.site" "$GITHUB_WORKSPACE/configure" \
      --prefix=/ --disable-ccache --disable-maintainer-mode --disable-dependency-tracking \
      --disable-bench --disable-gui-tests --with-libs="$MAC_CONSENSUS_LIBS" \
      --with-gui="$gui" "$tests" --with-tx ${BUILD_TAG_OPT}
elif [[ ${OS} == "linux" || ${OS} == "linux-disable-wallet" ]]; then
    gui_tests=--enable-gui-tests
    if [[ ${OS} == "linux-disable-wallet" ]]; then
        gui_tests=--disable-gui-tests
        EXTRA_OPTS="--disable-wallet"
    fi
    # Both Linux archives ship neurai-qt. Never silently omit the GUI if a
    # static plugin fails its link test. Report the linker's actual error.
    CONFIG_SITE="$GITHUB_WORKSPACE/depends/x86_64-linux-gnu/share/config.site" ./configure \
      --prefix=/ --disable-ccache --disable-maintainer-mode --disable-dependency-tracking \
      --enable-glibc-back-compat --enable-reduce-exports --disable-bench --with-tx \
      --with-gui=qt6 "$gui_tests" CFLAGS="-O2 -g0" CXXFLAGS="-O2 -g0" \
      LDFLAGS="-static-libstdc++" ${EXTRA_OPTS} ${BUILD_TAG_OPT} || {
        awk '/checking for QMinimalIntegrationPlugin/ {qt=1}
             /checking whether to build Neurai GUI/ {qt=0}
             qt && /undefined reference|cannot find -l|: (fatal )?error:/ {print; if (++n == 12) exit}' config.log >&2
        exit 1
      }
elif [[ ${OS} == "arm32v7" || ${OS} == "arm32v7-disable-wallet" ]]; then
    if [[ ${OS} == "arm32v7-disable-wallet" ]]; then
        EXTRA_OPTS="--disable-wallet"
        CONFIG_SITE=${GITHUB_WORKSPACE}/depends/arm-linux-gnueabihf/share/config.site ./configure --prefix=/ --enable-glibc-back-compat --enable-reduce-exports LDFLAGS=-static-libstdc++ --disable-tests --with-libs=no --with-gui=no ${EXTRA_OPTS}
    else
        CONFIG_SITE=${GITHUB_WORKSPACE}/depends/arm-linux-gnueabihf/share/config.site ./configure --prefix=/ --disable-ccache --disable-maintainer-mode --disable-dependency-tracking --enable-glibc-back-compat --enable-reduce-exports --disable-bench --disable-gui-tests CFLAGS="-O2 -g" CXXFLAGS="-O2 -g" LDFLAGS="-static-libstdc++"
    fi
elif [[ ${OS} == "aarch64" || ${OS} == "aarch64-disable-wallet" ]]; then
    if [[ ${OS} == "aarch64-disable-wallet" ]]; then
        EXTRA_OPTS="--disable-wallet"
        CONFIG_SITE=${GITHUB_WORKSPACE}/depends/aarch64-linux-gnu/share/config.site ./configure --prefix=/ --enable-glibc-back-compat --enable-reduce-exports LDFLAGS=-static-libstdc++ --disable-tests --with-libs=no --with-gui=no ${EXTRA_OPTS}
    else
        CONFIG_SITE=${GITHUB_WORKSPACE}/depends/aarch64-linux-gnu/share/config.site ./configure --prefix=/ --disable-ccache --disable-maintainer-mode --disable-dependency-tracking --enable-glibc-back-compat --enable-reduce-exports --disable-bench --disable-gui-tests CFLAGS="-O2 -g" CXXFLAGS="-O2 -g" LDFLAGS="-static-libstdc++"
    fi
else
    echo "You must pass an OS."
    echo "Usage: ${0} <operating system> <github workspace path> <disable wallet (true | false)>"
    exit 1
fi
