#!/usr/bin/env bash
# Run after autogen and before configuring the source tree on Linux.
set -euo pipefail
root=$PWD
export CONFIG_SITE="$root/depends/x86_64-linux-gnu/share/config.site"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

expect_failure() {
    local expected=$1
    shift
    if "$root/configure" --without-gui --disable-wallet --disable-tests --disable-bench \
            "$@" > configure.log 2>&1; then
        echo "Unexpected configure success with $*" >&2
        exit 1
    fi
    grep -F "$expected" configure.log || { tail -30 configure.log >&2; exit 1; }
}

expect_failure 'require the public Seldon verifier' --without-seldon
expect_failure 'Seldon verifier archive missing or empty' --with-seldon="$work/missing.a"
# A real archive with no public verifier must fail the link test.
ar rcs empty.a
expect_failure 'Cannot link the public Seldon verifier' --with-seldon="$work/empty.a"
