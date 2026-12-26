Dependencies
============

These are the dependencies currently used by Neurai. You can find instructions for installing them in the `build-*.md` file for your platform.

| Dependency | Version used | Minimum required | Shared | [Bundled Qt library](https://doc.qt.io/qt-6/configure-options.html) |
| --- | --- | --- | --- | --- |
| Berkeley DB | [4.8.30](http://www.oracle.com/technetwork/database/database-technologies/berkeleydb/downloads/index.html) | 4.8.x |  |  |
| Boost | [1.81.0](http://www.boost.org/users/download/) | 1.81.0 |  |  |
| ccache | [3.3.4](https://ccache.samba.org/download.html) |  |  |  |
| Clang | 18 (macOS cross-build through OSXCross, see [build-osx.md](build-osx.md)) | [14+](http://llvm.org/releases/download.html) (C++20 support) |  |  |
| D-Bus | [1.14.10](../depends/packages/dbus.mk) |  | Yes |  |
| Expat | [2.7.4](../depends/packages/expat.mk) |  | Yes |  |
| fontconfig | [2.15.0](../depends/packages/fontconfig.mk) |  | Yes |  |
| FreeType | [2.13.3](../depends/packages/freetype.mk) |  |  |  |
| GCC |  | [12+](https://gcc.gnu.org/) |  |  |
| HarfBuzz-NG |  |  |  |  |
| libevent | [2.1.12-stable](https://github.com/libevent/libevent/releases) | 2.0.22 |  |  |
| libffi | 3.4.6 | | | (Linux only, Wayland) |
| libICE    | 1.0.9  | | | |
| libjpeg |  |  |  | [Yes](../depends/packages/qt.mk) |
| libpng |  |  |  | [Yes](../depends/packages/qt.mk) |
| liboqs | [0.16.0](https://github.com/open-quantum-safe/liboqs/releases) | 0.16.0 (required) | | |
| libSM    | 1.2.2  | | | |
| libX11    | 1.6.2  | | | |
| libXau    | 1.0.8  | | | |
| libXext    | 1.3.2  | | | |
| macos_availability | 18.1.3 (LLVM OS-availability support, macOS only) | | | |
| MiniUPnPc | [2.3.3](../depends/packages/miniupnpc.mk) |  |  |  |
| OpenSSL | [1.1.1w](../depends/packages/openssl.mk) |  |  |  |
| PCRE |  |  |  | [Yes](../depends/packages/qt.mk) |
| protobuf | [3.21.12](../depends/packages/native_protobuf.mk) |  |  |  |
| Python (tests) |  | [3.4](https://www.python.org/downloads) |  |  |
| Qt | [6.8.6](../depends/packages/qt.mk) | 6.x |  |  |
| Wayland | 1.22.0 |  |  | (Linux only) |
| XCB | 1.17.0 |  |  | [Yes](../depends/packages/qt.mk) (Linux only) |
| xkbcommon | 1.6.0 |  |  | [Yes](../depends/packages/qt.mk) (Linux only) |
| ZeroMQ | [4.3.5](../depends/packages/zeromq.mk) |  |  |  |
| zlib | [1.2.11](http://zlib.net/) |  |  | No |

OpenSSL 1.1.1w is a transitional pin. The 1.1.1 series has reached end of life.

Bundled in the source tree (no installation needed):

| Library | Version | Location |
| --- | --- | --- |
| BLAKE3 | 1.5.4 | `src/crypto/blake3` |
| Ed25519 ref10 (from libsodium) | | `src/crypto/ed25519` |
| mcl | commit `cbb18eb` ([herumi/mcl](https://github.com/herumi/mcl)) | `src/crypto/mcl` |
| Fiat Cryptography P-256 field and scalar arithmetic (MIT) | commit `3d2880e` ([mit-plv/fiat-crypto](https://github.com/mit-plv/fiat-crypto)) | `src/crypto/p256/fiat` |
| QRKude (GUI QR codes) | 0.1.0 | `src/qrkude` |

The [Seldon v1 build](../contrib/privacypool/seldon/README.md)
uses Rust 1.97 and the dependencies pinned in its Cargo.lock file. The
[depends package](../depends/packages/seldon.mk) downloads both. SQLite
3.51.3 or later is optional on supported POSIX targets. Testnet schedules Seldon at block 10, so every build requires the public verifier, including nodes built without wallet support.
