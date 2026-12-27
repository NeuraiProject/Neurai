### Usage

To build dependencies for the current arch+OS:

    make

To build for another arch/OS:

    make HOST=host-platform-triplet

For example:

    make HOST=x86_64-w64-mingw32 -j4

From the Neurai source root, select the generated site for the target to
use its libraries, tools and settings. For the example above, run

    ./autogen.sh
    CONFIG_SITE="$PWD/depends/x86_64-w64-mingw32/share/config.site" ./configure

Common `host-platform-triplets` for cross compilation are:

- `i686-pc-linux-gnu` for Linux 32 bit
- `x86_64-pc-linux-gnu` for x86 Linux
- `x86_64-w64-mingw32` for Win64
- `x86_64-apple-darwin14` for macOS
- `arm-linux-gnueabihf` for Linux ARM 32 bit
- `aarch64-linux-gnu` for Linux ARM 64 bit

No other options are needed, the paths are automatically configured.

### Install the required dependencies: Ubuntu & Debian

#### For macOS cross compilation

    sudo apt-get install curl librsvg2-bin libtiff-tools bsdmainutils cmake imagemagick libcap-dev libz-dev libbz2-dev python3-setuptools

#### For Win32/Win64 cross compilation

- see [build-windows.md](../doc/build-windows.md#cross-compilation-for-ubuntu-and-windows-subsystem-for-linux)

#### For linux (including i386, ARM) cross compilation

Common linux dependencies:

    sudo apt-get install make automake cmake curl g++-multilib libtool binutils-gold bsdmainutils pkg-config python3 patch

For linux ARM cross compilation:

    sudo apt-get install g++-arm-linux-gnueabihf binutils-arm-linux-gnueabihf


### Dependency Options
The following can be set when running make: make FOO=bar

    SOURCES_PATH: downloaded sources will be placed here
    BASE_CACHE: built packages will be placed here
    SDK_PATH: Path where sdk's can be found (used by macOS)
    FALLBACK_DOWNLOAD_PATH: If a source file can't be fetched, try here before giving up
    NO_QT: Don't download/build/cache qt and its dependencies
    NO_ZMQ: Don't download/build/cache packages needed for enabling zeromq
    NO_SELDON=1: Skip building the verifier. Public nodes still need an archive supplied at configure time.
    SELDON_CRATE_PATH: Seldon crate to build. The default is contrib/privacypool/seldon in this repository.
    NO_WALLET: Don't download/build/cache libs needed to enable the wallet
    WITH_SQLITE=1: Build the optional SQLite library for POSIX wallets alongside Berkeley DB. Enable it with --with-sqlite when configuring Neurai.
    NO_UPNP: Don't download/build/cache packages needed for enabling upnp
    DEBUG: disable some optimizations and enable more runtime checking
    HOST_ID_SALT: Optional salt to use when generating host package ids
    BUILD_ID_SALT: Optional salt to use when generating build package ids

If some packages are not built, for example `make NO_WALLET=1`, the appropriate
options will be passed to Neurai's configure. In this case, `--disable-wallet`.

### Seldon verifier

The `seldon` package builds the public Seldon v1 verifier, a Rust static library
required by the node even without a wallet. No Rust installation is needed. The package
downloads a pinned Rust toolchain and the crates listed in the crate's
`Cargo.lock`, about 130 MB for a native build, and checks the SHA-256 of each
file. The compilation itself runs offline. Only `lib/libneurai_seldon.a` reaches
the prefix. A change to the crate rebuilds the package.

`configure` looks for this archive in the selected depends prefix, even when
the installation prefix is `/`. Without a depends site it uses an explicit
`--prefix` or defaults to `depends/$host` in the source tree. An absolute
`--with-seldon=FILE` overrides `SELDON_ARCHIVE`, which overrides automatic
detection. A missing or incompatible verifier stops node configuration.
The [Unix build guide](../doc/build-unix.md#seldon-v1-verifier) has a native example.

To build on a machine without network access, run `make download-linux` (or
`download-win`, `download-osx`) elsewhere for the same build platform and copy
the `SOURCES_PATH` directory.

The package supports x86-64 and ARM64 Linux, x86-64 Windows and macOS targets.
Other targets skip it.

### Additional targets

    download: run 'make download' to fetch all sources without building them
    download-osx: run 'make download-osx' to fetch all sources needed for macOS builds
    download-win: run 'make download-win' to fetch all sources needed for win builds
    download-linux: run 'make download-linux' to fetch all sources needed for linux builds

### Other documentation

- [description.md](description.md): General description of the depends system
- [packages.md](packages.md): Steps for adding packages

