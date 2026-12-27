UNIX/LINUX BUILD NOTES
====================
Some notes on how to build Neurai in *nix.


Note
---------------------
Always use absolute paths to configure and compile neurai and the dependencies,
for example, when specifying the path of the dependency:

	../dist/configure --enable-cxx --disable-shared --with-pic --prefix=$BDB_PREFIX

Here BDB_PREFIX must be an absolute path - it is defined using $(pwd) which ensures
the usage of the absolute path.

To Build
---------------------

```bash
./autogen.sh
./configure
make
make install # optional
```

This will build neurai-qt as well if the dependencies are met.

On most Linux distros the "fPIC" flag needs to be set.  If this flag is not specified it is possible that the build will fail with an error similar to:
```bash
relocation R_X86_64_32 against `.rodata' can not be used when making a shared object; recompile with -fPIC
```
 
To resolve or avoid the following build error specify the following configure parameters, make clean, and then build:
```bash
./configure --enable-cxx --disable-shared --with-pic --prefix=$BDB_PREFIX CXXFLAGS="-fPIC" CPPFLAGS="-fPIC"
make clean
make
```

Dependencies
---------------------

These dependencies are required:

 Library     | Purpose          | Description
 ------------|------------------|----------------------
 libssl      | Crypto           | OpenSSL (libcrypto) for random number generation and hashing helpers
 liboqs      | Crypto           | Post-quantum signatures (ML-DSA-44) and DePIN PQ mode (ML-KEM-768); version 0.16.0, see below
 libboost    | Utility          | Library for threading, data structures, etc
 libevent    | Networking       | OS independent asynchronous networking

Optional dependencies:

 Library     | Purpose          | Description
 ------------|------------------|----------------------
 miniupnpc   | UPnP Support     | Firewall-jumping support
 libdb4.8    | Berkeley DB      | Wallet storage (only needed when wallet enabled)
 qt          | GUI              | Qt 6 GUI toolkit (only needed when GUI enabled)
 protobuf    | Payments in GUI  | Data interchange format used for payment protocol (only needed when GUI enabled)
 univalue    | Utility          | JSON parsing and encoding (bundled version will be used unless --with-system-univalue passed to configure)
 libzmq3     | ZMQ notification | Optional, allows generating ZMQ notifications (requires ZMQ version >= 4.x)

For the versions used, see [dependencies.md](dependencies.md). A C++20
compiler is required (GCC 12+ or Clang 14+, see dependencies.md).

liboqs
------
liboqs 0.16.0 is required; `configure` fails without it. Distribution packages
are usually a different version, so build it from source:

    git clone --branch 0.16.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git
    cmake -S liboqs -B liboqs/build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
          -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON \
          -DCMAKE_INSTALL_PREFIX=/usr/local
    cmake --build liboqs/build -j4
    sudo cmake --install liboqs/build

The depends system builds it automatically. A liboqs built with
`OQS_MINIMAL_BUILD` must list `KEM_ml_kem_768` besides the ML-DSA schemes
(DePIN PQ mode); `configure` refuses one without it.


## Linux Distribution Specific Instructions

### Ubuntu & Debian

Ubuntu/Debian specific instructions, see [build-ubuntu.md](build-ubuntu.md))


### Fedora

#### Dependency Build Instructions

Build requirements:

    sudo dnf install gcc-c++ libtool make autoconf automake cmake openssl-devel libevent-devel boost-devel python3

Fedora no longer packages Berkeley DB 4.8; build it with `contrib/install_db4.sh`
(see below) or use `--disable-wallet`.

Optional:

    sudo dnf install miniupnpc-devel

ZMQ dependencies (provides ZMQ API):

    sudo dnf install zeromq-devel

To build the GUI with Qt 6 you need the following:

    sudo dnf install qt6-qttools-devel qt6-qtbase-devel protobuf-devel

Notes
-----
The release is built with GCC and then "strip neuraid" to strip the debug
symbols, which reduces the executable size by about 90%.


miniupnpc
---------

[miniupnpc](http://miniupnp.free.fr/) may be used for UPnP port mapping.  It can be downloaded from [here](
http://miniupnp.tuxfamily.org/files/).  UPnP support is compiled in and
turned off by default.  See the configure options for upnp behavior desired:

	--without-miniupnpc      No UPnP support miniupnp not required
	--disable-upnp-default   (the default) UPnP support turned off by default at runtime
	--enable-upnp-default    UPnP support turned on by default at runtime


Berkeley DB
-----------
It is recommended to use Berkeley DB 4.8. If you want to build it yourself, we recommend using the install_db4.sh script

	contrib/install_db4.sh

**Note**: You only need Berkeley DB if the wallet is enabled (see the section *Disable-Wallet mode* below).

Seldon v1 verifier
------------------

The daemon and Qt need the public verifier even with `--disable-wallet`.
The same binaries support public testnet (activation at block 10) and mainnet
(no activation scheduled). Linking the verifier leaves both schedules unchanged.

The [depends system](../depends/README.md#seldon-verifier) builds the verifier
with its own Rust toolchain. For a headless Linux x86-64 build, run

```sh
make -C depends HOST=x86_64-pc-linux-gnu NO_QT=1 -j"$(nproc)"
./autogen.sh
CONFIG_SITE="$PWD/depends/x86_64-pc-linux-gnu/share/config.site" ./configure --without-gui
make -j"$(nproc)"
```

`configure` checks that the public verifier links for the target without running
the test binary. Look for `with seldon = yes` and the archive path in the
summary. If the check fails, inspect `config.log` and verify the target prefix.

To supply a verifier built outside `depends`, follow the
[build instructions](../contrib/privacypool/seldon/README.md#build-for-public-network-parameters)
and pass `--with-seldon=/absolute/path/to/libneurai_seldon.a`, or export the path
as `SELDON_ARCHIVE` before `./configure`. The command-line path takes priority.
Use a fresh build tree for each profile. See the
[deployment checklist](seldon-deployment.md) for network settings.

Optional SQLite wallet storage
------------------------------
Wallet builds use Berkeley DB by default. To include a second, experimental
backend on POSIX systems, install the development files for a thread-safe
SQLite 3.51.3 or later and add `--with-sqlite` to the usual configure command.
Berkeley DB remains a build dependency. A build without this option does not
need SQLite. Use separate build directories when changing this option.

For a depends build, add `WITH_SQLITE=1` to the usual `make -C depends`
command to build the pinned SQLite amalgamation. Keep using the resulting
`CONFIG_SITE` and add `--with-sqlite` to the Neurai configure command.
Building the dependency alone leaves wallet storage unchanged.

```sh
./configure --with-sqlite
make
```

For a custom installation, set `SQLITE_CFLAGS` and `SQLITE_LIBS` when running
configure. For example, with a compatible SQLite amalgamation in an absolute
directory named by `SQLITE_DIR`, build a static library first.

```sh
cc -std=c11 -O2 -fPIC -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION \
  -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -c "$SQLITE_DIR/sqlite3.c" -o "$SQLITE_DIR/sqlite3.o"
ar rcs "$SQLITE_DIR/libsqlite3.a" "$SQLITE_DIR/sqlite3.o"
./configure --with-sqlite SQLITE_CFLAGS="-I$SQLITE_DIR" \
  SQLITE_LIBS="$SQLITE_DIR/libsqlite3.a -lm -lpthread"
make
```

See [SQLite wallet selection and backup](wallet-sqlite.md) before choosing a
wallet. This build option does not enable the isolated privacy pool.

Boost
-----
If you need to build Boost yourself:

	sudo su
	./bootstrap.sh
	./bjam install


Security
--------
To help make your neurai installation more secure by making certain attacks impossible to
exploit even if a vulnerability is found, binaries are hardened by default.
This can be disabled with:

Hardening Flags:

	./configure --enable-hardening
	./configure --disable-hardening


Hardening enables the following features:

* Position Independent Executable
    Build position independent code to take advantage of Address Space Layout Randomization
    offered by some kernels. Attackers who can cause execution of code at an arbitrary memory
    location are thwarted if they don't know where anything useful is located.
    The stack and heap are randomly located by default but this allows the code section to be
    randomly located as well.

    On an AMD64 processor where a library was not compiled with -fPIC, this will cause an error
    such as: "relocation R_X86_64_32 against `......' can not be used when making a shared object;"

    To test that you have built PIE executable, install scanelf, part of paxutils, and use:

    	scanelf -e ./src/neuraid

    The output should contain:

     TYPE
    ET_DYN

* Non-executable Stack
    If the stack is executable then trivial stack based buffer overflow exploits are possible if
    vulnerable buffers are found. By default, neurai should be built with a non-executable stack
    but if one of the libraries it uses asks for an executable stack or someone makes a mistake
    and uses a compiler extension which requires an executable stack, it will silently build an
    executable without the non-executable stack protection.

    To verify that the stack is non-executable after compiling use:
    `scanelf -e ./src/neuraid`

    the output should contain:
	STK/REL/PTL
	RW- R-- RW-

    The STK RW- means that the stack is readable and writeable but not executable.

Disable-wallet mode
--------------------
When the intention is to run only a P2P node without a wallet, neurai may be compiled in
disable-wallet mode with:

    ./configure --disable-wallet

In this case there is no dependency on Berkeley DB 4.8.

Mining is also possible in disable-wallet mode, but only using the `getblocktemplate` RPC
call not `getwork`.

Additional Configure Flags
--------------------------
A list of additional configure flags can be displayed with:

    ./configure --help


Setup and Build Example: Arch Linux
-----------------------------------
This example lists the steps necessary to setup and build a command line only, non-wallet distribution of the latest changes on Arch Linux:

    pacman -S git base-devel boost libevent python cmake openssl
    git clone https://github.com/NeuraiProject/Neurai.git
    cd Neurai/
    # build and install liboqs 0.16.0 first (see "liboqs" above)
    ./autogen.sh
    ./configure --disable-wallet --without-gui --without-miniupnpc
    make check

Note:
Enabling wallet support requires either compiling against a Berkeley DB newer than 4.8 (package `db`) using `--with-incompatible-bdb`,
or building and depending on a local version of Berkeley DB 4.8.
As mentioned above, when maintaining portability of the wallet between the standard Neurai distributions and independently built
node software is desired, Berkeley DB 4.8 must be used.


ARM Cross-compilation
-------------------
These steps can be performed on, for example, an Ubuntu VM. The depends system
will also work on other Linux distributions, however the commands for
installing the toolchain will be different.

Make sure you install the build requirements mentioned above.
Then, install the toolchain and curl:

    sudo apt-get install g++-aarch64-linux-gnu curl

To build executables for 64-bit ARM (32-bit ARM is not supported: `configure`
accepts only x86-64 and ARM64 for the NIP-018 `mcl` backend):

    cd depends
    make HOST=aarch64-linux-gnu NO_QT=1
    cd ..
    ./autogen.sh
    ./configure --prefix=$PWD/depends/aarch64-linux-gnu --enable-glibc-back-compat --enable-reduce-exports LDFLAGS=-static-libstdc++
    make


For further documentation on the depends system see [README.md](../depends/README.md) in the depends directory.

FreeBSD and OpenBSD are not tested by the maintainers and have no build notes.
