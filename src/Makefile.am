# Copyright (c) 2013-2016 The Bitcoin Core developers
# Copyright (c) 2019-2022 The Ravencoin developers
# Copyright (c) 2023- The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

DIST_SUBDIRS = secp256k1 univalue

AM_LDFLAGS = $(PTHREAD_CFLAGS) $(LIBTOOL_LDFLAGS) $(HARDENED_LDFLAGS)
AM_CXXFLAGS = $(HARDENED_CXXFLAGS) $(ERROR_CXXFLAGS)
AM_CPPFLAGS = $(HARDENED_CPPFLAGS)
EXTRA_LIBRARIES =

if EMBEDDED_UNIVALUE
LIBUNIVALUE = univalue/libunivalue.la

$(LIBUNIVALUE): $(wildcard univalue/lib/*) $(wildcard univalue/include/*)
	$(AM_V_at)$(MAKE) $(AM_MAKEFLAGS) -C $(@D) $(@F)
else
LIBUNIVALUE = $(UNIVALUE_LIBS)
endif

NEURAI_INCLUDES=-I$(builddir) -I$(builddir)/obj $(BDB_CPPFLAGS) $(BOOST_CPPFLAGS) $(LEVELDB_CPPFLAGS) $(CRYPTO_CFLAGS) $(SSL_CFLAGS)

NEURAI_INCLUDES += -I$(srcdir)/secp256k1/include
NEURAI_INCLUDES += $(UNIVALUE_CFLAGS)

LIBNEURAI_SERVER=libneurai_server.a
LIBNEURAI_COMMON=libneurai_common.a
LIBNEURAI_CONSENSUS=libneurai_consensus.a
LIBNEURAI_CLI=libneurai_cli.a
LIBNEURAI_UTIL=libneurai_util.a
LIBNEURAI_CRYPTO=crypto/libneurai_crypto.a crypto/libneurai_mcl.a
LIBNEURAIQT=qt/libneuraiqt.a
LIBSECP256K1=secp256k1/libsecp256k1.la

if ENABLE_ZMQ
LIBNEURAI_ZMQ=libneurai_zmq.a
endif
if BUILD_NEURAI_LIBS
LIBNEURAICONSENSUS=libneuraiconsensus.la
endif
if ENABLE_WALLET
LIBNEURAI_WALLET=libneurai_wallet.a
LIBNEURAI_PRIVACY=privacy/libneurai_privacy.a privacy/libneurai_privacy_prover.a
endif

$(LIBSECP256K1): $(wildcard secp256k1/src/*) $(wildcard secp256k1/include/*)
	$(AM_V_at)$(MAKE) $(AM_MAKEFLAGS) -C $(@D) $(@F)

# Make is not made aware of per-object dependencies to avoid limiting building parallelization
# But to build the less dependent modules first, we manually select their order here:
EXTRA_LIBRARIES += \
  $(LIBNEURAI_CRYPTO) \
  $(LIBNEURAI_UTIL) \
  $(LIBNEURAI_COMMON) \
  $(LIBNEURAI_CONSENSUS) \
  $(LIBNEURAI_SERVER) \
  $(LIBNEURAI_CLI) \
  $(LIBNEURAI_WALLET) \
  $(LIBNEURAI_PRIVACY) \
  $(LIBNEURAI_ZMQ)

lib_LTLIBRARIES = $(LIBNEURAICONSENSUS)

bin_PROGRAMS =
noinst_PROGRAMS =
TESTS =
BENCHMARKS =

if BUILD_NEURAID
  bin_PROGRAMS += neuraid
endif

if BUILD_NEURAI_CLI
  bin_PROGRAMS += neurai-cli
endif

if BUILD_NEURAI_TX
  bin_PROGRAMS += neurai-tx
endif

.PHONY: FORCE check-symbols check-security
# Neurai #
NEURAI_CORE_H = \
  addrdb.h \
  addressindex.h \
  algo/sph_groestl.h \
  algo/sph_types.h \
  algo/sph_blake.h \
  algo/sph_bmw.h \
  algo/sph_jh.h \
  algo/sph_keccak.h \
  algo/sph_skein.h \
  algo/sph_luffa.h \
  algo/sph_cubehash.h \
  algo/sph_simd.h \
  algo/sph_echo.h \
  algo/sph_shavite.h \
  algo/sph_sha2.h \
  algo/sph_haval.h \
  algo/sph_tiger.h \
  algo/lyra2.h \
  algo/sponge.h \
  algo/gost_streebog.h \
  algo/groestl.c \
  algo/blake.c \
  algo/bmw.c \
  algo/cubehash.c \
  algo/echo.c \
  algo/jh.c \
  algo/keccak.c \
  algo/luffa.c \
  algo/shavite.c \
  algo/simd.c \
  algo/skein.c \
  algo/hamsi.c \
  algo/whirlpool.c \
  algo/shabal.c \
  algo/fugue.c \
  algo/sha2.c \
  algo/extra.c \
  algo/extra.h \
  algo/sph_sha2big.c \
  algo/haval.c \
  algo/tiger.cpp \
  algo/lyra2.cpp \
  algo/sponge.cpp \
  algo/sph_sha2.c \
  algo/gost_streebog.c \
  spentindex.h \
  pubkeyindex.h \
  timestampindex.h \
  addrman.h \
  assets/assets.h \
  assets/assetdb.h \
  assets/assettypes.h \
  assets/messages.h \
  assets/myassetsdb.h \
  assets/restricteddb.h \
  assets/snapshotrequestdb.h \
  assets/assetsnapshotdb.h \
  assets/rewards.h \
  base58.h \
  bech32.h \
  bloom.h \
  blockencodings.h \
  chain.h \
  chainparams.h \
  chainparamsanchors.h \
  chainparamsbase.h \
  chainparamsseeds.h \
  checkpoints.h \
  checkqueue.h \
  clientversion.h \
  coins.h \
  compat.h \
  compat/byteswap.h \
  compat/endian.h \
  compat/sanity.h \
  compressor.h \
  consensus/consensus.h \
  consensus/tx_verify.h \
  core_io.h \
  core_memusage.h \
  cuckoocache.h \
  fs.h \
  httprpc.h \
  httpserver.h \
  indirectmap.h \
  init.h \
  key.h \
  keystore.h \
  dbwrapper.h \
  limitedmap.h \
  memusage.h \
  merkleblock.h \
  miner.h \
  net.h \
  net_processing.h \
  netaddress.h \
  netbase.h \
  netmessagemaker.h \
  noui.h \
  policy/feerate.h \
  policy/fees.h \
  policy/policy.h \
  pow.h \
  protocol.h \
  random.h \
  reverse_iterator.h \
  reverselock.h \
  rpc/blockchain.h \
  rpc/client.h \
  rpc/mining.h \
  rpc/protocol.h \
  rpc/safemode.h \
  rpc/server.h \
  rpc/register.h \
  scheduler.h \
  script/sigcache.h \
  script/sign.h \
  script/standard.h \
  channelmessageindex.h \
  privacypoolindex.h \
  privacypoolrows.h \
  silentpaymentindex.h \
  silentpayments.h \
  script/ismine.h \
  streams.h \
  support/allocators/secure.h \
  support/allocators/zeroafterfree.h \
  support/cleanse.h \
  support/events.h \
  support/lockedpool.h \
  sync.h \
  threadsafety.h \
  threadinterrupt.h \
  timedata.h \
  torcontrol.h \
  txdb.h \
  txmempool.h \
  depinmsgpool.h \
  depinchallenge.h \
  depinrpc.h \
  depinmembership.h \
  depinpoolkey.h \
  depinecies.h \
  depinaddress.h \
  depinkem.h \
  depinkemindex.h \
  depinpq.h \
  depinserialization.h \
  depinmcpclient.h \
  depinmcpworker.h \
  ui_interface.h \
  undo.h \
  util.h \
  utilmoneystr.h \
  utiltime.h \
  validation.h \
  validationinterface.h \
  versionbits.h \
  wallet/coincontrol.h \
  wallet/crypter.h \
  wallet/db.h \
  wallet/fees.h \
  wallet/init.h \
  wallet/depinkemwallet.h \
  wallet/depinpoolkeyload.h \
  wallet/rpcwallet.h \
  wallet/wallet.h \
  wallet/walletdb.h \
  wallet/bip39.h \
  wallet/bip39_english.h \
  warnings.h \
  zmq/zmqabstractnotifier.h \
  zmq/zmqconfig.h\
  zmq/zmqnotificationinterface.h \
  zmq/zmqpublishnotifier.h


obj/build.h: FORCE
	@$(MKDIR_P) $(builddir)/obj
	@$(top_srcdir)/share/genbuild.sh "$(abs_top_builddir)/src/obj/build.h" \
	  "$(abs_top_srcdir)"
libneurai_util_a-clientversion.$(OBJEXT): obj/build.h

# server: shared between neuraid and neurai-qt
libneurai_server_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES) $(MINIUPNPC_CPPFLAGS) $(EVENT_CFLAGS) $(EVENT_PTHREADS_CFLAGS)
libneurai_server_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_server_a_SOURCES = \
  addrdb.cpp \
  addrman.cpp \
  bloom.cpp \
  blockencodings.cpp \
  chain.cpp \
  checkpoints.cpp \
  consensus/consensus.cpp \
  consensus/tx_verify.cpp \
  httprpc.cpp \
  httpserver.cpp \
  init.cpp \
  dbwrapper.cpp \
  merkleblock.cpp \
  miner.cpp \
  net.cpp \
  net_processing.cpp \
  header_verification.cpp \
  header_verification.h \
  noui.cpp \
  assets/assets.cpp \
  assets/assetdb.cpp \
  coins_server.cpp \
  assets/messages.cpp \
  assets/myassetsdb.cpp \
  assets/restricteddb.cpp \
  assets/snapshotrequestdb.cpp \
  assets/assetsnapshotdb.cpp \
  assets/rewards.cpp \
  policy/fees.cpp \
  policy/policy.cpp \
  pow.cpp \
  rest.cpp \
  rpc/assets.cpp \
  rpc/blockchain.cpp \
  rpc/messages.cpp \
  rpc/depin.cpp \
  rpc/mining.cpp \
  rpc/misc.cpp \
  rpc/net.cpp \
  rpc/privacypool.cpp \
  rpc/rawtransaction.cpp \
  rpc/rewards.cpp \
  rpc/safemode.cpp \
  rpc/server.cpp \
  rpc/silentpaymentindex.cpp \
  script/sigcache.cpp \
  script/ismine.cpp \
  channelmessageindex.cpp \
  privacypoolindex.cpp \
  privacypoolrows.cpp \
  silentpaymentindex.cpp \
  timedata.cpp \
  torcontrol.cpp \
  txdb.cpp \
  txmempool.cpp \
  depinmsgpool.cpp \
  depinstate.cpp \
  depinchallenge.cpp \
  depinrpc.cpp \
  depinmembership.cpp \
  depinpoolkey.cpp \
  depinecies.cpp \
  depinaddress.cpp \
  depinkem.cpp \
  depinkemindex.cpp \
  depinpq.cpp \
  depinmcpclient.cpp \
  depinmcpworker.cpp \
  ui_interface.cpp \
  validation.cpp \
  validationinterface.cpp \
  versionbits.cpp \
  $(NEURAI_CORE_H)

if ENABLE_ZMQ
libneurai_zmq_a_CPPFLAGS = $(NEURAI_INCLUDES) $(ZMQ_CFLAGS)
libneurai_zmq_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_zmq_a_SOURCES = \
  zmq/zmqabstractnotifier.cpp \
  zmq/zmqnotificationinterface.cpp \
  zmq/zmqpublishnotifier.cpp
endif


# wallet: shared between neuraid and neurai-qt, but only linked
# when wallet enabled
libneurai_wallet_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
libneurai_wallet_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_wallet_a_SOURCES = \
  wallet/crypter.cpp \
  wallet/db.cpp \
  wallet/fees.cpp \
  wallet/init.cpp \
  wallet/depinkemwallet.cpp \
  wallet/depinpoolkeyload.cpp \
  wallet/rpcdump.cpp \
  wallet/rpcsilentpayments.cpp \
  wallet/rpcwallet.cpp \
  wallet/silentpayments_wallet.cpp \
  wallet/wallet.cpp \
  wallet/walletdb.cpp \
  wallet/bip39.cpp \
  $(NEURAI_CORE_H)

# privacy pool client (C6 XNA): wallet-side proving, scanning and transaction
# construction for the Qt wallet. Not used by consensus.
privacy_libneurai_privacy_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
privacy_libneurai_privacy_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
privacy_libneurai_privacy_a_CFLAGS = $(AM_CFLAGS) $(PIE_FLAGS)
privacy_libneurai_privacy_a_SOURCES = \
  monocypher/monocypher.c \
  monocypher/monocypher.h \
  privacy/c6_chain.cpp \
  privacy/c6_config.cpp \
  privacy/c6_config.h \
  privacy/c6_ops.cpp \
  privacy/c6_ops.h \
  privacy/c6_scan.cpp \
  privacy/c6_scan.h \
  privacy/c6_wallet.cpp \
  privacy/c6_wallet.h \
  privacy/c6_world.cpp \
  privacy/c6_world.h \
  privacy/c7.cpp \
  privacy/c7.h \
  privacy/circom_witness.cpp \
  privacy/circom_witness.h \
  privacy/notes.cpp \
  privacy/notes.h \
  privacy/nzk.cpp \
  privacy/nzk.h \
  privacy/primitives.cpp \
  privacy/primitives.h \
  privacy/publication.cpp \
  privacy/publication.h \
  wasm3/m3_api_defs.h \
  wasm3/m3_bind.c \
  wasm3/m3_bind.h \
  wasm3/m3_code.c \
  wasm3/m3_code.h \
  wasm3/m3_compile.c \
  wasm3/m3_compile.h \
  wasm3/m3_config.h \
  wasm3/m3_config_platforms.h \
  wasm3/m3_core.c \
  wasm3/m3_core.h \
  wasm3/m3_emit.c \
  wasm3/m3_emit.h \
  wasm3/m3_env.c \
  wasm3/m3_env.h \
  wasm3/m3_exception.h \
  wasm3/m3_exec.c \
  wasm3/m3_exec.h \
  wasm3/m3_exec_defs.h \
  wasm3/m3_function.c \
  wasm3/m3_function.h \
  wasm3/m3_info.c \
  wasm3/m3_info.h \
  wasm3/m3_math_utils.h \
  wasm3/m3_module.c \
  wasm3/m3_optimize.c \
  wasm3/m3_parse.c \
  wasm3/wasm3.h \
  wasm3/wasm3_defs.h

# The Groth16 prover uses the pinned mcl backend with the same private
# namespaces and baseline flags as the consensus verifier.
privacy_libneurai_privacy_prover_a_CPPFLAGS = $(crypto_libneurai_mcl_a_CPPFLAGS) $(NEURAI_INCLUDES)
privacy_libneurai_privacy_prover_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS) $(MCL_BASELINE_CXXFLAGS)
privacy_libneurai_privacy_prover_a_SOURCES = \
  privacy/groth16_prover.cpp \
  privacy/groth16_prover.h

# crypto primitives library
#
# NIP-034a: force BLAKE3 to its portable code path. Disables every
# SIMD specialisation (SSE2/SSE4.1/AVX2/AVX512/NEON) in the vendored
# upstream src/crypto/blake3/. The portable path matches the
# upstream KAT vectors bit-exactly and keeps the consensus build
# reproducible across compiler / target arch combinations. The
# defines are only consumed by the BLAKE3 sources; harmless for
# the other crypto files in this archive.
crypto_libneurai_crypto_a_CPPFLAGS = $(AM_CPPFLAGS) \
    -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 \
    -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 \
    -DBLAKE3_USE_NEON=0
crypto_libneurai_crypto_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
crypto_libneurai_crypto_a_SOURCES = \
  script/execution_status.h \
  crypto/backend_error.h \
  crypto/aes.cpp \
  crypto/aes.h \
  crypto/chacha20.h \
  crypto/chacha20.cpp \
  crypto/common.h \
  crypto/hmac_sha256.cpp \
  crypto/hmac_sha256.h \
  crypto/hkdf_sha512.cpp \
  crypto/hkdf_sha512.h \
  crypto/hmac_sha512.cpp \
  crypto/hmac_sha512.h \
  crypto/ripemd160.cpp \
  crypto/sha1.cpp \
  crypto/sha1.h \
  crypto/sha256.cpp \
  crypto/sha256.h \
  crypto/sha512.h \
  crypto/sha512.cpp \
  crypto/keccak256.h \
  crypto/keccak256.cpp \
  crypto/blake2b.h \
  crypto/blake2b.cpp \
  crypto/sha512_wrap.h \
  crypto/sha512_wrap.cpp \
  crypto/sha3_256.h \
  crypto/sha3_256.cpp \
  crypto/blake3_wrap.h \
  crypto/blake3_wrap.cpp \
  crypto/blake3/blake3.c \
  crypto/blake3/blake3.h \
  crypto/blake3/blake3_impl.h \
  crypto/blake3/blake3_dispatch.c \
  crypto/blake3/blake3_portable.c \
  crypto/poseidon_bn254.h \
  crypto/poseidon_bn254.cpp \
  crypto/poseidon_bn254_constants.h \
  crypto/public_tree_transition.h \
  crypto/public_tree_transition.cpp \
  crypto/portable_tree_transition.cpp \
  crypto/ed25519.h \
  crypto/ed25519.cpp \
  crypto/ed25519/compat.h \
  crypto/ed25519/ref10_types.h \
  crypto/ed25519/ref10_fe_51_inline.h \
  crypto/ed25519/ref10.c \
  crypto/ed25519/fe_51/fe.h \
  crypto/ed25519/fe_51/constants.h \
  crypto/ed25519/fe_51/base.h \
  crypto/ed25519/fe_51/base2.h \
  crypto/p256.h \
  crypto/p256.cpp \
  crypto/p256/fiat/p256_32.h \
  crypto/p256/fiat/p256_64.h \
  crypto/p256/fiat/p256_scalar_32.h \
  crypto/p256/fiat/p256_scalar_64.h \
  crypto/epoch_context_cache.cpp \
  crypto/epoch_context_cache.h \
  crypto/ethash/include/ethash/ethash.h \
  crypto/ethash/include/ethash/ethash.hpp \
  crypto/ethash/include/ethash/hash_types.h \
  crypto/ethash/include/ethash/hash_types.hpp \
  crypto/ethash/include/ethash/keccak.h \
  crypto/ethash/include/ethash/keccak.hpp \
  crypto/ethash/include/ethash/progpow.hpp \
  crypto/ethash/include/ethash/version.h \
  crypto/ethash/lib/ethash/bit_manipulation.h \
  crypto/ethash/lib/ethash/builtins.h \
  crypto/ethash/lib/ethash/endianness.hpp \
  crypto/ethash/lib/ethash/ethash.cpp \
  crypto/ethash/lib/ethash/ethash-internal.hpp \
  crypto/ethash/lib/ethash/kiss99.hpp \
  crypto/ethash/lib/ethash/managed.cpp \
  crypto/ethash/lib/ethash/primes.c \
  crypto/ethash/lib/ethash/primes.h \
  crypto/ethash/lib/ethash/progpow.cpp \
  crypto/ethash/lib/keccak/keccak.c \
  crypto/ethash/lib/keccak/keccakf1600.c \
  crypto/ethash/lib/keccak/keccakf800.c \
  crypto/ethash/lib/support/attributes.h \
  crypto/ethash/helpers.hpp \
  crypto/ethash/progpow_test_vectors.hpp

if USE_ASM
crypto_libneurai_crypto_a_SOURCES += crypto/sha256_sse4.cpp
endif

# consensus: shared between all executables that validate any consensus rules.
libneurai_consensus_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
libneurai_consensus_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_consensus_a_SOURCES = \
  amount.h \
  arith_uint256.cpp \
  arith_uint256.h \
  consensus/merkle.cpp \
  consensus/merkle.h \
  consensus/params.h \
  consensus/validation.h \
  hash.cpp \
  hash.h \
  header_anchors.cpp \
  header_anchors.h \
  prevector.h \
  primitives/block.cpp \
  primitives/block.h \
  primitives/transaction.cpp \
  primitives/transaction.h \
  pubkey.cpp \
  pubkey.h \
  script/neuraiconsensus.cpp \
  script/assetauth.cpp \
  script/assetauth.h \
  script/interpreter.cpp \
  script/interpreter.h \
  script/verify_flags.h \
  script/script.cpp \
  script/script.h \
  script/script_error.cpp \
  script/script_error.h \
  script/merkle_inclusion.cpp \
  script/merkle_inclusion.h \
  serialize.h \
  support/cleanse.h \
  support/cleanse.cpp \
  tinyformat.h \
  uint256.cpp \
  uint256.h \
  utilstrencodings.cpp \
  utilstrencodings.h \
  version.h \
  LibBoolEE.cpp \
  LibBoolEE.h \
  $(NEURAI_CORE_H)

# common: shared between neuraid, and neurai-qt and non-server tools
libneurai_common_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
libneurai_common_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_common_a_SOURCES = \
  arith_uint256.cpp \
  consensus/merkle.cpp \
  crypto/mlkem.cpp \
  crypto/mlkem.h \
  crypto/pq_sanity.cpp \
  crypto/pq_sanity.h \
  base58.cpp \
  bech32.cpp \
  chainparams.cpp \
  coins.cpp \
  compressor.cpp \
  core_read.cpp \
  core_write.cpp \
  key.cpp \
  keystore.cpp \
  netaddress.cpp \
  netbase.cpp \
  policy/feerate.cpp \
  protocol.cpp \
  scheduler.cpp \
  script/sign.cpp \
  script/standard.cpp \
  silentpayments.cpp \
  warnings.cpp \
  assets/assets_fromscript.cpp \
  assets/assettypes.cpp \
  $(NEURAI_CORE_H)

# util: shared between all executables.
# This library *must* be included to make sure that the glibc
# backward-compatibility objects and their sanity checks are linked.
libneurai_util_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
libneurai_util_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_util_a_SOURCES = \
  support/lockedpool.cpp \
  chainparamsbase.cpp \
  clientversion.cpp \
  compat/glibc_sanity.cpp \
  compat/glibcxx_sanity.cpp \
  fs.cpp \
  random.cpp \
  rpc/protocol.cpp \
  support/cleanse.cpp \
  sync.cpp \
  threadinterrupt.cpp \
  util.cpp \
  utilmoneystr.cpp \
  utilstrencodings.cpp \
  utiltime.cpp \
  $(NEURAI_CORE_H)

if GLIBC_BACK_COMPAT
libneurai_util_a_SOURCES += compat/glibc_compat.cpp
AM_LDFLAGS += $(COMPAT_LDFLAGS)
endif

# cli: shared between neurai-cli and neurai-qt
libneurai_cli_a_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
libneurai_cli_a_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
libneurai_cli_a_SOURCES = \
  rpc/client.cpp \
  $(NEURAI_CORE_H)

nodist_libneurai_util_a_SOURCES = $(srcdir)/obj/build.h
#

# neuraid binary #
neuraid_SOURCES = neuraid.cpp
neuraid_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
neuraid_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
neuraid_LDFLAGS = $(RELDFLAGS) $(AM_LDFLAGS) $(LIBTOOL_APP_LDFLAGS)

if TARGET_WINDOWS
neuraid_SOURCES += neuraid-res.rc
endif

neuraid_LDADD = \
  $(LIBNEURAI_SERVER) \
  $(LIBNEURAI_COMMON) \
  $(LIBUNIVALUE) \
  $(LIBNEURAI_UTIL) \
  $(LIBNEURAI_WALLET) \
  $(LIBNEURAI_ZMQ) \
  $(LIBNEURAI_CONSENSUS) \
  $(LIBNEURAI_CRYPTO) \
  $(LIBLEVELDB) \
  $(LIBLEVELDB_SSE42) \
  $(LIBMEMENV) \
  $(LIBSECP256K1)

neuraid_LDADD += $(BOOST_LIBS) $(BDB_LIBS) $(SSL_LIBS) $(CRYPTO_LIBS) $(MINIUPNPC_LIBS) $(EVENT_PTHREADS_LIBS) $(EVENT_LIBS) $(ZMQ_LIBS) $(OQS_LIBS)

# neurai-cli binary #
neurai_cli_SOURCES = neurai-cli.cpp
neurai_cli_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES) $(EVENT_CFLAGS)
neurai_cli_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
neurai_cli_LDFLAGS = $(RELDFLAGS) $(AM_LDFLAGS) $(LIBTOOL_APP_LDFLAGS)

if TARGET_WINDOWS
neurai_cli_SOURCES += neurai-cli-res.rc
endif

neurai_cli_LDADD = \
  $(LIBNEURAI_CLI) \
  $(LIBUNIVALUE) \
  $(LIBNEURAI_UTIL) \
  $(LIBNEURAI_CRYPTO)

neurai_cli_LDADD += $(BOOST_LIBS) $(SSL_LIBS) $(CRYPTO_LIBS) $(EVENT_LIBS) $(OQS_LIBS)
#

# neurai-tx binary #
neurai_tx_SOURCES = neurai-tx.cpp server_stubs.cpp
neurai_tx_CPPFLAGS = $(AM_CPPFLAGS) $(NEURAI_INCLUDES)
neurai_tx_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)
neurai_tx_LDFLAGS = $(RELDFLAGS) $(AM_LDFLAGS) $(LIBTOOL_APP_LDFLAGS)

if TARGET_WINDOWS
neurai_tx_SOURCES += neurai-tx-res.rc
endif

neurai_tx_LDADD = \
  $(LIBUNIVALUE) \
  $(LIBNEURAI_COMMON) \
  $(LIBNEURAI_UTIL) \
  $(LIBNEURAI_CONSENSUS) \
  $(LIBNEURAI_COMMON) \
  $(LIBNEURAI_CRYPTO) \
  $(LIBSECP256K1)

neurai_tx_LDADD += $(BOOST_LIBS) $(CRYPTO_LIBS) $(OQS_LIBS)
#

# neuraiconsensus library #
if BUILD_NEURAI_LIBS
include_HEADERS = script/neuraiconsensus.h
libneuraiconsensus_la_SOURCES = $(crypto_libneurai_crypto_a_SOURCES) $(libneurai_consensus_a_SOURCES)

if GLIBC_BACK_COMPAT
  libneuraiconsensus_la_SOURCES += compat/glibc_compat.cpp
endif

libneuraiconsensus_la_LDFLAGS = $(AM_LDFLAGS) -no-undefined $(RELDFLAGS)
libneuraiconsensus_la_LIBADD = crypto/libneurai_mcl.a $(LIBSECP256K1) $(BOOST_LIBS)
libneuraiconsensus_la_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/obj -I$(srcdir)/secp256k1/include -DBUILD_NEURAI_INTERNAL
libneuraiconsensus_la_CXXFLAGS = $(AM_CXXFLAGS) $(PIE_FLAGS)

endif
#

CTAES_DIST =  crypto/ctaes/bench.c
CTAES_DIST += crypto/ctaes/ctaes.c
CTAES_DIST += crypto/ctaes/ctaes.h
CTAES_DIST += crypto/ctaes/README.md
CTAES_DIST += crypto/ctaes/test.c

CLEANFILES = $(EXTRA_LIBRARIES)

CLEANFILES += *.gcda *.gcno
CLEANFILES += compat/*.gcda compat/*.gcno
CLEANFILES += consensus/*.gcda consensus/*.gcno
CLEANFILES += crypto/*.gcda crypto/*.gcno
CLEANFILES += policy/*.gcda policy/*.gcno
CLEANFILES += primitives/*.gcda primitives/*.gcno
CLEANFILES += script/*.gcda script/*.gcno
CLEANFILES += support/*.gcda support/*.gcno
CLEANFILES += univalue/*.gcda univalue/*.gcno
CLEANFILES += wallet/*.gcda wallet/*.gcno
CLEANFILES += wallet/test/*.gcda wallet/test/*.gcno
CLEANFILES += zmq/*.gcda zmq/*.gcno
CLEANFILES += obj/build.h

EXTRA_DIST = $(CTAES_DIST)
EXTRA_DIST += monocypher/LICENCE.md monocypher/README.neurai.md wasm3/LICENSE wasm3/README.neurai.md
EXTRA_DIST += qrkude/LICENSE qrkude/NOTICE qrkude/README.neurai.md


config/neurai-config.h: config/stamp-h1
	@$(MAKE) -C $(top_builddir) $(subdir)/$(@)
config/stamp-h1: $(top_srcdir)/$(subdir)/config/neurai-config.h.in $(top_builddir)/config.status
	$(AM_V_at)$(MAKE) -C $(top_builddir) $(subdir)/$(@)
$(top_srcdir)/$(subdir)/config/neurai-config.h.in:  $(am__configure_deps)
	$(AM_V_at)$(MAKE) -C $(top_srcdir) $(subdir)/config/neurai-config.h.in

clean-local:
	-$(MAKE) -C secp256k1 clean
	-$(MAKE) -C univalue clean
	-rm -f leveldb/*/*.gcda leveldb/*/*.gcno leveldb/helpers/memenv/*.gcda leveldb/helpers/memenv/*.gcno
	-rm -f config.h
	-rm -rf test/__pycache__

.rc.o:
	@test -f $(WINDRES)
	## FIXME: How to get the appropriate modulename_CPPFLAGS in here?
	$(AM_V_GEN) $(WINDRES) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES) $(CPPFLAGS) -DWINDRES_PREPROC -i $< -o $@

check-symbols: $(bin_PROGRAMS)
if GLIBC_BACK_COMPAT
	@echo "Checking glibc back compat..."
	$(AM_V_at) READELF=$(READELF) CPPFILT=$(CPPFILT) $(top_srcdir)/contrib/devtools/symbol-check.py < $(bin_PROGRAMS)
endif

check-security: $(bin_PROGRAMS)
if HARDEN
	@echo "Checking binary security..."
	$(AM_V_at) READELF=$(READELF) OBJDUMP=$(OBJDUMP) $(top_srcdir)/contrib/devtools/security-check.py < $(bin_PROGRAMS)
endif

%.pb.cc %.pb.h: %.proto
	@test -f $(PROTOC)
	$(AM_V_GEN) $(PROTOC) --cpp_out=$(@D) --proto_path=$(<D) $<

if EMBEDDED_LEVELDB
include Makefile.leveldb.include
endif

if ENABLE_TESTS
include Makefile.test.include
endif

if ENABLE_BENCH
include Makefile.bench.include
endif

if ENABLE_QT
include Makefile.qt.include
endif

if ENABLE_QT_TESTS
include Makefile.qttest.include
endif

include Makefile.mcl.include
