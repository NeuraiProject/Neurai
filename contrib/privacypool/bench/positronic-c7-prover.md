# C7 on Positronic · Local proof generation

December 12, 2026 · Branch `positronic-upgrade-v1` · Baseline `60719f9` · Profile `C7-XNA-TEST-v1`

We recommend keeping Groth16 proof generation on the desktop wallet using BN254. Running four field operations in native code accounts for most of the time savings. The wallet still uses the published circuit, compares the public signals with the requested operation and performs a final check with the node's verifier. The history server never needs the note, spending key or witness.

## Baseline comparison

The benchmark ran in Docker with external networking disabled on Linux x86-64, with 32 logical CPUs available. The Positronic build used an effective optimization level of `-O1`. We alternated the order of the two executables over seven rounds. Each process used freshly generated test notes for a 400 XNA deposit and two alternative spends. The tables report the median of each column. Each operation's total covers witness generation, proof generation and verification, measured before transaction construction.

| Operation | Witness, baseline → revised | Groth16, baseline → revised | Verification, baseline → revised | Total, baseline → revised |
| --- | ---: | ---: | ---: | ---: |
| Deposit | 688 → 54 ms | 274 → 143 ms | 4.4 → 4.0 ms | 965 → 200 ms |
| T2 transfer | 1,776 → 155 ms | 678 → 390 ms | 5.2 → 5.0 ms | 2,472 → 551 ms |
| Partial withdrawal | 1,469 → 134 ms | 647 → 352 ms | 4.7 → 4.3 ms | 2,121 → 490 ms |

| Full process with all three operations | Baseline | Revised |
| --- | ---: | ---: |
| Wall time | 5.734 s | 1.422 s |
| CPU time across all threads | 9.065 s | 6.104 s |
| Peak resident memory | 122,772 KiB | 117,212 KiB |

The full process also reads and verifies the artifacts, prepares the operations, builds the transactions and replays their effects locally. Timings exclude signing, relay, mining and confirmations. The two executables run equivalent cases with fresh randomness. A separate differential test uses identical inputs to compare every element of each witness.

## What we tested

1. **Witness generation.** The internal addition, subtraction, multiplication and squaring routines in the wallet's five WASM files use the same Montgomery representation as Neurai's Poseidon scalar field. On little-endian systems, the wallet enables native operations only when the SHA-256 digest of the entire file matches a supported module. It checks each function signature and the bounds of every read and write. Reading both operands before writing the result supports in-place calls. The rest of the program runs in wasm3, which also provides a fully interpreted reference implementation.
2. **Module selection.** The wallet still checks the pool identity and artifact bundle. A different file cannot use native acceleration even if it retains the same function names. If binding a supported module fails, the operation stops before the wallet supplies private inputs. The binding uses an internal function in wasm3 v0.5.0. After updating wasm3 or changing circuits, recheck the interface and repeat the full comparison before expanding the list of supported modules. J2 remains interpreted. The wallet tested here prepares D, T1, T2, T3 and W.
3. **Groth16 proof generation.** The [Sapling prover](https://github.com/zcash/sapling-crypto/blob/main/src/prover.rs) uses Groth16 over BLS12-381. We studied how Bellman [handles sparse queries](https://github.com/zkcrypto/bellman/blob/main/groth16/src/prover.rs) and [selects serial or parallel FFTs](https://github.com/zkcrypto/bellman/blob/main/src/domain.rs). Neurai processes the three independent polynomials in parallel and combines inverse FFT normalization with the shift of the evaluation domain. It reuses the buffer for A to store H. The prover partitions multi-scalar multiplications according to the public circuit size.
4. **Choosing the level of parallelism.** We tested nine configurations over three exploratory rounds with accelerated witness generation. Batch time fell from 2.15 s with groups of 4,096 and serial transforms to 1.54 s with groups of 1,024 and parallel transforms. CPU time for this comparison rose from 5.54 to 6.90 s. Skipping identity points in the public proving key with groups of 1,024 took 1.55 s and required copying private scalars. We dropped that variant. Each phase still uses at most 16 workers, including the calling thread.
5. **Memory and validation.** The wallet wipes circuit input buffers when it releases them and clears the interpreter's linear memory and stack when it closes the instance. The prover wipes its main private vectors and the bytes used for blinding. It checks proving key dimensions before determining the domain exponent and calculates section lengths using 64-bit arithmetic.

### Systems with limited CPU availability

On Linux, the prover accounts for the process's effective CPU affinity. We compared the same optimization with and without this limit over three rounds per configuration. Other tests ran concurrently on the same host, so these results are indicative. CPU affinity and a container's CPU time quota are separate controls.

| CPUs allowed | Wall time without affinity adjustment | Wall time with adjustment | CPU time with adjustment |
| ---: | ---: | ---: | ---: |
| 1 | 4.729 s | 3.560 s | 3.560 s |
| 2 | 4.276 s | 3.462 s | 5.700 s |
| 4 | 2.676 s | 2.349 s | 5.969 s |

## Cryptographic checks

The [commands for reproducing the tests](README.md#c7-prover-comparison) require the public TEST artifacts. Extended mode runs the following checks.

- Compare 130,396 witness elements byte for byte between the interpreter and the accelerated implementation. The cases cover a deposit, T1, T2, T3, a partial withdrawal and a withdrawal without change. The two exact-spend cases use a note worth the payment plus the fee in a separate single-leaf tree independent of the deposit.
- Generate a second proof using the same witness and fresh blinding. Both proofs must pass Neurai's verifier and produce different bytes. Alter each of the 42 public signals across the six cases individually, then flip the reserved bit in each of the three points of each proof separately. Check that the verifier returns the expected rejection reason each time.
- Check that the wallet rejects an altered transaction intent, a non-canonical field input and six invalid combinations of proving key dimensions. Adding a custom WASM section changes the digest while preserving the executable code. This disables native substitution and preserves the interpreted result.

### Additional Docker tests

The following tests used temporary adapters in Docker. They ran separately from the reproducible benchmark in the repository.

- We checked 4,096 SHA-256-derived operand pairs and 100 boundary pairs against a reference implementation using arbitrary-precision integers. All 16,784 native results across the four operations matched the reference. To call the internal functions from V8, we added exports to in-memory copies of the modules. All 251,760 comparisons matched across five modules and three output positions, including both input locations.
- snarkjs 0.7.6 extracted the verification keys from the zkey files and verified all six proofs using their affine coordinates and public signals. It rejected all six cases after we modified the first public signal. Neurai's verifier checked the compressed 128-byte representation.
- Each operation produced five distinct proofs, four of them concurrently using the same input and proving key. All 30 passed verification. In all six cases, changing one byte of the deposit note or spending key caused the circuit checks to fail and left the proof output empty.
- On regtest, the node admitted the deposit, T2 transfer and withdrawal with a fee of 0.2 XNA. After T2 confirmed, the node rejected the conflicting spend. We invalidated the block, restarted the node, confirmed the withdrawal on the alternate branch and checked the compact history. A separate run created five instances, each requiring three transactions and three blocks.

The final build passed all 1,673 C++ test cases with extended mode enabled, nine functional tests covering the pool and activation, and the Qt 6.8.3 suites for Positronic and silent payments. We repeated the module selection and proof generation tests with ASan and UBSan enabled for the modified C++ translation units. All 200 checks passed. GCC 12.2 still warns about variable-length buffers in the MCL library that the stack protector does not cover.

## Limitations

Performance measurements cover x86-64 desktops. ARM performance and energy consumption remain unmeasured. Wiping buffers reduces the time sensitive data stays in memory. It does not cover CPU registers, internal library copies, paging or memory dumps. Constant-time execution has yet to be established. The field arithmetic and multi-scalar multiplication routines need a dedicated review for local side channels.

The optimization preserves the circuits, parameters, consensus rules and Positronic activation height. Anonymity set size, network metadata and the serialization of pool writes remain separate concerns. Mainnet deployment still requires an external review of the circuits and contract, verification of parameter provenance and a verifiable production artifact bundle. The keys used in this benchmark are for testing only.
