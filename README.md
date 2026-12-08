libsecp512k1
============

![Dependencies: None](https://img.shields.io/badge/dependencies-none-success)

High-performance high-assurance C library for digital signatures and other cryptographic primitives on the custom 512-bit GLV elliptic curve `secp512k1` ($y^2 = x^3 + 3$ over $\mathbb{F}_p$, $p = 2^{512} - 115401765$, providing ~256-bit classical security).

This library is a 512-bit port of `libsecp256k1` (and `libsecp384k1`), preserving its 1-to-1 constant-time architecture, algebraic formulas, and misuse-resistant API design while widening keys/hashes from 256-bit/SHA-256 to 512-bit/SHA-512. Because $\operatorname{SHA512}(\text{tag}) \parallel \operatorname{SHA512}(\text{tag})$ is $64 + 64 = 128$ bytes — exact alignment to a single `SHA-512` compression block — `TaggedHash512` restores 100% 1-block midstate isomorphism with `libsecp256k1`. See [doc/secp512k1_migration_plan.md](doc/secp512k1_migration_plan.md) for the deterministic NUMS curve derivation, ECPP primality certificates, SafeCurves security proofs, and module specifications.

Features:
* secp512k1 ECDSA signing/verification and key generation (64-byte keys, 128-byte compact / up to 137-byte X.690 DER signatures).
* Additive and multiplicative tweaking of secret/public keys.
* Serialization/parsing of secret keys, public keys (65-byte compressed / 129-byte uncompressed), and signatures.
* Constant time, constant memory access signing and public key generation.
* Derandomized ECDSA (via RFC6979-HMAC-SHA512 or with a caller provided function.)
* Very efficient implementation in portable C90 (with optional `__int128` 64-bit limb acceleration).
* Suitable for embedded systems.
* No runtime dependencies.
* Optional module for public key recovery.
* Optional module for ECDH key exchange (SHA-512).
* Optional module for 512-bit Schnorr signatures (`BIP0340-512`, 64-byte x-only pubkeys, 128-byte signatures) analogous to [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki).
* Optional module for 512-bit ElligatorSwift key exchange (128-byte encodings, `bip324_ellswift_xonly_ecdh_512`) analogous to [BIP-324](https://github.com/bitcoin/bips/blob/master/bip-0324.mediawiki).
* Optional module for 512-bit MuSig2 Schnorr multi-signatures (`MuSig-512` / `KeyAgg-512`) analogous to [BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki).
* Optional module for 512-bit Silent Payments sending and receiving (`BIP0352-512`, 68-byte outpoints) analogous to [BIP-352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki).

Implementation details
----------------------

* General
  * No runtime heap allocation.
  * Extensive testing infrastructure.
  * Structured to facilitate review and analysis.
  * Intended to be portable to any system with a C89 compiler and uint64_t support.
  * No use of floating types.
  * Expose only higher level interfaces to minimize the API surface and improve application security. ("Be difficult to use insecurely.")
* Field operations
  * Optimized implementation of arithmetic modulo the curve's field size ($2^{512} - \text{0x6E0E425}$).
    * Using 10 52-bit limbs (relying on `__int128` support in the compiler, 44-bit top limb).
    * Using 20 26-bit limbs (portable 32-bit fallback, 18-bit top limb).
* Scalar operations
  * Optimized implementation without data-dependent branches of arithmetic modulo the curve's prime order $n$.
    * Using 8 64-bit limbs (relying on `__int128` support in the compiler).
    * Using 16 32-bit limbs (portable 32-bit fallback).
* Modular inverses (both field elements and scalars) based on [safegcd](https://gcd.cr.yp.to/index.html) with half-delta 512-bit bounds (1180 / 1200 divsteps), and a variable-time variant (by Peter Dettman).
* Group operations
  * Point addition formula specifically simplified for the $j = 0$ curve equation ($y^2 = x^3 + 3$).
  * Use addition between points in Jacobian and affine coordinates where possible.
  * Use a unified addition/doubling formula where necessary to avoid data-dependent branches.
  * Point/x comparison without a field inversion by comparison in the Jacobian coordinate space.
* Point multiplication for verification (a*P + b*G).
  * Use wNAF notation for point multiplicands.
  * Use a much larger window for multiples of G, using precomputed multiples.
  * Use Shamir's trick to do the multiplication with the public key and the generator simultaneously.
  * Use secp512k1's efficiently-computable GLV endomorphism to split the P multiplicand into 2 ~256-bit ones.
* Point multiplication for signing
  * Use a precomputed table of multiples of powers of 16 multiplied with the generator, so general multiplication becomes a series of additions.
  * Intended to be completely free of timing sidechannels for secret-key operations (on reasonable hardware/toolchains)
    * Access the table with branch-free conditional moves so memory access is uniform.
    * No data-dependent branches
  * Optional runtime blinding which attempts to frustrate differential power analysis.
  * The precomputed tables add and eventually subtract points for which no known scalar (secret key) is known, preventing even an attacker with control over the secret key used to control the data internally.

Curve parameters and verification
---------------------------------

`secp512k1` is a Nothing-Up-My-Sleeve (NUMS) $j$-invariant $0$ GLV curve $y^2 = x^3 + 3$ over $\mathbb{F}_p$:

* Field prime: $p = 2^{512} - 115401765$ (`c = 0x6e0e425`, $p \equiv 7 \pmod{12}$)
* Group order: `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909` (prime, cofactor $h = 1$, ~254.70-bit Pollard-rho GLV security)
* Quadratic twist cofactor: $h' = 3$ (minimal for $j = 0, p \equiv 7 \pmod{12}$, `#E'(F_p) = 3 * q_twist`, ~253.91-bit twist security)
* Base point `G`: derived deterministically via `SHA-512("secp512k1 generator:0")` with even $y$-parity

To obtain the repository and independently verify all ECPP primality certificates, NUMS derivations, SafeCurves MOV/Cheon bounds, and GLV Babai bounds:

```
git clone https://github.com/callebtc/libsecp512k1
cd libsecp512k1
python3 tools/gen_secp512k1_params.py
python3 tools/verify_secp512k1_certs.py
```

Benchmarks
----------

Single-core average latency on an Apple M5 Max (`AppleClang 21.0 -O2`, portable C without assembly, default window/comb tables). Doubling from 256-bit (~128-bit security) to 512-bit (~256-bit security) theoretically costs $2^3 = 8.0\times$ per curve multiplication (and $(4/3)^3 \approx 2.37\times$ over 384-bit); `libsecp512k1`'s single-limb Crandall reduction, $a = 0$ group formulas, exact 1-block `TaggedHash512` midstates, and GLV endomorphism keep actual overhead to **3.3x–5.2x over `libsecp256k1`** (**1.5x–2.0x over `libsecp384k1`**):

| Operation | `libsecp256k1` (256-bit) | `libsecp384k1` (384-bit) | `libsecp512k1` (512-bit) | 512 / 384 | 512 / 256 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `ec_keygen` | 7.07 µs | 15.5 µs | 30.1 µs | 1.94x | 4.26x |
| `ecdsa_sign` | 11.1 µs | 20.9 µs | 36.6 µs | 1.75x | 3.30x |
| `ecdsa_verify` | 16.0 µs | 39.6 µs | 80.5 µs | 2.03x | 5.03x |
| `ecdsa_recover` | 15.4 µs | 40.3 µs | 77.4 µs | 1.92x | 5.03x |
| `schnorrsig_sign` | 7.79 µs | 16.4 µs | 31.5 µs | 1.92x | 4.04x |
| `schnorrsig_verify` | 15.1 µs | 39.2 µs | 75.6 µs | 1.93x | 5.01x |
| `ecdh` | 13.5 µs | 35.3 µs | 69.5 µs | 1.97x | 5.15x |
| `ellswift_encode` | 11.6 µs | 19.2 µs | 29.6 µs | 1.54x | 2.55x |
| `ellswift_decode` | 4.53 µs | 9.46 µs | 13.4 µs | 1.42x | 2.96x |
| `field_mul` | 8.89 ns | 13.7 ns | 21.1 ns | 1.54x | 2.37x |
| `scalar_mul` | 34.2 ns | 38.3 ns | 62.7 ns | 1.64x | 1.83x |
| `field_inverse` (SafeGCD) | 1.43 µs | 2.39 µs | 3.55 µs | 1.49x | 2.48x |

Building with Autotools
-----------------------

    $ ./autogen.sh       # Generate a ./configure script
    $ ./configure        # Generate a build system
    $ make               # Run the actual build process
    $ make check         # Run the test suite
    $ sudo make install  # Install the library into the system (optional)

To compile optional modules (such as Schnorr signatures), you need to run `./configure` with additional flags (such as `--enable-module-schnorrsig`). Run `./configure --help` to see the full list of available flags.

Building with CMake
-------------------

To maintain a pristine source tree, CMake encourages to perform an out-of-source build by using a separate dedicated build tree.

### Building on POSIX systems

    $ cmake -B build              # Generate a build system in subdirectory "build"
    $ cmake --build build         # Run the actual build process
    $ ctest --test-dir build      # Run the test suite
    $ sudo cmake --install build  # Install the library into the system (optional)

To compile optional modules (such as recovery), you need to run `cmake` with additional flags (such as `-DSECP512K1_ENABLE_MODULE_RECOVERY=ON`). Run `cmake -B build -LH` or `ccmake -B build` to see the full list of available flags.

### Cross compiling

To alleviate issues with cross compiling, preconfigured toolchain files are available in the `cmake` directory.
For example, to cross compile for Windows:

    $ cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/x86_64-w64-mingw32.toolchain.cmake

To cross compile for Android with [NDK](https://developer.android.com/ndk/guides/cmake) (using NDK's toolchain file, and assuming the `ANDROID_NDK_ROOT` environment variable has been set):

    $ cmake -B build -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_ROOT}/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=28

### Building on Windows

The following example assumes Visual Studio 2022. Using clang-cl is recommended.

In "Developer Command Prompt for VS 2022":

    >cmake -B build -T ClangCL
    >cmake --build build --config RelWithDebInfo

Usage examples
-----------
Usage examples can be found in the [examples](examples) directory. To compile them you need to configure with `--enable-examples`.
  * [ECDSA example](examples/ecdsa.c)
  * [Schnorr signatures example](examples/schnorr.c)
  * [Deriving a shared secret (ECDH) example](examples/ecdh.c)
  * [ElligatorSwift key exchange example](examples/ellswift.c)
  * [MuSig2 Schnorr multi-signatures example](examples/musig.c)
  * [Silent Payments send and receive example](examples/silentpayments.c)

To compile the examples, make sure the corresponding modules are enabled.

Benchmark
------------
If configured with `--enable-benchmark` (which is the default), binaries for benchmarking the libsecp512k1 functions will be present in the build directory after the build.

To print the benchmark result to the command line:

    $ ./bench_name

To create a CSV file for the benchmark result :

    $ ./bench_name | sed '2d;s/ \{1,\}//g' > bench_name.csv

Reporting a vulnerability
------------

See [SECURITY.md](SECURITY.md)

Contributing to libsecp512k1
------------

See [CONTRIBUTING.md](CONTRIBUTING.md)
