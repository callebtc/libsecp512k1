# Changelog

All notable changes to `libsecp512k1` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial 512-bit port of `libsecp256k1` (~128-bit classical security) and `libsecp384k1` (~192-bit classical security) to `libsecp512k1` (~256-bit classical security) on the custom Nothing-Up-My-Sleeve (NUMS) $j$-invariant $0$ GLV curve `secp512k1` ($y^2 = x^3 + 3$ over $\mathbb{F}_p$, $p = 2^{512} - 115401765$, prime order $n$, minimal twist cofactor $h' = 3$).
- Deterministic NUMS parameter generator (`tools/gen_secp512k1_params.py`), Atkin–Morain ECPP primality proof chains and zero-trust verifier (`tools/secp512k1_primality_certs.json`, `tools/verify_secp512k1_certs.py`), and SageMath security/formula proofs (`sage/`).
- Portable C90 512-bit field (`10x52` and `20x26`), scalar (`8x64` and `16x32` with 768-bit Babai GLV split), half-delta `SafeGCD` (`modinv64` / `modinv32`), FIPS 180-4 `SHA-512` / `HMAC-SHA512` / `RFC6979-HMAC-SHA512` / exact 1-block `TaggedHash512`, X.690 `0x81 <len>` long-form DER ECDSA encoding/parsing, and `ecmult` / `ecmult_const` / `ecmult_gen` implementations.
- Core `secp512k1_*` ECDSA and key management API plus all 7 optional modules (`ecdh`, `recovery`, `extrakeys`, `schnorrsig` / `BIP0340-512`, `musig` / `MuSig-512`, `ellswift` / `bip324_ellswift_xonly_ecdh_512`, and `silentpayments` / `BIP0352-512`), example programs, benchmarks, constant-time tests, and deterministic edge-case test vectors.
