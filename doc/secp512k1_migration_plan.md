# `libsecp512k1` Implementation & Migration Plan

This document specifies the end-to-end cryptographic, mathematical, and software architecture plan for porting `libsecp256k1` / `libsecp384k1` to **`libsecp512k1`** (512-bit ECC, ~256-bit classical security).

---

## 1. Scope & Fixed Design Decisions

1. **Target Security Level:** ~256-bit classical ECDLP security over a 512-bit prime field $\mathbb{F}_p$ with prime-order group $n < 2^{512}$ (cofactor $h = 1$).
2. **Curve Family:** A custom 512-bit $j$-invariant $0$ (Koblitz / Gallant–Lambert–Vanstone) short Weierstrass curve
   $$E(\mathbb{F}_p): y^2 = x^3 + b$$
   generated via a rigid, reproducible **Nothing-Up-My-Sleeve (NUMS)** search. Preserving $a = 0$ retains `libsecp256k1`'s complete/Jacobian group formulas, GLV endomorphism speedup, and `ellswift` decoding algebra.
3. **Hash Primitive:** Replace internal `SHA-256` / `SHA-384` with **`SHA-512`** (256-bit collision resistance, 64-byte output, 128-byte compression blocks). Notably, because $\operatorname{SHA512}(\text{tag}) \parallel \operatorname{SHA512}(\text{tag})$ is $64 + 64 = 128$ bytes — **exact alignment to one `SHA-512` compression block** — `TaggedHash512` uses precomputed 8-word `uint64_t` midstates (`bytes = 128`) 1-to-1 identically to `libsecp256k1`'s `SHA-256` midstates (`bytes = 64`), with zero padding workarounds.
4. **API Rename & Module Coverage:** Rename public symbols, types, macros, headers, and build artifacts to `secp512k1` / `SECP512K1`, and port **all 7 optional modules**:
   - `ecdh`
   - `recovery`
   - `extrakeys`
   - `schnorrsig` (64-byte / SHA-512 analog of BIP-340)
   - `musig` (64-byte / SHA-512 analog of BIP-327 MuSig2)
   - `ellswift` (128-byte / SHA-512 analog of BIP-324 ElligatorSwift)
   - `silentpayments` (64-byte / SHA-512 analog of BIP-352 Silent Payments)

### 1.1 Minimal-Deviation & Auditability Principles

To maximize reviewer confidence and preserve every security guarantee already vetted in `libsecp256k1` and `libsecp384k1`:

- **Zero New Algorithms or Implementation Concepts in `src/`:** Every data representation, arithmetic algorithm, and side-channel countermeasure stays **1-to-1 structurally isomorphic** to `libsecp256k1`: radix-52 (`uint64_t`) and radix-26 (`uint32_t`) lazy-reduced field limbs with explicit `magnitude` bounds; packed `uint64_t` / `uint32_t` scalars with 3-fold $2^{512}-n$ reduction; Bernstein–Yang half-delta `SafeGCD` and `posdivsteps` Jacobi; identical $a = 0$ Jacobian/affine group formulas; Eisenstein lattice GLV decomposition with fixed-point Babai rounding; Hamburg signed-digit `ecmult_const`, multi-comb `ecmult_gen` with projective + scalar blinding, and Strauss/Pippenger WNAF `ecmult`; and unmodified RFC 6979, ECDSA, BIP-340, MuSig2, ElligatorSwift, and Silent Payments protocol flows.
- **Offline Proofs Add Zero Runtime Complexity:** Primality certificates, twist-security checks, MOV/Cheon factorizations, and NUMS derivations live strictly in `sage/` and `tools/` — adding zero lines of runtime C code or branches.
- **Irreducible Cryptographic Delta:** Only two assumptions scale to reach ~256-bit security, both within the **exact same primitive families**:
  1. *Concrete group instance:* `secp512k1` ($j = 0$, $p \equiv 7 \pmod{12}$, prime order, $D = -3$).
  2. *SHA-2 output width:* FIPS 180-4 `SHA-512` (using the exact same 80-round 64-bit compression function already used by `SHA-384` in `libsecp384k1`, outputting all 8 `uint64_t` state words = 64 bytes).
- **Isolated Mechanical Rename Commit (Applied After Logic Porting):** Port all 512-bit arithmetic, tests, and all 7 optional modules in-place first (Milestones M1–M6) for minimal, surgical diffs, then apply the global `secp384k1` $\rightarrow$ `secp512k1` identifier/file rename in **one dedicated, script-reproducible commit with zero logic edits** (Milestone M7).

---

## 2. Phase 1: Rigid ("Nothing-Up-My-Sleeve") Curve & Constant Selection

### 2.1 Algebraic Requirements & Subtle Pitfalls

Designing a 512-bit $j = 0$ curve compatible with `libsecp256k1`'s algorithms requires enforcing six mathematical constraints simultaneously:

1. **Field Congruence $p \equiv 7 \pmod{12}$:**
   - $p \equiv 1 \pmod 3$ ensures $\mathbb{F}_p^\times$ contains a primitive cube root of unity $\beta$ ($\beta^2 + \beta + 1 \equiv 0 \pmod p$) for the GLV endomorphism $\phi(x, y) = (\beta x, y)$, and satisfies the $q \equiv 1 \pmod 3$ precondition of `ellswift` (`doc/ellswift.md`, Section 2).
   - $p \equiv 3 \pmod 4$ enables constant-time square roots via a single exponentiation $a^{(p+1)/4} \bmod p$ (`secp512k1_fe_sqrt`), guaranteeing that the computed root is itself a quadratic residue.
2. **Compact Pseudo-Mersenne Shape $p = 2^{512} - c$ ($c < 2^{30}$):**
   - Since $2^{512} \equiv 4 \pmod{12}$, $p = 2^{512} - c \equiv 7 \pmod{12} \iff c \equiv 9 \pmod{12}$ ($c = 9, 21, 33, \dots$).
   - With $c < 2^{30}$ (`0x6e0e425`, 27 bits), $2^{512} \equiv c \pmod p$ fits in **a single 52-bit limb** on 64-bit (`field_10x52`, `R = c << 8` = 35 bits), **a single 30-bit SafeGCD limb** on both `modinv64` and `modinv32`, and **a single `uint32_t` multiplier** in 32-bit `field_20x26` (`R0 = (c << 8) & 0x3FFFFFF`, `R1 = (c << 8) >> 26`).
3. **Strict 512-Bit Scalar Bound ($n < 2^{512}$):**
   - By Hasse's theorem, $\#E(\mathbb{F}_p) = n = p + 1 - t$ with $|t| \le 2\sqrt{p} \approx 2^{257}$.
   - Enforcing $t > c$ guarantees $n < 2^{512}$ so every scalar in $[0, n)$ fits in 64-byte big-endian encodings (`b64`), `8x64`/`16x32` limb structs, and `COMB_RANGE = 512`.
4. **GLV Lattice & Babai Multiplier Bound ($t > \lfloor\sqrt{p}\rfloor + 2$):**
   - Using Cornacchia / Eisenstein decomposition $4p = t^2 + 3c_{\text{tof}}^2$ (`sage/gen_split_lambda_constants.sage`), the Babai rounding multipliers in `scalar_split_lambda` (with **768-bit** shift = $512 + 256$) are:
     $$B_2 = \frac{t - c_{\text{tof}}}{2} - 1, \quad -B_1 = c_{\text{tof}}, \quad G_1 = \operatorname{round}\!\left(\frac{2^{768} B_2}{n}\right), \quad G_2 = \operatorname{round}\!\left(\frac{2^{768} (-B_1)}{n}\right)$$
   - Enforcing **$t > \lfloor\sqrt{p}\rfloor + 2 = 2^{256} + 1$** guarantees $2^{256} < 2^{512} - n < 2^{257}$ (`N_C_4 = 1`, exact 257-bit tail analog of `secp256k1`'s 129-bit tail and `secp384k1`'s 193-bit tail), $c_{\text{tof}} < \sqrt{n} < 2^{256}$, $0 < G_1, G_2 < n$, and $|r_1|, |r_2| < \sqrt{n} < 2^{256}$ for all $k \in [0, n)$.
5. **Optimal Quadratic Twist Security ($n' = 3 \cdot q_{\text{twist}}$ with $q_{\text{twist}}$ Prime):**
   - Whenever $p \equiv 7 \pmod{12}$ and $n = p + 1 - t$ is prime ($n > 3$), $n \equiv 1 \pmod 3 \implies t \equiv 1 \pmod 3$, forcing the quadratic twist $E'(\mathbb{F}_p): y^2 = x^3 - b$ to have order $n' = p + 1 + t \equiv 0 \pmod 3$ identically.
   - Thus $h' = 3$ is the **theoretical minimum twist cofactor**; requiring $n' = 3 \cdot q_{\text{twist}}$ with $q_{\text{twist}}$ a 511-bit prime yields **~253.91-bit twist security** (eliminating composite-twist attacks under SafeCurves criteria).
6. **ECDLP Side-Condition Checks:**
   - Cofactor $h = 1$ ($n$ prime), non-anomalous ($t \neq 1$, $n \neq p$), and large MOV embedding degree ($\operatorname{ord}_n(p) > 1{,}000{,}000$ and $\operatorname{ord}_{q_{\text{twist}}}(p) > 1{,}000{,}000$; $\ge (n-1)/100$ under full factorization).
   - *(Inherent property: all $j = 0$ curves have CM discriminant $D = -3$, trading $\frac{1}{2}\log_2(6) \approx 1.29$ bits of Pollard-rho security for the GLV endomorphism speedup, leaving **~254.70 bits** of classical security on $E(\mathbb{F}_p)$.)*

### 2.2 Deterministic NUMS Search Algorithm

`(p, b, G)` are defined with zero degrees of freedom as **the unique first output** of the following deterministic procedure:

1. Iterate positive integers $c = 9, 21, 33, \dots$ ($c \equiv 9 \pmod{12}$, so $p = 2^{512} - c \equiv 7 \pmod{12}$).
2. Test whether $p = 2^{512} - c$ is prime. If not, continue.
3. Solve $4p = A^2 + 3B^2$ ($A, B > 0$) via Cornacchia's algorithm in $O(\log^2 p)$ steps.
4. Enumerate the six sextic-twist Frobenius traces $t \in \{\pm A, \pm\frac{A + 3B}{2}, \pm\frac{A - 3B}{2}\}$, keeping the set $\mathcal{T}_{\text{valid}}$ of traces that satisfy **all** of:
   - $t > \lfloor\sqrt{p}\rfloor + 2$
   - $n = p + 1 - t$ is prime, $2^{256} < 2^{512} - n < 2^{257}$, and $c_{\text{tof}} = +\sqrt{(4p - t^2)/3} < \lfloor\sqrt{n}\rfloor$
   - Exact rational Babai GLV error bounds (`src/scalar_impl.h`, Lemmas 3–4): with $A_1 = \frac{t - c_{\text{tof}}}{2} - 1$, $B_1 = -c_{\text{tof}}$, $A_2 = \frac{t + c_{\text{tof}}}{2} - 1$, $B_2 = \frac{t - c_{\text{tof}}}{2} - 1$, $G_1 = \operatorname{round}(2^{768} B_2 / n)$, $G_2 = \operatorname{round}(2^{768} (-B_1) / n)$, and $\epsilon_1 = 2^{512}|G_1/2^{768} - B_2/n|$, $\epsilon_2 = 2^{512}|G_2/2^{768} - (-B_1)/n|$, both $A_1 \epsilon_1 + A_2 \epsilon_2 < \frac{1}{2}$ and $(-B_1)\epsilon_1 + B_2 \epsilon_2 < \frac{1}{2}$ hold
   - $n' = p + 1 + t$ satisfies $3 \mid n'$ and $q_{\text{twist}} = n' / 3$ is prime
   - $\operatorname{ord}_n(p) > 10{,}000$ and $\operatorname{ord}_{q_{\text{twist}}}(p) > 10{,}000$ (strengthened in Section 2.4 to $> 1{,}000{,}000$ and SafeCurves $\ge (n-1)/100$).
5. **Unambiguous $b$ Tie-Breaking:** If $\mathcal{T}_{\text{valid}}$ is non-empty at this minimal $c$, iterate $b = 1, 2, 3, \dots$ and pick the **smallest positive integer $b$** whose curve $E_b: y^2 = x^3 + b$ has order $\#E_b(\mathbb{F}_p) = p + 1 - t$ for some $t \in \mathcal{T}_{\text{valid}}$, and halt.
6. **Base Point $G$:** Iterate `ctr = 0, 1, 2, ...`, compute `gx = int.from_bytes(SHA512(f"secp512k1 generator:{ctr}"), "big")`, and select the first `ctr` with $0 < g_x < p$ where $g_x^3 + b$ is a square mod $p$, taking the unique **even** root $g_y \in [0, p)$ (`gy & 1 == 0`).
7. **Canonical Endomorphism $(\beta, \lambda)$ & $\sqrt{-3}$:** Among the two primitive cube roots of unity in $\mathbb{Z}_n^\times$, pick $\lambda$ such that $A_1 + \lambda B_1 \equiv 0 \pmod n$ for positive $c_{\text{tof}} = +\sqrt{(4p - t^2)/3}$, and pick the unique $\beta \in \mathbb{F}_p^\times$ satisfying $\lambda G = (\beta G_x, G_y)$. For `ellswift`, define the canonical square root of $-3$ as the unique quadratic residue $c_0 = (-3)^{(p+1)/4} \bmod p$.

### 2.3 Pre-Verified Canonical `secp512k1` Domain Parameters

Executing the deterministic algorithm in Section 2.2 yields the unique first solution at **`c = 115,401,765` (`0x6e0e425`, 27 bits)** and **`b = 3`**, with generator hit immediately at **`ctr = 0`** (cross-verified with GMP and OpenSSL 4.1):

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| **Field prime $p$** | `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff91f1bdb` | $2^{512} - \text{0x6e0e425}$, $p \equiv 7 \pmod{12}$ |
| **Curve equation** | $y^2 = x^3 + 3$ (`a = 0, b = 3`) | Cofactor $h = 1$ |
| **Group order $n$** | `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909` | 512-bit prime ($n < 2^{512}$) |
| **$2^{512} - n$** | `0x01e4ea192beacb6274dee2bbd9eec2b2efcae98b086297b64c001eb8250d9c86f7` | 257 bits (`N_C_4 = 1`, exact analog of `secp256k1` / `secp384k1`) |
| **$p - n$** | `0x01e4ea192beacb6274dee2bbd9eec2b2efcae98b086297b64c001eb82506bba2d2` | For `ecdsa_const_p_minus_order` |
| **Twist prime $q_{\text{twist}}$** | `0x5555555555555555555555555555555555555555555555555555555555555555f6f8b30ea39920d19fa0e948a4eb90fa98f883ad76329219555f92b6fff394e5` | $n' = 3 \cdot q_{\text{twist}}$ ($h' = 3$, ~253.91-bit twist security) |
| **Generator $G_x$** | `0x5c09747717fd1ccbc3aca3c3ef3c6d6ab648bfe2744a58dc60683c883961072cb21bc16ccc727fa042ac65dda7549f812720c1a3a5718f1918141759f7c58c5a` | `SHA512("secp512k1 generator:0")` |
| **Generator $G_y$** | `0x83f6bb3a9c287ffe6bab91dbfd2043c96840a8ee39079e51f6e56541520205ff365040ded04278ba63ad360a50dc7be78b8c0a330be59b0bceae671e6f3ebbbc` | Even $y$-coordinate |
| **Endomorphism $\beta$** | `0xbdc02cf7b389ed8dfb274d03f0bd39778ff4b11ab89ba4d2ea6ece04733fee92963608252706acec1cd1d6eec030dc881f070c019485a07afdf6e195c499206d` | $\beta^3 \equiv 1 \pmod p$ (`5^((p-1)/3) mod p`) |
| **Endomorphism $\lambda$** | `0x727fb04826c055850af86b0da4b919c65cf8060eea41ab998836d5d50d4e6ffcb4cd1266560d6a1217b678a0f53962cfd3d6f6c8357d7eb2dfb86d7d1621d5be` | $\lambda G = (\beta G_x, G_y)$ (`3^((n-1)/3) mod n`) |
| **GLV `-B1`** | `0x00000000000000000000000000000000000000000000000000000000000000005edf2ec44248c4b13d0b0ed93eaf48f737f086af3fc4f63755f59eb42cef9641` | 255 bits ($< \sqrt{n}$) |
| **GLV `-B2 mod n`** | `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd581071a040f34ea950316da5b9339813eb99f2cb0bfee9a9aaccbb22857d72c1` | $n - B_2$ |
| **GLV `G1`** | `0xc3057533d4414ee1d0ebd6805809b4fc497c822c9169600a55148cb86ce606497168a7c01be629ba805290a267176f091059a1dbb72f291af44ec76544d88349` | $\operatorname{round}(2^{768} B_2 / n)$, 512 bits ($< n$) |
| **GLV `G2`** | `0x5edf2ec44248c4b13d0b0ed93eaf48f737f086af3fc4f63755f59eb42cef9641b3b4b5bfdec7900958b203e8c69329509cc16df402cbc830ea769f68853a5f58` | $\operatorname{round}(2^{768} (-B_1) / n)$, 511 bits |
| **GLV `k1_bound`** | `0xf2750c95f565b13a6f715decf7615977e574c584314bdb26000f5c12835dd169` | $(A_1 + A_2 + 1)/2 < 2^{256}$ ($A_1\epsilon_1 + A_2\epsilon_2 \approx 0.246 < 0.5$) |
| **GLV `k2_bound`** | `0x90f251fc0b4509c986fb72accb5c7ef9c0b6846de8972b20d58515b64ceace45` | $(-B_1 + B_2)/2 + 1 < 2^{256}$ ($(-B_1)\epsilon_1 + B_2\epsilon_2 \approx 0.127 < 0.5$) |
| **`ellswift` $c_0 = \sqrt{-3}$** | `0x7b8059ef6713db1bf64e9a07e17a72ef1fe96235713749a5d4dd9c08e67fdd252c6c104a4e0d59d839a3addd8061b9103e0e1803290b40f5fbedc32b90132500` | $(-3)^{(p+1)/4} \bmod p$ ($c_1 = (c_0 - 1)/2 = \beta$) |
| **`p^-1 mod 2^62` / `2^30`** | `0x2248d5e14e9b6853` / `0x0e9b6853` | For `modinv64` / `modinv32` field inversion |
| **`n^-1 mod 2^62` / `2^30`** | `0x2b14e5ba162de539` / `0x162de539` | For `modinv64` / `modinv32` scalar inversion |

### 2.4 Formal Curve Security Proof Checklist (SafeCurves + Attack Resistance)

Milestone M1 generates and commits a self-verifying security proof bundle (`sage/prove_secp512k1_security.sage` + `tools/verify_secp512k1_certs.py` + `tools/secp512k1_primality_certs.json`) establishing all seven cryptographic guarantees:

1. **Deterministic Primality Certificates (Zero Probabilistic Trust):**
   - Goldwasser–Kilian / Atkin–Morain ECPP primality proof chains down to small primes $< 2^{24}$ for **$p$**, **$n$**, and **$q_{\text{twist}}$**, independently verified by `tools/verify_secp512k1_certs.py`.
2. **Exact SafeCurves MOV / Frey–Rück Embedding-Degree Proof:**
   - Provable $\operatorname{ord}_n(p) > 1{,}000{,}000$ and $\operatorname{ord}_{q_{\text{twist}}}(p) > 1{,}000{,}000$ in `verify_secp512k1_certs.py`, and full SafeCurves $\operatorname{ord}_n(p) \ge (n - 1)/100$ and $\operatorname{ord}_{q_{\text{twist}}}(p) \ge (q_{\text{twist}} - 1)/100$ in `sage/prove_secp512k1_security.sage`.
3. **Trace / Anomalous / Supersingular / GHS Weil-Descent Immunity:**
   - $p$ prime (immune to GHS Weil descent), $p \nmid t$ (ordinary, non-supersingular), and $t \neq 1 \implies n \neq p$ (immune to Smart–Satoh–Araki–Semaev anomalous-curve attacks).
4. **Pollard-Rho & GLV Automorphism Exact Bit-Security Proof:**
   - Expected Pollard-rho cost accounting for the 6-element automorphism group $\langle -\operatorname{id}, \phi \rangle$ ($D = -3$):
     $$\log_2\!\left(\sqrt{\frac{\pi n}{12}}\right) \approx \mathbf{254.70\text{ bits}} \quad\text{on } E(\mathbb{F}_p), \qquad \log_2\!\left(\sqrt{\frac{\pi q_{\text{twist}}}{12}}\right) \approx \mathbf{253.91\text{ bits}} \quad\text{on } E'(\mathbb{F}_p)$$
5. **Brown–Gallant–Cheon ($n \pm 1$ Auxiliary-Input DLP) Audit:**
   - Trial factoring up to $10^6$ confirms only small factors before ~485–500-bit cofactors:
     - $n - 1 = 2^3 \cdot 3^2 \cdot 7 \cdot 13 \cdot C_{500\text{b}}$
     - $n + 1 = 2 \cdot 15121 \cdot C_{498\text{b}}$
     - $q_{\text{twist}} - 1 = 2^2 \cdot 3 \cdot 7 \cdot 11 \cdot 19^3 \cdot C_{488\text{b}}$
     - $q_{\text{twist}} + 1 = 2 \cdot 13 \cdot 811 \cdot 3229 \cdot C_{485\text{b}}$.
6. **Complete Twist & Invalid-Curve Threat Model:**
   - Across all six sextic twists over $\mathbb{F}_p$, every $x \in \mathbb{F}_p$ lifts either to $E(\mathbb{F}_p)$ ($h = 1$, 254.70-bit security) or to its quadratic twist $E'(\mathbb{F}_p): y^2 = x^3 - 3$ ($h' = 3$, 253.91-bit security).
   - **Biehl–Meyer–Müller $a = 0$ invalid-curve invariant:** Every deserialization/lift entry point (`ge_set_xo_var`, `ge_parse65`, `ge_parse_with_hybrid129`, `ellswift_decode`) enforces $y^2 \equiv x^3 + 3 \pmod p$.
7. **NUMS Rigidity & Zero-Entropy Audit:**
   - $p = 2^{512} - 115401765$ and $b = 3$ are the unique lexicographically minimal solution to Section 2.2, and $G$ is hashed from ASCII `"secp512k1 generator:0"` (`ctr = 0`) via FIPS 180-4 `SHA-512`.

### 2.5 Master Inventory of All Derived Constants Across the Codebase

Every constant below is machine-generated from `tools/gen_secp512k1_params.py` + `sage/secp512k1_params.sage`:

| Category | Target File(s) | Exact Constants to Generate & Prove |
| :--- | :--- | :--- |
| **Field prime & reduction** | `src/field_10x52*.h`, `src/field_20x26*.h` | Normalized $p$ limb masks, Crandall constant `C0 = 0x6E0E425`, `fe_sqrt` addition chain for $(p+1)/4$ |
| **Field SafeGCD** | `src/field_10x52_impl.h`, `src/field_20x26_impl.h` | `secp512k1_const_modinfo_fe` (`signed62[9]` + `p^-1 mod 2^62`, and `signed30[18]` + `p^-1 mod 2^30`) |
| **Endomorphism $\beta$** | `src/field.h` | `secp512k1_const_beta` (16 $\times$ 32-bit `FE_CONST` words) |
| **Curve & exhaustive groups** | `src/group_impl.h`, `src/scalar_impl.h` | `SECP512K1_B = 3`, `SECP512K1_G`, plus small-order GLV subgroups `SECP512K1_G_ORDER_{7,13,271}`, their `SECP512K1_B` values (`1, 2, 2`), and `EXHAUSTIVE_TEST_LAMBDA` (`4, 9, 28`) |
| **Scalar order & reduction** | `src/scalar_8x64_impl.h`, `src/scalar_16x32_impl.h` | `N_0..N_7` / `N_0..N_15`, complement $2^{512}-n$ (`N_C_0..N_C_4`), half-order $\lfloor n/2 \rfloor$ (`N_H_0..N_H_7` / `N_H_0..N_H_15`) |
| **Scalar SafeGCD** | `src/scalar_8x64_impl.h`, `src/scalar_16x32_impl.h` | `secp512k1_const_modinfo_scalar` (`signed62[9]` + `n^-1 mod 2^62`, and `signed30[18]` + `n^-1 mod 2^30`) |
| **GLV decomposition** | `src/scalar_impl.h`, `src/tests.c` | `secp512k1_const_lambda`, `minus_b1`, `minus_b2`, `g1`, `g2`, `k1_bound`, `k2_bound`, and edge-case test scalar `SPECIAL = 2^767 // G2` |
| **ECDSA overflow** | `src/ecdsa_impl.h` | `secp512k1_ecdsa_const_order_as_fe` ($n$ in $\mathbb{F}_p$) and `secp512k1_ecdsa_const_p_minus_order` ($p - n$ in $\mathbb{F}_p$) |
| **`ecmult_const` offsets** | `src/ecmult_const_impl.h` | `S_OFFSET = 2^256`, `secp512k1_ecmult_const_K = (2^l - 2^257 - 1)*(1 + lambda) mod n` for $l \in \{257, 258, 259, 260, 264\}$ |
| **Precomputed tables** | `src/precomputed_ecmult*.c` | Regenerated odd-multiples of $G$ and $\lambda G$ (`precompute_ecmult`), and signed multi-comb tables (`precompute_ecmult_gen`) |
| **SHA-512 & `selftest`** | `src/hash_impl.h`, `src/selftest.h` | FIPS 180-4 SHA-512 64-bit IVs (`8` words), SHA-512 round constants `K[80]`, smoke-test accumulator, and FIPS 180-4 SHA-512 self-test vector |
| **All 14 `TaggedHash512` midstates + `ZERO_MASK`** | `schnorrsig`, `musig`, `ellswift`, `silentpayments` | Precomputed 8-word `uint64_t` midstates (`bytes = 128`, exact 1-block `SHA512(tag) || SHA512(tag)`) for explicit `-512` domain tags: `"BIP0340-512/nonce"`, `"BIP0340-512/aux"`, `"BIP0340-512/challenge"`, 64-byte `ZERO_MASK = TaggedHash512("BIP0340-512/aux", 0x00^64)`; `"KeyAgg-512 list"`, `"KeyAgg-512 coefficient"`, `"MuSig-512/aux"`, `"MuSig-512/nonce"`, `"MuSig-512/noncecoef"`; `"secp512k1_ellswift_encode"`, `"secp512k1_ellswift_create"`, `"bip324_ellswift_xonly_ecdh_512"`; `"BIP0352-512/Inputs"`, `"BIP0352-512/SharedSecret"`, `"BIP0352-512/Label"` |
| **`ellswift` $\mathbb{F}_p$ roots** | `src/modules/ellswift/main_impl.h` | `secp512k1_ellswift_c1..c4` derived from $c_0 = (-3)^{(p+1)/4} \bmod p$ |

---

## 3. Phase 2: Core Arithmetic, SafeGCD & Group Multiplication (`src/`)

### 3.1 Field Representation ($\mathbb{F}_p$)

| Component | `libsecp384k1` (384-bit) | Target (`libsecp512k1`) | Design Notes |
| :--- | :--- | :--- | :--- |
| **64-bit limb struct** | `field_8x52.h` (`uint64_t n[8]`) | **`field_10x52.h` (`uint64_t n[10]`)** | $9 \times 52 + 44 = 512$ bits. Limbs `n[0..8]` hold 52 bits; top limb `n[9]` holds 44 bits (20 bits of top headroom, matching `field_5x52`'s 48-bit top limb structure). |
| **64-bit storage** | `uint64_t n[6]` (48 bytes) | **`uint64_t n[8]` (64 bytes)** | Packed 512-bit storage (`SECP512K1_FE_STORAGE_CONST` takes 16 `uint32_t` words `d15..d0`). |
| **32-bit limb struct** | `field_15x26.h` (`uint32_t n[15]`) | **`field_20x26.h` (`uint32_t n[20]`)** | $19 \times 26 + 18 = 512$ bits. Limbs `n[0..18]` hold 26 bits; top limb `n[19]` holds 18 bits. |
| **32-bit storage** | `uint32_t n[12]` (48 bytes) | **`uint32_t n[16]` (64 bytes)** | Packed 512-bit storage for 32-bit platforms. |
| **Reduction constant** | $C_0 = \text{0x18467B5}$ | **$C_0 = \text{0x6E0E425}$** | 64-bit: `R = C0 << 8 = 0x6E0E42500ULL` (35 bits) since $2^{520} \equiv 2^8 C_0 \pmod p$. 32-bit: `R0 = (C0 << 8) & 0x3FFFFFFUL = 0x0E42500UL`, `R1 = (C0 << 8) >> 26 = 0x1B8UL`; normalized $p$ has `n[0] = 0x11F1BDB`, `n[1] = 0x3FFFFFE`, `n[2..18] = 0x3FFFFFF`, `n[19] = 0x003FFFF`. |
| **Serialization** | `fe_set_b48_*` / `fe_get_b48` | **`fe_set_b64_*` / `fe_get_b64`** | Big-endian 64-byte field element encoding/decoding. |

**Field Square Root (`secp512k1_fe_sqrt` in `src/field_impl.h`):**
- Because $p \equiv 3 \pmod 4$, $\sqrt{a} = a^{(p+1)/4} \bmod p$, where:
  $$\frac{p + 1}{4} = 2^{510} - 28{,}850{,}441 = \texttt{0x3fff...fffe47c6f7}$$
- Binary structure of $(p+1)/4$: a contiguous **485-bit block of `1`s** (`bits 509..25`), followed by the 25-bit tail `0x47c6f7 = 0b00_1_000_11111_000_11_0_1111_0_111`.
- Addition chain for `[1], [2], [3], [4], [5], 10, 20, 30, 60, 120, 240, 480, [485]` (12 multiplications + 484 squarings), followed by 25 squarings and 5 multiplications for the 25-bit tail (509 squarings + 17 multiplications total).

### 3.2 Scalar Representation ($\mathbb{Z}_n$)

| Component | `libsecp384k1` (384-bit) | Target (`libsecp512k1`) | Design Notes |
| :--- | :--- | :--- | :--- |
| **64-bit scalar** | `scalar_6x64.h` (`uint64_t d[6]`) | **`scalar_8x64.h` (`uint64_t d[8]`)** | `SECP512K1_SCALAR_CONST(d15..d0)`. |
| **32-bit scalar** | `scalar_12x32.h` (`uint32_t d[12]`) | **`scalar_16x32.h` (`uint32_t d[16]`)** | Portable 32-bit backend using `uint64_t` wide multiplies. |
| **Order tail $2^{512} - n$** | `N_C_0..N_C_2, N_C_3 = 1` (193b) | **`N_C_0..N_C_3, N_C_4 = 1` (257b)** | `scalar_mul_768` / `scalar_reduce_768` generalize directly to **`scalar_mul_1024` / `scalar_reduce_1024`** (`1024 -> 769 -> 514 -> 512` bits in 3 folds). |
| **GLV split** | `scalar_split_lambda` (576-bit shift) | **`scalar_split_lambda` (768-bit shift)** | `scalar_mul_shift_var` computes `round(k * G_i / 2^768)` (`scalar_split_256` for raw half-split). |

### 3.3 SafeGCD Modular Inversion & Jacobi (`src/modinv64*`, `src/modinv32*`)

| Parameter | `libsecp384k1` (384-bit) | Target (`libsecp512k1`) | Mathematical Justification |
| :--- | :--- | :--- | :--- |
| **`modinv64` limbs** | `int64_t v[7]` ($7 \times 62 = 434$b) | **`int64_t v[9]` ($9 \times 62 = 558$b)** | $8 \times 62 + 16 = 512$ bits; top limb `v[8]` leaves 48 sign/headroom bits for $(-2M, M)$. |
| **`modinv64` ctime loop** | `15` iters $\times 59 = 885$ divsteps | **`20` iters $\times 59 = 1180$ divsteps** | Half-delta SafeGCD bound: $\lfloor(45907 \times 512 + 26313)/19929\rfloor = 1180$. |
| **`modinv64_var` max** | `19` iters $\times 62 = 1178$ ($\ge 1110$) | **`25` iters $\times 62 = 1550$ ($\ge 1479$)** | Full-delta Bernstein–Yang bound: $\lfloor(49 \times 512 + 57)/17\rfloor = 1479$. |
| **`modinv32` limbs** | `int32_t v[13]` ($13 \times 30 = 390$b) | **`int32_t v[18]` ($18 \times 30 = 540$b)** | $17 \times 30 + 2 = 512$ bits; top limb `v[17]` leaves 30 sign/headroom bits for $(-2M, M)$. |
| **`modinv32` ctime loop** | `30` iters $\times 30 = 900$ ($\ge 885$) | **`40` iters $\times 30 = 1200$ ($\ge 1180$)** | Covers the 1180 half-delta divstep bound in 30-step batches. |
| **`modinv32_var` max** | `38` iters $\times 30 = 1140$ ($\ge 1110$) | **`50` iters $\times 30 = 1500$ ($\ge 1479$)** | Updates `VERIFY_CHECK(++i < 50)` in `modinv32_var`. |

### 3.4 Group Layer & Scalar Multiplication (`src/group*`, `src/ecmult*`)

1. **`src/group_impl.h`:**
   - Update `SECP512K1_B` (`3`), `SECP512K1_G`, `secp512k1_const_beta`, and exhaustive subgroup generators for orders `7, 13, 271`.
   - Update point serialization helpers: `ge_parse65`, `ge_parse_with_hybrid129`, `ge_serialize65`, `ge_serialize129`, `ge_to_bytes` / `ge_from_bytes` (`128` bytes).
2. **`src/ecmult_gen.h` & Precomputed Generator Comb Table:**
   - Set `COMB_RANGE = 512` (non-exhaustive mode).
   - Because `sizeof(secp512k1_ge_storage) == 128` bytes, table memory is `COMB_BLOCKS * 2^(COMB_TEETH - 1) * 128` bytes (every preset is an exact integer multiple of 1024 bytes):
     - Small preset (**`4` KB**): `COMB_BLOCKS = 2, COMB_TEETH = 5` ($2 \times 16 \times 128 = 4{,}096$ bytes, `COMB_SPACING = 52`)
     - Medium/default header preset (**`44` KB**): `COMB_BLOCKS = 11, COMB_TEETH = 6` ($11 \times 32 \times 128 = 45{,}056$ bytes, `COMB_SPACING = 8`)
     - Desktop CMake/Autotools default (**`344` KB**): `COMB_BLOCKS = 86, COMB_TEETH = 6` ($86 \times 32 \times 128 = 352{,}256$ bytes, `COMB_SPACING = 1`)
   - Update `SECP512K1_ECMULT_GEN_KB` valid options in `CMakeLists.txt` and `configure.ac` (`4, 44, 344`, default `344`), and update blinding seed derivation in `ecmult_gen_impl.h` to 64-byte `seed64` + `SHA-512`.
3. **`src/ecmult_const_impl.h`:**
   - Half-scalars after GLV splitting lie in $(-2^{256}, 2^{256})$, so `S_OFFSET = 2^256` (`d[4] = 1` in `8x64`).
   - Update `ECMULT_CONST_GROUPS = ((257 + ECMULT_CONST_GROUP_SIZE - 1) / ECMULT_CONST_GROUP_SIZE)` (for `GROUP_SIZE = 5`: `52` groups, `ECMULT_CONST_BITS = 260`).
   - Precompute `secp512k1_ecmult_const_K = (2^ECMULT_CONST_BITS - 2^257 - 1) * (1 + LAMBDA) mod n` for `ECMULT_CONST_BITS` $\in \{257, 258, 259, 260, 264\}$.
4. **`src/ecmult_impl.h` & Precomputed Verification Table:**
   - Update `WNAF_BITS` from `192` to **`256`**.
   - Regenerate `src/precomputed_ecmult.c` and `src/precomputed_ecmult_gen.c`.

---

## 4. Phase 3: Hash Layer Upgrade (`SHA-384` $\rightarrow$ `SHA-512`)

### 4.1 Core `SHA-512` / `HMAC-SHA512` / `RFC6979-HMAC-SHA512` (`src/hash.h`, `src/hash_impl.h`)

- **`secp512k1_sha512` state:**
  - `uint64_t s[8]` initialized to FIPS 180-4 SHA-512 IVs (`0x6a09e667f3bcc908ULL`, ...)
  - `unsigned char buf[128]` (1024-bit block buffer, identical 80-round SHA-512 compression function!)
  - `uint64_t bytes` (outputs all 8 words = **64 bytes** in big-endian).
- **Custom compression hook (`include/secp512k1.h`, `src/selftest.h`):**
  - `secp512k1_context_set_sha512_compression` (`uint64_t state[8], const unsigned char blocks128[], size_t n_blocks`), validated by `secp512k1_selftest_sha512` and `secp512k1_sha512_smoke_test`.
- **`secp512k1_hmac_sha512` & `secp512k1_rfc6979_hmac_sha512`:**
  - Block size `128` bytes, `v[64]` and `k[64]` state arrays in RFC 6979 (`qlen = 512` bits = 64 bytes; inputs `key64 || msg64`).

### 4.2 Exact Block-Aligned BIP-340 Tagged Hashes (`TaggedHash512`)

Using BIP-340's unmodified formula with $H = \operatorname{SHA512}$:
$$\operatorname{TaggedHash512}(\text{tag}, m) = \operatorname{SHA512}\!\big(\operatorname{SHA512}(\text{tag}) \parallel \operatorname{SHA512}(\text{tag}) \parallel m\big)$$
Because $\operatorname{SHA512}(\text{tag}) \parallel \operatorname{SHA512}(\text{tag})$ is $64 + 64 = \mathbf{128\text{ bytes}}$ — **exact alignment to one `SHA-512` block** — every hardcoded tag initializer uses `secp512k1_sha512_initialize_midstate(hash, 128, midstate)` directly, saving an 80-round block compression on every tagged hash while remaining 100% compatible with custom `sha512_compression` hooks.

---

## 5. Phase 4: Public API, Struct Sizes & Global Rename (`include/`, `src/`)

### 5.1 Header & Symbol Renaming

- Rename all headers under `include/` to `secp512k1*.h`, `src/secp384k1.c` $\rightarrow$ `src/secp512k1.c`, `libsecp384k1.pc.in` $\rightarrow$ `libsecp512k1.pc.in`, and `autotools-aux/m4/secp384k1.m4` $\rightarrow$ `autotools-aux/m4/secp512k1.m4`.
- Uniformly update width/hash suffixes in public and internal names (`*48` $\rightarrow$ `*64`, `*49` $\rightarrow$ `*65`, `*52` $\rightarrow$ `*68` for Silent Payments outpoints, `*96` $\rightarrow$ `*128`, `*97` $\rightarrow$ `*129`, `*98` $\rightarrow$ `*130`, `*sha384*` $\rightarrow$ `*sha512*`).

### 5.2 Complete Opaque Struct & Wire Format Size Map

| Type / Wire Format | `secp256k1` | `secp384k1` | **`secp512k1`** | Internal Layout Breakdown |
| :--- | :---: | :---: | :---: | :--- |
| Secret key / scalar / digest / tweak | 32 B | 48 B | **64 B** | Big-endian 512-bit scalar or SHA-512 output |
| Compressed pubkey | 33 B | 49 B | **65 B** | `1B` parity tag (`0x02`/`0x03`) + `64B` $X$ |
| Uncompressed / hybrid pubkey | 65 B | 97 B | **129 B** | `1B` tag (`0x04`/`0x06`/`0x07`) + `64B` $X$ + `64B` $Y$ |
| X-only pubkey (serialized) | 32 B | 48 B | **64 B** | `64B` big-endian $X$ (even $Y$) |
| Compact ECDSA / Schnorr sig | 64 B | 96 B | **128 B** | `64B` $r$ (or $R_x$) + `64B` $s$ |
| Max DER ECDSA sig | 72 B (71 B) | 104 B (103 B) | **137 B (136 B low-$S$)** | `0x30` + **X.690 `0x81 <len>` 2B long-form** when `seqlen >= 128` (1B `<len>` when `< 128`) + two `(0x02, 1B len, <=65B)` ints |
| `secp512k1_pubkey` | `data[64]` | `data[96]` | **`data[128]`** | `64B` $X$ + `64B` $Y$ (platform-endian internal bytes) |
| `secp512k1_ecdsa_signature` | `data[64]` | `data[96]` | **`data[128]`** | `64B` $r$ + `64B` $s$ |
| `secp512k1_ecdsa_recoverable_signature` | `data[65]` | `data[97]` | **`data[129]`** | `64B` $r$ + `64B` $s$ + `1B` `recid` |
| `secp512k1_xonly_pubkey` | `data[64]` | `data[96]` | **`data[128]`** | `128B` internal `ge` representation |
| `secp512k1_keypair` | `data[96]` | `data[144]` | **`data[192]`** | `64B` secret scalar + `128B` internal pubkey |
| `secp512k1_musig_keyagg_cache` | `data[197]` | `data[293]` | **`data[389]`** | `4B` magic + `128B` `pk` + `128B` `second_pk` + `64B` `pks_hash` + `1B` parity + `64B` `tweak` |
| `secp512k1_musig_secnonce` | `data[132]` | `data[196]` | **`data[260]`** | `4B` magic + `64B` $k_1$ + `64B` $k_2$ + `128B` `pk` |
| `secp512k1_musig_pubnonce` | `data[132]` | `data[196]` | **`data[260]`** | `4B` magic + `128B` $R_1$ + `128B` $R_2$ (wire: **130 B** = $2 \times 65\text{B}$) |
| `secp512k1_musig_aggnonce` | `data[132]` | `data[196]` | **`data[260]`** | `4B` magic + `128B` $R_1$ + `128B` $R_2$ (wire: **130 B** = $2 \times 65\text{B}$, `0x00^65` for $\mathcal{O}$) |
| `secp512k1_musig_session` | `data[133]` | `data[197]` | **`data[261]`** | `4B` magic + `1B` parity + `64B` `fin_nonce` + `64B` $b$ + `64B` $e$ + `64B` $s_{\text{part}}$ |
| `secp512k1_musig_partial_sig` | `data[36]` | `data[52]` | **`data[68]`** | `4B` magic + `64B` scalar (wire: **64 B**) |
| `secp512k1_silentpayments_label` | `data[68]` | `data[100]` | **`data[132]`** | `4B` magic + `128B` internal `ge` (wire: **65 B** `in65`/`out65`) |
| `secp512k1_silentpayments_prevouts_summary` | `data[101]` | `data[149]` | **`data[197]`** | `4B` magic + `1B` combined + `128B` `prevouts_pubkey_sum` + `64B` `input_hash` |
| `secp512k1_silentpayments_found_output` | `tweak[32]` | `tweak[48]` | **`tweak[64]`** | Plus widened `secp512k1_xonly_pubkey` (`128B`) and `label` (`132B`) |
| Silent Payments outpoint | `36 B` | `52 B` | **`68 B`** | `outpoint_smallest68` (`64B` SHA-512 txid + `4B` vout) |
| ElligatorSwift encoding | 64 B | 96 B | **128 B** | `64B` big-endian $u$ + `64B` big-endian $t$ (`ell128`) |
| Context randomize seed | `seed32` | `seed48` | **`seed64` (64 B)** | Passed to `secp512k1_context_randomize` |

---

## 6. Phase 5: Porting All 7 Optional Modules (`src/modules/`)

### 6.1 `ecdh` (`src/modules/ecdh/`)
- Callback `secp512k1_ecdh_hash_function` takes `x64` and `y64`.
- `secp512k1_ecdh_hash_function_sha512` (and `_default`) hashes the 65-byte compressed shared point `(0x02 | (y & 1)) || x64` with `SHA-512`, writing **64 bytes** to `output`.

### 6.2 `recovery` (`src/modules/recovery/`)
- Compact serialization uses `input128` / `output128` + `recid` (`0..3`), handling $X = r + n < p$ via `secp512k1_ecdsa_const_order_as_fe` and `secp512k1_ecdsa_const_p_minus_order`.

### 6.3 `extrakeys` (`src/modules/extrakeys/`)
- `xonly_pubkey_parse` / `serialize` operate on 64-byte X coordinates (`input64` / `output64`); `keypair` holds 192 bytes (`data[192]`) with 64-byte `seckey` / `tweak64`.

### 6.4 `schnorrsig` (`src/modules/schnorrsig/` — "BIP-340-512")
- 64-byte secret keys, 64-byte even-$Y$ x-only public keys, 128-byte signatures `R_x64 || s64`, `secp512k1_schnorrsig_sign64` and `sign_custom`, with `TaggedHash512` tags `"BIP0340-512/aux"` (precomputed 64-byte `ZERO_MASK`), `"BIP0340-512/nonce"`, and `"BIP0340-512/challenge"`.

### 6.5 `musig` (`src/modules/musig/` — "MuSig2-512")
- 64-byte scalars, 65-byte compressed pubkeys, 130-byte serialized nonces (`out130` / `in130`), and explicit `-512` `TaggedHash512` domain tags (`"KeyAgg-512 list"`, `"KeyAgg-512 coefficient"`, `"MuSig-512/aux"`, `"MuSig-512/nonce"`, `"MuSig-512/noncecoef"`, and `"BIP0340-512/challenge"`), with regenerated deterministic vectors (`tools/gen_secp512k1_musig_vectors.py`).

### 6.6 `ellswift` (`src/modules/ellswift/` — "ElligatorSwift-512")
- Uses `SECP512K1_B = 3` and `secp512k1_ellswift_c1..c4` derived from $c_0 = (-3)^{(p+1)/4} \bmod p$.
- **Constant-time declassification block padding (exact 128-byte block symmetry with `secp256k1`):**
  - After the 1-block `TaggedHash512` midstate (`bytes = 128`), `ellswift_create` writes `seckey64` (`64B`) followed by **`zero64` (`64` zero bytes)** ($128 + 64 + 64 = 256 = 2 \times 128$), flushing `seckey64` completely into `hash.s` before `secp512k1_declassify(ctx, &hash.s, sizeof(hash.s))`. Appending optional `auxrnd64` (`64B`) leaves `64` bytes in `hash.buf`, so `cnt` (`4B`) + SHA-512 padding (`60B`) triggers **exactly one** SHA-512 compression per `ellswift_prng` call (`VERIFY_CHECK(((hash.bytes) >> 7) == (blocks + 1))`).
  - Similarly, `ellswift_encode` pads the 65-byte compressed pubkey into **`p128[128]`** ($128 + 128 = 256$) before appending `rnd64` (`64B`), and `branch_hash[64]` yields `branches_left = 128` nibbles per refill.
- Encodings widen to `ell128` (`64B u || 64B t`), `prefix128` (`128B`), and `"bip324_ellswift_xonly_ecdh_512"`.

### 6.7 `silentpayments` (`src/modules/silentpayments/` — "BIP-352-512")
- Widens keys/tweaks to 64 bytes (`scan_key64`, `label_tweak64`, `tweak[64]`), serialized labels/shared secrets to 65 bytes (`label65`, `in65`, `out65`), outpoints to **`outpoint_smallest68` (`64B` SHA-512 txid + `4B` vout)**, `label` to `data[132]`, `prevouts_summary` to `data[197]`, and `TaggedHash512` tags `"BIP0352-512/Inputs"`, `"BIP0352-512/SharedSecret"`, and `"BIP0352-512/Label"`, with regenerated vectors (`tools/gen_secp512k1_silentpayments_vectors.py`).

---

## 7. Phase 6: Verification, Test Suites & Build Infrastructure

- **Curve & Constant Proofs (`sage/`, `tools/`):** `tools/gen_secp512k1_params.py`, `tools/verify_secp512k1_certs.py`, `tools/secp512k1_primality_certs.json`, `sage/secp512k1_params.sage`, `sage/prove_secp512k1_security.sage`, `sage/gen_split_lambda_constants.sage`, `sage/gen_exhaustive_groups.sage`, `sage/prove_group_implementations.sage`.
- **C Test Suites & Edge-Case Vectors:** `unit_test`, `noverify_tests`, `-DVERIFY` `tests`, `exhaustive_tests` (orders `7, 13, 271`), `ctime_tests`, all 6 `examples/*.c`, and deterministic 512-bit edge-case ECDSA/ECDH generators (`tools/tests_edgecases_generate_ecdsa.py`, `tools/tests_edgecases_generate_ecdh.py` — covering both short-form `< 128` and long-form `0x81 <len>` DER sequence boundaries).
- **Build Systems:** Maintain CMake and GNU Autotools + pkg-config in lockstep (`ECMULT_GEN_KB` = `4, 44, 344`, default `344`; pure portable C90 + `__int128`, `int128_struct`, `int64`).

---

## 8. Staged Implementation Roadmap (Milestone Order)

1. **[ ] M1 — Parameter Generation, Primality Certificates & Security Proofs (`doc/`, `tools/`, `sage/`)**
2. **[ ] M2 — 512-Bit SafeGCD & `SHA-512` Hash Layer (`src/modinv*`, `src/hash*`, `src/selftest.h`, `src/testrand*`)**
3. **[ ] M3 — 512-Bit Field (`10x52` / `20x26`) & Scalar (`8x64` / `16x32` / 768-bit GLV) Layers**
4. **[ ] M4 — Group, `ecmult*`, Precomputed Tables, X.690 Long-Form DER ECDSA & Core/Exhaustive Tests**
5. **[ ] M5 — Optional Modules Tier 1 (`ecdh`, `recovery`, `extrakeys`, `schnorrsig`)**
6. **[ ] M6 — Optional Modules Tier 2 (`musig`, `ellswift`, `silentpayments`) & `examples/`**
7. **[ ] M7 — Isolated Mechanical Global Rename (`secp384k1` $\rightarrow$ `secp512k1`)**
8. **[ ] M8 — Edge-Case Vectors, `ctime_tests`, Apple M5 Max Benchmarks & Documentation**
