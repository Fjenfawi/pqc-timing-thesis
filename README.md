# Robustness Evaluation of ML-KEM and ML-DSA Implementations Against Timing Side-Channel Attacks

M.Sc. thesis in Cybersecurity Engineering, Abdullah Al Salem University
**Student:** Faisal Aljenfawi
**Supervisors:** Dr. Mohamed Baderelden and Dr. Gandeva Satrya

*Last updated: 5 December 2026*

---

## 1. Aim

The thesis measures whether implementations of the NIST post-quantum standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204) leak secret-dependent execution time on real hardware, and how the implementation, the platform, the compiler and the optimization level affect this leakage.

**Research questions**

| | Question |
|---|---|
| RQ1 | Which components of ML-KEM and ML-DSA implementations leak secret-dependent timing, and how much? |
| RQ2 | How do implementation type and platform affect this leakage? |
| RQ3 | Which compiler and optimization-level combinations introduce or remove timing leakage? |
| RQ4 | How effectively do masking and constant-time countermeasures reduce timing leakage? |

**Threat model:** an adversary who submits chosen inputs to ML-KEM decapsulation or ML-DSA signing under a fixed secret key and measures execution time at cycle-level resolution. Power, electromagnetic and fault attacks are out of scope.

## 2. Current status

| Phase | Content | Status |
|---|---|---|
| P0 | Proposal corrections, bibliography, research questions, threat model | Done |
| P1 | Related work | Done |
| P2 | Laboratory setup, timing harness, validation on x86 | Done |
| P2 / Step 8 | Compiler matrix on x86: ML-KEM (45 builds, 33 leakage tests) and ML-DSA (15 builds, 95 leakage tests) | Done; other libraries next |
| P3 | Constant-time screening (Valgrind), STM32 Cortex-M4 platform | Planned |
| P4-P6 | Experiments for the four research questions | Planned |
| P7-P9 | Analysis, writing, submission | Planned |

## 3. Method

**Leakage test.** Fixed-versus-random Welch t-test (TVLA / dudect methodology). Each measurement is randomly assigned to a fixed input or a random input; only the target function is timed. After removing the slowest 5 % of measurements, |t| > 4.5 is taken as evidence of input-dependent timing. Every test uses 10^6 measurements.

**Harness.** `harness/x86/harness_kyber.c` (ML-KEM) and `harness/x86/harness_dilithium.c` (ML-DSA) time one function call with the serialized time-stamp counter (`lfence; rdtsc` ... `rdtscp; lfence`). Inputs are prepared in batches of 10,000 before measurement (dudect batch method). An A/A mode (both classes receive the fixed input) checks that the harness itself creates no difference.

**Measurement platform (x86-64)**

| Item | Setting |
|---|---|
| Processor | AMD Ryzen 7 9800X3D (Zen 5) |
| Operating system | Ubuntu 24.04 LTS |
| Clock | Fixed at 4.7 GHz: Core Performance Boost and PBO disabled in the BIOS, verified with `perf` cycle counts |
| Core isolation | Core 7 reserved for measurements (`isolcpus=7 nohz_full=7 rcu_nocbs=7`), SMT disabled |
| Compilers | gcc-12.5.0, gcc-13.4.0, clang-18.1.8 |

A second platform, the STM32F407 (ARM Cortex-M4), will be added in Phase P3.

**Implementations**

| Library | Commit | Role |
|---|---|---|
| pq-crystals/kyber (standard) | d5b791c | ML-KEM reference, current code (negative control) |
| pq-crystals/kyber | 4ecce06 | Before the KyberSlash fix (positive control) |
| pq-crystals/kyber | b628ba7 | Before the clangover fix (positive control) |
| pq-crystals/dilithium | d35ba3f | ML-DSA reference |
| PQClean | 0586a82 | Clean and AVX2 implementations |
| liboqs | 98e0db3 | Library used in deployments |
| mlkem-native / mldsa-native | c584a5d / d38418e | Hardened implementations |

Exact versions are recorded in `data/versions.csv`.

## 4. Results so far

### 4.1 Validation of the method (ML-KEM-768, 10^6 measurements, 4.7 GHz)

| Build | Function | Median fixed / random (ticks) | \|t\| | Result |
|---|---|---|---|---|
| Current, GCC -O3, A/A mode | poly_tomsg | 517 / 517 | 0.24 | No leakage (harness check) |
| Before clangover fix, Clang 18 -Os | poly_frommsg | 376 / 3,666 | 13,107 | **Leakage** |
| Current, Clang 18 -Os | poly_frommsg | 1,316 / 1,316 | 0.19 | No leakage |
| Before KyberSlash fix, GCC -Os (DIV present) | poly_tomsg | 4,653 / 4,653 | 0.43 | No leakage |
| Before KyberSlash fix, GCC -Os (DIV present) | poly_compress | 4,700 / 4,700 | 1.06 | No leakage |
| Before KyberSlash fix, GCC -O3 (no DIV) | poly_tomsg | 893 / 893 | 1.55 | No leakage |
| Current, GCC -O3 | crypto_kem_dec | 234,953 / 234,953 | 0.21 | No leakage |

- The known clangover leak is detected with a large margin, and all fixed versions are clean.
- The KyberSlash division is present in the binary, but no timing difference was detected on Zen 5. The Cortex-M4, whose division instruction is variable-time, is expected to behave differently (RQ2).
- Decapsulation takes the same time for valid ciphertexts and for the implicit-rejection path.

### 4.2 Compiler matrix (RQ3)

3 versions × 3 compilers (gcc-12, gcc-13, clang-18) × 5 optimization levels (-O0, -O1, -O2, -O3, -Os) = 45 programs.

**Step 1: static scan.** The machine code of `poly_tomsg`, `poly_frommsg`, `poly_compress` and `polyvec_compress` was scanned for division instructions (KyberSlash pattern) and branches on single data bits (clangover pattern). 11 of 45 builds were flagged, none of them in the current code.

**Step 2: leakage tests** (10^6 measurements each) on all flagged builds and on all 15 builds of the current code.

| Pattern | Builds where the scan found it | Measured leakage on Zen 5 |
|---|---|---|
| Clangover branch (`poly_frommsg`) | Clang -O1, -O2, -O3, -Os (pre-fix versions) | **Leak at -O1 and -Os** (\|t\| 12,582 to 15,060; about 3,400 to 3,800 extra ticks). None at -O2/-O3: the branch exists only in a fallback path for overlapping buffers, and the branch-free vector path runs |
| KyberSlash division (`poly_tomsg`, `poly_compress`) | GCC-12 -Os, GCC-13 -Os, Clang -O0 (pre-fix version) | None detected (all \|t\| < 2) |
| Current code | None | None in any of the 15 builds (full decapsulation, all \|t\| < 2.2) |

- A static scan shows what is in the program; only a timing test shows what runs. 11 builds were flagged, 4 leak on this processor.
- The type of instruction decides: a secret-dependent branch leaks strongly on Zen 5, while the division does not. The Cortex-M4 is expected to differ for the division (RQ2).
- The clangover fix costs performance: `poly_frommsg` takes 1,034 to 1,316 ticks in the current code against 141 ticks in the vectorized pre-fix code at Clang -O2/-O3.

**Decapsulation time of the current code (median ticks, no leakage in any build)**

| Compiler | -O0 | -O1 | -O2 | -O3 | -Os |
|---|---|---|---|---|---|
| gcc-12 | 578,147 | 237,538 | 244,917 | 231,240 | 266,537 |
| gcc-13 | 564,987 | 239,653 | 245,528 | 238,102 | 276,642 |
| clang-18 | 679,855 | 227,715 | 205,202 | 204,403 | 224,848 |

### 4.3 ML-DSA-65 (Dilithium reference code, 15 builds: gcc-12, gcc-13, clang-18 × -O0 to -Os)

Building blocks (10^6 measurements each, fixed all-zero input against random input, fixed key pair):

| Function | Role | Result |
|---|---|---|
| `poly_pointwise_montgomery` | Multiplication with secret data (c·s1, c·s2) | No leakage in any build |
| `poly_decompose` | High/low bits of secret-dependent values | No leakage in any build |
| `poly_make_hint` | Hint bits | **Leak** with GCC (all levels) and Clang -O0 (\|t\| 11,950 to 14,509); **none** with Clang -O1 to -Os. Matches the static scan: GCC keeps one branch, Clang removes it. The branch reveals the hint bits, which are published in the signature |
| `poly_chknorm` | Rejection check | **Leak** in all builds (\|t\| 122 to 190): documented early exit, accepted by the implementers |
| `poly_uniform_eta` | Sampling of the secret key (rejection sampling) | **Leak** in all builds (\|t\| 8,933 to 10,439); runs once per key, during key generation |

Whole signing (10^5 measurements each, fixed message against random message):

| Mode | Result |
|---|---|
| Randomized (hedged, library default) | No leakage in any of the 15 builds (all \|t\| < 1.8): the number of rejection-loop attempts is random for both classes |
| Deterministic (randomness set to zero) | **Leak** in all 3 builds tested (\|t\| 143 to 226): the number of attempts depends only on the message and key |

The compiler changes which building blocks leak (`make_hint`), but not the result for whole signing. Signing time varies by a factor of 2.6 between builds (median 1,200,286 ticks at Clang -O3 to about 3.07 million at -O0).

### 4.4 Baseline cost (reference code, GCC -O3, 4.7 GHz, median ticks)

| Operation | ML-KEM-768 | ML-DSA-65 |
|---|---|---|
| Key generation | 174,228 | 425,584 |
| Encapsulation / signing | 182,876 | 1,334,141 (average 1,732,159) |
| Decapsulation / verification | 236,926 | 387,655 |

The ML-DSA signing average lies about 30 % above the median because of the variable rejection-sampling loop.

## 5. Repository structure

```
harness/x86/          timing harnesses (harness_kyber.c, harness_dilithium.c) and Makefiles
analysis/             ttest.py (leakage test), scan_binaries.py (static scan)
scripts/              tune.sh (measurement setup), build_matrix.sh (compiler matrix),
                      run_tests.sh (runs a list of leakage tests)
tests/                test lists (one test per line: program target)
data/versions.csv     exact library versions
data/processed/       result summaries, baselines, compiler versions, scan results
data/processed/boost_on/   first runs before the clock was fixed (kept for the record)
```

Not tracked: `impl/` (downloaded libraries), `builds/` (compiled programs), `data/raw/` (raw measurements, several GB), `venv/`.

## 6. Reproducing a measurement

```bash
./scripts/tune.sh                       # governor, core check, prints "Core 7 clock: 4.70 GHz"
./scripts/build_matrix.sh               # builds the 60 programs (45 ML-KEM, 15 ML-DSA)
python analysis/scan_binaries.py        # static scan -> data/processed/scan_x86.csv
./scripts/run_tests.sh tests/groupA_clangover.txt   # leakage tests -> data/processed/results_groupA_clangover.csv
taskset -c 7 ./builds/kyber-preclangover_k3_clang-18_Os frommsg 1000000 data/raw/test.csv
python analysis/ttest.py data/raw/test.csv
```

## 7. Progress log

| Date | Work |
|---|---|
| Oct - Nov 2026 | Proposal review; bibliography rebuilt (46 references); technical corrections; research questions and threat model |
| 12-13 Nov 2026 | Ubuntu measurement system installed; core 7 isolated |
| 24 Nov 2026 | Repository, libraries and versions; baselines; control versions identified |
| 25 Nov 2026 | Timing harness and build system |
| 26 Nov 2026 | Analysis script; harness artifact found and corrected (version 2, batch method, A/A mode); controls validated; Boost disabled in the BIOS and all controls re-run at 4.7 GHz |
| 2 Dec 2026 | Baselines at 4.7 GHz; compiler matrix (45 builds) and static scan |
| 3 Dec 2026 | Leakage tests on the compiler matrix (33 tests): clangover leaks only at Clang -O1/-Os; KyberSlash division not measurable on Zen 5; current code clean in all 15 builds |
| 5 Dec 2026 | ML-DSA harness, 15 builds, static scan and 95 leakage tests: arithmetic constant-time; make_hint leak depends on the compiler; chknorm and uniform_eta leak by design; randomized signing shows no message dependence |
