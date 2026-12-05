#!/bin/bash
# build_matrix.sh - build the timing harnesses for every
#                   version x compiler x optimization level (Step 8)
# Usage: ./scripts/build_matrix.sh      (run from ~/thesis)
#   ML-KEM: 3 versions x 3 compilers x 5 levels = 45 programs  (<version>_k3_<cc>_<level>)
#   ML-DSA: 1 version  x 3 compilers x 5 levels = 15 programs  (dilithium_m3_<cc>_<level>)

VERSIONS="kyber kyber-preslash kyber-preclangover"
COMPILERS="gcc-12 gcc-13 clang-18"
LEVELS="-O0 -O1 -O2 -O3 -Os"

cd "$(dirname "$0")/.." || exit 1
mkdir -p data/processed builds
ROOT=$(pwd)

# record the exact compiler versions (table in Chapter 4)
for cc in $COMPILERS; do echo "$cc: $($cc --version | head -1)"; done > data/processed/compilers.txt

cd harness/x86 || exit 1
ok=0; fail=0
for cc in $COMPILERS; do
  for o in $LEVELS; do
    for v in $VERSIONS; do                                   # ML-KEM
      if make -s IMPL=$v CC=$cc OPT=$o >/dev/null 2>&1; then ok=$((ok+1))
      else fail=$((fail+1)); echo "FAILED: IMPL=$v CC=$cc OPT=$o"; fi
    done
    if make -s -f Makefile.dilithium CC=$cc OPT=$o >/dev/null 2>&1; then ok=$((ok+1))   # ML-DSA
    else fail=$((fail+1)); echo "FAILED: dilithium CC=$cc OPT=$o"; fi
  done
done
echo "built: $ok   failed: $fail   (programs in $ROOT/builds)"
