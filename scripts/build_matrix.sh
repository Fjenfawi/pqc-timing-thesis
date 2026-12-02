#!/bin/bash
# build_matrix.sh - build the Kyber timing harness for every
#                   version x compiler x optimization level (Step 8)
# Usage: ./scripts/build_matrix.sh      (run from ~/thesis)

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
for v in $VERSIONS; do
  for cc in $COMPILERS; do
    for o in $LEVELS; do
      if make -s IMPL=$v CC=$cc OPT=$o >/dev/null 2>&1; then
        ok=$((ok+1))
      else
        fail=$((fail+1)); echo "FAILED: IMPL=$v CC=$cc OPT=$o"
      fi
    done
  done
done
echo "built: $ok   failed: $fail   (programs in $ROOT/builds)"
