# Build the Kyber timing harness for one (implementation, compiler, optimization) combination.
# Examples:
#   make IMPL=kyber            CC=gcc      OPT=-O3
#   make IMPL=kyber-preslash   CC=gcc      OPT=-Os
#   make IMPL=kyber-preclangover CC=clang-18 OPT=-Os
.RECIPEPREFIX = >
IMPL ?= kyber
CC   ?= gcc
OPT  ?= -O3
K    ?= 3

REF  := ../../impl/$(IMPL)/ref
LIBFILES := cbd.c fips202.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes.c reduce.c symmetric-shake.c verify.c
SRC  := $(addprefix $(REF)/,$(LIBFILES))
NAME := $(IMPL)_k$(K)_$(CC)_$(subst -,,$(OPT))
OUT  := ../../builds/$(NAME)

all: $(OUT)

$(OUT): harness_kyber.c $(SRC)
> @mkdir -p ../../builds
> $(CC) $(OPT) -DKYBER_K=$(K) -I$(REF) -o $@ harness_kyber.c $(SRC)
> @echo "built: builds/$(NAME)"

clean:
> rm -f ../../builds/$(IMPL)_k*

.PHONY: all clean
