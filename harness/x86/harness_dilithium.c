/*
 * harness_dilithium.c - fixed-vs-random timing harness for Dilithium / ML-DSA (x86-64)
 * Same timer and batch method as harness_kyber.c (version 2).
 *
 * Usage:  ./harness <target> <samples> <output.csv> [aa]
 *   target:  pointwise   poly_pointwise_montgomery  (c * s, multiplication with secret data)
 *            decompose   poly_decompose             (split into high and low bits)
 *            make_hint   poly_make_hint             (hint computation, secret-dependent input)
 *            chknorm     poly_chknorm               (rejection check, documented early exit)
 *            uniform_eta poly_uniform_eta           (sampling of the secret key, rejection sampling)
 *            sign        crypto_sign_signature      (whole signing, randomized = library default)
 *            sign_det    crypto_sign_signature_internal with rnd = 0 (deterministic signing)
 *   aa:      optional sanity mode - BOTH classes get the fixed input.
 *
 * Fixed class: all-zero input (polynomial, seed or message). Random class: new random input.
 * The secret key is generated once and stays fixed (threat model).
 * Output: CSV with columns  class,cycles
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "params.h"
#include "poly.h"
#include "sign.h"

#define WARMUP 10000
#define BATCH  10000
#define MLEN   32                      /* message length in bytes */

/* ---------- serialized time-stamp counter (Paoloni method) ---------- */
static inline uint64_t t_start(void) {
  uint32_t lo, hi;
  __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
  return ((uint64_t)hi << 32) | lo;
}
static inline uint64_t t_end(void) {
  uint32_t lo, hi, aux;
  __asm__ volatile("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
  return ((uint64_t)hi << 32) | lo;
}

/* ---------- fast PRNG for inputs and class selection (xorshift64*) ---------- */
static uint64_t rng_state;
static inline uint64_t rng(void) {
  rng_state ^= rng_state >> 12; rng_state ^= rng_state << 25; rng_state ^= rng_state >> 27;
  return rng_state * 0x2545F4914F6CDD1DULL;
}
/* random integer in [lo, hi] */
static inline int32_t rnd_range(int32_t lo, int32_t hi) {
  return lo + (int32_t)(rng() % (uint64_t)(hi - lo + 1));
}

static volatile uint32_t sink;  /* keeps results alive so calls are not removed */

enum { T_POINTWISE, T_DECOMPOSE, T_MAKE_HINT, T_CHKNORM, T_UNIFORM_ETA, T_SIGN, T_SIGN_DET };

int main(int argc, char **argv) {
  if (argc != 4 && argc != 5) {
    fprintf(stderr, "usage: %s <pointwise|decompose|make_hint|chknorm|uniform_eta|sign|sign_det> <samples> <out.csv> [aa]\n", argv[0]);
    return 1;
  }
  const char *target = argv[1];
  long n = atol(argv[2]);
  FILE *out = fopen(argv[3], "w");
  int aa = (argc == 5 && !strcmp(argv[4], "aa"));
  if (!out || n <= 0) { fprintf(stderr, "bad arguments\n"); return 1; }

  if (getrandom(&rng_state, sizeof rng_state, 0) != sizeof rng_state || rng_state == 0) rng_state = 0x9E3779B97F4A7C15ULL;

  int t;
  if      (!strcmp(target, "pointwise"))   t = T_POINTWISE;
  else if (!strcmp(target, "decompose"))   t = T_DECOMPOSE;
  else if (!strcmp(target, "make_hint"))   t = T_MAKE_HINT;
  else if (!strcmp(target, "chknorm"))     t = T_CHKNORM;
  else if (!strcmp(target, "uniform_eta")) t = T_UNIFORM_ETA;
  else if (!strcmp(target, "sign"))        t = T_SIGN;
  else if (!strcmp(target, "sign_det"))    t = T_SIGN_DET;
  else { fprintf(stderr, "unknown target %s\n", target); return 1; }

  /* results */
  uint8_t  *cls = malloc(n);
  uint64_t *cyc = malloc(n * sizeof(uint64_t));

  /* one batch of inputs */
  poly    *in_a  = malloc(BATCH * sizeof(poly));          /* polynomial inputs          */
  poly    *in_b  = malloc(BATCH * sizeof(poly));          /* second polynomial (hint)   */
  uint8_t *in_s  = malloc((size_t)BATCH * CRHBYTES);      /* seeds for uniform_eta      */
  uint8_t *in_m  = malloc((size_t)BATCH * MLEN);          /* messages for signing       */
  uint8_t *bcls  = malloc(BATCH);
  if (!cls || !cyc || !in_a || !in_b || !in_s || !in_m || !bcls) { fprintf(stderr, "out of memory\n"); return 1; }

  /* fixed values */
  uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES];
  uint8_t cseed[CTILDEBYTES], pre[2] = {0, 0}, rnd0[RNDBYTES];
  size_t siglen;
  poly c, r0, r1;
  memset(cseed, 0x5A, sizeof cseed); memset(rnd0, 0, sizeof rnd0);
  crypto_sign_keypair(pk, sk);                   /* one fixed key pair                      */
  poly_challenge(&c, cseed);                     /* one fixed challenge c (as in signing)    */
  poly_ntt(&c);

  long done = -WARMUP;                           /* negative = warm-up, not stored */
  while (done < n) {
    /* ---- (1) prepare one batch (not timed) ---- */
    for (int k = 0; k < BATCH; k++) {
      uint8_t cl = (uint8_t)(rng() & 1);
      bcls[k] = cl;
      int fixed = (cl == 0) || aa;
      switch (t) {
        case T_POINTWISE:                        /* secret operand in NTT domain: [0, Q) */
          for (int j = 0; j < N; j++) in_a[k].coeffs[j] = fixed ? 0 : rnd_range(0, Q - 1);
          break;
        case T_DECOMPOSE:                        /* input in [0, Q) */
          for (int j = 0; j < N; j++) in_a[k].coeffs[j] = fixed ? 0 : rnd_range(0, Q - 1);
          break;
        case T_MAKE_HINT:                        /* low part a0 around +-GAMMA2, high part a1 */
          for (int j = 0; j < N; j++) {
            in_a[k].coeffs[j] = fixed ? 0 : rnd_range(-2 * GAMMA2, 2 * GAMMA2);
            in_b[k].coeffs[j] = fixed ? 0 : rnd_range(0, 15);
          }
          break;
        case T_CHKNORM:                          /* z = y + c*s1 with y in (-GAMMA1, GAMMA1] */
          for (int j = 0; j < N; j++) in_a[k].coeffs[j] = fixed ? 0 : rnd_range(-GAMMA1 + 1, GAMMA1);
          break;
        case T_UNIFORM_ETA:                      /* secret seed */
          for (int j = 0; j < CRHBYTES; j++) in_s[(size_t)k * CRHBYTES + j] = fixed ? 0 : (uint8_t)rng();
          break;
        case T_SIGN: case T_SIGN_DET:            /* message */
          for (int j = 0; j < MLEN; j++) in_m[(size_t)k * MLEN + j] = fixed ? 0 : (uint8_t)rng();
          break;
      }
    }

    /* ---- (2) measure the batch ---- */
    for (int k = 0; k < BATCH && done < n; k++, done++) {
      uint64_t a = 0, b = 0;
      uint32_t res = 0;
      switch (t) {
        case T_POINTWISE:
          a = t_start(); poly_pointwise_montgomery(&r0, &c, &in_a[k]); b = t_end();
          res = (uint32_t)r0.coeffs[0]; break;
        case T_DECOMPOSE:
          a = t_start(); poly_decompose(&r1, &r0, &in_a[k]); b = t_end();
          res = (uint32_t)(r1.coeffs[0] ^ r0.coeffs[0]); break;
        case T_MAKE_HINT:
          a = t_start(); res = poly_make_hint(&r0, &in_a[k], &in_b[k]); b = t_end();
          break;
        case T_CHKNORM:
          a = t_start(); res = (uint32_t)poly_chknorm(&in_a[k], GAMMA1 - BETA); b = t_end();
          break;
        case T_UNIFORM_ETA:
          a = t_start(); poly_uniform_eta(&r0, in_s + (size_t)k * CRHBYTES, 0); b = t_end();
          res = (uint32_t)r0.coeffs[0]; break;
        case T_SIGN:
          a = t_start(); crypto_sign_signature(sig, &siglen, in_m + (size_t)k * MLEN, MLEN, NULL, 0, sk); b = t_end();
          res = sig[0]; break;
        case T_SIGN_DET:
          a = t_start(); crypto_sign_signature_internal(sig, &siglen, in_m + (size_t)k * MLEN, MLEN, pre, 2, rnd0, sk); b = t_end();
          res = sig[0]; break;
      }
      sink ^= res;
      if (done >= 0) { cls[done] = bcls[k]; cyc[done] = b - a; }
    }
  }

  fprintf(out, "class,cycles\n");
  for (long i = 0; i < n; i++) fprintf(out, "%u,%llu\n", cls[i], (unsigned long long)cyc[i]);
  fclose(out);
  free(cls); free(cyc); free(in_a); free(in_b); free(in_s); free(in_m); free(bcls);
  return 0;
}
