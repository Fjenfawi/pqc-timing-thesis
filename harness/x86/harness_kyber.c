/*
 * harness_kyber.c - fixed-vs-random timing harness for Kyber / ML-KEM (x86-64)
 * Version 2: inputs are prepared in batches BEFORE measuring (dudect method).
 *
 * Usage:  ./harness <target> <samples> <output.csv> [aa]
 *   target:  tomsg     poly_tomsg      (KyberSlash1: division by q)
 *            frommsg   poly_frommsg    (clangover: compiler-inserted branch)
 *            compress  poly_compress   (KyberSlash2: division by q)
 *            decaps    crypto_kem_dec  (whole decapsulation)
 *   aa:      optional sanity mode - BOTH classes get the fixed input.
 *            A correct harness must then report no leakage.
 *
 * Each batch: (1) pick a random class for every slot and write the input into
 * that slot, (2) time the target on every slot. Preparation and measurement are
 * separated, so the way an input was written cannot affect the measured time.
 * Output: CSV with columns  class,cycles
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "params.h"
#include "poly.h"
#include "kem.h"

#define WARMUP 10000
#define BATCH  10000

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

static volatile uint8_t sink;  /* keeps results alive so calls are not removed */

int main(int argc, char **argv) {
  if (argc != 4 && argc != 5) {
    fprintf(stderr, "usage: %s <tomsg|frommsg|compress|decaps> <samples> <out.csv> [aa]\n", argv[0]);
    return 1;
  }
  const char *target = argv[1];
  long n = atol(argv[2]);
  FILE *out = fopen(argv[3], "w");
  int aa = (argc == 5 && !strcmp(argv[4], "aa"));
  if (!out || n <= 0) { fprintf(stderr, "bad arguments\n"); return 1; }

  if (getrandom(&rng_state, sizeof rng_state, 0) != sizeof rng_state || rng_state == 0) rng_state = 0x9E3779B97F4A7C15ULL;

  int t;
  if      (!strcmp(target, "tomsg"))    t = 0;
  else if (!strcmp(target, "frommsg"))  t = 1;
  else if (!strcmp(target, "compress")) t = 2;
  else if (!strcmp(target, "decaps"))   t = 3;
  else { fprintf(stderr, "unknown target %s\n", target); return 1; }

  /* results */
  uint8_t  *cls = malloc(n);
  uint64_t *cyc = malloc(n * sizeof(uint64_t));

  /* one batch of inputs */
  poly    *in_p  = malloc(BATCH * sizeof(poly));
  uint8_t *in_m  = malloc((size_t)BATCH * KYBER_INDCPA_MSGBYTES);
  uint8_t *in_ct = malloc((size_t)BATCH * KYBER_CIPHERTEXTBYTES);
  uint8_t *bcls  = malloc(BATCH);
  if (!cls || !cyc || !in_p || !in_m || !in_ct || !bcls) { fprintf(stderr, "out of memory\n"); return 1; }

  /* fixed inputs */
  poly p_fixed, p;
  uint8_t msg_fixed[KYBER_INDCPA_MSGBYTES], msg[KYBER_INDCPA_MSGBYTES];
  uint8_t comp[KYBER_POLYCOMPRESSEDBYTES];
  uint8_t pk[KYBER_PUBLICKEYBYTES], sk[KYBER_SECRETKEYBYTES];
  uint8_t ct_fixed[KYBER_CIPHERTEXTBYTES], ss[KYBER_SSBYTES];

  memset(&p_fixed, 0, sizeof p_fixed);                       /* fixed polynomial: all zero  */
  memset(msg_fixed, 0, sizeof msg_fixed);                    /* fixed message: all zero     */
  crypto_kem_keypair(pk, sk);                                /* one fixed key pair          */
  crypto_kem_enc(ct_fixed, ss, pk);                          /* one fixed valid ciphertext  */
  memset(msg, 0, sizeof msg); memset(comp, 0, sizeof comp); memset(&p, 0, sizeof p);

  long done = -WARMUP;                                       /* negative = warm-up, not stored */
  while (done < n) {
    /* ---- (1) prepare one batch (not timed) ---- */
    for (int k = 0; k < BATCH; k++) {
      uint8_t c = (uint8_t)(rng() & 1);
      bcls[k] = c;
      int use_fixed = (c == 0) || aa;
      switch (t) {
        case 0: case 2:
          if (use_fixed) in_p[k] = p_fixed;
          else for (int j = 0; j < KYBER_N; j++) in_p[k].coeffs[j] = (int16_t)(rng() % KYBER_Q);
          break;
        case 1:
          if (use_fixed) memcpy(in_m + (size_t)k * KYBER_INDCPA_MSGBYTES, msg_fixed, KYBER_INDCPA_MSGBYTES);
          else for (int j = 0; j < KYBER_INDCPA_MSGBYTES; j++) in_m[(size_t)k * KYBER_INDCPA_MSGBYTES + j] = (uint8_t)rng();
          break;
        case 3:
          if (use_fixed) memcpy(in_ct + (size_t)k * KYBER_CIPHERTEXTBYTES, ct_fixed, KYBER_CIPHERTEXTBYTES);
          else for (int j = 0; j < KYBER_CIPHERTEXTBYTES; j++) in_ct[(size_t)k * KYBER_CIPHERTEXTBYTES + j] = (uint8_t)rng();
          break;
      }
    }

    /* ---- (2) measure the batch ---- */
    for (int k = 0; k < BATCH && done < n; k++, done++) {
      uint64_t a = 0, b = 0;
      switch (t) {
        case 0: a = t_start(); poly_tomsg(msg, &in_p[k]);                                         b = t_end(); break;
        case 1: a = t_start(); poly_frommsg(&p, in_m + (size_t)k * KYBER_INDCPA_MSGBYTES);         b = t_end(); break;
        case 2: a = t_start(); poly_compress(comp, &in_p[k]);                                     b = t_end(); break;
        case 3: a = t_start(); crypto_kem_dec(ss, in_ct + (size_t)k * KYBER_CIPHERTEXTBYTES, sk); b = t_end(); break;
      }
      sink ^= msg[0] ^ comp[0] ^ ss[0] ^ (uint8_t)p.coeffs[0];
      if (done >= 0) { cls[done] = bcls[k]; cyc[done] = b - a; }
    }
  }

  fprintf(out, "class,cycles\n");
  for (long i = 0; i < n; i++) fprintf(out, "%u,%llu\n", cls[i], (unsigned long long)cyc[i]);
  fclose(out);
  free(cls); free(cyc); free(in_p); free(in_m); free(in_ct); free(bcls);
  return 0;
}
