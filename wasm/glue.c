/* Sixproof glue: fixed buffers + ML-KEM-1024 derandomized API only.
   All randomness is supplied by the page (crypto.getRandomValues) through sp_coins. */
#include <stddef.h>
#include <stdint.h>
#include "mlkem_native.h"

void *memcpy(void *d, const void *s, size_t n) { unsigned char *a = d; const unsigned char *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, size_t n) { unsigned char *a = d; const unsigned char *b = s; if (a < b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; } return d; }
void *memset(void *d, int c, size_t n) { volatile unsigned char *a = d; while (n--) *a++ = (unsigned char)c; return d; }
int memcmp(const void *x, const void *y, size_t n) { const unsigned char *a = x, *b = y; for (; n; n--, a++, b++) if (*a != *b) return *a - *b; return 0; }

static uint8_t pk[MLKEM1024_PUBLICKEYBYTES], sk[MLKEM1024_SECRETKEYBYTES], ct[MLKEM1024_CIPHERTEXTBYTES], ss[MLKEM_BYTES], coins[2 * MLKEM_SYMBYTES];

uint8_t *sp_pk(void) { return pk; }
uint8_t *sp_sk(void) { return sk; }
uint8_t *sp_ct(void) { return ct; }
uint8_t *sp_ss(void) { return ss; }
uint8_t *sp_coins(void) { return coins; }
int sp_keypair(void) { return spmlkem_keypair_derand(pk, sk, coins); }   /* coins = d || z (64 bytes) */
int sp_enc(void) { return spmlkem_enc_derand(ct, ss, pk, coins); }      /* coins = m (32 bytes); checks pk (FIPS 203 7.2) */
int sp_dec(void) { return spmlkem_dec(ss, ct, sk); }                    /* implicit rejection on bad ct */
void sp_wipe(void) { memset(pk, 0, sizeof pk); memset(sk, 0, sizeof sk); memset(ct, 0, sizeof ct); memset(ss, 0, sizeof ss); memset(coins, 0, sizeof coins); }
