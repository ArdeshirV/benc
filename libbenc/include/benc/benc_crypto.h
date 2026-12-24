#ifndef BENC_CRYPTO_H
#define BENC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include "benc_export.h"

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256 */
typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t  buf[64];
    size_t   blen;
} benc_sha256_ctx;

BENC_API void benc_sha256_init(benc_sha256_ctx *c);
BENC_API void benc_sha256_update(benc_sha256_ctx *c, const void *data, size_t len);
BENC_API void benc_sha256_final(benc_sha256_ctx *c, uint8_t out[32]);

/* HMAC-SHA256 */
typedef struct {
    benc_sha256_ctx in;
    uint32_t   ost[8];
} benc_hmac_ctx;

BENC_API void benc_hmac_init(benc_hmac_ctx *h, const uint8_t *key, size_t keylen);
BENC_API void benc_hmac_update(benc_hmac_ctx *h, const void *data, size_t len);
BENC_API void benc_hmac_final(benc_hmac_ctx *h, uint8_t out[32]);

/* PBKDF2-HMAC-SHA256 */
typedef void (*benc_pbkdf2_progress_fn)(void *ctx, uint64_t done, uint64_t total);
BENC_API void benc_pbkdf2_sha256(const uint8_t *pw, size_t pwlen,
                                  const uint8_t *salt, size_t saltlen,
                                  unsigned long iters, uint8_t *out, size_t outlen,
                                  void *progress);
/* Same derivation with an optional byte-progress callback. */
BENC_API void benc_pbkdf2_sha256_progress(const uint8_t *pw, size_t pwlen,
                                  const uint8_t *salt, size_t saltlen,
                                  unsigned long iters, uint8_t *out, size_t outlen,
                                  benc_pbkdf2_progress_fn cb, void *ctx);

/* HKDF-SHA256 */
BENC_API int benc_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                               const uint8_t *salt, size_t salt_len,
                               const uint8_t *info, size_t info_len,
                               uint8_t *okm, size_t okm_len);

/* ChaCha20 */
typedef struct {
    uint32_t st[16];
    uint8_t  ks[64];
    size_t   pos;
} benc_chacha20_ctx;

BENC_API void benc_chacha20_block(uint32_t out[16], const uint32_t in[16]);
BENC_API void benc_chacha20_init(benc_chacha20_ctx *c, const uint8_t key[32], const uint8_t nonce[8]);
BENC_API void benc_chacha20_xor(benc_chacha20_ctx *c, uint8_t *d, size_t n);

/* Constant-time comparison */
BENC_API int benc_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* BENC_CRYPTO_H */