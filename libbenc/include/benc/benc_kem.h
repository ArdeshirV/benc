/* benc_kem.h - post-quantum key encapsulation interface (Kyber-768)
 *
 * This header isolates the post-quantum key encapsulation primitive behind a
 * small, backend-agnostic interface.  The core benc code (container format,
 * encrypt/decrypt, CLI) never references liboqs directly: it only calls the
 * functions below.  That keeps it possible to support a different KEM
 * implementation later, or to build without any post-quantum support at all.
 *
 * The backend is the pq-crystals Kyber-768 reference implementation
 * (round-3 style, vendored under vendor/kyber, public domain / Apache-2.0)
 * wrapped by benc_kem.c.  No external library is required.  Keys use the
 * Kyber-768 encoding (pk 1184, sk 2400, ct 1088).  This is the construction
 * on which ML-KEM-768 is based, but it is NOT byte-compatible with the
 * final FIPS 203 ML-KEM KDF, so keys are not interchangeable with other
 * ML-KEM implementations.
 *
 * NOTE: the historical container tag and BENC_KEM_ALG_NAME are "ml-kem-768"
 * for format compatibility; the actual algorithm is Kyber-768 as described
 * above.  A KEM is not a digital signature and provides no sender identity.
 *
 * On 16-bit DOS the implementation is compiled out and the functions are
 * stubs; post-quantum commands are simply not offered and existing
 * password-only containers are unaffected.
 */

#ifndef BENC_KEM_H
#define BENC_KEM_H

#include <stddef.h>
#include <stdint.h>
#include "benc_export.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Kyber-768 sizes (historical tag "ml-kem-768" kept for format compat). */
#define BENC_KEM_ALG_NAME     "ml-kem-768"
#define BENC_KEM_PUBLIC_KEY_LEN  1184
#define BENC_KEM_SECRET_KEY_LEN  2400
#define BENC_KEM_CIPHERTEXT_LEN  1088
#define BENC_KEM_SHARED_SECRET_LEN 32

/* Opaque handle to a KEM implementation instance. */
typedef struct benc_kem benc_kem;

/* Initialize a KEM instance for the named algorithm (e.g. "ml-kem-768").
 * Returns NULL on failure (unknown algorithm, allocation failure). */
BENC_API benc_kem *benc_kem_new(const char *alg);

/* Release a KEM instance. */
BENC_API void benc_kem_free(benc_kem *kem);

/* Generate a keypair.  Writes pk (public key) and sk (secret key). */
BENC_API int benc_kem_keypair(benc_kem *kem,
                            uint8_t *pk, size_t *pklen,
                            uint8_t *sk, size_t *sklen);

/* Encapsulate a shared secret for the given public key.
 * Writes ct (ciphertext) and ss (shared secret). */
BENC_API int benc_kem_encapsulate(benc_kem *kem,
                                uint8_t *ct, size_t *ctlen,
                                uint8_t *ss, size_t *sslen,
                                const uint8_t *pk, size_t pklen);

/* Decapsulate a ciphertext using the secret key, recovering the shared secret. */
BENC_API int benc_kem_decapsulate(benc_kem *kem,
                                uint8_t *ss, size_t *sslen,
                                const uint8_t *ct, size_t ctlen,
                                const uint8_t *sk, size_t sklen);

/* Canonical lengths for Kyber-768. */
#define BENC_KEM_PUBLIC_KEY_LEN_MAX  BENC_KEM_PUBLIC_KEY_LEN
#define BENC_KEM_SECRET_KEY_LEN_MAX  BENC_KEM_SECRET_KEY_LEN
#define BENC_KEM_CIPHERTEXT_LEN_MAX  BENC_KEM_CIPHERTEXT_LEN
#define BENC_KEM_SHARED_SECRET_LEN_MAX BENC_KEM_SHARED_SECRET_LEN

#ifdef __cplusplus
}
#endif

#endif /* BENC_KEM_H */
