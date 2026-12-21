/* benc_mlkem.h - FIPS 203 ML-KEM public interface
 *
 * Backed by the vendored mlkem-native v2.1.0 implementation
 * (https://github.com/pq-code-package/mlkem-native, tag v2.1.0,
 * Apache-2.0 OR ISC OR MIT).  All three standardized parameter sets are
 * supported: ML-KEM-512, ML-KEM-768, ML-KEM-1024.
 *
 * This is a key-encapsulation mechanism (KEM), not a digital signature:
 * it provides no sender identity or non-repudiation.
 */

#ifndef BENC_MLKEM_H
#define BENC_MLKEM_H

#include <stddef.h>
#include <stdint.h>
#include "benc_export.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t benc_mlkem_param_set;
#define BENC_MLKEM_512  512
#define BENC_MLKEM_768  768
#define BENC_MLKEM_1024 1024

/* FIPS 203 sizes (bytes). */
#define BENC_MLKEM_512_PUBLIC_KEY_LEN   800
#define BENC_MLKEM_512_SECRET_KEY_LEN   1632
#define BENC_MLKEM_512_CIPHERTEXT_LEN   768
#define BENC_MLKEM_768_PUBLIC_KEY_LEN   1184
#define BENC_MLKEM_768_SECRET_KEY_LEN   2400
#define BENC_MLKEM_768_CIPHERTEXT_LEN   1088
#define BENC_MLKEM_1024_PUBLIC_KEY_LEN  1568
#define BENC_MLKEM_1024_SECRET_KEY_LEN  3168
#define BENC_MLKEM_1024_CIPHERTEXT_LEN  1568
#define BENC_MLKEM_SHARED_SECRET_LEN    32

/* Whether the parameter set is one of the three FIPS 203 sets. */
BENC_API int benc_mlkem_is_valid(benc_mlkem_param_set ps);
/* Official name ("ML-KEM-512" / "ML-KEM-768" / "ML-KEM-1024") or NULL. */
BENC_API const char *benc_mlkem_name(benc_mlkem_param_set ps);
/* Sizes for a parameter set (0 if ps is invalid). */
BENC_API size_t benc_mlkem_public_key_len(benc_mlkem_param_set ps);
BENC_API size_t benc_mlkem_secret_key_len(benc_mlkem_param_set ps);
BENC_API size_t benc_mlkem_ciphertext_len(benc_mlkem_param_set ps);

/* FIPS 203 Section 7.1 / 7.2 / 7.3 input checks.  Return BENC_OK when the
 * key is valid for the parameter set, BENC_E_FORMAT when the encoding is
 * rejected, BENC_E_INVALID_ARG for a bad argument. */
BENC_API int benc_mlkem_check_public_key(benc_mlkem_param_set ps,
                                         const uint8_t *pk, size_t pk_len);
BENC_API int benc_mlkem_check_secret_key(benc_mlkem_param_set ps,
                                         const uint8_t *sk, size_t sk_len);

/* Key generation.  On success *pk_len / *sk_len are set to the exact
 * FIPS 203 sizes.  pk_cap / sk_cap must be large enough or
 * BENC_E_BUFFER_TOO_SMALL is returned.  Randomness comes from the BENC
 * platform RNG; an RNG failure returns BENC_E_RANDOM. */
BENC_API int benc_mlkem_keygen(benc_mlkem_param_set ps,
                               uint8_t *pk, size_t pk_cap, size_t *pk_len,
                               uint8_t *sk, size_t sk_cap, size_t *sk_len);

/* Encapsulation.  Performs the FIPS 203 Section 7.2 public-key modulus
 * check before use.  Returns BENC_E_FORMAT for a rejected public key. */
BENC_API int benc_mlkem_encapsulate(benc_mlkem_param_set ps,
                                    const uint8_t *pk, size_t pk_len,
                                    uint8_t *ct, size_t ct_cap, size_t *ct_len,
                                    uint8_t *ss, size_t ss_cap, size_t *ss_len);

/* Decapsulation.  Invalid ciphertexts are handled with the FIPS 203 implicit
 * rejection: the returned shared secret is the pseudorandom rejection value
 * and the call still succeeds.  Returns BENC_E_FORMAT if the secret key
 * length is wrong. */
BENC_API int benc_mlkem_decapsulate(benc_mlkem_param_set ps,
                                    const uint8_t *ct, size_t ct_len,
                                    const uint8_t *sk, size_t sk_len,
                                    uint8_t *ss, size_t ss_cap, size_t *ss_len);

#ifdef __cplusplus
}
#endif

#endif /* BENC_MLKEM_H */
