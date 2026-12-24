/*
 * benc_mlkem.c - adapter exposing the vendored mlkem-native FIPS 203
 * implementation through the benc_mlkem.h public API.
 *
 * Public symbols are benc_mlkem{512,768,1024}_* from benc_mlkem_all.c.
 */

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "benc/benc.h"
#include "benc/benc_mlkem.h"
#include "benc/benc_platform.h"

#include <string.h>

/* Map mlkem-native return codes (MLK_ERR_*) to BENC status codes.
 * MLK_ERR_FAIL -1, OOM -2, RNG_FAIL -3, INVALID_PK -4, INVALID_SK -5, PCT -6 */
static int mlk_err_map(int rc)
{
    switch (rc) {
        case 0:  return BENC_OK;
        case -3: return BENC_E_RANDOM;
        case -2: return BENC_E_NOMEM;
        case -4:
        case -5: return BENC_E_FORMAT;
        default: return BENC_E_INTERNAL;
    }
}

/* Declarations for the three namespaced instances from benc_mlkem_all.c. */
#define BENC_MLKEM_DECLARE(level, pk_len, sk_len, ct_len)                     \
    extern int benc_mlkem##level##_keypair(uint8_t pk[pk_len],                \
                                           uint8_t sk[sk_len]);               \
    extern int benc_mlkem##level##_keypair_derand(uint8_t pk[pk_len],         \
                                                  uint8_t sk[sk_len],         \
                                                  const uint8_t coins[64]);   \
    extern int benc_mlkem##level##_enc(uint8_t ct[ct_len], uint8_t ss[32],    \
                                       const uint8_t pk[pk_len]);             \
    extern int benc_mlkem##level##_dec(uint8_t ss[32],                        \
                                       const uint8_t ct[ct_len],              \
                                       const uint8_t sk[sk_len]);             \
    extern int benc_mlkem##level##_check_pk(const uint8_t pk[pk_len]);        \
    extern int benc_mlkem##level##_check_sk(const uint8_t sk[sk_len]);

BENC_MLKEM_DECLARE(512, 800, 1632, 768)
BENC_MLKEM_DECLARE(768, 1184, 2400, 1088)
BENC_MLKEM_DECLARE(1024, 1568, 3168, 1568)

int benc_mlkem_is_valid(benc_mlkem_param_set ps)
{
    return ps == BENC_MLKEM_512 || ps == BENC_MLKEM_768 || ps == BENC_MLKEM_1024;
}

const char *benc_mlkem_name(benc_mlkem_param_set ps)
{
    switch (ps) {
        case BENC_MLKEM_512: return "ML-KEM-512";
        case BENC_MLKEM_768: return "ML-KEM-768";
        case BENC_MLKEM_1024: return "ML-KEM-1024";
        default: return NULL;
    }
}

size_t benc_mlkem_public_key_len(benc_mlkem_param_set ps)
{
    switch (ps) {
        case BENC_MLKEM_512: return BENC_MLKEM_512_PUBLIC_KEY_LEN;
        case BENC_MLKEM_768: return BENC_MLKEM_768_PUBLIC_KEY_LEN;
        case BENC_MLKEM_1024: return BENC_MLKEM_1024_PUBLIC_KEY_LEN;
        default: return 0;
    }
}

size_t benc_mlkem_secret_key_len(benc_mlkem_param_set ps)
{
    switch (ps) {
        case BENC_MLKEM_512: return BENC_MLKEM_512_SECRET_KEY_LEN;
        case BENC_MLKEM_768: return BENC_MLKEM_768_SECRET_KEY_LEN;
        case BENC_MLKEM_1024: return BENC_MLKEM_1024_SECRET_KEY_LEN;
        default: return 0;
    }
}

size_t benc_mlkem_ciphertext_len(benc_mlkem_param_set ps)
{
    switch (ps) {
        case BENC_MLKEM_512: return BENC_MLKEM_512_CIPHERTEXT_LEN;
        case BENC_MLKEM_768: return BENC_MLKEM_768_CIPHERTEXT_LEN;
        case BENC_MLKEM_1024: return BENC_MLKEM_1024_CIPHERTEXT_LEN;
        default: return 0;
    }
}

int benc_mlkem_check_public_key(benc_mlkem_param_set ps,
                                const uint8_t *pk, size_t pk_len)
{
    if (!benc_mlkem_is_valid(ps))
        return BENC_E_INVALID_ARG;
    if (!pk || pk_len != benc_mlkem_public_key_len(ps))
        return BENC_E_FORMAT;
    switch (ps) {
        case BENC_MLKEM_512: return benc_mlkem512_check_pk(pk) == 0 ? BENC_OK : BENC_E_FORMAT;
        case BENC_MLKEM_768: return benc_mlkem768_check_pk(pk) == 0 ? BENC_OK : BENC_E_FORMAT;
        case BENC_MLKEM_1024: return benc_mlkem1024_check_pk(pk) == 0 ? BENC_OK : BENC_E_FORMAT;
        default: return BENC_E_INVALID_ARG;
    }
}

int benc_mlkem_check_secret_key(benc_mlkem_param_set ps,
                                const uint8_t *sk, size_t sk_len)
{
    if (!benc_mlkem_is_valid(ps))
        return BENC_E_INVALID_ARG;
    if (!sk || sk_len != benc_mlkem_secret_key_len(ps))
        return BENC_E_FORMAT;
    switch (ps) {
        case BENC_MLKEM_512: return benc_mlkem512_check_sk(sk) == 0 ? BENC_OK : BENC_E_FORMAT;
        case BENC_MLKEM_768: return benc_mlkem768_check_sk(sk) == 0 ? BENC_OK : BENC_E_FORMAT;
        case BENC_MLKEM_1024: return benc_mlkem1024_check_sk(sk) == 0 ? BENC_OK : BENC_E_FORMAT;
        default: return BENC_E_INVALID_ARG;
    }
}

int benc_mlkem_keygen(benc_mlkem_param_set ps,
                      uint8_t *pk, size_t pk_cap, size_t *pk_len,
                      uint8_t *sk, size_t sk_cap, size_t *sk_len)
{
    size_t pkl = benc_mlkem_public_key_len(ps);
    size_t skl = benc_mlkem_secret_key_len(ps);
    int rc;

    if (!benc_mlkem_is_valid(ps))
        return BENC_E_INVALID_ARG;
    if (!pk || !sk || !pk_len || !sk_len)
        return BENC_E_INVALID_ARG;
    if (pk_cap < pkl || sk_cap < skl)
        return BENC_E_BUFFER_TOO_SMALL;
    switch (ps) {
        case BENC_MLKEM_512: rc = benc_mlkem512_keypair(pk, sk); break;
        case BENC_MLKEM_768: rc = benc_mlkem768_keypair(pk, sk); break;
        default: rc = benc_mlkem1024_keypair(pk, sk); break;
    }
    if (rc != 0) {
        benc_wipe(pk, pkl);
        benc_wipe(sk, skl);
        return mlk_err_map(rc);
    }
    *pk_len = pkl;
    *sk_len = skl;
    return BENC_OK;
}

int benc_mlkem_encapsulate(benc_mlkem_param_set ps,
                           const uint8_t *pk, size_t pk_len,
                           uint8_t *ct, size_t ct_cap, size_t *ct_len,
                           uint8_t *ss, size_t ss_cap, size_t *ss_len)
{
    size_t pkl = benc_mlkem_public_key_len(ps);
    size_t ctl = benc_mlkem_ciphertext_len(ps);
    int rc;

    if (!benc_mlkem_is_valid(ps))
        return BENC_E_INVALID_ARG;
    if (!pk || !ct || !ss || !ct_len || !ss_len)
        return BENC_E_INVALID_ARG;
    if (pk_len != pkl)
        return BENC_E_FORMAT;
    if (ct_cap < ctl || ss_cap < BENC_MLKEM_SHARED_SECRET_LEN)
        return BENC_E_BUFFER_TOO_SMALL;
    switch (ps) {
        case BENC_MLKEM_512: rc = benc_mlkem512_enc(ct, ss, pk); break;
        case BENC_MLKEM_768: rc = benc_mlkem768_enc(ct, ss, pk); break;
        default: rc = benc_mlkem1024_enc(ct, ss, pk); break;
    }
    if (rc != 0) {
        benc_wipe(ct, ctl);
        benc_wipe(ss, BENC_MLKEM_SHARED_SECRET_LEN);
        return mlk_err_map(rc);
    }
    *ct_len = ctl;
    *ss_len = BENC_MLKEM_SHARED_SECRET_LEN;
    return BENC_OK;
}

int benc_mlkem_decapsulate(benc_mlkem_param_set ps,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t *sk, size_t sk_len,
                           uint8_t *ss, size_t ss_cap, size_t *ss_len)
{
    size_t ctl = benc_mlkem_ciphertext_len(ps);
    size_t skl = benc_mlkem_secret_key_len(ps);
    int rc;

    if (!benc_mlkem_is_valid(ps))
        return BENC_E_INVALID_ARG;
    if (!ct || !sk || !ss || !ss_len)
        return BENC_E_INVALID_ARG;
    if (ct_len != ctl || sk_len != skl)
        return BENC_E_FORMAT;
    if (ss_cap < BENC_MLKEM_SHARED_SECRET_LEN)
        return BENC_E_BUFFER_TOO_SMALL;
    switch (ps) {
        case BENC_MLKEM_512: rc = benc_mlkem512_dec(ss, ct, sk); break;
        case BENC_MLKEM_768: rc = benc_mlkem768_dec(ss, ct, sk); break;
        default: rc = benc_mlkem1024_dec(ss, ct, sk); break;
    }
    if (rc != 0) {
        benc_wipe(ss, BENC_MLKEM_SHARED_SECRET_LEN);
        return mlk_err_map(rc);
    }
    *ss_len = BENC_MLKEM_SHARED_SECRET_LEN;
    return BENC_OK;
}
