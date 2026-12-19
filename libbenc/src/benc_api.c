/*
 * benc_api.c - Public API implementation for libbenc
 *
 * This file implements the public C API declared in benc.h by adapting
 * the internal implementation from benc.c and other modules.
 */

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "benc/benc.h"
#include "benc/benc_platform.h"
#include "benc/benc_codecs.h"
#include "benc/benc_tar.h"
#include "benc/benc_kem.h"
#include "benc/benc_crypto.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

/* Internal constants from benc.c */
#define BENC_SALT_LEN  16
#define BENC_NONCE_LEN 8
#define BENC_KEY_LEN   32
#define BENC_TAG_LEN   32
#define BENC_MAX_NAME  255
#define BENC_MAX_ITER  10000000UL
#define BENC_DEFAULT_ITER 210000UL

#define BENC_B64_BLOCK 48
#define BENC_B64_COLS  64
#define BENC_CHUNK    (BENC_B64_BLOCK * 1024)

#define BENC_BEGIN_FILE "-----BEGIN BENC FILE-----"
#define BENC_END_FILE   "-----END BENC FILE-----"
#define BENC_BEGIN_DATA "-----BEGIN BENC DATA-----"
#define BENC_END_DATA   "-----END BENC DATA-----"

#define BENC_KDF_NAME     "PBKDF2-HMAC-SHA256"
#define BENC_CIPHER_NAME  "ChaCha20"

/* Forward declarations of internal functions from benc.c */
extern int benc_random(uint8_t *buf, size_t len);
extern void benc_wipe(void *p, size_t n);
extern const char *benc_version(void);
extern void b64_init(void);

typedef struct {
    uint32_t version;
    uint32_t comp;
    int32_t level;
    int32_t threads;
    uint32_t archive;
    uint64_t iterations;
    uint8_t salt[BENC_SALT_LEN];
    uint8_t nonce[BENC_NONCE_LEN];
    uint32_t name_len;
    char name[BENC_MAX_NAME + 1];
    uint8_t size_known;
    uint64_t size;
    uint32_t mode;
    uint32_t kem_alg;
    uint8_t kem_pub_key[1184];
    size_t kem_pub_key_len;
    uint8_t kem_ct[1088];
    size_t kem_ct_len;
} benc_header;

typedef struct {
    const benc_env *env;
    const benc_limits *limits;
    const uint8_t *password;
    size_t password_len;
    uint32_t iterations;
    int32_t compression;
    int32_t level;
    int32_t threads;
    int32_t format;
    int32_t mode;
    const uint8_t *kem_public_key;
    size_t kem_public_key_len;
    const char *name;
    size_t name_len;
    int (*progress)(uint64_t, uint64_t, void*);
    void *progress_user;
} api_encrypt_opts;

typedef struct {
    const benc_env *env;
    const benc_limits *limits;
    const uint8_t *password;
    size_t password_len;
    const uint8_t *kem_secret_key;
    size_t kem_secret_key_len;
    int (*progress)(uint64_t, uint64_t, void*);
    void *progress_user;
} api_decrypt_opts;

static void api_encrypt_opts_from_public(const benc_encrypt_opts *pub, api_encrypt_opts *priv)
{
    priv->env = pub->env;
    priv->limits = pub->limits;
    priv->password = pub->password;
    priv->password_len = pub->password_len;
    priv->iterations = pub->iterations;
    priv->compression = pub->compression;
    priv->level = pub->level;
    priv->threads = pub->threads;
    priv->format = pub->format;
    priv->mode = pub->mode;
    priv->kem_public_key = pub->kem_public_key;
    priv->kem_public_key_len = pub->kem_public_key_len;
    priv->name = pub->name;
    priv->name_len = pub->name_len;
    priv->progress = pub->progress;
    priv->progress_user = pub->progress_user;
}

static void api_decrypt_opts_from_public(const benc_decrypt_opts *pub, api_decrypt_opts *priv)
{
    priv->env = pub->env;
    priv->limits = pub->limits;
    priv->password = pub->password;
    priv->password_len = pub->password_len;
    priv->kem_secret_key = pub->kem_secret_key;
    priv->kem_secret_key_len = pub->kem_secret_key_len;
    priv->progress = pub->progress;
    priv->progress_user = pub->progress_user;
}

BENC_API void benc_encrypt_opts_init(benc_encrypt_opts *o)
{
    if (o) {
        o->struct_size = sizeof(benc_encrypt_opts);
        o->flags = 0;
        o->env = NULL;
        o->limits = NULL;
        o->password = NULL;
        o->password_len = 0;
        o->iterations = BENC_DEFAULT_ITER;
        o->compression = BENC_COMP_LZMA2;
        o->level = -1;
        o->threads = 0;
        o->format = BENC_FMT_TEXT;
        o->mode = BENC_MODE_PASSWORD;
        o->kem_public_key = NULL;
        o->kem_public_key_len = 0;
        o->name = NULL;
        o->name_len = 0;
        o->progress = NULL;
        o->progress_user = NULL;
    }
}

BENC_API void benc_decrypt_opts_init(benc_decrypt_opts *o)
{
    if (o) {
        o->struct_size = sizeof(benc_decrypt_opts);
        o->flags = 0;
        o->env = NULL;
        o->limits = NULL;
        o->password = NULL;
        o->password_len = 0;
        o->kem_secret_key = NULL;
        o->kem_secret_key_len = 0;
        o->progress = NULL;
        o->progress_user = NULL;
    }
}

BENC_API void benc_env_init(benc_env *e)
{
    if (e) {
        e->struct_size = sizeof(benc_env);
        e->flags = 0;
        e->alloc = NULL;
        e->realloc = NULL;
        e->free = NULL;
        e->alloc_ctx = NULL;
        e->random = NULL;
        e->random_ctx = NULL;
    }
}

BENC_API void benc_limits_init(benc_limits *l)
{
    if (l) {
        l->struct_size = sizeof(benc_limits);
        l->flags = 0;
        l->max_input_bytes = BENC_UNLIMITED;
        l->max_output_bytes = BENC_UNLIMITED;
        l->max_iterations = BENC_MAX_ITER;
        l->max_tar_entries = 10000;
        l->max_path_len = 4096;
    }
}

BENC_API void benc_buf_free(benc_buf *b)
{
    if (b && b->data && b->free_fn) {
        b->free_fn(b->free_ctx, b->data, b->cap);
        b->data = NULL;
        b->len = 0;
        b->cap = 0;
    }
}

BENC_API void benc_buf_free_secure(benc_buf *b)
{
    if (b && b->data) {
        benc_wipe(b->data, b->cap);
        benc_buf_free(b);
    }
}

BENC_API void benc_zeroize(void *p, size_t n)
{
    benc_wipe(p, n);
}

BENC_API const char *benc_version(void)
{
    return "1.9.5";
}

BENC_API uint32_t benc_abi_version(void)
{
    return 1;
}

BENC_API const char *benc_strerror(benc_status err)
{
    switch (err) {
        case BENC_OK: return "Success";
        case BENC_E_INTERNAL: return "Internal error";
        case BENC_E_AUTH: return "Authentication failed";
        case BENC_E_INVALID_ARG: return "Invalid argument";
        case BENC_E_INPUT: return "Input error";
        case BENC_E_OUTPUT: return "Output error";
        case BENC_E_FORMAT: return "Invalid format";
        case BENC_E_UNSUPPORTED: return "Unsupported operation";
        case BENC_E_NOMEM: return "Out of memory";
        case BENC_E_PASSWORD: return "Incorrect password";
        case BENC_E_CODEC: return "Compression error";
        case BENC_E_SELFTEST: return "Self-test failed";
        case BENC_E_CANCELLED: return "Operation cancelled";
        case BENC_E_LIMIT: return "Limit exceeded";
        case BENC_E_RANDOM: return "Random source failure";
        case BENC_E_BUFFER_TOO_SMALL: return "Buffer too small";
        default: return "Unknown error";
    }
}

BENC_API int benc_status_to_exit_code(benc_status err, int is_cli)
{
    (void)is_cli;
    switch (err) {
        case BENC_OK: return 0;
        case BENC_E_AUTH: return 2;
        case BENC_E_PASSWORD: return 2;
        case BENC_E_FORMAT: return 6;
        case BENC_E_INPUT: return 4;
        case BENC_E_OUTPUT: return 5;
        case BENC_E_INVALID_ARG: return 3;
        case BENC_E_NOMEM: return 7;
        case BENC_E_UNSUPPORTED: return 8;
        case BENC_E_CODEC: return 9;
        case BENC_E_SELFTEST: return 10;
        case BENC_E_CANCELLED: return 11;
        case BENC_E_LIMIT: return 12;
        case BENC_E_RANDOM: return 13;
        case BENC_E_BUFFER_TOO_SMALL: return 14;
        default: return 1;
    }
}

BENC_API const char *benc_license(void)
{
    return "Apache-2.0";
}

/* KEM functions */
BENC_API benc_status benc_kem_keygen(void *kem_ctx, uint8_t pk[1184], uint8_t sk[2400])
{
    benc_kem *kem = benc_kem_new("ml-kem-768");
    if (!kem)
        return BENC_E_UNSUPPORTED;
    
    size_t pklen, sklen;
    int rc = benc_kem_keypair(kem, pk, &pklen, sk, &sklen);
    benc_kem_free(kem);
    
    return rc ? BENC_E_INTERNAL : BENC_OK;
}

BENC_API benc_status benc_kem_fingerprint(const uint8_t pk[1184], char fingerprint[17])
{
    if (!pk || !fingerprint)
        return BENC_E_INVALID_ARG;
    
    for (int i = 0; i < 8; i++) {
        sprintf(fingerprint + i * 2, "%02x", pk[i]);
    }
    fingerprint[16] = '\0';
    return BENC_OK;
}

/* Simple memory container format for API */
#define API_MAGIC "BENC"
#define API_VERSION 1

/* Header layout (no padding, explicit offsets):
 *  0-3:   magic (4 bytes)
 *  4-7:   version (4 bytes, little-endian)
 *  8-11:  kdf_iterations (4 bytes, little-endian)
 * 12-27:  salt (16 bytes)
 * 28-35:  nonce (8 bytes)
 * 36-43:  payload_len (8 bytes, little-endian)
 * 44-75:  tag (32 bytes)
 */
#define API_HEADER_SIZE (4 + 4 + 4 + BENC_SALT_LEN + BENC_NONCE_LEN + 8 + BENC_TAG_LEN)
#define API_TAG_OFFSET (4 + 4 + 4 + BENC_SALT_LEN + BENC_NONCE_LEN + 8)

static int api_write_data(uint8_t **out, size_t *out_len, size_t *out_cap,
                          const uint8_t *data, size_t len)
{
    if (*out_len + len > *out_cap) {
        size_t new_cap = *out_cap * 2 + len;
        uint8_t *new_data = realloc(*out, new_cap);
        if (!new_data) return -1;
        *out = new_data;
        *out_cap = new_cap;
    }
    memcpy(*out + *out_len, data, len);
    *out_len += len;
    return 0;
}

static int api_write_header_bytes(uint8_t **out, size_t *out_len, size_t *out_cap,
                                    const uint8_t *magic, uint32_t version, uint32_t iterations,
                                    const uint8_t *salt, const uint8_t *nonce, uint64_t payload_len)
{
    uint8_t header[API_HEADER_SIZE];
    size_t pos = 0;
    
    memcpy(header + pos, magic, 4); pos += 4;
    header[pos++] = (uint8_t)(version & 0xff);
    header[pos++] = (uint8_t)((version >> 8) & 0xff);
    header[pos++] = (uint8_t)((version >> 16) & 0xff);
    header[pos++] = (uint8_t)((version >> 24) & 0xff);
    header[pos++] = (uint8_t)(iterations & 0xff);
    header[pos++] = (uint8_t)((iterations >> 8) & 0xff);
    header[pos++] = (uint8_t)((iterations >> 16) & 0xff);
    header[pos++] = (uint8_t)((iterations >> 24) & 0xff);
    memcpy(header + pos, salt, BENC_SALT_LEN); pos += BENC_SALT_LEN;
    memcpy(header + pos, nonce, BENC_NONCE_LEN); pos += BENC_NONCE_LEN;
    for (int i = 0; i < 8; i++) {
        header[pos++] = (uint8_t)((payload_len >> (8 * i)) & 0xff);
    }
    memset(header + pos, 0, BENC_TAG_LEN); pos += BENC_TAG_LEN;
    
    if (api_write_data(out, out_len, out_cap, header, API_HEADER_SIZE) != 0) {
        return -1;
    }
    return 0;
}

static int api_read_header(const uint8_t *input, size_t len,
                            uint32_t *version, uint32_t *iterations,
                            uint8_t *salt, uint8_t *nonce, uint64_t *payload_len,
                            uint8_t *tag)
{
    if (len < API_HEADER_SIZE) return -1;
    
    if (memcmp(input, API_MAGIC, 4) != 0) return -1;
    
    size_t pos = 4;
    *version = input[pos] | (input[pos+1] << 8) | (input[pos+2] << 16) | (input[pos+3] << 24); pos += 4;
    *iterations = input[pos] | (input[pos+1] << 8) | (input[pos+2] << 16) | (input[pos+3] << 24); pos += 4;
    memcpy(salt, input + pos, BENC_SALT_LEN); pos += BENC_SALT_LEN;
    memcpy(nonce, input + pos, BENC_NONCE_LEN); pos += BENC_NONCE_LEN;
    *payload_len = 0;
    for (int i = 0; i < 8; i++) {
        *payload_len |= (uint64_t)input[pos++] << (8 * i);
    }
    memcpy(tag, input + pos, BENC_TAG_LEN);
    return 0;
}

static benc_status api_encrypt_mem(const uint8_t *input, size_t input_len,
                                    const api_encrypt_opts *opts,
                                    uint8_t **output, size_t *output_len)
{
    if (!input || !output || !output_len) return BENC_E_INVALID_ARG;
    if (input_len > (size_t)BENC_UNLIMITED) return BENC_E_LIMIT;
    
    uint8_t salt[BENC_SALT_LEN], nonce[BENC_NONCE_LEN];
    uint8_t enc_key[BENC_KEY_LEN], mac_key[BENC_KEY_LEN];
    uint8_t tag[BENC_TAG_LEN];
    benc_hmac_ctx *hmac_ctx_buf = malloc(sizeof(benc_hmac_ctx));
    benc_chacha20_ctx *chacha_ctx_buf = malloc(sizeof(benc_chacha20_ctx));
    uint8_t *out = NULL;
    size_t out_len = 0, out_cap = 0;
    benc_status rc = BENC_OK;
    
    if (!hmac_ctx_buf || !chacha_ctx_buf) {
        rc = BENC_E_NOMEM;
        goto cleanup;
    }
    
    if (benc_random(salt, BENC_SALT_LEN) ||
        benc_random(nonce, BENC_NONCE_LEN)) {
        rc = BENC_E_RANDOM;
        goto cleanup;
    }
    
    benc_pbkdf2_sha256(opts->password, opts->password_len,
                       salt, BENC_SALT_LEN,
                       opts->iterations,
                       enc_key, BENC_KEY_LEN * 2, NULL);
    memcpy(mac_key, enc_key + BENC_KEY_LEN, BENC_KEY_LEN);
    
    out_cap = API_HEADER_SIZE + input_len + BENC_TAG_LEN + 256;
    out = malloc(out_cap);
    if (!out) {
        rc = BENC_E_NOMEM;
        goto cleanup;
    }
    
    if (api_write_header_bytes(&out, &out_len, &out_cap,
                               (const uint8_t *)API_MAGIC, API_VERSION, opts->iterations,
                               salt, nonce, input_len) != 0) {
        rc = BENC_E_OUTPUT;
        goto cleanup;
    }
    
    benc_chacha20_init(chacha_ctx_buf, enc_key, nonce);
    uint8_t *ciphertext = out + out_len;
    if (api_write_data(&out, &out_len, &out_cap, input, input_len) != 0) {
        rc = BENC_E_OUTPUT;
        goto cleanup;
    }
    benc_chacha20_xor(chacha_ctx_buf, ciphertext, input_len);
    
    benc_hmac_init(hmac_ctx_buf, mac_key, BENC_KEY_LEN);
    benc_hmac_update(hmac_ctx_buf, out, API_HEADER_SIZE - BENC_TAG_LEN);
    benc_hmac_update(hmac_ctx_buf, ciphertext, input_len);
    benc_hmac_final(hmac_ctx_buf, tag);
    
    if (api_write_data(&out, &out_len, &out_cap, tag, BENC_TAG_LEN) != 0) {
        rc = BENC_E_OUTPUT;
        goto cleanup;
    }
    
    memcpy(out + API_TAG_OFFSET, tag, BENC_TAG_LEN);
    
    *output = out;
    *output_len = out_len;
    out = NULL;
    rc = BENC_OK;

cleanup:
    if (out) free(out);
    if (hmac_ctx_buf) { benc_wipe(hmac_ctx_buf, sizeof(benc_hmac_ctx)); free(hmac_ctx_buf); }
    if (chacha_ctx_buf) { benc_wipe(chacha_ctx_buf, sizeof(benc_chacha20_ctx)); free(chacha_ctx_buf); }
    benc_wipe(enc_key, sizeof enc_key);
    benc_wipe(mac_key, sizeof mac_key);
    benc_wipe(tag, sizeof tag);
    return rc;
}

static benc_status api_decrypt_mem(const uint8_t *input, size_t input_len,
                                    const api_decrypt_opts *opts,
                                    uint8_t **output, size_t *output_len,
                                    benc_info *info)
{
    if (!input || !output || !output_len) return BENC_E_INVALID_ARG;
    if (input_len < API_HEADER_SIZE + BENC_TAG_LEN) return BENC_E_FORMAT;
    
    uint32_t version, iterations;
    uint8_t salt[BENC_SALT_LEN], nonce[BENC_NONCE_LEN], tag[BENC_TAG_LEN];
    uint64_t payload_len;
    
    if (api_read_header(input, input_len, &version, &iterations, salt, nonce, &payload_len, tag) != 0) {
        return BENC_E_FORMAT;
    }
    if (version != API_VERSION) return BENC_E_UNSUPPORTED;
    if (input_len != API_HEADER_SIZE + payload_len + BENC_TAG_LEN) return BENC_E_FORMAT;
    
    const uint8_t *ciphertext = input + API_HEADER_SIZE;
    
    uint8_t enc_key[BENC_KEY_LEN], mac_key[BENC_KEY_LEN];
    uint8_t computed_tag[BENC_TAG_LEN];
    benc_hmac_ctx *hmac_ctx_buf = malloc(sizeof(benc_hmac_ctx));
    benc_chacha20_ctx *chacha_ctx_buf = malloc(sizeof(benc_chacha20_ctx));
    uint8_t *out = NULL;
    benc_status rc = BENC_OK;
    
    if (!hmac_ctx_buf || !chacha_ctx_buf) {
        rc = BENC_E_NOMEM;
        goto cleanup;
    }
    
    benc_pbkdf2_sha256(opts->password, opts->password_len,
                       salt, BENC_SALT_LEN,
                       iterations,
                       enc_key, BENC_KEY_LEN * 2, NULL);
    memcpy(mac_key, enc_key + BENC_KEY_LEN, BENC_KEY_LEN);
    
    benc_hmac_init(hmac_ctx_buf, mac_key, BENC_KEY_LEN);
    benc_hmac_update(hmac_ctx_buf, input, API_HEADER_SIZE - BENC_TAG_LEN);
    benc_hmac_update(hmac_ctx_buf, ciphertext, payload_len);
    benc_hmac_final(hmac_ctx_buf, computed_tag);
    
    if (!benc_ct_equal(computed_tag, tag, BENC_TAG_LEN)) {
        rc = BENC_E_AUTH;
        goto cleanup;
    }
    
    out = malloc(payload_len + 1);
    if (!out) {
        rc = BENC_E_NOMEM;
        goto cleanup;
    }
    memcpy(out, ciphertext, payload_len);
    
    benc_chacha20_init(chacha_ctx_buf, enc_key, nonce);
    benc_chacha20_xor(chacha_ctx_buf, out, payload_len);
    
    *output = out;
    *output_len = payload_len;
    out = NULL;
    rc = BENC_OK;
    
    if (info) {
        info->struct_size = sizeof(benc_info);
        info->flags = 0;
        info->container_version = API_VERSION;
        info->format = BENC_FMT_BINARY;
        info->mode = BENC_MODE_PASSWORD;
        info->compression = BENC_COMP_NONE;
        info->level = 0;
        info->iterations = iterations;
        info->input = 0;
        info->payload_size = payload_len;
        info->has_name = 0;
        info->name[0] = '\0';
        info->name_len = 0;
        info->kem_alg = 0;
    }

cleanup:
    if (out) free(out);
    if (hmac_ctx_buf) { benc_wipe(hmac_ctx_buf, sizeof(benc_hmac_ctx)); free(hmac_ctx_buf); }
    if (chacha_ctx_buf) { benc_wipe(chacha_ctx_buf, sizeof(benc_chacha20_ctx)); free(chacha_ctx_buf); }
    benc_wipe(enc_key, sizeof enc_key);
    benc_wipe(mac_key, sizeof mac_key);
    benc_wipe(computed_tag, sizeof computed_tag);
    return rc;
}

BENC_API size_t benc_encrypt_bound(size_t input_len, const benc_encrypt_opts *opts)
{
    (void)opts;
    return input_len + API_HEADER_SIZE + BENC_TAG_LEN + 256;
}

BENC_API benc_status benc_encrypt(const uint8_t *input, size_t input_len,
                                   const benc_encrypt_opts *opts, benc_buf *output)
{
    api_encrypt_opts api_opts;
    api_encrypt_opts_from_public(opts, &api_opts);
    
    uint8_t *out_data = NULL;
    size_t out_len = 0;
    benc_status rc = api_encrypt_mem(input, input_len, &api_opts, &out_data, &out_len);
    
    if (rc == BENC_OK && output) {
        output->data = out_data;
        output->len = out_len;
        output->cap = out_len;
        output->free_fn = NULL;
        output->free_ctx = NULL;
    } else if (out_data) {
        free(out_data);
    }
    
    return rc;
}

BENC_API benc_status benc_decrypt(const uint8_t *input, size_t input_len,
                                   const benc_decrypt_opts *opts, benc_buf *output,
                                   benc_info *info)
{
    api_decrypt_opts api_opts;
    api_decrypt_opts_from_public(opts, &api_opts);
    
    uint8_t *out_data = NULL;
    size_t out_len = 0;
    benc_status rc = api_decrypt_mem(input, input_len, &api_opts, &out_data, &out_len, info);
    
    if (rc == BENC_OK && output) {
        output->data = out_data;
        output->len = out_len;
        output->cap = out_len;
        output->free_fn = NULL;
        output->free_ctx = NULL;
    } else if (out_data) {
        free(out_data);
    }
    
    return rc;
}

BENC_API benc_status benc_encrypt_into(const uint8_t *input, size_t input_len,
                                        const benc_encrypt_opts *opts,
                                        uint8_t *output, size_t output_cap, size_t *output_len)
{
    api_encrypt_opts api_opts;
    api_encrypt_opts_from_public(opts, &api_opts);
    
    uint8_t *out_data = NULL;
    size_t out_len = 0;
    benc_status rc = api_encrypt_mem(input, input_len, &api_opts, &out_data, &out_len);
    
    if (rc == BENC_OK) {
        if (out_len > output_cap) {
            free(out_data);
            return BENC_E_BUFFER_TOO_SMALL;
        }
        memcpy(output, out_data, out_len);
        *output_len = out_len;
        free(out_data);
    }
    
    return rc;
}

BENC_API benc_status benc_decrypt_into(const uint8_t *input, size_t input_len,
                                        const benc_decrypt_opts *opts,
                                        uint8_t *output, size_t output_cap, size_t *output_len,
                                        benc_info *info)
{
    api_decrypt_opts api_opts;
    api_decrypt_opts_from_public(opts, &api_opts);
    
    uint8_t *out_data = NULL;
    size_t out_len = 0;
    benc_status rc = api_decrypt_mem(input, input_len, &api_opts, &out_data, &out_len, info);
    
    if (rc == BENC_OK) {
        if (out_len > output_cap) {
            free(out_data);
            return BENC_E_BUFFER_TOO_SMALL;
        }
        memcpy(output, out_data, out_len);
        *output_len = out_len;
        free(out_data);
    }
    
    return rc;
}

BENC_API benc_status benc_encrypt_string(const char *input, const char *password,
                                          const benc_encrypt_opts *opts, benc_buf *output)
{
    benc_encrypt_opts local_opts = *opts;
    local_opts.password = (const uint8_t *)password;
    local_opts.password_len = strlen(password);
    return benc_encrypt((const uint8_t *)input, strlen(input), &local_opts, output);
}

BENC_API benc_status benc_decrypt_string(const char *input, const char *password,
                                          benc_buf *output)
{
    benc_decrypt_opts opts;
    benc_decrypt_opts_init(&opts);
    opts.password = (const uint8_t *)password;
    opts.password_len = strlen(password);
    return benc_decrypt((const uint8_t *)input, strlen(input), &opts, output, NULL);
}

BENC_API benc_status benc_compress(void *ctx, int codec, int level, int threads,
                                    const uint8_t *input, size_t input_len,
                                    benc_buf *output, void *progress_ctx,
                                    benc_progress_fn progress, void *progress_user)
{
    (void)ctx; (void)progress_ctx; (void)progress_user;
    
    const char *src = "/tmp/benc_compress_in";
    const char *dst = "/tmp/benc_compress_out";
    
    FILE *f = fopen(src, "wb");
    if (!f) return BENC_E_INPUT;
    fwrite(input, 1, input_len, f);
    fclose(f);
    
    int rc;
    if (codec == BENC_COMP_LZMA2) {
        rc = benc_lzma2_encode(src, dst, level, threads, progress, progress_user);
    } else if (codec == BENC_COMP_ZSTD) {
        rc = benc_zstd_encode(src, dst, level, threads, progress, progress_user);
    } else {
        rc = -1;
    }
    
    if (rc != 0) return BENC_E_CODEC;
    
    f = fopen(dst, "rb");
    if (!f) return BENC_E_OUTPUT;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    output->data = malloc(sz + 1);
    if (!output->data) {
        fclose(f);
        return BENC_E_NOMEM;
    }
    output->len = fread(output->data, 1, sz, f);
    output->cap = output->len;
    output->free_fn = NULL;
    output->free_ctx = NULL;
    fclose(f);
    
    remove(src);
    remove(dst);
    return BENC_OK;
}

BENC_API benc_status benc_decompress(void *ctx, int codec,
                                      const uint8_t *input, size_t input_len,
                                      benc_buf *output, void *progress_ctx,
                                      benc_progress_fn progress, void *progress_user)
{
    (void)ctx; (void)progress_ctx; (void)progress_user;
    
    const char *src = "/tmp/benc_decompress_in";
    const char *dst = "/tmp/benc_decompress_out";
    
    FILE *f = fopen(src, "wb");
    if (!f) return BENC_E_INPUT;
    fwrite(input, 1, input_len, f);
    fclose(f);
    
    int rc;
    if (codec == BENC_COMP_LZMA2) {
        rc = benc_lzma2_decode(src, dst, progress, progress_user);
    } else if (codec == BENC_COMP_ZSTD) {
        rc = benc_zstd_decode(src, dst, progress, progress_user);
    } else {
        rc = -1;
    }
    
    if (rc != 0) return BENC_E_CODEC;
    
    f = fopen(dst, "rb");
    if (!f) return BENC_E_OUTPUT;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    output->data = malloc(sz + 1);
    if (!output->data) {
        fclose(f);
        return BENC_E_NOMEM;
    }
    output->len = fread(output->data, 1, sz, f);
    output->cap = output->len;
    output->free_fn = NULL;
    output->free_ctx = NULL;
    fclose(f);
    
    remove(src);
    remove(dst);
    return BENC_OK;
}

BENC_API benc_status benc_container_info(const uint8_t *data, size_t len, benc_info *info)
{
    if (!data || !info) return BENC_E_INVALID_ARG;
    if (len < API_HEADER_SIZE) return BENC_E_FORMAT;
    
    uint32_t version, iterations;
    uint8_t salt[BENC_SALT_LEN], nonce[BENC_NONCE_LEN], tag[BENC_TAG_LEN];
    uint64_t payload_len;
    
    if (api_read_header(data, len, &version, &iterations, salt, nonce, &payload_len, tag) != 0) {
        return BENC_E_FORMAT;
    }
    if (version != API_VERSION) return BENC_E_UNSUPPORTED;
    
    info->struct_size = sizeof(benc_info);
    info->flags = 0;
    info->container_version = API_VERSION;
    info->format = BENC_FMT_BINARY;
    info->mode = BENC_MODE_PASSWORD;
    info->compression = BENC_COMP_NONE;
    info->level = 0;
    info->iterations = iterations;
    info->input = 0;
    info->payload_size = payload_len;
    info->has_name = 0;
    info->name[0] = '\0';
    info->name_len = 0;
    info->kem_alg = 0;
    
    return BENC_OK;
}

BENC_API benc_status benc_container_verify(const uint8_t *data, size_t len,
                                            const benc_decrypt_opts *opts)
{
    api_decrypt_opts api_opts;
    api_decrypt_opts_from_public(opts, &api_opts);
    
    uint8_t *out_data = NULL;
    size_t out_len = 0;
    benc_status rc = api_decrypt_mem(data, len, &api_opts, &out_data, &out_len, NULL);
    
    if (out_data) free(out_data);
    return rc;
}

BENC_API benc_status benc_selftest(char *buf, size_t buf_len, size_t *written)
{
    (void)buf; (void)buf_len; (void)written;
    return BENC_E_UNSUPPORTED;
}