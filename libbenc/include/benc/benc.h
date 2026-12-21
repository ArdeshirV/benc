#ifndef BENC_BENC_H
#define BENC_BENC_H

#include <stddef.h>
#include <stdint.h>
#include "benc_export.h"
#include "benc_mlkem.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t benc_status;
#define BENC_OK 0
#define BENC_E_INTERNAL -1
#define BENC_E_AUTH -2
#define BENC_E_INVALID_ARG -3
#define BENC_E_INPUT -4
#define BENC_E_OUTPUT -5
#define BENC_E_FORMAT -6
#define BENC_E_UNSUPPORTED -7
#define BENC_E_NOMEM -8
#define BENC_E_PASSWORD -9
#define BENC_E_CODEC -10
#define BENC_E_SELFTEST -11
#define BENC_E_CANCELLED -12
#define BENC_E_LIMIT -13
#define BENC_E_RANDOM -14
#define BENC_E_BUFFER_TOO_SMALL -15

typedef int32_t benc_comp;
#define BENC_COMP_NONE 0
#define BENC_COMP_LZMA2 1
#define BENC_COMP_ZSTD 2

typedef int32_t benc_format;
#define BENC_FMT_BINARY 0
#define BENC_FMT_TEXT 1

typedef int32_t benc_mode;
#define BENC_MODE_PASSWORD 0
#define BENC_MODE_PQ 1
#define BENC_MODE_HYBRID 2

/* Maximum sizes across the three FIPS 203 ML-KEM parameter sets. */
#define BENC_MLKEM_MAX_PUBLIC_KEY_LEN   BENC_MLKEM_1024_PUBLIC_KEY_LEN
#define BENC_MLKEM_MAX_SECRET_KEY_LEN   BENC_MLKEM_1024_SECRET_KEY_LEN
#define BENC_MLKEM_MAX_CIPHERTEXT_LEN   BENC_MLKEM_1024_CIPHERTEXT_LEN
#define BENC_MLKEM_MAX_SHARED_SECRET_LEN BENC_MLKEM_SHARED_SECRET_LEN
#define BENC_UNLIMITED ((uint64_t)-1)

typedef struct benc_buf {
    uint8_t *data;
    size_t len, cap;
    void (*free_fn)(void*, void*, size_t);
    void *free_ctx;
} benc_buf;
#define BENC_BUF_INIT {0,0,0,0,0}

BENC_API void benc_buf_free(benc_buf *b);
BENC_API void benc_buf_free_secure(benc_buf *b);

typedef struct benc_env {
    uint32_t struct_size, flags;
    void *(*alloc)(void*, size_t);
    void *(*realloc)(void*, void*, size_t, size_t);
    void (*free)(void*, void*, size_t);
    void *alloc_ctx;
    int (*random)(void*, uint8_t*, size_t);
    void *random_ctx;
} benc_env;

typedef struct benc_limits {
    uint32_t struct_size, flags;
    uint64_t max_input_bytes;
    uint64_t max_output_bytes;
    uint32_t max_iterations;
    uint32_t max_tar_entries;
    uint32_t max_path_len;
} benc_limits;

typedef int (*benc_progress_fn)(uint64_t, uint64_t, void*);

typedef struct benc_encrypt_opts {
    uint32_t struct_size, flags;
    const benc_env *env;
    const benc_limits *limits;
    const uint8_t *password; size_t password_len;
    uint32_t iterations;
    benc_comp compression; int32_t level; int32_t threads;
    benc_format format; benc_mode mode;
    benc_mlkem_param_set mlkem_param_set; /* for PQ / hybrid modes */
    const uint8_t *kem_public_key; size_t kem_public_key_len;
    const char *name; size_t name_len;
    benc_progress_fn progress; void *progress_user;
} benc_encrypt_opts;

typedef struct benc_decrypt_opts {
    uint32_t struct_size, flags;
    const benc_env *env;
    const benc_limits *limits;
    const uint8_t *password; size_t password_len;
    const uint8_t *kem_secret_key; size_t kem_secret_key_len;
    benc_progress_fn progress; void *progress_user;
} benc_decrypt_opts;

typedef struct benc_info {
    uint32_t struct_size, flags;
    int32_t container_version;
    benc_format format; benc_mode mode; benc_comp compression; int32_t level;
    uint32_t iterations; int input; uint64_t payload_size;
    int has_name; char name[256]; size_t name_len;
    benc_mlkem_param_set kem_param_set; /* 0 when KEM is unused */
} benc_info;

BENC_API void benc_encrypt_opts_init(benc_encrypt_opts *o);
BENC_API void benc_decrypt_opts_init(benc_decrypt_opts *o);
BENC_API void benc_env_init(benc_env *e);
BENC_API void benc_limits_init(benc_limits *l);

BENC_API benc_status benc_encrypt(const uint8_t*, size_t, const benc_encrypt_opts*, benc_buf*);
BENC_API benc_status benc_decrypt(const uint8_t*, size_t, const benc_decrypt_opts*, benc_buf*, benc_info*);
BENC_API size_t benc_encrypt_bound(size_t, const benc_encrypt_opts*);
BENC_API benc_status benc_encrypt_into(const uint8_t*, size_t, const benc_encrypt_opts*, uint8_t*, size_t, size_t*);
BENC_API benc_status benc_decrypt_into(const uint8_t*, size_t, const benc_decrypt_opts*, uint8_t*, size_t, size_t*, benc_info*);
/* String helpers always use a text container; output is NUL-terminated. */
BENC_API benc_status benc_encrypt_string(const char*, const char*, const benc_encrypt_opts*, benc_buf*);
BENC_API benc_status benc_decrypt_string(const char*, const char*, benc_buf*);
BENC_API benc_status benc_compress(void*, int, int, int, const uint8_t*, size_t, benc_buf*, void*, benc_progress_fn, void*);
BENC_API benc_status benc_decompress(void*, int, const uint8_t*, size_t, benc_buf*, void*, benc_progress_fn, void*);
BENC_API benc_status benc_container_info(const uint8_t*, size_t, benc_info*);
BENC_API benc_status benc_container_verify(const uint8_t*, size_t, const benc_decrypt_opts*);
BENC_API benc_status benc_selftest(char*, size_t, size_t*);
/* 8-byte hex fingerprint of an ML-KEM public key (17 chars incl. NUL). */
BENC_API benc_status benc_mlkem_fingerprint(const uint8_t *pk, size_t pk_len, char out_hex[17]);
BENC_API void benc_zeroize(void*, size_t);
BENC_API const char *benc_version(void);
BENC_API uint32_t benc_abi_version(void);
BENC_API const char *benc_strerror(benc_status);
BENC_API int benc_status_to_exit_code(benc_status, int);
BENC_API const char *benc_license(void);
#ifdef __cplusplus
}
#endif

#endif /* BENC_BENC_H */
