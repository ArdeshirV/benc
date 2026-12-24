/*
 * benc_api.c - Public C API implementation for libbenc.
 *
 * The memory API produces and consumes the same BENC container format as the
 * CLI: text containers (version 5) and binary containers (version 6).  The
 * construction is PBKDF2-HMAC-SHA256 -> ChaCha20 (64-bit nonce, 64-bit block
 * counter) with HMAC-SHA256 encrypt-then-MAC over the canonical header and
 * ciphertext.
 */

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "benc/benc.h"
#include "benc/benc_platform.h"
#include "benc/benc_codecs.h"
#include "benc/benc_crypto.h"
#include "benc/benc_version.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

#define BENC_SALT_LEN      16
#define BENC_NONCE_LEN     8
#define BENC_KEY_LEN       32
#define BENC_TAG_LEN       32
#define BENC_MAX_NAME      255
#define BENC_MAX_ITER      10000000UL
#define BENC_DEFAULT_ITER  210000UL
#define BENC_FMT_V4        4u
#define BENC_FMT_V5        5u
#define BENC_FMT_V6        6u
#define BENC_FMT_V7        7u

#define BENC_B64_BLOCK     48
#define BENC_MAX_DECOMP    (512u * 1024u * 1024u)

#define BENC_BEGIN_FILE "-----BEGIN BENC FILE-----"
#define BENC_END_FILE   "-----END BENC FILE-----"
#define BENC_BEGIN_DATA "-----BEGIN BENC DATA-----"
#define BENC_END_DATA   "-----END BENC DATA-----"

#define BENC_KDF_NAME     "PBKDF2-HMAC-SHA256"
#define BENC_CIPHER_NAME  "ChaCha20"
#define BENC_MAC_NAME     "HMAC-SHA256"

/* Provided by benc.c */
extern int benc_random(uint8_t *buf, size_t len);
extern void benc_wipe(void *p, size_t n);

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static uint32_t api_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void api_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static const char b64_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int api_b64_encode(const uint8_t *d, size_t n, char *out, size_t cap)
{
    size_t i = 0, o = 0;

    if (cap < 4 * ((n + 2) / 3) + 1)
        return -1;
    for (; i + 3 <= n; i += 3, o += 4) {
        uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8) | d[i + 2];
        out[o]     = b64_alpha[(v >> 18) & 63];
        out[o + 1] = b64_alpha[(v >> 12) & 63];
        out[o + 2] = b64_alpha[(v >> 6) & 63];
        out[o + 3] = b64_alpha[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)d[i] << 16;
        out[o]     = b64_alpha[(v >> 18) & 63];
        out[o + 1] = b64_alpha[(v >> 12) & 63];
        out[o + 2] = '=';
        out[o + 3] = '=';
        o += 4;
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8);
        out[o]     = b64_alpha[(v >> 18) & 63];
        out[o + 1] = b64_alpha[(v >> 12) & 63];
        out[o + 2] = b64_alpha[(v >> 6) & 63];
        out[o + 3] = '=';
        o += 4;
    }
    out[o] = '\0';
    return 0;
}

static int api_b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Strict base64 decode: rejects whitespace, non-alphabet characters and
 * non-canonical padding.  Returns decoded length or -1. */
static long api_b64_decode(const char *s, size_t slen, uint8_t *out, size_t cap)
{
    size_t i, o = 0;

    if (slen % 4 != 0)
        return -1;
    for (i = 0; i < slen; i += 4) {
        int a = api_b64_val((unsigned char)s[i]);
        int b = api_b64_val((unsigned char)s[i + 1]);
        int c1 = s[i + 2] == '=' ? -2 : api_b64_val((unsigned char)s[i + 2]);
        int d1 = s[i + 3] == '=' ? -2 : api_b64_val((unsigned char)s[i + 3]);
        uint32_t v;
        int pad = 0;

        if (a < 0 || b < 0 || c1 == -1 || d1 == -1)
            return -1;
        if (c1 == -2) {
            if (i + 4 != slen || d1 != -2)
                return -1;
            pad = 2;
            c1 = 0; d1 = 0;
        } else if (d1 == -2) {
            if (i + 4 != slen)
                return -1;
            pad = 1;
            d1 = 0;
        }
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c1 << 6) | (uint32_t)d1;
        if (pad == 2 && (b & 0x0f)) return -1;
        if (pad == 1 && (c1 & 0x03)) return -1;
        {
            size_t nbytes = (size_t)(3 - pad);
            if (o + nbytes > cap)
                return -1;
            out[o++] = (uint8_t)(v >> 16);
            if (pad < 2)
                out[o++] = (uint8_t)(v >> 8);
            if (pad < 1)
                out[o++] = (uint8_t)v;
        }
    }
    return (long)o;
}

/* canonical base64 check for header fields (mirrors CLI) */
static int api_b64_canonical(const char *text, size_t text_len,
                             const uint8_t *raw, size_t n)
{
    size_t need = 4 * ((n + 2) / 3) + 1;
    char *tmp;

    if (need != text_len + 1)
        return 0;
    tmp = (char *)malloc(need);
    if (!tmp)
        return 0;
    if (api_b64_encode(raw, n, tmp, need) != 0) {
        free(tmp);
        return 0;
    }
    {
        int ok = strlen(tmp) == text_len && memcmp(tmp, text, text_len) == 0;
        free(tmp);
        return ok;
    }
}

/* dynamic string builder */
typedef struct {
    char *p;
    size_t len, cap;
} sbuf;

static int sb_reserve(sbuf *b, size_t extra)
{
    if (b->len + extra + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 256;
        char *np;
        while (nc < b->len + extra + 1)
            nc *= 2;
        np = (char *)realloc(b->p, nc);
        if (!np)
            return -1;
        b->p = np;
        b->cap = nc;
    }
    return 0;
}

static int sb_addn(sbuf *b, const void *d, size_t n)
{
    if (sb_reserve(b, n) != 0)
        return -1;
    memcpy(b->p + b->len, d, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static int sb_add(sbuf *b, const char *s)
{
    return sb_addn(b, s, strlen(s));
}

#define SB_FMT(b, ...) do { \
    char _t[8192]; \
    int _n = snprintf(_t, sizeof _t, __VA_ARGS__); \
    if (_n < 0 || (size_t)_n >= sizeof _t || sb_addn((b), _t, (size_t)_n) != 0) \
        return -1; \
} while (0)

/* ------------------------------------------------------------------ */
/* options / environment                                               */
/* ------------------------------------------------------------------ */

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
        o->mlkem_param_set = 0;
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
    if (!b || !b->data)
        return;
    if (b->free_fn)
        b->free_fn(b->free_ctx, b->data, b->cap);
    else
        free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->free_fn = NULL;
    b->free_ctx = NULL;
}

BENC_API void benc_buf_free_secure(benc_buf *b)
{
    if (!b || !b->data)
        return;
    benc_wipe(b->data, b->cap);
    benc_buf_free(b);
}

BENC_API void benc_zeroize(void *p, size_t n)
{
    benc_wipe(p, n);
}

/* ------------------------------------------------------------------ */
/* informational API                                                   */
/* ------------------------------------------------------------------ */

BENC_API const char *benc_version(void)
{
    return BENC_VERSION;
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
        case BENC_E_CODEC: return 2;
        case BENC_E_INVALID_ARG: return 3;
        case BENC_E_INPUT: return 4;
        case BENC_E_OUTPUT: return 5;
        case BENC_E_FORMAT: return 6;
        case BENC_E_UNSUPPORTED: return 7;
        case BENC_E_NOMEM: return 8;
        case BENC_E_PASSWORD: return 9;
        case BENC_E_LIMIT: return 10;
        case BENC_E_CANCELLED: return 11;
        case BENC_E_INTERNAL: return 1;
        case BENC_E_RANDOM: return 1;
        case BENC_E_BUFFER_TOO_SMALL: return 3;
        case BENC_E_SELFTEST: return 1;
        default: return 1;
    }
}

BENC_API const char *benc_license(void)
{
    return "Apache-2.0";
}

/* ML-KEM convenience helpers (parameter-set aware) */
/* 8-byte hex fingerprint (17 chars incl. NUL) of an ML-KEM public key. */
BENC_API benc_status benc_mlkem_fingerprint(const uint8_t *pk, size_t pk_len,
                                            char out_hex[17])
{
    size_t i;

    if (!pk || !out_hex)
        return BENC_E_INVALID_ARG;
    if (pk_len < 8)
        return BENC_E_FORMAT;
    for (i = 0; i < 8; i++)
        snprintf(out_hex + i * 2, 3, "%02x", pk[i]);
    out_hex[16] = '\0';
    return BENC_OK;
}

/* ------------------------------------------------------------------ */
/* container header model                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned version;
    unsigned long iterations;
    int comp, level, threads;
    int archive;
    uint8_t salt[BENC_SALT_LEN];
    uint8_t nonce[BENC_NONCE_LEN];
    char name[BENC_MAX_NAME + 1];
    size_t name_len;
    uint64_t size;
    int size_known;
    int mode;
    benc_mlkem_param_set kem_param_set;
    uint8_t kem_pub_key[BENC_MLKEM_MAX_PUBLIC_KEY_LEN];
    size_t kem_pub_key_len;
    uint8_t kem_ct[BENC_MLKEM_MAX_CIPHERTEXT_LEN];
    size_t kem_ct_len;
} api_header;

static const char *comp_name(int c)
{
    switch (c) {
        case BENC_COMP_NONE: return "none";
        case BENC_COMP_LZMA2: return "lzma2";
        case BENC_COMP_ZSTD: return "zstd";
        default: return NULL;
    }
}

static int comp_from_name(const char *s)
{
    if (strcmp(s, "none") == 0) return BENC_COMP_NONE;
    if (strcmp(s, "lzma2") == 0 || strcmp(s, "lzma") == 0) return BENC_COMP_LZMA2;
    if (strcmp(s, "zstd") == 0) return BENC_COMP_ZSTD;
    return -1;
}

static int comp_default_level(int c)
{
    switch (c) {
        case BENC_COMP_LZMA2: return 6;
        case BENC_COMP_ZSTD: return 3;
        default: return 0;
    }
}

static int comp_level_valid(int c, int level)
{
    if (c == BENC_COMP_NONE) return level == 0;
    if (c == BENC_COMP_LZMA2) return level >= 0 && level <= 9;
    if (c == BENC_COMP_ZSTD) return level >= 1 && level <= 19;
    return 0;
}

static int api_header_canonical(const api_header *h, sbuf *out)
{
    char salt[32], nonce[32], name[4 * ((BENC_MAX_NAME + 2) / 3) + 8];
    char kem_pub[4 * ((BENC_MLKEM_MAX_PUBLIC_KEY_LEN + 2) / 3) + 8];
    char kem_ct[4 * ((BENC_MLKEM_MAX_CIPHERTEXT_LEN + 2) / 3) + 8];
    char itsz[32], size[32];
    const char *cn = comp_name(h->comp);

    kem_pub[0] = '\0';
    kem_ct[0] = '\0';
    if (h->kem_pub_key_len &&
        api_b64_encode(h->kem_pub_key, h->kem_pub_key_len, kem_pub, sizeof kem_pub) != 0)
        return -1;
    if (h->kem_ct_len &&
        api_b64_encode(h->kem_ct, h->kem_ct_len, kem_ct, sizeof kem_ct) != 0)
        return -1;
    if (!cn)
        return -1;
    if (api_b64_encode(h->salt, BENC_SALT_LEN, salt, sizeof salt) != 0 ||
        api_b64_encode(h->nonce, BENC_NONCE_LEN, nonce, sizeof nonce) != 0 ||
        api_b64_encode((const uint8_t *)h->name, h->name_len, name, sizeof name) != 0)
        return -1;
    snprintf(itsz, sizeof itsz, "%lu", h->iterations);
    if (h->size_known)
        snprintf(size, sizeof size, "%llu", (unsigned long long)h->size);
    else
        snprintf(size, sizeof size, "-");
    if (h->version <= BENC_FMT_V4) {
        /* v4 canonical layout: ver|kdf|iters|cipher|mac|comp|level|threads|
         * input|salt|nonce|name|size */
        SB_FMT(out, "benc|%u|%s|%s|%s|%s|%s|%d|%d|%s|%s|%s|%s|%s\n",
               h->version, BENC_KDF_NAME, itsz, BENC_CIPHER_NAME, BENC_MAC_NAME,
               cn, h->level, h->threads, h->archive ? "tar" : "file",
               salt, nonce, name, size);
    } else {
        SB_FMT(out, "benc|%u|%s|%s|%s|%s|%s|%d|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s\n",
               h->version, BENC_KDF_NAME, itsz, BENC_CIPHER_NAME, BENC_MAC_NAME,
               cn, h->level, h->threads, h->archive ? "tar" : "file",
               salt, nonce, name, size,
               h->mode == 0 ? "password" : (h->mode == 1 ? "pq" : "hybrid"),
               h->kem_param_set ? benc_mlkem_name(h->kem_param_set) : "none",
               kem_pub, kem_ct);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* parsing                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *s;
    size_t len;
} tok;

static int tok_eq(tok t, const char *s)
{
    size_t n = strlen(s);
    return t.len == n && memcmp(t.s, s, n) == 0;
}

static int tok_u64(tok t, uint64_t *out)
{
    uint64_t v = 0;
    size_t i;

    if (t.len == 0 || t.len > 20)
        return -1;
    for (i = 0; i < t.len; i++) {
        if (t.s[i] < '0' || t.s[i] > '9')
            return -1;
        v = v * 10 + (uint64_t)(t.s[i] - '0');
    }
    *out = v;
    return 0;
}

static int parse_canonical(const char *line, size_t len, api_header *h)
{
    tok f[20];
    int n = 0;
    const char *p = line, *end = line + len;
    uint64_t v;
    long dn;

    if (len && line[len - 1] == '\n') {
        len--;
        end = line + len;
    }
    if (len && line[len - 1] == '\r') {
        len--;
        end = line + len;
    }
    while (n < 20) {
        const char *bar = (const char *)memchr(p, '|', (size_t)(end - p));
        f[n].s = p;
        f[n].len = bar ? (size_t)(bar - p) : (size_t)(end - p);
        n++;
        if (!bar || n == 20)
            break;
        p = bar + 1;
        if (p > end)
            break;
    }
    if (n < 18)
        return -1;
    if (!tok_eq(f[0], "benc"))
        return -1;
    if (tok_u64(f[1], &v) || v < BENC_FMT_V4 || v > BENC_FMT_V7)
        return -1;
    memset(h, 0, sizeof *h);
    h->version = (unsigned)v;
    if (!tok_eq(f[2], BENC_KDF_NAME)) return -1;
    if (tok_u64(f[3], &v) || v == 0 || v > BENC_MAX_ITER) return -1;
    h->iterations = (unsigned long)v;
    if (!tok_eq(f[4], BENC_CIPHER_NAME)) return -1;
    if (!tok_eq(f[5], BENC_MAC_NAME)) return -1;
    {
        char cn[16];
        if (f[6].len >= sizeof cn) return -1;
        memcpy(cn, f[6].s, f[6].len);
        cn[f[6].len] = '\0';
        h->comp = comp_from_name(cn);
        if (h->comp < 0) return -1;
    }
    if (tok_u64(f[7], &v) || v > 22) return -1;
    h->level = (int)v;
    if (tok_u64(f[8], &v) || v > 1024) return -1;
    h->threads = (int)v;
    if (tok_eq(f[9], "tar")) h->archive = 1;
    else if (!tok_eq(f[9], "file")) return -1;
    dn = api_b64_decode(f[10].s, f[10].len, h->salt, sizeof h->salt);
    if (dn != BENC_SALT_LEN || !api_b64_canonical(f[10].s, f[10].len, h->salt, (size_t)dn))
        return -1;
    dn = api_b64_decode(f[11].s, f[11].len, h->nonce, sizeof h->nonce);
    if (dn != BENC_NONCE_LEN || !api_b64_canonical(f[11].s, f[11].len, h->nonce, (size_t)dn))
        return -1;
    dn = api_b64_decode(f[12].s, f[12].len, (uint8_t *)h->name, BENC_MAX_NAME);
    if (dn < 0 || !api_b64_canonical(f[12].s, f[12].len, (const uint8_t *)h->name, (size_t)dn))
        return -1;
    h->name_len = (size_t)dn;
    h->name[h->name_len] = '\0';
    if (tok_eq(f[13], "-")) {
        h->size_known = 0;
    } else {
        if (tok_u64(f[13], &v)) return -1;
        h->size = v;
        h->size_known = 1;
    }
    if (h->version >= BENC_FMT_V5) {
        if (tok_eq(f[14], "password")) h->mode = 0;
        else if (tok_eq(f[14], "pq")) h->mode = 1;
        else if (tok_eq(f[14], "hybrid")) h->mode = 2;
        else return -1;
        h->kem_param_set = 0;
        if (!tok_eq(f[15], "none")) {
            if (tok_eq(f[15], "ML-KEM-512")) h->kem_param_set = BENC_MLKEM_512;
            else if (tok_eq(f[15], "ML-KEM-768")) h->kem_param_set = BENC_MLKEM_768;
            else if (tok_eq(f[15], "ML-KEM-1024")) h->kem_param_set = BENC_MLKEM_1024;
            else if (tok_eq(f[15], "ml-kem-768")) return -2; /* legacy Kyber unsupported */
            else return -1;
        }
        if (n >= 18 && f[16].len) {
            dn = api_b64_decode(f[16].s, f[16].len, h->kem_pub_key, sizeof h->kem_pub_key);
            if (dn <= 0 || !api_b64_canonical(f[16].s, f[16].len, h->kem_pub_key, (size_t)dn))
                return -1;
            h->kem_pub_key_len = (size_t)dn;
        }
        if (n >= 18 && f[17].len) {
            dn = api_b64_decode(f[17].s, f[17].len, h->kem_ct, sizeof h->kem_ct);
            if (dn <= 0 || !api_b64_canonical(f[17].s, f[17].len, h->kem_ct, (size_t)dn))
                return -1;
            h->kem_ct_len = (size_t)dn;
        }
    } else {
        h->mode = 0;
        h->kem_param_set = 0;
    }
    return 0;
}

#define PF_VER    (1u << 0)
#define PF_KDF    (1u << 1)
#define PF_ITER   (1u << 2)
#define PF_CIPHER (1u << 3)
#define PF_MAC    (1u << 4)
#define PF_SALT   (1u << 5)
#define PF_NONCE  (1u << 6)
#define PF_NAME   (1u << 7)
#define PF_SIZE   (1u << 8)
#define PF_COMP   (1u << 9)
#define PF_LEVEL  (1u << 10)
#define PF_THREAD (1u << 11)
#define PF_INPUT  (1u << 12)
#define PF_MODE   (1u << 13)
#define PF_KEM    (1u << 14)
#define PF_KEM_PUBKEY (1u << 15)
#define PF_KEM_CT (1u << 16)

static int parse_text_header(const uint8_t *data, size_t len,
                             api_header *h, size_t *body_off,
                             char **canon_out, size_t *canon_len)
{
    size_t pos = 0, line_start;
    unsigned seen = 0;
    int legacy_kem = 0;
    sbuf sb = {0};
    char *name_b64 = NULL;
    size_t name_b64_len = 0;

    /* first line: BEGIN FILE */
    {
        const char *nl = (const char *)memchr(data, '\n', len);
        size_t ll;
        if (!nl)
            return -1;
        ll = (size_t)(nl - (const char *)data);
        while (ll && (data[ll - 1] == '\r'))
            ll--;
        if (ll != strlen(BENC_BEGIN_FILE) || memcmp(data, BENC_BEGIN_FILE, ll) != 0)
            return -1;
        pos = (size_t)(nl - (const char *)data) + 1;
    }
    memset(h, 0, sizeof *h);
    h->mode = 0;
    h->kem_param_set = 0;
    h->comp = BENC_COMP_NONE;

    for (;;) {
        char *line, *colon;
        size_t ll;
        const char *nl;
        tok key, val;
        uint64_t v;
        long dn;

        if (pos >= len)
            goto fail;
        line_start = pos;
        nl = (const char *)memchr(data + pos, '\n', len - pos);
        if (!nl)
            goto fail;
        ll = (size_t)(nl - (const char *)(data + pos));
        pos = (size_t)(nl - (const char *)data) + 1;
        while (ll && data[line_start + ll - 1] == '\r')
            ll--;
        if (ll == strlen(BENC_BEGIN_DATA) &&
            memcmp(data + line_start, BENC_BEGIN_DATA, ll) == 0) {
            *body_off = pos;
            break;
        }
        line = (char *)malloc(ll + 1);
        if (!line)
            goto fail;
        memcpy(line, data + line_start, ll);
        line[ll] = '\0';
        colon = strchr(line, ':');
        if (!colon) { free(line); goto fail; }
        *colon = '\0';
        key.s = line;
        key.len = strlen(line);
        val.s = colon + 1;
        while (*val.s == ' ' || *val.s == '\t') val.s++;
        val.len = strlen(val.s);
        while (val.len && (val.s[val.len - 1] == ' ' || val.s[val.len - 1] == '\t'))
            val.len--;

        if (tok_eq(key, "Version")) {
            if (seen & PF_VER) { free(line); goto fail; }
            seen |= PF_VER;
            if (tok_u64(val, &v) || v < BENC_FMT_V4 || v > BENC_FMT_V7) { free(line); goto fail; }
            h->version = (unsigned)v;
        } else if (tok_eq(key, "KDF")) {
            if (seen & PF_KDF) { free(line); goto fail; }
            seen |= PF_KDF;
            if (!tok_eq(val, BENC_KDF_NAME)) { free(line); goto fail; }
        } else if (tok_eq(key, "Iterations")) {
            if (seen & PF_ITER) { free(line); goto fail; }
            seen |= PF_ITER;
            if (tok_u64(val, &v) || v == 0 || v > BENC_MAX_ITER) { free(line); goto fail; }
            h->iterations = (unsigned long)v;
        } else if (tok_eq(key, "Cipher")) {
            if (seen & PF_CIPHER) { free(line); goto fail; }
            seen |= PF_CIPHER;
            if (!tok_eq(val, BENC_CIPHER_NAME)) { free(line); goto fail; }
        } else if (tok_eq(key, "MAC")) {
            if (seen & PF_MAC) { free(line); goto fail; }
            seen |= PF_MAC;
            if (!tok_eq(val, BENC_MAC_NAME)) { free(line); goto fail; }
        } else if (tok_eq(key, "Compression")) {
            char cn[16];
            if (seen & PF_COMP) { free(line); goto fail; }
            seen |= PF_COMP;
            if (val.len >= sizeof cn) { free(line); goto fail; }
            memcpy(cn, val.s, val.len); cn[val.len] = '\0';
            h->comp = comp_from_name(cn);
            if (h->comp < 0) { free(line); goto fail; }
        } else if (tok_eq(key, "Compression-Level")) {
            if (seen & PF_LEVEL) { free(line); goto fail; }
            seen |= PF_LEVEL;
            if (tok_u64(val, &v) || v > 22) { free(line); goto fail; }
            h->level = (int)v;
        } else if (tok_eq(key, "Compression-Threads")) {
            if (seen & PF_THREAD) { free(line); goto fail; }
            seen |= PF_THREAD;
            if (tok_u64(val, &v) || v > 1024) { free(line); goto fail; }
            h->threads = (int)v;
        } else if (tok_eq(key, "Input")) {
            if (seen & PF_INPUT) { free(line); goto fail; }
            seen |= PF_INPUT;
            if (tok_eq(val, "tar")) h->archive = 1;
            else if (!tok_eq(val, "file")) { free(line); goto fail; }
        } else if (tok_eq(key, "Mode")) {
            if (seen & PF_MODE) { free(line); goto fail; }
            seen |= PF_MODE;
            if (tok_eq(val, "password")) h->mode = 0;
            else if (tok_eq(val, "pq")) h->mode = 1;
            else if (tok_eq(val, "hybrid")) h->mode = 2;
            else { free(line); goto fail; }
        } else if (tok_eq(key, "KEM")) {
            if (seen & PF_KEM) { free(line); goto fail; }
            seen |= PF_KEM;
            h->kem_param_set = 0;
            if (!tok_eq(val, "none")) {
                if (tok_eq(val, "ML-KEM-512")) h->kem_param_set = BENC_MLKEM_512;
                else if (tok_eq(val, "ML-KEM-768")) h->kem_param_set = BENC_MLKEM_768;
                else if (tok_eq(val, "ML-KEM-1024")) h->kem_param_set = BENC_MLKEM_1024;
                else if (tok_eq(val, "ml-kem-768")) { legacy_kem = 1; free(line); goto fail; }
                else { free(line); goto fail; }
            }
        } else if (tok_eq(key, "KEM-Public-Key")) {
            if (seen & PF_KEM_PUBKEY) { free(line); goto fail; }
            seen |= PF_KEM_PUBKEY;
            if (val.len) {
                dn = api_b64_decode(val.s, val.len, h->kem_pub_key, sizeof h->kem_pub_key);
                if (dn <= 0 || !api_b64_canonical(val.s, val.len, h->kem_pub_key, (size_t)dn))
                    { free(line); goto fail; }
                h->kem_pub_key_len = (size_t)dn;
            }
        } else if (tok_eq(key, "KEM-Ciphertext")) {
            if (seen & PF_KEM_CT) { free(line); goto fail; }
            seen |= PF_KEM_CT;
            if (val.len) {
                dn = api_b64_decode(val.s, val.len, h->kem_ct, sizeof h->kem_ct);
                if (dn <= 0 || !api_b64_canonical(val.s, val.len, h->kem_ct, (size_t)dn))
                    { free(line); goto fail; }
                h->kem_ct_len = (size_t)dn;
            }
        } else if (tok_eq(key, "Salt")) {
            if (seen & PF_SALT) { free(line); goto fail; }
            seen |= PF_SALT;
            dn = api_b64_decode(val.s, val.len, h->salt, sizeof h->salt);
            if (dn != BENC_SALT_LEN || !api_b64_canonical(val.s, val.len, h->salt, (size_t)dn))
                { free(line); goto fail; }
        } else if (tok_eq(key, "Nonce")) {
            if (seen & PF_NONCE) { free(line); goto fail; }
            seen |= PF_NONCE;
            dn = api_b64_decode(val.s, val.len, h->nonce, sizeof h->nonce);
            if (dn != BENC_NONCE_LEN || !api_b64_canonical(val.s, val.len, h->nonce, (size_t)dn))
                { free(line); goto fail; }
        } else if (tok_eq(key, "Name")) {
            if (seen & PF_NAME) { free(line); goto fail; }
            seen |= PF_NAME;
            dn = api_b64_decode(val.s, val.len, (uint8_t *)h->name, BENC_MAX_NAME);
            if (dn < 0 || !api_b64_canonical(val.s, val.len, (const uint8_t *)h->name, (size_t)dn))
                { free(line); goto fail; }
            h->name_len = (size_t)dn;
            h->name[h->name_len] = '\0';
        } else if (tok_eq(key, "Size")) {
            if (seen & PF_SIZE) { free(line); goto fail; }
            seen |= PF_SIZE;
            if (tok_eq(val, "-")) {
                h->size_known = 0;
            } else {
                if (tok_u64(val, &v)) { free(line); goto fail; }
                h->size = v;
                h->size_known = 1;
            }
        } else {
            free(line);
            goto fail;
        }
        free(line);
        (void)name_b64; (void)name_b64_len;
    }

    if ((seen & (PF_VER|PF_KDF|PF_ITER|PF_CIPHER|PF_MAC|PF_SALT|PF_NONCE)) !=
        (PF_VER|PF_KDF|PF_ITER|PF_CIPHER|PF_MAC|PF_SALT|PF_NONCE))
        goto fail;
    if (h->version >= BENC_FMT_V4 &&
        (seen & (PF_COMP|PF_LEVEL|PF_THREAD|PF_INPUT)) !=
        (PF_COMP|PF_LEVEL|PF_THREAD|PF_INPUT))
        goto fail;
    if (h->version >= BENC_FMT_V5 && (seen & PF_MODE) == 0)
        goto fail;
    if (h->version < BENC_FMT_V5) {
        h->mode = 0;
        h->kem_param_set = 0;
    }
    if (api_header_canonical(h, &sb) != 0)
        goto fail;
    *canon_out = sb.p;
    *canon_len = sb.len;
    return 0;

fail:
    free(sb.p);
    return legacy_kem ? -2 : -1;
}

static int parse_bin_header(const uint8_t *data, size_t len,
                            api_header *h, size_t *body_off,
                            char **canon_out, size_t *canon_len)
{
    uint32_t hlen;
    uint8_t *dec;
    long dn;
    uint32_t version;
    sbuf sb = {0};

    if (len < 9 || memcmp(data, "BENC", 4) != 0)
        return -1;
    version = data[4];
    if (version != BENC_FMT_V6 && version != BENC_FMT_V7)
        return -1;
    hlen = api_be32(data + 5);
    if ((size_t)hlen > len - 9)
        return -1;
    dec = (uint8_t *)malloc((size_t)hlen + 1);
    if (!dec)
        return -1;
    dn = api_b64_decode((const char *)data + 9, hlen, dec, (size_t)hlen + 1);
    /* the base64 of a canonical header is shorter than the decoded size
     * bound we passed; the exact check below is on the parsed text */
    if (dn <= 0) {
        free(dec);
        return -1;
    }
    {
        int prc = parse_canonical((const char *)dec, (size_t)dn, h);
        if (prc != 0 ||
            (h->version != BENC_FMT_V6 && h->version != BENC_FMT_V7)) {
            free(dec);
            return prc == -2 ? -2 : -1;
        }
    }
    /* canonical header text must be exactly what the container carries */
    if (api_header_canonical(h, &sb) != 0) {
        free(dec);
        return -1;
    }
    if (sb.len != (size_t)dn || memcmp(sb.p, dec, sb.len) != 0) {
        free(sb.p);
        free(dec);
        return -1;
    }
    free(dec);
    *canon_out = sb.p;
    *canon_len = sb.len;
    *body_off = 9 + hlen;
    return 0;
}

/* decoded body helper: for text containers decode base64 lines until END */
static int decode_text_body(const uint8_t *data, size_t len, size_t off,
                            uint8_t **out, size_t *out_len)
{
    size_t cap = len + 16, n = 0;
    uint8_t *buf = NULL;
    const char *end_marker = BENC_END_DATA;
    size_t i = off;

    buf = (uint8_t *)malloc(cap);
    if (!buf)
        return -1;
    /* collect base64 chars (ignoring newlines) until the END DATA line */
    {
        char *acc = NULL;
        size_t acc_len = 0, acc_cap = 0;
        int done = 0;
        while (i < len && !done) {
            size_t ls = i, ll;
            const char *nl = (const char *)memchr(data + i, '\n', len - i);
            if (!nl) { free(acc); free(buf); return -1; }
            ll = (size_t)(nl - (const char *)(data + i));
            i = (size_t)(nl - (const char *)data) + 1;
            while (ll && data[ls + ll - 1] == '\r')
                ll--;
            if (ll == strlen(end_marker) &&
                memcmp(data + ls, end_marker, ll) == 0) {
                done = 1;
                break;
            }
            if (acc_len + ll + 1 > acc_cap) {
                size_t nc = acc_cap ? acc_cap * 2 : 1024;
                char *na;
                while (nc < acc_len + ll + 1) nc *= 2;
                na = (char *)realloc(acc, nc);
                if (!na) { free(acc); free(buf); return -1; }
                acc = na; acc_cap = nc;
            }
            if (ll) {
                if (!acc) { free(buf); return -1; }
                memcpy(acc + acc_len, data + ls, ll);
            }
            acc_len += ll;
        }
        if (!done || !acc) { free(acc); free(buf); return -1; }
        /* verify END FILE follows (allowing whitespace) */
        {
            while (i < len && (data[i] == '\n' || data[i] == '\r' || data[i] == ' ' || data[i] == '\t'))
                i++;
            if (i + strlen(BENC_END_FILE) > len ||
                memcmp(data + i, BENC_END_FILE, strlen(BENC_END_FILE)) != 0) {
                free(acc); free(buf); return -1;
            }
        }
        if (acc_len % 4 != 0) { free(acc); free(buf); return -1; }
        {
            long r = api_b64_decode(acc, acc_len, buf, cap);
            free(acc);
            if (r < 0) { free(buf); return -1; }
            *out = buf;
            *out_len = (size_t)r;
            (void)n;
            return 0;
        }
    }
}

/* ------------------------------------------------------------------ */
/* key derivation                                                      */
/* ------------------------------------------------------------------ */

static void derive_file_keys(const uint8_t *pw, size_t pwlen,
                             const api_header *h,
                             const uint8_t *ss, size_t ss_len,
                             uint8_t enc_key[BENC_KEY_LEN],
                             uint8_t mac_key[BENC_KEY_LEN])
{
    static const uint8_t hkdf_info[] = "benc v1.3 hybrid key v1";
    uint8_t master[64];
    uint8_t key[2 * BENC_KEY_LEN];

    benc_pbkdf2_sha256(pw, pwlen, h->salt, BENC_SALT_LEN, h->iterations,
                       master, sizeof master, NULL);

    if (h->mode > 0 && ss && ss_len > 0) {
        uint8_t prk[BENC_KEY_LEN];
        if (benc_hkdf_sha256(ss, ss_len, master, sizeof master,
                             hkdf_info, sizeof hkdf_info - 1, prk, sizeof prk) == 0 &&
            benc_hkdf_sha256(prk, sizeof prk, NULL, 0,
                             hkdf_info, sizeof hkdf_info - 1, key, sizeof key) == 0) {
            benc_wipe(prk, sizeof prk);
            benc_wipe(master, sizeof master);
        } else {
            memcpy(key, master, sizeof key);
            benc_wipe(master, sizeof master);
        }
    } else {
        memcpy(key, master, sizeof key);
        benc_wipe(master, sizeof master);
    }
    memcpy(enc_key, key, BENC_KEY_LEN);
    memcpy(mac_key, key + BENC_KEY_LEN, BENC_KEY_LEN);
    benc_wipe(key, sizeof key);
}

/* ------------------------------------------------------------------ */
/* memory encryption                                                   */
/* ------------------------------------------------------------------ */

static int api_validate_encrypt(const uint8_t *input, size_t input_len,
                                const benc_encrypt_opts *opts, benc_status *err)
{
    if (!opts || (input_len && !input)) { *err = BENC_E_INVALID_ARG; return -1; }
    if (opts->mode == BENC_MODE_PASSWORD) {
        if (!opts->password || opts->password_len == 0) { *err = BENC_E_PASSWORD; return -1; }
        if (opts->kem_public_key || opts->mlkem_param_set) {
            *err = BENC_E_INVALID_ARG; return -1;
        }
    } else if (opts->mode == BENC_MODE_PQ || opts->mode == BENC_MODE_HYBRID) {
        if (!benc_mlkem_is_valid(opts->mlkem_param_set)) {
            *err = BENC_E_INVALID_ARG; return -1;
        }
        if (!opts->kem_public_key ||
            opts->kem_public_key_len != benc_mlkem_public_key_len(opts->mlkem_param_set)) {
            *err = BENC_E_FORMAT; return -1;
        }
        if (opts->mode == BENC_MODE_HYBRID &&
            (!opts->password || opts->password_len == 0)) {
            *err = BENC_E_PASSWORD; return -1;
        }
    } else {
        *err = BENC_E_UNSUPPORTED; return -1;
    }
    if (opts->env && (opts->env->alloc || opts->env->realloc || opts->env->free)) {
        *err = BENC_E_UNSUPPORTED; return -1;
    }
    if (opts->iterations == 0 || opts->iterations > BENC_MAX_ITER) {
        *err = BENC_E_LIMIT; return -1;
    }
    if (opts->compression < BENC_COMP_NONE || opts->compression > BENC_COMP_ZSTD) {
        *err = BENC_E_UNSUPPORTED; return -1;
    }
    if (opts->format != BENC_FMT_BINARY && opts->format != BENC_FMT_TEXT) {
        *err = BENC_E_INVALID_ARG; return -1;
    }
    if (opts->name_len > BENC_MAX_NAME || (opts->name_len && !opts->name)) {
        *err = BENC_E_INVALID_ARG; return -1;
    }
    if (opts->limits) {
        if (opts->limits->max_input_bytes != BENC_UNLIMITED &&
            (uint64_t)input_len > opts->limits->max_input_bytes) {
            *err = BENC_E_LIMIT; return -1;
        }
        if (opts->limits->max_iterations &&
            opts->iterations > opts->limits->max_iterations) {
            *err = BENC_E_LIMIT; return -1;
        }
    }
    *err = BENC_OK;
    return 0;
}

typedef struct {
    benc_progress_fn fn;
    void *user;
} api_progress_ctx;

static int api_progress_cb(uint64_t done, uint64_t total, void *ctx)
{
    api_progress_ctx *p = (api_progress_ctx *)ctx;
    if (!p || !p->fn)
        return 0;
    return p->fn(done, total, p->user);
}

static benc_status api_encrypt_mem(const uint8_t *input, size_t input_len,
                                   const benc_encrypt_opts *opts,
                                   uint8_t **output, size_t *output_len)
{
    api_header h;
    uint8_t enc_key[BENC_KEY_LEN], mac_key[BENC_KEY_LEN];
    uint8_t kem_ss[BENC_MLKEM_SHARED_SECRET_LEN];
    size_t kem_ss_len = 0;
    int have_ss = 0;
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t *cipher = NULL;
    uint8_t tag[BENC_TAG_LEN];
    sbuf canon = {0}, out = {0};
    benc_hmac_ctx mac;
    benc_chacha20_ctx cc;
    benc_status st = BENC_OK;
    int rc = -1;
    int comp, level;

    if (api_validate_encrypt(input, input_len, opts, &st) != 0)
        return st;
    if (input_len == 0) {
        static const uint8_t empty[1];
        input = empty;
    }

    comp = opts->compression;
    level = opts->level < 0 ? comp_default_level(comp) : opts->level;
    if (!comp_level_valid(comp, level))
        return BENC_E_INVALID_ARG;

    /* compress payload -> payload */
    if (comp == BENC_COMP_NONE) {
        payload = (uint8_t *)malloc(input_len ? input_len : 1);
        if (!payload)
            return BENC_E_NOMEM;
        if (input_len)
            memcpy(payload, input, input_len);
        payload_len = input_len;
    } else if (comp == BENC_COMP_LZMA2) {
        api_progress_ctx pctx;
        pctx.fn = opts->progress; pctx.user = opts->progress_user;
        if (benc_lzma2_encode_mem(input, input_len, &payload, &payload_len,
                                  level,
                                  opts->progress ? api_progress_cb : NULL,
                                  opts->progress ? &pctx : NULL) != 0) {
            st = (opts->progress && opts->progress(input_len, input_len,
                                                   opts->progress_user) != 0)
                 ? BENC_E_CANCELLED : BENC_E_CODEC;
            goto cleanup;
        }
    } else {
        api_progress_ctx pctx;
        pctx.fn = opts->progress; pctx.user = opts->progress_user;
        if (benc_zstd_encode_mem(input, input_len, &payload, &payload_len,
                                 level,
                                 opts->progress ? api_progress_cb : NULL,
                                 opts->progress ? &pctx : NULL) != 0) {
            st = (opts->progress && opts->progress(input_len, input_len,
                                                   opts->progress_user) != 0)
                 ? BENC_E_CANCELLED : BENC_E_CODEC;
            goto cleanup;
        }
    }

    if (opts->limits && opts->limits->max_output_bytes != BENC_UNLIMITED &&
        (uint64_t)payload_len > opts->limits->max_output_bytes) {
        st = BENC_E_LIMIT;
        goto cleanup;
    }

    memset(&h, 0, sizeof h);
    h.version = BENC_FMT_V7;
    h.iterations = opts->iterations;
    h.comp = comp;
    h.level = level;
    h.threads = opts->threads < 0 ? 0 : opts->threads;
    h.archive = 0;
    h.size_known = 1;
    h.size = payload_len;
    h.mode = opts->mode;
    h.kem_param_set = 0;
    if (opts->name_len) {
        h.name_len = opts->name_len;
        memcpy(h.name, opts->name, h.name_len);
    }
    if (opts->mode == BENC_MODE_PQ || opts->mode == BENC_MODE_HYBRID) {
        benc_mlkem_param_set ps = opts->mlkem_param_set;
        size_t ctl = 0, ssl = 0;
        if (benc_mlkem_check_public_key(ps, opts->kem_public_key,
                                        opts->kem_public_key_len) != BENC_OK) {
            st = BENC_E_FORMAT;
            goto cleanup;
        }
        if (benc_mlkem_encapsulate(ps, opts->kem_public_key, opts->kem_public_key_len,
                                   h.kem_ct, sizeof h.kem_ct, &ctl,
                                   kem_ss, sizeof kem_ss, &ssl) != BENC_OK) {
            st = BENC_E_INTERNAL;
            goto cleanup;
        }
        h.kem_param_set = ps;
        h.kem_ct_len = ctl;
        if (opts->kem_public_key_len <= sizeof h.kem_pub_key) {
            memcpy(h.kem_pub_key, opts->kem_public_key, opts->kem_public_key_len);
            h.kem_pub_key_len = opts->kem_public_key_len;
        }
        kem_ss_len = ssl;
        have_ss = 1;
    }
    if (benc_random(h.salt, sizeof h.salt) != 0 ||
        benc_random(h.nonce, sizeof h.nonce) != 0) {
        st = BENC_E_RANDOM;
        goto cleanup;
    }
    if (api_header_canonical(&h, &canon) != 0) {
        st = BENC_E_INTERNAL;
        goto cleanup;
    }
    derive_file_keys(opts->password, opts->password_len, &h,
                     have_ss ? kem_ss : NULL, have_ss ? kem_ss_len : 0,
                     enc_key, mac_key);

    cipher = (uint8_t *)malloc(payload_len ? payload_len : 1);
    if (!cipher) { st = BENC_E_NOMEM; goto cleanup; }
    if (payload_len)
        memcpy(cipher, payload, payload_len);

    benc_chacha20_init(&cc, enc_key, h.nonce);
    benc_chacha20_xor(&cc, cipher, payload_len);
    benc_wipe(&cc, sizeof cc);

    benc_hmac_init(&mac, mac_key, BENC_KEY_LEN);
    benc_hmac_update(&mac, canon.p, canon.len);
    benc_hmac_update(&mac, cipher, payload_len);
    benc_hmac_final(&mac, tag);

    if (opts->format == BENC_FMT_BINARY) {
        uint8_t hdr9[9];

        /* base64 encode canonical header into a dynamically sized buffer */
        {
            size_t need = 4 * ((canon.len + 2) / 3) + 1;
            char *b64 = (char *)malloc(need);
            if (!b64) { st = BENC_E_NOMEM; goto cleanup; }
            if (api_b64_encode((const uint8_t *)canon.p, canon.len, b64, need) != 0) {
                free(b64); st = BENC_E_INTERNAL; goto cleanup;
            }
            memcpy(hdr9, "BENC", 4);
            hdr9[4] = (uint8_t)BENC_FMT_V7;
            api_put_be32(hdr9 + 5, (uint32_t)(need - 1));
            if (sb_addn(&out, hdr9, 9) != 0 ||
                sb_add(&out, b64) != 0) {
                free(b64); st = BENC_E_NOMEM; goto cleanup;
            }
            free(b64);
        }
        if (sb_addn(&out, cipher, payload_len) != 0 ||
            sb_addn(&out, tag, BENC_TAG_LEN) != 0) {
            st = BENC_E_NOMEM;
            goto cleanup;
        }
    } else {
        char salt_b[32], nonce_b[32], name_b[4 * ((BENC_MAX_NAME + 2) / 3) + 8];
        char itsz[24], size_s[24];
        const char *cn = comp_name(h.comp);

        if (api_b64_encode(h.salt, BENC_SALT_LEN, salt_b, sizeof salt_b) != 0 ||
            api_b64_encode(h.nonce, BENC_NONCE_LEN, nonce_b, sizeof nonce_b) != 0 ||
            api_b64_encode((const uint8_t *)h.name, h.name_len, name_b, sizeof name_b) != 0) {
            st = BENC_E_INTERNAL;
            goto cleanup;
        }
        snprintf(itsz, sizeof itsz, "%lu", h.iterations);
        snprintf(size_s, sizeof size_s, "%llu", (unsigned long long)h.size);
        if (sb_add(&out, BENC_BEGIN_FILE "\n") != 0) { st = BENC_E_NOMEM; goto cleanup; }
        SB_FMT(&out, "Version: %u\n", h.version);
        SB_FMT(&out, "KDF: %s\n", BENC_KDF_NAME);
        SB_FMT(&out, "Iterations: %s\n", itsz);
        SB_FMT(&out, "Cipher: %s\n", BENC_CIPHER_NAME);
        SB_FMT(&out, "MAC: %s\n", BENC_MAC_NAME);
        SB_FMT(&out, "Compression: %s\n", cn);
        SB_FMT(&out, "Compression-Level: %d\n", h.level);
        SB_FMT(&out, "Compression-Threads: %d\n", h.threads);
        SB_FMT(&out, "Input: file\n");
        {
            char kem_pub_b[4 * ((BENC_MLKEM_MAX_PUBLIC_KEY_LEN + 2) / 3) + 8];
            char kem_ct_b[4 * ((BENC_MLKEM_MAX_CIPHERTEXT_LEN + 2) / 3) + 8];
            kem_pub_b[0] = '\0';
            kem_ct_b[0] = '\0';
            if (h.kem_pub_key_len &&
                api_b64_encode(h.kem_pub_key, h.kem_pub_key_len, kem_pub_b,
                               sizeof kem_pub_b) != 0) {
                st = BENC_E_INTERNAL;
                goto cleanup;
            }
            if (h.kem_ct_len &&
                api_b64_encode(h.kem_ct, h.kem_ct_len, kem_ct_b,
                               sizeof kem_ct_b) != 0) {
                st = BENC_E_INTERNAL;
                goto cleanup;
            }
            SB_FMT(&out, "Mode: %s\n",
                   h.mode == 0 ? "password" : (h.mode == 1 ? "pq" : "hybrid"));
            SB_FMT(&out, "KEM: %s\n",
                   h.kem_param_set ? benc_mlkem_name(h.kem_param_set) : "none");
            SB_FMT(&out, "KEM-Public-Key: %s\n", kem_pub_b);
            SB_FMT(&out, "KEM-Ciphertext: %s\n", kem_ct_b);
        }
        SB_FMT(&out, "Salt: %s\n", salt_b);
        SB_FMT(&out, "Nonce: %s\n", nonce_b);
        SB_FMT(&out, "Name: %s\n", name_b);
        SB_FMT(&out, "Size: %s\n", size_s);
        if (sb_add(&out, BENC_BEGIN_DATA "\n") != 0) { st = BENC_E_NOMEM; goto cleanup; }

        /* base64 body = ciphertext || tag, wrapped 48 input bytes per line */
        {
            uint8_t all[128];
            size_t body_len = payload_len + BENC_TAG_LEN;
            uint8_t *body = (uint8_t *)malloc(body_len);
            size_t off = 0;
            if (!body) { st = BENC_E_NOMEM; goto cleanup; }
            if (payload_len) memcpy(body, cipher, payload_len);
            memcpy(body + payload_len, tag, BENC_TAG_LEN);
            while (off < body_len) {
                size_t chunk = body_len - off > BENC_B64_BLOCK ?
                               BENC_B64_BLOCK : body_len - off;
                size_t need = 4 * ((chunk + 2) / 3) + 2;
                char *line = (char *)malloc(need);
                if (!line) { free(body); st = BENC_E_NOMEM; goto cleanup; }
                if (api_b64_encode(body + off, chunk, line, need) != 0) {
                    free(line); free(body); st = BENC_E_INTERNAL; goto cleanup;
                }
                if (sb_add(&out, line) != 0 || sb_add(&out, "\n") != 0) {
                    free(line); free(body); st = BENC_E_NOMEM; goto cleanup;
                }
                free(line);
                off += chunk;
            }
            free(body);
            (void)all;
        }
        if (sb_add(&out, BENC_END_DATA "\n") != 0 ||
            sb_add(&out, BENC_END_FILE "\n") != 0) {
            st = BENC_E_NOMEM;
            goto cleanup;
        }
    }

    *output = (uint8_t *)out.p;
    *output_len = out.len;
    out.p = NULL;
    rc = 0;

cleanup:
    free(canon.p);
    free(out.p);
    free(payload);
    free(cipher);
    benc_wipe(enc_key, sizeof enc_key);
    benc_wipe(mac_key, sizeof mac_key);
    benc_wipe(tag, sizeof tag);
    benc_wipe(kem_ss, sizeof kem_ss);
    return rc == 0 ? BENC_OK : st;
}

/* ------------------------------------------------------------------ */
/* memory decryption                                                   */
/* ------------------------------------------------------------------ */

static benc_status api_decrypt_mem(const uint8_t *input, size_t input_len,
                                   const benc_decrypt_opts *opts,
                                   uint8_t **output, size_t *output_len,
                                   benc_info *info)
{
    api_header h;
    char *canon = NULL;
    size_t canon_len = 0, body_off = 0;
    uint8_t *body = NULL;
    size_t body_len = 0;
    const uint8_t *cipher;
    size_t cipher_len;
    const uint8_t *tag;
    uint8_t enc_key[BENC_KEY_LEN], mac_key[BENC_KEY_LEN];
    uint8_t kem_ss[BENC_MLKEM_SHARED_SECRET_LEN];
    size_t kem_ss_len = 0;
    int have_ss = 0;
    uint8_t computed[BENC_TAG_LEN];
    benc_hmac_ctx mac;
    benc_chacha20_ctx cc;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    uint8_t *final = NULL;
    size_t final_len = 0;
    benc_status st = BENC_OK;
    int is_text;

    if (!input || !output || !output_len)
        return BENC_E_INVALID_ARG;
    if (!opts)
        return BENC_E_INVALID_ARG;
    if (opts->env && (opts->env->alloc || opts->env->realloc || opts->env->free))
        return BENC_E_UNSUPPORTED;

    /* v8 streaming containers are handled by the benc_stream API */
    if (input_len >= 7 && memcmp(input, "benc|8|", 7) == 0)
        return BENC_E_UNSUPPORTED;

    /* detect container kind */
    if (input_len >= 4 && memcmp(input, "BENC", 4) == 0) {
        int prc;
        is_text = 0;
        prc = parse_bin_header(input, input_len, &h, &body_off,
                               &canon, &canon_len);
        if (prc != 0)
            return prc == -2 ? BENC_E_UNSUPPORTED : BENC_E_FORMAT;
    } else if (input_len >= strlen(BENC_BEGIN_FILE) &&
               memcmp(input, BENC_BEGIN_FILE, strlen(BENC_BEGIN_FILE)) == 0) {
        int prc;
        is_text = 1;
        prc = parse_text_header(input, input_len, &h, &body_off,
                                &canon, &canon_len);
        if (prc != 0)
            return prc == -2 ? BENC_E_UNSUPPORTED : BENC_E_FORMAT;
    } else {
        return BENC_E_FORMAT;
    }

    if (h.archive) {
        st = BENC_E_UNSUPPORTED;
        goto cleanup;
    }
    if (h.version < BENC_FMT_V4 || h.version > BENC_FMT_V7) {
        st = BENC_E_UNSUPPORTED;
        goto cleanup;
    }
    if (h.mode == 0) {
        if (!opts->password || opts->password_len == 0) { st = BENC_E_PASSWORD; goto cleanup; }
        if (opts->kem_secret_key) { st = BENC_E_INVALID_ARG; goto cleanup; }
    } else if (h.mode == 1 || h.mode == 2) {
        size_t ssl = 0;
        if (!benc_mlkem_is_valid(h.kem_param_set) || !h.kem_ct_len) {
            st = BENC_E_UNSUPPORTED; goto cleanup;
        }
        if (!opts->kem_secret_key ||
            opts->kem_secret_key_len != benc_mlkem_secret_key_len(h.kem_param_set)) {
            st = BENC_E_INVALID_ARG; goto cleanup;
        }
        if (h.mode == 2 && (!opts->password || opts->password_len == 0)) {
            st = BENC_E_PASSWORD; goto cleanup;
        }
        if (benc_mlkem_check_secret_key(h.kem_param_set, opts->kem_secret_key,
                                        opts->kem_secret_key_len) != BENC_OK) {
            st = BENC_E_AUTH; goto cleanup;
        }
        if (benc_mlkem_decapsulate(h.kem_param_set, h.kem_ct, h.kem_ct_len,
                                   opts->kem_secret_key, opts->kem_secret_key_len,
                                   kem_ss, sizeof kem_ss, &ssl) != BENC_OK) {
            st = BENC_E_AUTH; goto cleanup;
        }
        kem_ss_len = ssl;
        have_ss = 1;
    } else {
        st = BENC_E_UNSUPPORTED;
        goto cleanup;
    }

    if (is_text) {
        if (decode_text_body(input, input_len, body_off, &body, &body_len) != 0) {
            st = BENC_E_FORMAT;
            goto cleanup;
        }
    } else {
        if (input_len < body_off + BENC_TAG_LEN) {
            st = BENC_E_FORMAT;
            goto cleanup;
        }
        body_len = input_len - body_off;
        body = (uint8_t *)malloc(body_len);
        if (!body) { st = BENC_E_NOMEM; goto cleanup; }
        memcpy(body, input + body_off, body_len);
    }

    if (body_len < BENC_TAG_LEN) {
        st = BENC_E_FORMAT;
        goto cleanup;
    }
    cipher = body;
    cipher_len = body_len - BENC_TAG_LEN;
    tag = body + cipher_len;

    if (h.size_known && h.size != cipher_len) {
        st = (cipher_len < h.size) ? BENC_E_FORMAT : BENC_E_FORMAT;
        goto cleanup;
    }

    derive_file_keys(opts->password, opts->password_len, &h,
                     have_ss ? kem_ss : NULL, have_ss ? kem_ss_len : 0,
                     enc_key, mac_key);

    benc_hmac_init(&mac, mac_key, BENC_KEY_LEN);
    benc_hmac_update(&mac, canon, canon_len);
    benc_hmac_update(&mac, cipher, cipher_len);
    benc_hmac_final(&mac, computed);
    if (!benc_ct_equal(computed, tag, BENC_TAG_LEN)) {
        st = BENC_E_AUTH;
        goto cleanup;
    }

    plain = (uint8_t *)malloc(cipher_len ? cipher_len : 1);
    if (!plain) { st = BENC_E_NOMEM; goto cleanup; }
    if (cipher_len)
        memcpy(plain, cipher, cipher_len);
    benc_chacha20_init(&cc, enc_key, h.nonce);
    benc_chacha20_xor(&cc, plain, cipher_len);
    benc_wipe(&cc, sizeof cc);
    plain_len = cipher_len;

    if (h.comp == BENC_COMP_NONE) {
        final = plain;
        final_len = plain_len;
        plain = NULL;
    } else if (h.comp == BENC_COMP_LZMA2) {
        uint8_t *dec = NULL;
        size_t dec_len = 0;
        if (benc_lzma2_decode_mem(plain, plain_len, &dec, &dec_len, NULL, NULL) != 0) {
            st = BENC_E_CODEC;
            goto cleanup;
        }
        final = dec;
        final_len = dec_len;
    } else if (h.comp == BENC_COMP_ZSTD) {
        uint8_t *dec = NULL;
        size_t dec_len = 0;
        if (benc_zstd_decode_mem(plain, plain_len, &dec, &dec_len, NULL, NULL) != 0) {
            st = BENC_E_CODEC;
            goto cleanup;
        }
        final = dec;
        final_len = dec_len;
    } else {
        st = BENC_E_UNSUPPORTED;
        goto cleanup;
    }

    if (opts->limits &&
        opts->limits->max_output_bytes != BENC_UNLIMITED &&
        (uint64_t)final_len > opts->limits->max_output_bytes) {
        st = BENC_E_LIMIT;
        goto cleanup;
    }
    if (final_len > BENC_MAX_DECOMP) {
        st = BENC_E_LIMIT;
        goto cleanup;
    }

    *output = final;
    *output_len = final_len;
    final = NULL;

    if (info) {
        memset(info, 0, sizeof *info);
        info->struct_size = sizeof(benc_info);
        info->container_version = (int32_t)h.version;
        info->format = is_text ? BENC_FMT_TEXT : BENC_FMT_BINARY;
        info->mode = (benc_mode)h.mode;
        info->compression = h.comp;
        info->level = h.level;
        info->iterations = (uint32_t)h.iterations;
        info->input = h.archive ? 1 : 0;
        info->payload_size = final_len;
        info->has_name = h.name_len > 0;
        if (h.name_len) {
            memcpy(info->name, h.name, h.name_len);
            info->name[h.name_len] = '\0';
            info->name_len = h.name_len;
        }
        info->kem_param_set = h.kem_param_set;
    }

cleanup:
    free(canon);
    free(body);
    free(plain);
    free(final);
    benc_wipe(enc_key, sizeof enc_key);
    benc_wipe(mac_key, sizeof mac_key);
    benc_wipe(computed, sizeof computed);
    benc_wipe(kem_ss, sizeof kem_ss);
    return st;
}

/* ------------------------------------------------------------------ */
/* public encryption / decryption entry points                         */
/* ------------------------------------------------------------------ */

BENC_API size_t benc_encrypt_bound(size_t input_len, const benc_encrypt_opts *opts)
{
    /* header + tag + base64 expansion + worst-case container framing */
    size_t base;
    size_t extra = input_len / 8 + 4096;

    if (input_len > (size_t)-1 - extra)
        return 0;
    base = input_len + extra;
    if (opts && opts->format == BENC_FMT_TEXT) {
        size_t b64 = (input_len * 4) / 3 + 128;
        if (base > (size_t)-1 - b64)
            return 0;
        base += b64;
    }
    return base + 8192;
}

BENC_API benc_status benc_encrypt(const uint8_t *input, size_t input_len,
                                   const benc_encrypt_opts *opts, benc_buf *output)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    benc_status rc;

    if (!output)
        return BENC_E_INVALID_ARG;
    rc = api_encrypt_mem(input, input_len, opts, &out, &out_len);
    if (rc == BENC_OK) {
        output->data = out;
        output->len = out_len;
        output->cap = out_len;
        output->free_fn = NULL;
        output->free_ctx = NULL;
    }
    return rc;
}

BENC_API benc_status benc_decrypt(const uint8_t *input, size_t input_len,
                                   const benc_decrypt_opts *opts, benc_buf *output,
                                   benc_info *info)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    benc_status rc;

    if (!output)
        return BENC_E_INVALID_ARG;
    rc = api_decrypt_mem(input, input_len, opts, &out, &out_len, info);
    if (rc == BENC_OK) {
        output->data = out;
        output->len = out_len;
        output->cap = out_len;
        output->free_fn = NULL;
        output->free_ctx = NULL;
    }
    return rc;
}

BENC_API benc_status benc_encrypt_into(const uint8_t *input, size_t input_len,
                                        const benc_encrypt_opts *opts,
                                        uint8_t *output, size_t output_cap, size_t *output_len)
{
    uint8_t *tmp = NULL;
    size_t tmp_len = 0;
    benc_status rc;

    if (!output || !output_len)
        return BENC_E_INVALID_ARG;
    rc = api_encrypt_mem(input, input_len, opts, &tmp, &tmp_len);
    if (rc == BENC_OK) {
        if (tmp_len > output_cap) {
            free(tmp);
            return BENC_E_BUFFER_TOO_SMALL;
        }
        memcpy(output, tmp, tmp_len);
        *output_len = tmp_len;
        free(tmp);
    }
    return rc;
}

BENC_API benc_status benc_decrypt_into(const uint8_t *input, size_t input_len,
                                        const benc_decrypt_opts *opts,
                                        uint8_t *output, size_t output_cap, size_t *output_len,
                                        benc_info *info)
{
    uint8_t *tmp = NULL;
    size_t tmp_len = 0;
    benc_status rc;

    if (!output || !output_len)
        return BENC_E_INVALID_ARG;
    rc = api_decrypt_mem(input, input_len, opts, &tmp, &tmp_len, info);
    if (rc == BENC_OK) {
        if (tmp_len > output_cap) {
            free(tmp);
            return BENC_E_BUFFER_TOO_SMALL;
        }
        if (tmp_len)
            memcpy(output, tmp, tmp_len);
        *output_len = tmp_len;
        free(tmp);
    }
    return rc;
}

BENC_API benc_status benc_encrypt_string(const char *input, const char *password,
                                          const benc_encrypt_opts *opts, benc_buf *output)
{
    benc_encrypt_opts o;

    if (!input || !password || !output)
        return BENC_E_INVALID_ARG;
    if (opts)
        o = *opts;
    else
        benc_encrypt_opts_init(&o);
    o.password = (const uint8_t *)password;
    o.password_len = strlen(password);
    /* The string API always emits a text container so the result is a
     * NUL-terminated C string. */
    o.format = BENC_FMT_TEXT;
    return benc_encrypt((const uint8_t *)input, strlen(input), &o, output);
}

BENC_API benc_status benc_decrypt_string(const char *input, const char *password,
                                          benc_buf *output)
{
    benc_decrypt_opts o;

    if (!input || !password || !output)
        return BENC_E_INVALID_ARG;
    benc_decrypt_opts_init(&o);
    o.password = (const uint8_t *)password;
    o.password_len = strlen(password);
    return benc_decrypt((const uint8_t *)input, strlen(input), &o, output, NULL);
}

/* ------------------------------------------------------------------ */
/* compression                                                         */
/* ------------------------------------------------------------------ */

BENC_API benc_status benc_compress(void *ctx, int codec, int level, int threads,
                                    const uint8_t *input, size_t input_len,
                                    benc_buf *output, void *progress_ctx,
                                    benc_progress_fn progress, void *progress_user)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    int rc;

    (void)ctx; (void)threads; (void)progress_ctx;
    if (!output || (input_len && !input))
        return BENC_E_INVALID_ARG;
    if (codec == BENC_COMP_LZMA2) {
        if (level < 0 || level > 9)
            return BENC_E_INVALID_ARG;
        rc = benc_lzma2_encode_mem(input, input_len, &out, &out_len, level,
                                   progress, progress_user);
    } else if (codec == BENC_COMP_ZSTD) {
        if (level < 1 || level > 19)
            return BENC_E_INVALID_ARG;
        rc = benc_zstd_encode_mem(input, input_len, &out, &out_len, level,
                                  progress, progress_user);
    } else if (codec == BENC_COMP_NONE) {
        if (level != 0)
            return BENC_E_INVALID_ARG;
        out = (uint8_t *)malloc(input_len ? input_len : 1);
        if (!out)
            return BENC_E_NOMEM;
        if (input_len)
            memcpy(out, input, input_len);
        out_len = input_len;
        rc = 0;
    } else {
        return BENC_E_UNSUPPORTED;
    }
    if (rc != 0 || !out)
        return BENC_E_CODEC;
    output->data = out;
    output->len = out_len;
    output->cap = out_len;
    output->free_fn = NULL;
    output->free_ctx = NULL;
    return BENC_OK;
}

BENC_API benc_status benc_decompress(void *ctx, int codec,
                                      const uint8_t *input, size_t input_len,
                                      benc_buf *output, void *progress_ctx,
                                      benc_progress_fn progress, void *progress_user)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    int rc;

    (void)ctx; (void)progress_ctx;
    if (!output || (input_len && !input))
        return BENC_E_INVALID_ARG;
    if (codec == BENC_COMP_LZMA2) {
        rc = benc_lzma2_decode_mem(input, input_len, &out, &out_len,
                                   progress, progress_user);
    } else if (codec == BENC_COMP_ZSTD) {
        rc = benc_zstd_decode_mem(input, input_len, &out, &out_len,
                                  progress, progress_user);
    } else if (codec == BENC_COMP_NONE) {
        out = (uint8_t *)malloc(input_len ? input_len : 1);
        if (!out)
            return BENC_E_NOMEM;
        if (input_len)
            memcpy(out, input, input_len);
        out_len = input_len;
        rc = 0;
    } else {
        return BENC_E_UNSUPPORTED;
    }
    if (rc != 0 || !out)
        return BENC_E_CODEC;
    output->data = out;
    output->len = out_len;
    output->cap = out_len;
    output->free_fn = NULL;
    output->free_ctx = NULL;
    return BENC_OK;
}

/* ------------------------------------------------------------------ */
/* inspection / verification / selftest                                */
/* ------------------------------------------------------------------ */

BENC_API benc_status benc_container_info(const uint8_t *data, size_t len, benc_info *info)
{
    api_header h;
    char *canon = NULL;
    size_t canon_len = 0, body_off = 0;
    int is_text;

    if (!data || !info)
        return BENC_E_INVALID_ARG;
    if (len >= 7 && memcmp(data, "benc|8|", 7) == 0)
        return BENC_E_UNSUPPORTED;
    if (len >= 4 && memcmp(data, "BENC", 4) == 0) {
        int prc;
        is_text = 0;
        prc = parse_bin_header(data, len, &h, &body_off, &canon, &canon_len);
        if (prc != 0)
            return prc == -2 ? BENC_E_UNSUPPORTED : BENC_E_FORMAT;
    } else if (len >= strlen(BENC_BEGIN_FILE) &&
               memcmp(data, BENC_BEGIN_FILE, strlen(BENC_BEGIN_FILE)) == 0) {
        int prc;
        is_text = 1;
        prc = parse_text_header(data, len, &h, &body_off, &canon, &canon_len);
        if (prc != 0)
            return prc == -2 ? BENC_E_UNSUPPORTED : BENC_E_FORMAT;
    } else {
        return BENC_E_FORMAT;
    }
    free(canon);

    memset(info, 0, sizeof *info);
    info->struct_size = sizeof(benc_info);
    info->container_version = (int32_t)h.version;
    info->format = is_text ? BENC_FMT_TEXT : BENC_FMT_BINARY;
    info->mode = (benc_mode)h.mode;
    info->compression = h.comp;
    info->level = h.level;
    info->iterations = (uint32_t)h.iterations;
    info->input = h.archive ? 1 : 0;
    info->payload_size = h.size_known ? h.size : 0;
    info->has_name = h.name_len > 0;
    if (h.name_len) {
        memcpy(info->name, h.name, h.name_len);
        info->name[h.name_len] = '\0';
        info->name_len = h.name_len;
    }
    info->kem_param_set = h.kem_param_set;
    return BENC_OK;
}

BENC_API benc_status benc_container_verify(const uint8_t *data, size_t len,
                                            const benc_decrypt_opts *opts)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    benc_status rc;

    rc = api_decrypt_mem(data, len, opts, &out, &out_len, NULL);
    if (out) {
        benc_wipe(out, out_len);
        free(out);
    }
    return rc;
}

static int selftest_chacha(void)
{
    static const uint8_t expect[16] = {
        0x6f, 0xee, 0x94, 0x04, 0x02, 0x1d, 0x01, 0xb4,
        0x8e, 0x93, 0x5f, 0x45, 0xcc, 0xff, 0x58, 0xf6
    };
    uint8_t key[32], nonce[8], d[128];
    benc_chacha20_ctx c;
    int i;

    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7);
    for (i = 0; i < 8; i++) nonce[i] = (uint8_t)(i + 1);
    memset(d, 0, sizeof d);
    benc_chacha20_init(&c, key, nonce);
    benc_chacha20_xor(&c, d, sizeof d);
    return memcmp(d, expect, 16) == 0;
}

static int selftest_sha_hmac_pbkdf2(void)
{
    static const uint8_t sha_abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    static const uint8_t hmac_exp[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
    static const uint8_t pbkdf2_exp[64] = {
        0x55,0xac,0x04,0x6e,0x56,0xe3,0x08,0x9f,0xec,0x16,0x91,0xc2,0x25,0x44,0xb6,0x05,
        0xf9,0x41,0x85,0x21,0x6d,0xde,0x04,0x65,0xe6,0x8b,0x9d,0x57,0xc2,0x0d,0xac,0xbc,
        0x49,0xca,0x9c,0xcc,0xf1,0x79,0xb6,0x45,0x99,0x16,0x64,0xb3,0x9d,0x77,0xef,0x31,
        0x7c,0x71,0xb8,0x45,0xb1,0xe3,0x0b,0xd5,0x09,0x11,0x20,0x41,0xd3,0xa1,0x97,0x83
    };
    uint8_t d[64], key[20];
    benc_sha256_ctx s;
    benc_hmac_ctx h;
    int ok = 1;

    benc_sha256_init(&s);
    benc_sha256_update(&s, "abc", 3);
    benc_sha256_final(&s, d);
    if (memcmp(d, sha_abc, 32) != 0) ok = 0;

    memset(key, 0x0b, sizeof key);
    benc_hmac_init(&h, key, sizeof key);
    benc_hmac_update(&h, "Hi There", 8);
    benc_hmac_final(&h, d);
    if (memcmp(d, hmac_exp, 32) != 0) ok = 0;

    benc_pbkdf2_sha256((const uint8_t *)"passwd", 6,
                       (const uint8_t *)"salt", 4, 1, d, 64, NULL);
    if (memcmp(d, pbkdf2_exp, 64) != 0) ok = 0;
    benc_wipe(d, sizeof d);
    benc_wipe(key, sizeof key);
    return ok;
}

BENC_API benc_status benc_selftest(char *buf, size_t buf_len, size_t *written)
{
    benc_status rc = BENC_OK;
    int ok;

    ok = selftest_chacha();
    if (ok)
        rc = selftest_sha_hmac_pbkdf2() ? BENC_OK : BENC_E_SELFTEST;
    else
        rc = BENC_E_SELFTEST;

    if (rc == BENC_OK) {
        /* ML-KEM round trip for all three FIPS 203 parameter sets */
        static const int psets[3] = { 512, 768, 1024 };
        int i;
        for (i = 0; i < 3 && rc == BENC_OK; i++) {
            uint8_t pk[BENC_MLKEM_MAX_PUBLIC_KEY_LEN];
            uint8_t sk[BENC_MLKEM_MAX_SECRET_KEY_LEN];
            uint8_t ct[BENC_MLKEM_MAX_CIPHERTEXT_LEN];
            uint8_t ss1[BENC_MLKEM_SHARED_SECRET_LEN];
            uint8_t ss2[BENC_MLKEM_SHARED_SECRET_LEN];
            size_t pkl = 0, skl = 0, ctl = 0, ssl1 = 0, ssl2 = 0;
            if (benc_mlkem_keygen(psets[i], pk, sizeof pk, &pkl,
                                  sk, sizeof sk, &skl) != BENC_OK ||
                benc_mlkem_encapsulate(psets[i], pk, pkl, ct, sizeof ct, &ctl,
                                       ss1, sizeof ss1, &ssl1) != BENC_OK ||
                benc_mlkem_decapsulate(psets[i], ct, ctl, sk, skl,
                                       ss2, sizeof ss2, &ssl2) != BENC_OK ||
                ssl1 != sizeof ss1 || ssl2 != sizeof ss2 ||
                memcmp(ss1, ss2, sizeof ss1) != 0)
                rc = BENC_E_SELFTEST;
            benc_wipe(ss1, sizeof ss1);
            benc_wipe(ss2, sizeof ss2);
            benc_wipe(sk, sizeof sk);
        }
    }

    if (rc == BENC_OK) {
        /* end-to-end container round trip with cheap derived parameters */
        benc_encrypt_opts eo;
        benc_decrypt_opts dobj;
        benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
        static const uint8_t msg[70] = "benc selftest payload with 64-byte block boundary 0123456789";

        benc_encrypt_opts_init(&eo);
        eo.password = (const uint8_t *)"selftest";
        eo.password_len = 8;
        eo.iterations = 10;
        eo.compression = BENC_COMP_NONE;
        eo.format = BENC_FMT_BINARY;
        if (benc_encrypt(msg, sizeof msg, &eo, &enc) != BENC_OK ||
            enc.len == 0) {
            benc_buf_free(&enc);
            return BENC_E_SELFTEST;
        }
        benc_decrypt_opts_init(&dobj);
        dobj.password = (const uint8_t *)"selftest";
        dobj.password_len = 8;
        if (benc_decrypt(enc.data, enc.len, &dobj, &dec, NULL) != BENC_OK ||
            dec.len != sizeof msg || memcmp(dec.data, msg, sizeof msg) != 0)
            rc = BENC_E_SELFTEST;
        benc_buf_free_secure(&enc);
        benc_buf_free_secure(&dec);
    }

    if (buf && buf_len) {
        int n = snprintf(buf, buf_len, "selftest: %s\n",
                         rc == BENC_OK ? "all checks passed" : "FAILED");
        if (n < 0)
            n = 0;
        if ((size_t)n >= buf_len)
            n = (int)buf_len - 1;
        if (written)
            *written = (size_t)n;
    } else if (written) {
        *written = 0;
    }
    return rc;
}
