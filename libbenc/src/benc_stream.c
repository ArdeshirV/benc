/*
 * benc_stream.c - Streaming encryption/decryption API (container v8).
 *
 * v8 layout (binary):
 *   "benc|8|<kdf>|<iters>|<cipher>|<mac>|<comp>|<level>|<threads>|<mode>|
 *    <kem>|<chunk>|<salt_b64>|<nonce_b64>|<size|->|<kem_pk_b64>|<kem_ct_b64>\n"
 *   then a sequence of records:
 *     BE32 ciphertext_len (0xFFFFFFFF = end record)
 *     ciphertext bytes (compressed chunk, ChaCha20 encrypted with a
 *       continuing keystream across the whole payload)
 *     32-byte HMAC
 *   End record: 0xFFFFFFFF + 32-byte HMAC (no ciphertext).
 *
 * Authentication: HMAC-SHA256 keyed with the MAC key, chained across chunks:
 *   chain_0 = HMAC(header)
 *   mac_i   = HMAC(chain_{i-1} || BE64(i) || BE32(len) || ciphertext_i)
 *   mac_end = HMAC(chain_{n-1} || "END" || BE64(n) || BE64(total_ct))
 * Each chunk is authenticated before its plaintext is emitted; the end
 * record authenticates the stream length, so truncation/reordering/duplication
 * are detected.  The header (including salt, nonce, KEM material, mode and
 * compression) is bound into the chain.
 */

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "benc/benc.h"
#include "benc/benc_stream.h"
#include "benc/benc_platform.h"
#include "benc/benc_crypto.h"
#include "benc/benc_codecs.h"
#include "benc/benc_mlkem.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#if defined(__unix__) || defined(__APPLE__) || defined(__CYGWIN__)
#  include <fcntl.h>
#  include <unistd.h>
#  define BENC_STREAM_POSIX 1
#else
#  define BENC_STREAM_POSIX 0
#endif

#define STREAM_VER        "8"
#define STREAM_KDF        "PBKDF2-HMAC-SHA256"
#define STREAM_CIPHER     "ChaCha20"
#define STREAM_MAC        "HMAC-SHA256"
#define STREAM_SALT_LEN   16
#define STREAM_NONCE_LEN  8
#define STREAM_KEY_LEN    32
#define STREAM_TAG_LEN    32
#define STREAM_DEFAULT_CHUNK (1024u * 1024u)
#define STREAM_MIN_CHUNK  4096u
#define STREAM_MAX_CHUNK  (16u * 1024u * 1024u)
#define STREAM_MAX_HEADER 16384
#define STREAM_END_MARK   0xFFFFFFFFu
#define STREAM_MAX_CT_RECORD (STREAM_MAX_CHUNK + 4u * 1024u * 1024u)

/* base64 */
static const char s_b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int s_b64_enc(const uint8_t *d, size_t n, char *out, size_t cap)
{
    size_t i = 0, o = 0;

    if (cap < 4 * ((n + 2) / 3) + 1)
        return -1;
    for (; i + 3 <= n; i += 3, o += 4) {
        uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8) | d[i + 2];
        out[o] = s_b64[(v >> 18) & 63];
        out[o + 1] = s_b64[(v >> 12) & 63];
        out[o + 2] = s_b64[(v >> 6) & 63];
        out[o + 3] = s_b64[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)d[i] << 16;
        out[o] = s_b64[(v >> 18) & 63];
        out[o + 1] = s_b64[(v >> 12) & 63];
        out[o + 2] = '='; out[o + 3] = '=';
        o += 4;
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8);
        out[o] = s_b64[(v >> 18) & 63];
        out[o + 1] = s_b64[(v >> 12) & 63];
        out[o + 2] = s_b64[(v >> 6) & 63];
        out[o + 3] = '=';
        o += 4;
    }
    out[o] = '\0';
    return 0;
}

static int s_b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static long s_b64_dec(const char *s, size_t slen, uint8_t *out, size_t cap)
{
    size_t i, o = 0;

    if (slen % 4 != 0)
        return -1;
    for (i = 0; i < slen; i += 4) {
        int a = s_b64_val((unsigned char)s[i]);
        int b = s_b64_val((unsigned char)s[i + 1]);
        int c1 = s[i + 2] == '=' ? -2 : s_b64_val((unsigned char)s[i + 2]);
        int d1 = s[i + 3] == '=' ? -2 : s_b64_val((unsigned char)s[i + 3]);
        uint32_t v;
        int pad = 0;

        if (a < 0 || b < 0 || c1 == -1 || d1 == -1)
            return -1;
        if (c1 == -2) {
            if (i + 4 != slen || d1 != -2) return -1;
            pad = 2; c1 = 0; d1 = 0;
        } else if (d1 == -2) {
            if (i + 4 != slen) return -1;
            pad = 1; d1 = 0;
        }
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c1 << 6) | (uint32_t)d1;
        if (pad == 2 && (b & 0x0f)) return -1;
        if (pad == 1 && (c1 & 0x03)) return -1;
        if (o + (size_t)(3 - pad) > cap)
            return -1;
        out[o++] = (uint8_t)(v >> 16);
        if (pad < 2) out[o++] = (uint8_t)(v >> 8);
        if (pad < 1) out[o++] = (uint8_t)v;
    }
    return (long)o;
}

/* big-endian helpers */
static void s_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t s_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void s_be64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static int s_parse_u64(const char *s, size_t n, uint64_t *out)
{
    uint64_t v = 0;
    size_t i;

    if (n == 0 || n > 20)
        return -1;
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return -1;
        v = v * 10 + (uint64_t)(s[i] - '0');
    }
    *out = v;
    return 0;
}

/* I/O helpers over callbacks */
static int s_write_all(benc_stream_write_fn wr, void *user,
                       const uint8_t *buf, size_t len)
{
    while (len) {
        size_t sent = 0;
        if (wr(user, buf, len, &sent) != 0)
            return -1;
        if (sent == 0)
            return -1;
        if (sent > len)
            return -1;
        buf += sent;
        len -= sent;
    }
    return 0;
}

static int s_read_exact(benc_stream_read_fn rd, void *user,
                        uint8_t *buf, size_t len)
{
    while (len) {
        size_t got = 0;
        if (rd(user, buf, len, &got) != 0)
            return -1;
        if (got == 0)
            return -1; /* unexpected EOF */
        if (got > len)
            return -1;
        buf += got;
        len -= got;
    }
    return 0;
}

/* Read bytes until '\n' (inclusive).  Returns length including '\n', or -1. */
static int s_read_line(benc_stream_read_fn rd, void *user,
                       char *buf, size_t cap, size_t *out_len)
{
    size_t n = 0;

    for (;;) {
        size_t got = 0;
        uint8_t c;
        if (rd(user, &c, 1, &got) != 0)
            return -1;
        if (got == 0)
            return -1;
        if (n + 1 >= cap)
            return -1;
        buf[n++] = (char)c;
        if (c == '\n') {
            *out_len = n;
            return 0;
        }
    }
}

/* canonical stream header model */
typedef struct {
    unsigned long iterations;
    int comp, level, threads;
    int mode;               /* 0 password, 1 pq, 2 hybrid */
    benc_mlkem_param_set kem_ps;
    uint32_t chunk;
    uint8_t salt[STREAM_SALT_LEN];
    uint8_t nonce[STREAM_NONCE_LEN];
    int size_known;
    uint64_t size;
    uint8_t kem_pk[BENC_MLKEM_MAX_PUBLIC_KEY_LEN];
    size_t kem_pk_len;
    uint8_t kem_ct[BENC_MLKEM_MAX_CIPHERTEXT_LEN];
    size_t kem_ct_len;
} s_header;

static const char *comp_to_name(int c)
{
    if (c == BENC_COMP_NONE) return "none";
    if (c == BENC_COMP_LZMA2) return "lzma2";
    if (c == BENC_COMP_ZSTD) return "zstd";
    return NULL;
}
static int comp_from_name(const char *s)
{
    if (!strcmp(s, "none")) return BENC_COMP_NONE;
    if (!strcmp(s, "lzma2")) return BENC_COMP_LZMA2;
    if (!strcmp(s, "zstd")) return BENC_COMP_ZSTD;
    return -1;
}

static int s_header_build(const s_header *h, char *out, size_t cap)
{
    char salt[32], nonce[32], pkb[4 * ((BENC_MLKEM_MAX_PUBLIC_KEY_LEN + 2) / 3) + 8];
    char ctb[4 * ((BENC_MLKEM_MAX_CIPHERTEXT_LEN + 2) / 3) + 8];
    char sz[32];
    const char *cn = comp_to_name(h->comp);

    if (!cn)
        return -1;
    if (s_b64_enc(h->salt, sizeof h->salt, salt, sizeof salt) != 0 ||
        s_b64_enc(h->nonce, sizeof h->nonce, nonce, sizeof nonce) != 0)
        return -1;
    pkb[0] = '\0';
    ctb[0] = '\0';
    if (h->kem_pk_len &&
        s_b64_enc(h->kem_pk, h->kem_pk_len, pkb, sizeof pkb) != 0)
        return -1;
    if (h->kem_ct_len &&
        s_b64_enc(h->kem_ct, h->kem_ct_len, ctb, sizeof ctb) != 0)
        return -1;
    if (h->size_known)
        snprintf(sz, sizeof sz, "%llu", (unsigned long long)h->size);
    else
        snprintf(sz, sizeof sz, "-");
    {
        int n = snprintf(out, cap,
            "benc|%s|%s|%lu|%s|%s|%s|%d|%d|%s|%s|%u|%s|%s|%s|%s|%s\n",
            STREAM_VER, STREAM_KDF, h->iterations, STREAM_CIPHER, STREAM_MAC,
            cn, h->level, h->threads,
            h->mode == 0 ? "password" : (h->mode == 1 ? "pq" : "hybrid"),
            h->kem_ps ? benc_mlkem_name(h->kem_ps) : "none",
            h->chunk, salt, nonce, sz, pkb, ctb);
        if (n < 0 || (size_t)n >= cap)
            return -1;
        return n;
    }
}

static int tok_eq2(const char *s, size_t n, const char *lit)
{
    size_t l = strlen(lit);
    return n == l && memcmp(s, lit, l) == 0;
}

/* Parse a canonical v8 header line (without trailing newline). */
static int s_header_parse(const char *line, size_t len, s_header *h)
{
    const char *f[20];
    size_t fl[20];
    int nf = 0, i;
    size_t start = 0;
    uint64_t v;
    long dn;

    for (i = 0; i <= (int)len; i++) {
        if (i == (int)len || line[i] == '|') {
            if (nf >= 20)
                return -1;
            f[nf] = line + start;
            fl[nf] = (size_t)i - start;
            nf++;
            start = (size_t)i + 1;
        }
    }
    if (nf != 17)
        return -1;
    if (!tok_eq2(f[0], fl[0], "benc")) return -1;
    if (!tok_eq2(f[1], fl[1], STREAM_VER)) return -1;
    if (!tok_eq2(f[2], fl[2], STREAM_KDF)) return -1;
    if (s_parse_u64(f[3], fl[3], &v) || v == 0 || v > 10000000UL) return -1;
    h->iterations = (unsigned long)v;
    if (!tok_eq2(f[4], fl[4], STREAM_CIPHER)) return -1;
    if (!tok_eq2(f[5], fl[5], STREAM_MAC)) return -1;
    {
        char cn[16];
        if (fl[6] >= sizeof cn) return -1;
        memcpy(cn, f[6], fl[6]); cn[fl[6]] = '\0';
        h->comp = comp_from_name(cn);
        if (h->comp < 0) return -1;
    }
    if (s_parse_u64(f[7], fl[7], &v) || v > 22) return -1;
    h->level = (int)v;
    if (h->comp == BENC_COMP_LZMA2 && h->level > 9) return -1;
    if (h->comp == BENC_COMP_ZSTD && (h->level < 1 || h->level > 19)) return -1;
    if (h->comp == BENC_COMP_NONE && h->level != 0) return -1;
    if (s_parse_u64(f[8], fl[8], &v) || v > 1024) return -1;
    h->threads = (int)v;
    if (tok_eq2(f[9], fl[9], "password")) h->mode = 0;
    else if (tok_eq2(f[9], fl[9], "pq")) h->mode = 1;
    else if (tok_eq2(f[9], fl[9], "hybrid")) h->mode = 2;
    else return -1;
    h->kem_ps = 0;
    if (!tok_eq2(f[10], fl[10], "none")) {
        if (tok_eq2(f[10], fl[10], "ML-KEM-512")) h->kem_ps = BENC_MLKEM_512;
        else if (tok_eq2(f[10], fl[10], "ML-KEM-768")) h->kem_ps = BENC_MLKEM_768;
        else if (tok_eq2(f[10], fl[10], "ML-KEM-1024")) h->kem_ps = BENC_MLKEM_1024;
        else if (tok_eq2(f[10], fl[10], "ml-kem-768")) return -2;
        else return -1;
    }
    if (s_parse_u64(f[11], fl[11], &v) ||
        v < STREAM_MIN_CHUNK || v > STREAM_MAX_CHUNK)
        return -1;
    h->chunk = (uint32_t)v;
    dn = s_b64_dec(f[12], fl[12], h->salt, sizeof h->salt);
    if (dn != STREAM_SALT_LEN) return -1;
    dn = s_b64_dec(f[13], fl[13], h->nonce, sizeof h->nonce);
    if (dn != STREAM_NONCE_LEN) return -1;
    if (tok_eq2(f[14], fl[14], "-")) {
        h->size_known = 0;
    } else {
        if (s_parse_u64(f[14], fl[14], &h->size)) return -1;
        h->size_known = 1;
    }
    h->kem_pk_len = 0;
    h->kem_ct_len = 0;
    if (fl[15]) {
        dn = s_b64_dec(f[15], fl[15], h->kem_pk, sizeof h->kem_pk);
        if (dn <= 0) return -1;
        h->kem_pk_len = (size_t)dn;
    }
    if (fl[16]) {
        dn = s_b64_dec(f[16], fl[16], h->kem_ct, sizeof h->kem_ct);
        if (dn <= 0) return -1;
        h->kem_ct_len = (size_t)dn;
    }
    if (h->mode == 0 && h->kem_ps != 0) return -1;
    if (h->mode != 0 && h->kem_ps == 0) return -1;
    return 0;
}

/* Derive enc/mac keys exactly like the v7 construction. */
static int s_derive_keys(const uint8_t *pw, size_t pwlen, const s_header *h,
                         const uint8_t *ss, size_t ss_len,
                         uint8_t enc_key[STREAM_KEY_LEN],
                         uint8_t mac_key[STREAM_KEY_LEN])
{
    static const uint8_t info[] = "benc v1.3 hybrid key v1";
    uint8_t master[64];
    uint8_t key[2 * STREAM_KEY_LEN];

    benc_pbkdf2_sha256(pw, pwlen, h->salt, sizeof h->salt, h->iterations,
                       master, sizeof master, NULL);
    if (h->mode > 0 && ss && ss_len) {
        uint8_t prk[STREAM_KEY_LEN];
        if (benc_hkdf_sha256(ss, ss_len, master, sizeof master, info,
                             sizeof info - 1, prk, sizeof prk) != 0 ||
            benc_hkdf_sha256(prk, sizeof prk, NULL, 0, info, sizeof info - 1,
                             key, sizeof key) != 0) {
            benc_wipe(master, sizeof master);
            return -1;
        }
        benc_wipe(prk, sizeof prk);
    } else {
        memcpy(key, master, sizeof key);
    }
    memcpy(enc_key, key, STREAM_KEY_LEN);
    memcpy(mac_key, key + STREAM_KEY_LEN, STREAM_KEY_LEN);
    benc_wipe(master, sizeof master);
    benc_wipe(key, sizeof key);
    return 0;
}

static void s_mac_chunk(uint8_t out[STREAM_TAG_LEN],
                        const uint8_t *mac_key,
                        const uint8_t prev[STREAM_TAG_LEN],
                        const char *hdr, size_t hdr_len,
                        uint64_t idx, uint32_t len, const uint8_t *ct,
                        int first)
{
    benc_hmac_ctx hm;
    uint8_t b8[8], b4[4];

    benc_hmac_init(&hm, mac_key, STREAM_KEY_LEN);
    if (first)
        benc_hmac_update(&hm, hdr, hdr_len);
    else
        benc_hmac_update(&hm, prev, STREAM_TAG_LEN);
    s_be64(b8, idx);
    s_be32(b4, len);
    benc_hmac_update(&hm, b8, 8);
    benc_hmac_update(&hm, b4, 4);
    if (len)
        benc_hmac_update(&hm, ct, len);
    benc_hmac_final(&hm, out);
}

static void s_mac_end(uint8_t out[STREAM_TAG_LEN],
                      const uint8_t *mac_key,
                      const uint8_t prev[STREAM_TAG_LEN],
                      const char *hdr, size_t hdr_len,
                      uint64_t nchunks, uint64_t total_ct, int first)
{
    benc_hmac_ctx hm;
    uint8_t b8[8];

    benc_hmac_init(&hm, mac_key, STREAM_KEY_LEN);
    if (first)
        benc_hmac_update(&hm, hdr, hdr_len);
    else
        benc_hmac_update(&hm, prev, STREAM_TAG_LEN);
    benc_hmac_update(&hm, "END", 3);
    s_be64(b8, nchunks);
    benc_hmac_update(&hm, b8, 8);
    s_be64(b8, total_ct);
    benc_hmac_update(&hm, b8, 8);
    benc_hmac_final(&hm, out);
}

BENC_API void benc_stream_opts_init(benc_stream_opts *o)
{
    if (o) {
        memset(o, 0, sizeof *o);
        o->struct_size = sizeof *o;
    }
}

/* compress a chunk, returning malloc'd buffer */
static int s_compress_chunk(int comp, int level, const uint8_t *in, size_t len,
                            uint8_t **out, size_t *out_len)
{
    if (comp == BENC_COMP_NONE) {
        *out = (uint8_t *)malloc(len ? len : 1);
        if (!*out) return -1;
        if (len) memcpy(*out, in, len);
        *out_len = len;
        return 0;
    }
    if (comp == BENC_COMP_LZMA2)
        return benc_lzma2_encode_mem(in, len, out, out_len, level, NULL, NULL);
    if (comp == BENC_COMP_ZSTD)
        return benc_zstd_encode_mem(in, len, out, out_len, level, NULL, NULL);
    return -1;
}

static int s_decompress_chunk(int comp, const uint8_t *in, size_t len,
                              uint8_t **out, size_t *out_len)
{
    if (comp == BENC_COMP_NONE) {
        *out = (uint8_t *)malloc(len ? len : 1);
        if (!*out) return -1;
        if (len) memcpy(*out, in, len);
        *out_len = len;
        return 0;
    }
    if (comp == BENC_COMP_LZMA2)
        return benc_lzma2_decode_mem(in, len, out, out_len, NULL, NULL);
    if (comp == BENC_COMP_ZSTD)
        return benc_zstd_decode_mem(in, len, out, out_len, NULL, NULL);
    return -1;
}

static int s_cancelled(const benc_stream_opts *o)
{
    return o && o->cancel && o->cancel(o->cancel_user);
}

BENC_API benc_status benc_encrypt_stream(benc_stream_read_fn rd, void *rd_user,
                                         benc_stream_write_fn wr, void *wr_user,
                                         const benc_stream_opts *opts)
{
    const benc_encrypt_opts *eo;
    s_header h;
    uint8_t enc_key[STREAM_KEY_LEN], mac_key[STREAM_KEY_LEN];
    uint8_t kem_ss[BENC_MLKEM_SHARED_SECRET_LEN];
    size_t kem_ss_len = 0;
    char hdr[STREAM_MAX_HEADER];
    int hdr_len = 0;
    uint8_t *inbuf = NULL, *payload = NULL;
    size_t payload_len = 0;
    benc_chacha20_ctx cc;
    uint8_t chain[STREAM_TAG_LEN];
    uint8_t tag[STREAM_TAG_LEN];
    uint64_t idx = 0, total_ct = 0, total_plain = 0;
    benc_status st = BENC_OK;

    if (!rd || !wr || !opts || !opts->encrypt)
        return BENC_E_INVALID_ARG;
    if (opts->struct_size != sizeof(*opts))
        return BENC_E_INVALID_ARG;
    eo = opts->encrypt;
    memset(&h, 0, sizeof h);
    memset(enc_key, 0, sizeof enc_key);
    memset(mac_key, 0, sizeof mac_key);
    memset(kem_ss, 0, sizeof kem_ss);

    if (eo->mode == BENC_MODE_PASSWORD) {
        if (!eo->password || eo->password_len == 0)
            return BENC_E_PASSWORD;
        if (eo->kem_public_key || eo->mlkem_param_set)
            return BENC_E_INVALID_ARG;
    } else if (eo->mode == BENC_MODE_PQ || eo->mode == BENC_MODE_HYBRID) {
        if (!benc_mlkem_is_valid(eo->mlkem_param_set))
            return BENC_E_INVALID_ARG;
        if (!eo->kem_public_key ||
            eo->kem_public_key_len != benc_mlkem_public_key_len(eo->mlkem_param_set))
            return BENC_E_FORMAT;
        if (eo->mode == BENC_MODE_HYBRID &&
            (!eo->password || eo->password_len == 0))
            return BENC_E_PASSWORD;
    } else {
        return BENC_E_UNSUPPORTED;
    }
    if (eo->compression < BENC_COMP_NONE || eo->compression > BENC_COMP_ZSTD)
        return BENC_E_UNSUPPORTED;
    if (eo->iterations == 0 || eo->iterations > 10000000UL)
        return BENC_E_LIMIT;
    if (eo->level < 0) {
        h.level = eo->compression == BENC_COMP_LZMA2 ? 6 :
                  (eo->compression == BENC_COMP_ZSTD ? 3 : 0);
    } else {
        if (eo->compression == BENC_COMP_LZMA2 && (eo->level > 9))
            return BENC_E_INVALID_ARG;
        if (eo->compression == BENC_COMP_ZSTD && (eo->level < 1 || eo->level > 19))
            return BENC_E_INVALID_ARG;
        if (eo->compression == BENC_COMP_NONE && eo->level != 0)
            return BENC_E_INVALID_ARG;
        h.level = eo->level;
    }
    h.iterations = eo->iterations;
    h.comp = eo->compression;
    h.threads = eo->threads < 0 ? 0 : eo->threads;
    h.mode = eo->mode;
    h.chunk = opts->chunk_size ? (uint32_t)opts->chunk_size
                               : STREAM_DEFAULT_CHUNK;
    if (h.chunk < STREAM_MIN_CHUNK || h.chunk > STREAM_MAX_CHUNK)
        return BENC_E_INVALID_ARG;

    if (benc_random(h.salt, sizeof h.salt) != 0 ||
        benc_random(h.nonce, sizeof h.nonce) != 0)
        return BENC_E_RANDOM;

    if (h.mode != BENC_MODE_PASSWORD) {
        size_t ctl = 0, ssl = 0;
        if (benc_mlkem_check_public_key(eo->mlkem_param_set,
                                        eo->kem_public_key,
                                        eo->kem_public_key_len) != BENC_OK)
            return BENC_E_FORMAT;
        if (benc_mlkem_encapsulate(eo->mlkem_param_set, eo->kem_public_key,
                                   eo->kem_public_key_len,
                                   h.kem_ct, sizeof h.kem_ct, &ctl,
                                   kem_ss, sizeof kem_ss, &ssl) != BENC_OK)
            return BENC_E_INTERNAL;
        h.kem_ps = eo->mlkem_param_set;
        h.kem_ct_len = ctl;
        h.kem_pk_len = eo->kem_public_key_len;
        if (h.kem_pk_len) {
            if (!eo->kem_public_key)
                return BENC_E_INVALID_ARG;
            memcpy(h.kem_pk, eo->kem_public_key, h.kem_pk_len);
        }
        kem_ss_len = ssl;
    }

    hdr_len = s_header_build(&h, hdr, sizeof hdr);
    if (hdr_len < 0) {
        st = BENC_E_INTERNAL;
        goto done;
    }
    if (s_derive_keys(eo->password, eo->password ? eo->password_len : 0, &h,
                      kem_ss_len ? kem_ss : NULL, kem_ss_len,
                      enc_key, mac_key) != 0) {
        st = BENC_E_INTERNAL;
        goto done;
    }

    inbuf = (uint8_t *)malloc(h.chunk);
    if (!inbuf) {
        st = BENC_E_NOMEM;
        goto done;
    }
    if (s_write_all(wr, wr_user, (const uint8_t *)hdr, (size_t)hdr_len) != 0) {
        st = BENC_E_OUTPUT;
        goto done;
    }
    benc_chacha20_init(&cc, enc_key, h.nonce);
    memset(chain, 0, sizeof chain);

    for (;;) {
        size_t filled = 0;
        int eof = 0;

        if (s_cancelled(opts)) {
            st = BENC_E_CANCELLED;
            goto done;
        }
        while (filled < h.chunk) {
            size_t got = 0;
            if (rd(rd_user, inbuf + filled, h.chunk - filled, &got) != 0) {
                st = BENC_E_INPUT;
                goto done;
            }
            if (got == 0) { eof = 1; break; }
            if (got > h.chunk - filled) { st = BENC_E_INPUT; goto done; }
            filled += got;
        }
        if (filled == 0)
            break; /* eof with no data: end record */
        if (s_compress_chunk(h.comp, h.level, inbuf, filled,
                             &payload, &payload_len) != 0) {
            st = BENC_E_CODEC;
            goto done;
        }
        if (payload_len > STREAM_MAX_CT_RECORD) {
            free(payload);
            payload = NULL;
            st = BENC_E_LIMIT;
            goto done;
        }
        benc_chacha20_xor(&cc, payload, payload_len);
        s_mac_chunk(tag, mac_key, chain, hdr, (size_t)hdr_len,
                    idx, (uint32_t)payload_len, payload, idx == 0);
        {
            uint8_t lenb[4];
            s_be32(lenb, (uint32_t)payload_len);
            if (s_write_all(wr, wr_user, lenb, 4) != 0 ||
                s_write_all(wr, wr_user, payload, payload_len) != 0 ||
                s_write_all(wr, wr_user, tag, STREAM_TAG_LEN) != 0) {
                free(payload); payload = NULL;
                st = BENC_E_OUTPUT;
                goto done;
            }
        }
        memcpy(chain, tag, STREAM_TAG_LEN);
        total_ct += payload_len;
        total_plain += filled;
        idx++;
        if (opts->progress &&
            opts->progress(opts->progress_user, total_plain, 0) != 0) {
            free(payload); payload = NULL;
            st = BENC_E_CANCELLED;
            goto done;
        }
        free(payload);
        payload = NULL;
        if (eof)
            break;
    }

    s_mac_end(tag, mac_key, chain, hdr, (size_t)hdr_len, idx, total_ct,
              idx == 0);
    {
        uint8_t endm[4];
        s_be32(endm, STREAM_END_MARK);
        if (s_write_all(wr, wr_user, endm, 4) != 0 ||
            s_write_all(wr, wr_user, tag, STREAM_TAG_LEN) != 0) {
            st = BENC_E_OUTPUT;
            goto done;
        }
    }
    st = BENC_OK;

done:
    benc_wipe(&cc, sizeof cc);
    benc_wipe(enc_key, sizeof enc_key);
    benc_wipe(mac_key, sizeof mac_key);
    benc_wipe(kem_ss, sizeof kem_ss);
    benc_wipe(tag, sizeof tag);
    benc_wipe(chain, sizeof chain);
    if (inbuf) { benc_wipe(inbuf, h.chunk); free(inbuf); }
    if (payload) { benc_wipe(payload, payload_len); free(payload); }
    return st;
}

BENC_API benc_status benc_decrypt_stream(benc_stream_read_fn rd, void *rd_user,
                                         benc_stream_write_fn wr, void *wr_user,
                                         const benc_stream_opts *opts)
{
    const benc_decrypt_opts *dop;
    char hdr[STREAM_MAX_HEADER];
    size_t hdr_len = 0;
    s_header h;
    uint8_t enc_key[STREAM_KEY_LEN], mac_key[STREAM_KEY_LEN];
    uint8_t kem_ss[BENC_MLKEM_SHARED_SECRET_LEN];
    size_t kem_ss_len = 0;
    benc_chacha20_ctx cc;
    uint8_t chain[STREAM_TAG_LEN], tag[STREAM_TAG_LEN], computed[STREAM_TAG_LEN];
    uint8_t *ctbuf = NULL, *plain = NULL;
    size_t plain_len = 0;
    uint64_t idx = 0, total_ct = 0, total_plain = 0;
    benc_status st = BENC_OK;
    int prc;

    if (!rd || !wr || !opts || !opts->decrypt)
        return BENC_E_INVALID_ARG;
    if (opts->struct_size != sizeof(*opts))
        return BENC_E_INVALID_ARG;
    dop = opts->decrypt;
    memset(&h, 0, sizeof h);
    memset(enc_key, 0, sizeof enc_key);
    memset(mac_key, 0, sizeof mac_key);
    memset(kem_ss, 0, sizeof kem_ss);

    if (s_read_line(rd, rd_user, hdr, sizeof hdr, &hdr_len) != 0)
        return BENC_E_FORMAT;
    if (hdr_len < 2 || hdr[hdr_len - 1] != '\n')
        return BENC_E_FORMAT;
    prc = s_header_parse(hdr, hdr_len - 1, &h);
    if (prc == -2)
        return BENC_E_UNSUPPORTED;
    if (prc != 0)
        return BENC_E_FORMAT;
    {
        /* canonical re-encode must match exactly */
        char re[STREAM_MAX_HEADER];
        int rl = s_header_build(&h, re, sizeof re);
        if (rl < 0 || (size_t)rl != hdr_len ||
            memcmp(re, hdr, hdr_len) != 0)
            return BENC_E_FORMAT;
    }
    if (h.mode == BENC_MODE_PASSWORD) {
        if (!dop->password || dop->password_len == 0)
            return BENC_E_PASSWORD;
        if (dop->kem_secret_key)
            return BENC_E_INVALID_ARG;
    } else {
        size_t ssl = 0;
        if (!dop->kem_secret_key ||
            dop->kem_secret_key_len != benc_mlkem_secret_key_len(h.kem_ps))
            return BENC_E_INVALID_ARG;
        if (h.mode == BENC_MODE_HYBRID &&
            (!dop->password || dop->password_len == 0))
            return BENC_E_PASSWORD;
        if (benc_mlkem_check_secret_key(h.kem_ps, dop->kem_secret_key,
                                        dop->kem_secret_key_len) != BENC_OK)
            return BENC_E_AUTH;
        if (benc_mlkem_decapsulate(h.kem_ps, h.kem_ct, h.kem_ct_len,
                                   dop->kem_secret_key,
                                   dop->kem_secret_key_len,
                                   kem_ss, sizeof kem_ss, &ssl) != BENC_OK)
            return BENC_E_AUTH;
        kem_ss_len = ssl;
    }
    if (s_derive_keys(dop->password, dop->password ? dop->password_len : 0,
                      &h, kem_ss_len ? kem_ss : NULL, kem_ss_len,
                      enc_key, mac_key) != 0) {
        st = BENC_E_INTERNAL;
        goto done;
    }
    benc_chacha20_init(&cc, enc_key, h.nonce);
    memset(chain, 0, sizeof chain);
    ctbuf = (uint8_t *)malloc(STREAM_MAX_CT_RECORD);
    if (!ctbuf) { st = BENC_E_NOMEM; goto done; }

    for (;;) {
        uint8_t lenb[4];
        uint32_t len;
        int eof_hit = 0;

        if (s_cancelled(opts)) { st = BENC_E_CANCELLED; goto done; }
        while (!eof_hit) {
            size_t got = 0;
            if (rd(rd_user, lenb, 4, &got) != 0) { st = BENC_E_INPUT; goto done; }
            if (got == 0) { eof_hit = 1; break; }
            if (got != 4 || s_read_exact(rd, rd_user, lenb + got, 4 - got) != 0) {
                st = BENC_E_FORMAT;
                goto done;
            }
            break;
        }
        if (eof_hit) {
            st = BENC_E_FORMAT; /* missing end record: truncated */
            goto done;
        }
        len = s_rd32(lenb);
        if (len == STREAM_END_MARK) {
            if (s_read_exact(rd, rd_user, tag, STREAM_TAG_LEN) != 0) {
                st = BENC_E_FORMAT;
                goto done;
            }
            s_mac_end(computed, mac_key, chain, hdr, hdr_len, idx, total_ct,
                      idx == 0);
            if (!benc_ct_equal(computed, tag, STREAM_TAG_LEN)) {
                st = BENC_E_AUTH;
                goto done;
            }
            /* no trailing bytes allowed */
            {
                uint8_t extra;
                size_t got = 0;
                if (rd(rd_user, &extra, 1, &got) != 0) { st = BENC_E_INPUT; goto done; }
                if (got != 0) { st = BENC_E_FORMAT; goto done; }
            }
            break;
        }
        if (len > STREAM_MAX_CT_RECORD) { st = BENC_E_LIMIT; goto done; }
        if (len > 0 && s_read_exact(rd, rd_user, ctbuf, len) != 0) {
            st = BENC_E_FORMAT;
            goto done;
        }
        if (s_read_exact(rd, rd_user, tag, STREAM_TAG_LEN) != 0) {
            st = BENC_E_FORMAT;
            goto done;
        }
        s_mac_chunk(computed, mac_key, chain, hdr, hdr_len, idx, len,
                    ctbuf, idx == 0);
        if (!benc_ct_equal(computed, tag, STREAM_TAG_LEN)) {
            st = BENC_E_AUTH;
            goto done;
        }
        memcpy(chain, tag, STREAM_TAG_LEN);
        /* authenticated: now decrypt */
        {
            uint8_t *ptmp = (uint8_t *)malloc(len ? len : 1);
            if (!ptmp) { st = BENC_E_NOMEM; goto done; }
            if (len) memcpy(ptmp, ctbuf, len);
            benc_chacha20_xor(&cc, ptmp, len);
            if (s_decompress_chunk(h.comp, ptmp, len, &plain, &plain_len) != 0) {
                free(ptmp);
                st = BENC_E_CODEC;
                goto done;
            }
            free(ptmp);
        }
        if (plain_len && s_write_all(wr, wr_user, plain, plain_len) != 0) {
            st = BENC_E_OUTPUT;
            goto done;
        }
        total_plain += plain_len;
        total_ct += len;
        idx++;
        if (opts->progress &&
            opts->progress(opts->progress_user, total_plain, 0) != 0) {
            st = BENC_E_CANCELLED;
            goto done;
        }
        if (plain) {
            benc_wipe(plain, plain_len);
            free(plain);
            plain = NULL;
        }
    }
    if (h.size_known && h.size != total_plain) {
        st = BENC_E_FORMAT;
        goto done;
    }
    st = BENC_OK;

done:
    benc_wipe(&cc, sizeof cc);
    benc_wipe(enc_key, sizeof enc_key);
    benc_wipe(mac_key, sizeof mac_key);
    benc_wipe(kem_ss, sizeof kem_ss);
    benc_wipe(tag, sizeof tag);
    benc_wipe(computed, sizeof computed);
    benc_wipe(chain, sizeof chain);
    if (ctbuf) free(ctbuf);
    if (plain) { benc_wipe(plain, plain_len); free(plain); }
    return st;
}

/* ------------------------------------------------------------------ */
/* File helpers                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    FILE *fp;
} s_file_ctx;

static int s_file_read(void *user, uint8_t *buf, size_t cap, size_t *got)
{
    s_file_ctx *c = (s_file_ctx *)user;
    size_t n = fread(buf, 1, cap, c->fp);
    if (n == 0 && ferror(c->fp))
        return -1;
    *got = n;
    return 0;
}

static int s_file_write(void *user, const uint8_t *buf, size_t len, size_t *sent)
{
    s_file_ctx *c = (s_file_ctx *)user;
    size_t n = fwrite(buf, 1, len, c->fp);
    if (n == 0 && ferror(c->fp))
        return -1;
    *sent = n;
    return 0;
}

static int s_file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    fclose(f);
    return 1;
}

static benc_status s_file_op(const char *in_path, const char *out_path,
                             int force, const benc_stream_opts *opts,
                             int decrypt)
{
    FILE *in = NULL, *out = NULL;
    char *tmp = NULL;
    s_file_ctx rctx, wctx;
    benc_status st;
    uint8_t rnd[8];
    size_t i;
    char suffix[24];

    if (!in_path || !out_path || !opts)
        return BENC_E_INVALID_ARG;
    if (opts->struct_size != sizeof(*opts))
        return BENC_E_INVALID_ARG;
    if (!force && s_file_exists(out_path))
        return BENC_E_OUTPUT;
    if (strcmp(in_path, out_path) == 0)
        return BENC_E_INPUT;
    if (benc_random(rnd, sizeof rnd) != 0)
        return BENC_E_RANDOM;
    suffix[0] = '.';
    suffix[1] = 't';
    suffix[2] = 'm';
    suffix[3] = 'p';
    suffix[4] = '.';
    for (i = 0; i < sizeof rnd; i++) {
        static const char hx[] = "0123456789abcdef";
        suffix[5 + i * 2] = hx[(rnd[i] >> 4) & 15];
        suffix[5 + i * 2 + 1] = hx[rnd[i] & 15];
    }
    suffix[5 + sizeof rnd * 2] = '\0';
    tmp = (char *)malloc(strlen(out_path) + 24);
    if (!tmp)
        return BENC_E_NOMEM;
    sprintf(tmp, "%s%s", out_path, suffix);

    in = fopen(in_path, "rb");
    if (!in) { free(tmp); return BENC_E_INPUT; }
#if BENC_STREAM_POSIX
    {
        int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0) { fclose(in); free(tmp); return BENC_E_OUTPUT; }
        out = fdopen(fd, "wb");
        if (!out) { close(fd); remove(tmp); fclose(in); free(tmp); return BENC_E_OUTPUT; }
    }
#else
    out = fopen(tmp, "wb");
    if (!out) { fclose(in); free(tmp); return BENC_E_OUTPUT; }
#endif
    rctx.fp = in;
    wctx.fp = out;
    st = decrypt
       ? benc_decrypt_stream(s_file_read, &rctx, s_file_write, &wctx, opts)
       : benc_encrypt_stream(s_file_read, &rctx, s_file_write, &wctx, opts);
    if (st == BENC_OK) {
        if (fflush(out) != 0 || fclose(out) != 0) {
            out = NULL;
            st = BENC_E_OUTPUT;
        } else {
            out = NULL;
#if BENC_STREAM_POSIX
            /* rename() atomically replaces the destination on POSIX */
            if (rename(tmp, out_path) != 0)
                st = BENC_E_OUTPUT;
#else
            if (rename(tmp, out_path) != 0) {
                remove(out_path);
                if (rename(tmp, out_path) != 0)
                    st = BENC_E_OUTPUT;
            }
#endif
        }
    }
    if (out) fclose(out);
    if (in) fclose(in);
    if (st != BENC_OK)
        remove(tmp);
    free(tmp);
    return st;
}

BENC_API benc_status benc_encrypt_file(const char *in_path, const char *out_path,
                                       int force,
                                       const benc_stream_opts *opts)
{
    return s_file_op(in_path, out_path, force, opts, 0);
}

BENC_API benc_status benc_decrypt_file(const char *in_path, const char *out_path,
                                       int force,
                                       const benc_stream_opts *opts)
{
    return s_file_op(in_path, out_path, force, opts, 1);
}
