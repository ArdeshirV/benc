/*
 * benc_crypto.c - Cryptographic primitives for libbenc
 *
 * This file contains the SHA-256, HMAC-SHA256, PBKDF2, HKDF,
 * and ChaCha20 implementations used by both the CLI and the public API.
 */

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "benc/benc_crypto.h"
#include "benc/benc_platform.h"
#include <string.h>
#include <stdint.h>

/* SHA-256 constants */
static const uint32_t sha256_iv[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

#define ROR32(v, n) (((v) >> (n)) | ((v) << (32 - (n))))
#define SHR32(v, n)  ((v) >> (n))
#define CH(x, y, z)  ((x & y) ^ (~x & z))
#define MAJ(x, y, z) ((x & y) ^ (x & z) ^ (y & z))
#define EP0(x) (ROR32(x, 2) ^ ROR32(x, 13) ^ ROR32(x, 22))
#define EP1(x) (ROR32(x, 6) ^ ROR32(x, 11) ^ ROR32(x, 25))
#define SG0(x) (ROR32(x, 7) ^ ROR32(x, 18) ^ SHR32(x, 3))
#define SG1(x) (ROR32(x, 17) ^ ROR32(x, 19) ^ SHR32(x, 10))

static void sha256_core(uint32_t st[8], const uint32_t blk[16])
{
    uint32_t w[64] = { 0 };
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = blk[i];
    for (i = 16; i < 64; i++)
        w[i] = SG1(w[i - 2]) + w[i - 7] + SG0(w[i - 15]) + w[i - 16];

    a = st[0]; b = st[1]; c = st[2]; d = st[3];
    e = st[4]; f = st[5]; g = st[6]; h = st[7];
    for (i = 0; i < 64; i += 8) {
        uint32_t t1, t2;
        t1 = h + EP1(e) + CH(e, f, g) + sha256_k[i] + w[i];
        t2 = EP0(a) + MAJ(a, b, c);
        d += t1; h = t1 + t2;
        t1 = g + EP1(d) + CH(d, e, f) + sha256_k[i+1] + w[i+1];
        t2 = EP0(h) + MAJ(h, a, b);
        c += t1; g = t1 + t2;
        t1 = f + EP1(c) + CH(c, d, e) + sha256_k[i+2] + w[i+2];
        t2 = EP0(g) + MAJ(g, h, a);
        b += t1; f = t1 + t2;
        t1 = e + EP1(b) + CH(b, c, d) + sha256_k[i+3] + w[i+3];
        t2 = EP0(f) + MAJ(f, g, h);
        a += t1; e = t1 + t2;
        t1 = d + EP1(a) + CH(a, b, c) + sha256_k[i+4] + w[i+4];
        t2 = EP0(e) + MAJ(e, f, g);
        h += t1; d = t1 + t2;
        t1 = c + EP1(h) + CH(h, a, b) + sha256_k[i+5] + w[i+5];
        t2 = EP0(d) + MAJ(d, e, f);
        g += t1; c = t1 + t2;
        t1 = b + EP1(g) + CH(g, h, a) + sha256_k[i+6] + w[i+6];
        t2 = EP0(c) + MAJ(c, d, e);
        f += t1; b = t1 + t2;
        t1 = a + EP1(f) + CH(f, g, h) + sha256_k[i+7] + w[i+7];
        t2 = EP0(b) + MAJ(b, c, d);
        e += t1; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha256_block(uint32_t st[8], const uint8_t *p)
{
    uint32_t blk[16];
    int i;

    for (i = 0; i < 16; i++)
        blk[i] = ((uint32_t)p[4 * i] << 24) |
                 ((uint32_t)p[4 * i + 1] << 16) |
                 ((uint32_t)p[4 * i + 2] << 8) |
                 (uint32_t)p[4 * i + 3];
    sha256_core(st, blk);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

BENC_API void benc_sha256_init(benc_sha256_ctx *c)
{
    memcpy(c->h, sha256_iv, sizeof c->h);
    c->total = 0;
    c->blen = 0;
}

BENC_API void benc_sha256_update(benc_sha256_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    c->total += len;
    if (c->blen) {
        size_t take = 64 - c->blen;
        if (take > len)
            take = len;
        memcpy(c->buf + c->blen, p, take);
        c->blen += take;
        p += take;
        len -= take;
        if (c->blen < 64)
            return;
        sha256_block(c->h, c->buf);
        c->blen = 0;
    }
    while (len >= 64) {
        sha256_block(c->h, p);
        p += 64;
        len -= 64;
    }
    if (len) {
        memcpy(c->buf, p, len);
        c->blen = len;
    }
}

BENC_API void benc_sha256_final(benc_sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->total * 8u;
    int i;

    c->buf[c->blen++] = 0x80;
    if (c->blen > 56) {
        memset(c->buf + c->blen, 0, 64 - c->blen);
        sha256_block(c->h, c->buf);
        c->blen = 0;
    }
    memset(c->buf + c->blen, 0, 56 - c->blen);
    for (i = 0; i < 8; i++)
        c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_block(c->h, c->buf);
    for (i = 0; i < 8; i++)
        put_be32(out + 4 * i, c->h[i]);
    benc_wipe(c, sizeof *c);
}

/* HMAC-SHA256 */
BENC_API void benc_hmac_init(benc_hmac_ctx *h, const uint8_t *key, size_t keylen)
{
    uint8_t k[64], pad[64];
    size_t i;

    memset(k, 0, sizeof k);
    if (keylen > 64) {
        benc_sha256_ctx t;
        benc_sha256_init(&t);
        benc_sha256_update(&t, key, keylen);
        benc_sha256_final(&t, k);
    } else if (keylen) {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++)
        pad[i] = (uint8_t)(k[i] ^ 0x36);
    benc_sha256_init(&h->in);
    benc_sha256_update(&h->in, pad, 64);
    for (i = 0; i < 64; i++)
        pad[i] = (uint8_t)(k[i] ^ 0x5c);
    memcpy(h->ost, sha256_iv, sizeof h->ost);
    sha256_block(h->ost, pad);
    benc_wipe(k, sizeof k);
    benc_wipe(pad, sizeof pad);
}

BENC_API void benc_hmac_update(benc_hmac_ctx *h, const void *data, size_t len)
{
    benc_sha256_update(&h->in, data, len);
}

BENC_API void benc_hmac_final(benc_hmac_ctx *h, uint8_t out[32])
{
    uint8_t ih[32];
    benc_sha256_ctx o;

    benc_sha256_final(&h->in, ih);
    memcpy(o.h, h->ost, sizeof o.h);
    o.total = 64;
    o.blen = 0;
    benc_sha256_update(&o, ih, 32);
    benc_sha256_final(&o, out);
    benc_wipe(ih, sizeof ih);
    benc_wipe(h, sizeof *h);
}

/* PBKDF2-HMAC-SHA256 */
BENC_API void benc_pbkdf2_sha256_progress(const uint8_t *pw, size_t pwlen,
                                  const uint8_t *salt, size_t saltlen,
                                  unsigned long iters, uint8_t *out, size_t outlen,
                                  benc_pbkdf2_progress_fn cb, void *pctx)
{
    benc_hmac_ctx base, h;
    uint32_t blk[16], u[8], t[8], st[8];
    uint8_t  tmp[32], ctr[4];
    uint64_t total = (uint64_t)iters * ((outlen + 31) / 32), done = 0;
    uint32_t block = 1;
    size_t off = 0;
    int k;

    benc_hmac_init(&base, pw, pwlen);
    if (cb)
        cb(pctx, 0, total);

    while (off < outlen) {
        unsigned long it;
        size_t take = outlen - off;

        ctr[0] = (block >> 24) & 0xff;
        ctr[1] = (block >> 16) & 0xff;
        ctr[2] = (block >> 8) & 0xff;
        ctr[3] = block & 0xff;
        h = base;
        benc_hmac_update(&h, salt, saltlen);
        benc_hmac_update(&h, ctr, 4);
        benc_hmac_final(&h, tmp);
        for (k = 0; k < 8; k++)
            t[k] = u[k] = ((uint32_t)tmp[4 * k] << 24) |
                         ((uint32_t)tmp[4 * k + 1] << 16) |
                         ((uint32_t)tmp[4 * k + 2] << 8) |
                         (uint32_t)tmp[4 * k + 3];

        for (k = 8; k < 15; k++)
            blk[k] = 0;
        blk[8] = 0x80000000u;
        blk[15] = (64u + 32u) * 8u;

        for (it = 1; it < iters; it++) {
            memcpy(blk, u, 32);
            memcpy(st, base.in.h, 32);
            sha256_core(st, blk);
            memcpy(blk, st, 32);
            memcpy(st, base.ost, 32);
            sha256_core(st, blk);
            for (k = 0; k < 8; k++) {
                u[k] = st[k];
                t[k] ^= st[k];
            }
            if (cb && (it & 127u) == 0)
                cb(pctx, done + it, total);
        }
        done += iters;
        for (k = 0; k < 8; k++)
            put_be32(tmp + 4 * k, t[k]);
        if (take > 32)
            take = 32;
        memcpy(out + off, tmp, take);
        off += take;
        block++;
    }
    if (cb)
        cb(pctx, total, total);
    benc_wipe(&base, sizeof base);
    benc_wipe(&h, sizeof h);
    benc_wipe(blk, sizeof blk);
    benc_wipe(u, sizeof u);
    benc_wipe(t, sizeof t);
    benc_wipe(st, sizeof st);
    benc_wipe(tmp, sizeof tmp);
}

BENC_API void benc_pbkdf2_sha256(const uint8_t *pw, size_t pwlen,
                                  const uint8_t *salt, size_t saltlen,
                                  unsigned long iters, uint8_t *out, size_t outlen,
                                  void *progress)
{
    (void)progress;
    benc_pbkdf2_sha256_progress(pw, pwlen, salt, saltlen, iters, out, outlen,
                                NULL, NULL);
}

/* HKDF-SHA256 */
BENC_API int benc_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                               const uint8_t *salt, size_t salt_len,
                               const uint8_t *info, size_t info_len,
                               uint8_t *okm, size_t okm_len)
{
    benc_hmac_ctx base;
    uint8_t prk[32];
    uint8_t t[32];
    size_t off = 0;
    uint8_t counter = 1;

    if (okm_len > 255 * 32)
        return -1;

    benc_hmac_init(&base, salt, salt_len);
    benc_hmac_update(&base, ikm, ikm_len);
    benc_hmac_final(&base, prk);

    while (off < okm_len) {
        benc_hmac_ctx h;
        size_t take;

        benc_hmac_init(&h, prk, 32);
        if (off > 0)
            benc_hmac_update(&h, t, 32);
        benc_hmac_update(&h, info, info_len);
        benc_hmac_update(&h, &counter, 1);
        benc_hmac_final(&h, t);

        take = okm_len - off;
        if (take > 32)
            take = 32;
        memcpy(okm + off, t, take);
        off += take;
        counter++;
    }

    benc_wipe(prk, sizeof prk);
    benc_wipe(t, sizeof t);
    benc_wipe(&base, sizeof base);
    return 0;
}

/* ChaCha20 */
#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d)                                  \
    do {                                                \
        a += b; d ^= a; d = ROTL32(d, 16);              \
        c += d; b ^= c; b = ROTL32(b, 12);              \
        a += b; d ^= a; d = ROTL32(d, 8);               \
        c += d; b ^= c; b = ROTL32(b, 7);               \
    } while (0)

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

BENC_API void benc_chacha20_block(uint32_t out[16], const uint32_t in[16])
{
    uint32_t x0 = in[0], x1 = in[1], x2 = in[2], x3 = in[3];
    uint32_t x4 = in[4], x5 = in[5], x6 = in[6], x7 = in[7];
    uint32_t x8 = in[8], x9 = in[9], x10 = in[10], x11 = in[11];
    uint32_t x12 = in[12], x13 = in[13], x14 = in[14], x15 = in[15];
    int i;

    for (i = 0; i < 10; i++) {
        QR(x0, x4, x8,  x12);
        QR(x1, x5, x9,  x13);
        QR(x2, x6, x10, x14);
        QR(x3, x7, x11, x15);
        QR(x0, x5, x10, x15);
        QR(x1, x6, x11, x12);
        QR(x2, x7, x8,  x13);
        QR(x3, x4, x9,  x14);
    }
    out[0] = x0 + in[0];   out[1] = x1 + in[1];   out[2] = x2 + in[2];
    out[3] = x3 + in[3];   out[4] = x4 + in[4];   out[5] = x5 + in[5];
    out[6] = x6 + in[6];   out[7] = x7 + in[7];   out[8] = x8 + in[8];
    out[9] = x9 + in[9];   out[10] = x10 + in[10]; out[11] = x11 + in[11];
    out[12] = x12 + in[12]; out[13] = x13 + in[13]; out[14] = x14 + in[14];
    out[15] = x15 + in[15];
}

BENC_API void benc_chacha20_init(benc_chacha20_ctx *c, const uint8_t key[32], const uint8_t nonce[8])
{
    int i;

    c->st[0] = 0x61707865u; c->st[1] = 0x3320646eu;
    c->st[2] = 0x79622d32u; c->st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
        c->st[4 + i] = le32(key + 4 * i);
    c->st[12] = 0;
    c->st[13] = 0;
    c->st[14] = le32(nonce);
    c->st[15] = le32(nonce + 4);
    c->pos = 64;
}

BENC_API void benc_chacha20_xor(benc_chacha20_ctx *c, uint8_t *d, size_t n)
{
    uint32_t x[16];
    int i;

    /* partial keystream buffer first */
    while (n && c->pos < 64) {
        *d++ ^= c->ks[c->pos++];
        n--;
    }
    /* full blocks: encrypt directly from the state words */
    while (n >= 64) {
        benc_chacha20_block(x, c->st);
        c->st[12]++;
        if (c->st[12] == 0)
            c->st[13]++;
        for (i = 0; i < 16; i++) {
            uint32_t v = x[i];
            d[4 * i + 0] ^= (uint8_t)(v & 0xff);
            d[4 * i + 1] ^= (uint8_t)((v >> 8) & 0xff);
            d[4 * i + 2] ^= (uint8_t)((v >> 16) & 0xff);
            d[4 * i + 3] ^= (uint8_t)((v >> 24) & 0xff);
        }
        d += 64;
        n -= 64;
        c->pos = 64;
    }
    /* final partial block: generate a fresh keystream block */
    if (n) {
        benc_chacha20_block(x, c->st);
        c->st[12]++;
        if (c->st[12] == 0)
            c->st[13]++;
        for (i = 0; i < 16; i++) {
            uint32_t v = x[i];
            c->ks[4 * i + 0] = (uint8_t)(v & 0xff);
            c->ks[4 * i + 1] = (uint8_t)((v >> 8) & 0xff);
            c->ks[4 * i + 2] = (uint8_t)((v >> 16) & 0xff);
            c->ks[4 * i + 3] = (uint8_t)((v >> 24) & 0xff);
        }
        c->pos = 0;
        while (n--)
            *d++ ^= c->ks[c->pos++];
    }
    benc_wipe(x, sizeof x);
}

/* Constant-time comparison */
BENC_API int benc_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;

    for (i = 0; i < n; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}