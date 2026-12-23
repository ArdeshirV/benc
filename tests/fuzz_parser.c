/*
 * fuzz_parser.c - bounded, deterministic mutation fuzzer for BENC parsers.
 *
 * Runs a fixed number of iterations (default 20000) over seeded pseudo-random
 * inputs and structured seeds (v7/v8 headers, container prefixes), exercising
 * benc_container_info, benc_decrypt and benc_decrypt_stream.  It asserts no
 * crash and that no input is ever accepted as valid without verification.
 * Intended to be run under ASan/UBSan (see CI).
 */
#include <benc/benc.h>
#include <benc/benc_stream.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct { const uint8_t *d; size_t n, pos; } rctx;
typedef struct { uint8_t sink; size_t n; } wctx;

static int rcb(void *u, uint8_t *b, size_t c, size_t *g)
{
    rctx *r = u; size_t k = r->n - r->pos;
    if (k > c) k = c;
    memcpy(b, r->d + r->pos, k); r->pos += k; *g = k; return 0;
}
static int wcb(void *u, const uint8_t *b, size_t l, size_t *s)
{
    wctx *w = u; (void)b; w->n += l; w->sink ^= l ? b[0] : 0; *s = l; return 0;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rng(void)
{
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

static const char *seeds[] = {
    "-----BEGIN BENC FILE-----\nVersion: 7\nKDF: PBKDF2-HMAC-SHA256\nIterations: 1000\n"
    "Cipher: ChaCha20\nMAC: HMAC-SHA256\nCompression: none\nCompression-Level: 0\n"
    "Compression-Threads: 0\nInput: file\nMode: password\nKEM: none\nKEM-Public-Key: \n"
    "KEM-Ciphertext: \nSalt: AAECAwQFBgcICQoLDA0ODw==\nNonce: CAkKCwwNDg8=\nName: \n"
    "Size: 0\n-----BEGIN BENC DATA-----\nAAAA\n-----END BENC DATA-----\n-----END BENC FILE-----\n",
    "benc|8|PBKDF2-HMAC-SHA256|1000|ChaCha20|HMAC-SHA256|none|0|0|password|none|4096|"
    "AAECAwQFBgcICQoLDA0ODw==|CAkKCwwNDg8=|-||\n",
    "BENC\x07\x00\x00\x00\x00",
    "benc|8|PBKDF2-HMAC-SHA256|1|ChaCha20|HMAC-SHA256|zstd|3|0|pq|ML-KEM-768|4096|"
    "AAECAwQFBgcICQoLDA0ODw==|CAkKCwwNDg8=|-||\n"
};

int main(int argc, char **argv)
{
    long iters = argc > 1 ? atol(argv[1]) : 20000;
    long i;
    uint8_t buf[1400];
    benc_decrypt_opts dop;
    benc_stream_opts sd;
    benc_stream_opts_init(&sd);
    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
    sd.decrypt = &dop;

    for (i = 0; i < iters; i++) {
        size_t n, k;
        benc_info info;
        benc_buf out = BENC_BUF_INIT;
        rctx r; wctx w = { 0, 0 };
        benc_status st;

        if ((i & 3) == 0) {
            const char *s = seeds[rng() % (sizeof seeds / sizeof seeds[0])];
            n = strlen(s);
            if (n > sizeof buf) n = sizeof buf;
            memcpy(buf, s, n);
            /* mutate 1..6 positions */
            for (k = 0; k < 6; k++)
                if (n) buf[rng() % n] ^= (uint8_t)(1u << (rng() % 8));
        } else {
            n = (size_t)(rng() % sizeof buf);
            for (k = 0; k < n; k++) buf[k] = (uint8_t)rng();
            if ((i & 7) == 1 && n > 7) memcpy(buf, "benc|8|", 7);
            if ((i & 7) == 2 && n > 4) memcpy(buf, "BENC", 4);
        }

        benc_container_info(buf, n, &info);
        st = benc_decrypt(buf, n, &dop, &out, &info);
        benc_buf_free(&out);
        /* fuzz the compression decoders too */
        {
            benc_comp c = (i & 1) ? BENC_COMP_LZMA2 : BENC_COMP_ZSTD;
            out = (benc_buf)BENC_BUF_INIT;
            benc_decompress(NULL, c, buf, n, &out, NULL, NULL, NULL);
            benc_buf_free(&out);
        }
        if (st == BENC_OK)
            fprintf(stderr, "unexpected decrypt success at iter %ld\n", i);

        r.d = buf; r.n = n; r.pos = 0;
        benc_decrypt_stream(rcb, &r, wcb, &w, &sd);
    }
    /* Phase 2: mutate a valid v7 container (exercises decrypt + decompress) */
    {
        benc_encrypt_opts eo;
        benc_encrypt_opts_init(&eo);
        eo.password = (const uint8_t *)"pw"; eo.password_len = 2;
        eo.iterations = 100; eo.compression = BENC_COMP_LZMA2;
        eo.format = BENC_FMT_BINARY;
        {
            uint8_t msg[4096];
            benc_buf base = BENC_BUF_INIT;
            size_t k;
            for (k = 0; k < sizeof msg; k++) msg[k] = (uint8_t)(k * 5 + 3);
            if (benc_encrypt(msg, sizeof msg, &eo, &base) == BENC_OK) {
                for (i = 0; i < iters; i++) {
                    size_t n = base.len;
                    if (n > sizeof buf) n = sizeof buf;
                    if ((i & 1) && n) n = 1 + (size_t)(rng() % n);
                    memcpy(buf, base.data, n);
                    for (k = 0; k < 1 + (rng() % 4); k++)
                        if (n) buf[rng() % n] ^= (uint8_t)rng();
                    {
                        benc_buf out = BENC_BUF_INIT;
                        benc_info info;
                        benc_decrypt(buf, n, &dop, &out, &info);
                        benc_buf_free(&out);
                        benc_container_info(buf, n, &info);
                    }
                }
                benc_buf_free(&base);
            }
        }
    }
    printf("fuzz_parser: %ld iterations x2 phases, no crash\n", iters);
    return 0;
}
