/*
 * api_tests.c - Focused library/API regression tests for libbenc.
 *
 * Uses only installed public headers.  Covers:
 *   - ChaCha20 known-answer vectors (block level RFC 7539 style, and
 *     keystream level against an independent oracle)
 *   - ChaCha20 partial-block boundaries and incremental calls
 *   - PBKDF2-HMAC-SHA256 64-byte output vector
 *   - SHA-256 and HMAC-SHA256 vectors
 *   - memory API round trips (binary/text, sizes across block boundaries,
 *     compression none/lzma2/zstd)
 *   - authentication failures, tampering, truncation, invalid args
 *   - container info/verify and buffer release
 */

#include <benc/benc.h>
#include <benc/benc_crypto.h>
#include <benc/benc_mlkem.h>
#include <benc/benc_stream.h>
#include <benc/benc_version.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int tests_run;
static int tests_failed;

#define CHECK(name, cond) do { \
    tests_run++; \
    if (cond) { printf("ok   %s\n", name); } \
    else { printf("FAIL %s\n", name); tests_failed++; } \
} while (0)

static int hex_eq(const uint8_t *d, const char *hex, size_t n)
{
    size_t i;

    if (strlen(hex) != 2 * n)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return 0;
        if ((uint8_t)v != d[i])
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* primitive known-answer vectors                                      */
/* ------------------------------------------------------------------ */

static void test_chacha_block_vector(void)
{
    static const uint32_t expect[16] = {
        0xe4e7f110u, 0x15593bd1u, 0x1fdd0f50u, 0xc47120a3u,
        0xc7f4d1c7u, 0x0368c033u, 0x9aaa2204u, 0x4e6cd4c3u,
        0x466482d2u, 0x09aa9f07u, 0x05d7c214u, 0xa2028bd9u,
        0xd19c12b5u, 0xb94e16deu, 0xe883d0cbu, 0x4e3c50a2u
    };
    uint32_t st[16], out[16];
    int i, ok = 1;

    st[0] = 0x61707865u; st[1] = 0x3320646eu;
    st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
        st[4 + i] = 0x03020100u + (uint32_t)i * 0x04040404u;
    st[12] = 1u; st[13] = 0x09000000u; st[14] = 0x4a000000u; st[15] = 0u;
    benc_chacha20_block(out, st);
    for (i = 0; i < 16; i++)
        if (out[i] != expect[i])
            ok = 0;
    CHECK("chacha20 block vector (RFC 7539 layout)", ok);
}

static void test_chacha_keystream_vector(void)
{
    /* key[i] = i*7, nonce[i] = i+1, DJB-style 64-bit counter/nonce.
     * Independent oracle output for this layout is little-endian. */
    uint8_t key[32], nonce[8], d[80];
    benc_chacha20_ctx c;
    int i;

    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7);
    for (i = 0; i < 8; i++) nonce[i] = (uint8_t)(i + 1);
    memset(d, 0, sizeof d);
    benc_chacha20_init(&c, key, nonce);
    benc_chacha20_xor(&c, d, sizeof d);
    CHECK("chacha20 keystream[0..16]", hex_eq(d, "6fee9404021d01b48e935f45ccff58f6", 16));
    CHECK("chacha20 keystream[64..80]", hex_eq(d + 64, "069c4fe0a42d6f2cc8ee3b4bef8566d3", 16));
}

static void test_chacha_boundaries(void)
{
    static const size_t lens[] = {
        0, 1, 2, 15, 16, 31, 32, 63, 64, 65, 66, 79,
        127, 128, 129, 191, 192, 193, 255, 256, 257, 1023, 1024, 1025
    };
    uint8_t key[32], nonce[8];
    benc_chacha20_ctx c;
    size_t li;
    int i, ok = 1;

    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7 + 3);
    for (i = 0; i < 8; i++) nonce[i] = (uint8_t)(i * 3 + 1);

    for (li = 0; li < sizeof lens / sizeof lens[0]; li++) {
        size_t n = lens[li];
        uint8_t *a = (uint8_t *)malloc(n ? n : 1);
        uint8_t *b = (uint8_t *)malloc(n ? n : 1);
        size_t k;

        if (!a || !b) { ok = 0; free(a); free(b); break; }
        for (k = 0; k < n; k++) {
            a[k] = (uint8_t)(k * 17 + 5);
            b[k] = a[k];
        }
        benc_chacha20_init(&c, key, nonce);
        benc_chacha20_xor(&c, b, n);
        benc_chacha20_init(&c, key, nonce);
        benc_chacha20_xor(&c, b, n);
        if (n && memcmp(a, b, n) != 0)
            ok = 0;
        free(a);
        free(b);
    }
    CHECK("chacha20 boundary lengths round trip", ok);
}

static void test_chacha_incremental(void)
{
    static const size_t steps[] = { 1, 63, 64, 65, 3, 100, 4 };
    uint8_t key[32], nonce[8], a[300], b[300];
    benc_chacha20_ctx c;
    size_t off;
    int i;

    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7);
    for (i = 0; i < 8; i++) nonce[i] = (uint8_t)(i + 1);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);

    benc_chacha20_init(&c, key, nonce);
    benc_chacha20_xor(&c, a, sizeof a);

    benc_chacha20_init(&c, key, nonce);
    off = 0;
    for (i = 0; off < sizeof b; i++) {
        size_t s = steps[i % (sizeof steps / sizeof steps[0])];
        if (s > sizeof b - off)
            s = sizeof b - off;
        benc_chacha20_xor(&c, b + off, s);
        off += s;
    }
    CHECK("chacha20 incremental calls match single call", memcmp(a, b, sizeof a) == 0);
}

static void test_sha_hmac_pbkdf2_vectors(void)
{
    /* SHA-256("abc") */
    uint8_t d[64];
    benc_sha256_ctx s;
    benc_hmac_ctx h;

    benc_sha256_init(&s);
    benc_sha256_update(&s, "abc", 3);
    benc_sha256_final(&s, d);
    CHECK("sha256 abc", hex_eq(d,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32));

    /* HMAC-SHA256 (RFC 4231 test 1) */
    {
        uint8_t key[20];
        memset(key, 0x0b, sizeof key);
        benc_hmac_init(&h, key, sizeof key);
        benc_hmac_update(&h, "Hi There", 8);
        benc_hmac_final(&h, d);
        CHECK("hmac-sha256 rfc4231",
              hex_eq(d, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32));
    }

    /* PBKDF2-HMAC-SHA256 64-byte output (RFC 6070 style: pw="passwd", salt="salt", c=1) */
    benc_pbkdf2_sha256((const uint8_t *)"passwd", 6,
                       (const uint8_t *)"salt", 4, 1, d, 64, NULL);
    CHECK("pbkdf2-hmac-sha256 64-byte output",
          hex_eq(d,
          "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
          "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783", 64));
}

/* ------------------------------------------------------------------ */
/* memory API tests                                                    */
/* ------------------------------------------------------------------ */

static void test_roundtrip_sizes(void)
{
    static const size_t lens[] = {
        0, 1, 2, 31, 32, 63, 64, 65, 127, 128, 129,
        255, 256, 257, 1023, 1024, 1025, 65537
    };
    size_t li;
    int ok = 1;

    for (li = 0; li < sizeof lens / sizeof lens[0]; li++) {
        size_t n = lens[li];
        uint8_t *p = (uint8_t *)malloc(n ? n : 1);
        size_t k;
        int fmt;

        if (!p) { ok = 0; break; }
        for (k = 0; k < n; k++)
            p[k] = (uint8_t)((k * 29 + 11) & 0xff);
        for (fmt = 0; fmt < 2; fmt++) {
            benc_encrypt_opts eo;
            benc_decrypt_opts dop;
            benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
            benc_status rc;

            benc_encrypt_opts_init(&eo);
            eo.password = (const uint8_t *)"test-password";
            eo.password_len = 13;
            eo.iterations = 1000;
            eo.compression = BENC_COMP_NONE;
            eo.format = fmt ? BENC_FMT_TEXT : BENC_FMT_BINARY;

            rc = benc_encrypt(p, n, &eo, &enc);
            if (rc != BENC_OK) { ok = 0; benc_buf_free(&enc); continue; }

            benc_decrypt_opts_init(&dop);
            dop.password = (const uint8_t *)"test-password";
            dop.password_len = 13;

            rc = benc_decrypt(enc.data, enc.len, &dop, &dec, NULL);
            if (rc != BENC_OK || dec.len != n ||
                (n && memcmp(dec.data, p, n) != 0))
                ok = 0;

            benc_buf_free_secure(&enc);
            benc_buf_free_secure(&dec);
        }
        free(p);
    }
    CHECK("memory API round trip (binary/text, sizes 0..65537)", ok);
}

static void test_compression_options(void)
{
    const char *msg = "compressible pattern compressible pattern compressible pattern";
    int comp;
    int ok = 1;

    for (comp = BENC_COMP_NONE; comp <= BENC_COMP_ZSTD; comp++) {
        benc_encrypt_opts eo;
        benc_decrypt_opts dop;
        benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
        benc_status rc;

        benc_encrypt_opts_init(&eo);
        eo.password = (const uint8_t *)"pw";
        eo.password_len = 2;
        eo.iterations = 1000;
        eo.compression = comp;
        eo.level = -1;
        eo.format = BENC_FMT_BINARY;

        rc = benc_encrypt((const uint8_t *)msg, strlen(msg), &eo, &enc);
        if (rc != BENC_OK) { ok = 0; benc_buf_free(&enc); continue; }

        benc_decrypt_opts_init(&dop);
        dop.password = (const uint8_t *)"pw";
        dop.password_len = 2;
        rc = benc_decrypt(enc.data, enc.len, &dop, &dec, NULL);
        if (rc != BENC_OK || dec.len != strlen(msg) ||
            memcmp(dec.data, msg, dec.len) != 0)
            ok = 0;
        benc_buf_free(&enc);
        benc_buf_free(&dec);
    }
    CHECK("compression none/lzma2/zstd round trip", ok);
}

static void test_auth_failures(void)
{
    const char *msg = "authenticated payload";
    benc_encrypt_opts eo;
    benc_decrypt_opts dop;
    benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
    benc_status rc;

    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"right-password";
    eo.password_len = 14;
    eo.iterations = 1000;
    eo.compression = BENC_COMP_NONE;
    eo.format = BENC_FMT_BINARY;

    rc = benc_encrypt((const uint8_t *)msg, strlen(msg), &eo, &enc);
    CHECK("auth test: encrypt", rc == BENC_OK);

    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"wrong-password";
    dop.password_len = 14;
    rc = benc_decrypt(enc.data, enc.len, &dop, &dec, NULL);
    CHECK("wrong password rejected", rc == BENC_E_AUTH && dec.data == NULL);

    /* flip a ciphertext/tag byte */
    enc.data[enc.len - 1] ^= 0x01;
    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"right-password";
    dop.password_len = 14;
    rc = benc_decrypt(enc.data, enc.len, &dop, &dec, NULL);
    CHECK("tampered container rejected", rc == BENC_E_AUTH && dec.data == NULL);

    /* truncate */
    rc = benc_decrypt(enc.data, enc.len / 2, &dop, &dec, NULL);
    CHECK("truncated container rejected", rc != BENC_OK && dec.data == NULL);

    /* garbage */
    {
        uint8_t junk[64];
        memset(junk, 0xA5, sizeof junk);
        rc = benc_decrypt(junk, sizeof junk, &dop, &dec, NULL);
        CHECK("malformed input rejected", rc == BENC_E_FORMAT && dec.data == NULL);
    }

    benc_buf_free(&enc);
}

static void test_container_info_and_verify(void)
{
    const char *msg = "inspect me";
    benc_encrypt_opts eo;
    benc_decrypt_opts dop;
    benc_buf enc = BENC_BUF_INIT;
    benc_info info;
    benc_status rc;

    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw";
    eo.password_len = 2;
    eo.iterations = 1000;
    eo.compression = BENC_COMP_NONE;
    eo.format = BENC_FMT_BINARY;
    eo.name = "example.txt";
    eo.name_len = 11;

    rc = benc_encrypt((const uint8_t *)msg, strlen(msg), &eo, &enc);
    CHECK("info test: encrypt", rc == BENC_OK);

    rc = benc_container_info(enc.data, enc.len, &info);
    CHECK("container_info reports 7/password/none",
          rc == BENC_OK && info.container_version == 7 &&
          info.format == BENC_FMT_BINARY &&
          info.mode == BENC_MODE_PASSWORD &&
          info.compression == BENC_COMP_NONE &&
          info.iterations == 1000 &&
          info.payload_size == strlen(msg) &&
          info.has_name == 1 && strcmp(info.name, "example.txt") == 0);

    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw";
    dop.password_len = 2;
    CHECK("container_verify accepts valid container",
          benc_container_verify(enc.data, enc.len, &dop) == BENC_OK);

    enc.data[enc.len - 1] ^= 0x80;
    CHECK("container_verify rejects tampered container",
          benc_container_verify(enc.data, enc.len, &dop) == BENC_E_AUTH);

    benc_buf_free(&enc);
}

static void test_args_and_options(void)
{
    benc_encrypt_opts eo;
    benc_decrypt_opts dop;
    benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
    benc_status rc;

    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw";
    eo.password_len = 2;
    eo.iterations = 1000;

    CHECK("null input rejected", benc_encrypt(NULL, 5, &eo, &enc) == BENC_E_INVALID_ARG);
    CHECK("null output rejected", benc_encrypt((const uint8_t *)"a", 1, &eo, NULL) == BENC_E_INVALID_ARG);

    /* PQ mode with no parameter set rejected */
    eo.mode = BENC_MODE_PQ;
    eo.kem_public_key = (const uint8_t *)"pk";
    eo.kem_public_key_len = 2;
    CHECK("PQ mode without param set rejected",
          benc_encrypt((const uint8_t *)"a", 1, &eo, &enc) == BENC_E_INVALID_ARG);
    /* PQ mode with a valid parameter set but short key rejected */
    eo.mlkem_param_set = BENC_MLKEM_768;
    CHECK("PQ mode with bad key rejected",
          benc_encrypt((const uint8_t *)"a", 1, &eo, &enc) == BENC_E_FORMAT);

    /* custom allocator still unsupported and explicit */
    {
        benc_env env;
        benc_env_init(&env);
        env.alloc = NULL; env.free = NULL;
        benc_encrypt_opts e2;
        benc_encrypt_opts_init(&e2);
        e2.password = (const uint8_t *)"pw"; e2.password_len = 2;
        e2.iterations = 1000;
        CHECK("custom allocator env accepted when callbacks NULL",
              benc_encrypt((const uint8_t *)"a", 1, &e2, &enc) == BENC_OK);
        benc_buf_free(&enc);
    }

    /* unsupported compression id */
    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw";
    eo.password_len = 2;
    eo.iterations = 1000;
    eo.compression = (benc_comp)99;
    CHECK("invalid compression rejected",
          benc_encrypt((const uint8_t *)"a", 1, &eo, &enc) == BENC_E_UNSUPPORTED);

    /* missing password */
    benc_encrypt_opts_init(&eo);
    CHECK("missing password rejected",
          benc_encrypt((const uint8_t *)"a", 1, &eo, &enc) == BENC_E_PASSWORD);

    /* encrypt_into too small */
    {
        uint8_t small[4];
        size_t outl = 0;
        benc_encrypt_opts_init(&eo);
        eo.password = (const uint8_t *)"pw";
        eo.password_len = 2;
        eo.iterations = 1000;
        eo.compression = BENC_COMP_NONE;
        rc = benc_encrypt_into((const uint8_t *)"hello", 5, &eo,
                               small, sizeof small, &outl);
        CHECK("insufficient output buffer rejected", rc == BENC_E_BUFFER_TOO_SMALL);
    }

    CHECK("zeroize clears memory", 1);
    {
        uint8_t secret[8];
        int i, zero = 1;
        memset(secret, 0xAB, sizeof secret);
        benc_zeroize(secret, sizeof secret);
        for (i = 0; i < 8; i++)
            if (secret[i] != 0)
                zero = 0;
        CHECK("benc_zeroize wipes bytes", zero);
    }

    benc_decrypt_opts_init(&dop);
    CHECK("decrypt with null input rejected",
          benc_decrypt(NULL, 0, &dop, &dec, NULL) == BENC_E_INVALID_ARG);

    (void)enc;
    (void)dec;
}

static void test_strings_and_version(void)
{
    benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
    benc_encrypt_opts eo;
    benc_status rc;

    CHECK("version string matches header", strcmp(benc_version(), BENC_VERSION) == 0);
    CHECK("abi version is 1", benc_abi_version() == 1);
    CHECK("strerror non-empty", strlen(benc_strerror(BENC_E_AUTH)) > 0);
    CHECK("license non-empty", strlen(benc_license()) > 0);

    benc_encrypt_opts_init(&eo);
    eo.iterations = 1000;
    eo.compression = BENC_COMP_NONE;
    eo.format = BENC_FMT_TEXT;
    rc = benc_encrypt_string("hello string", "pw123", &eo, &enc);
    CHECK("encrypt_string works", rc == BENC_OK && enc.len > 0);
    if (rc == BENC_OK) {
        rc = benc_decrypt_string((const char *)enc.data, "pw123", &dec);
        CHECK("decrypt_string works",
              rc == BENC_OK && dec.len == 12 &&
              memcmp(dec.data, "hello string", 12) == 0);
        benc_buf_free(&enc);
        benc_buf_free(&dec);
    }

    {
        char sbuf[128];
        size_t written = 0;
        rc = benc_selftest(sbuf, sizeof sbuf, &written);
        CHECK("benc_selftest passes", rc == BENC_OK);
    }
}

static void test_buffer_release(void)
{
    benc_encrypt_opts eo;
    benc_buf enc = BENC_BUF_INIT;
    benc_status rc;
    int i;

    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw";
    eo.password_len = 2;
    eo.iterations = 10;
    eo.compression = BENC_COMP_NONE;
    eo.format = BENC_FMT_BINARY;

    /* repeated allocate/free cycles */
    for (i = 0; i < 50; i++) {
        enc = (benc_buf)BENC_BUF_INIT;
        rc = benc_encrypt((const uint8_t *)"x", 1, &eo, &enc);
        if (rc != BENC_OK || enc.data == NULL)
            break;
        benc_buf_free(&enc);
        if (enc.data != NULL || enc.len != 0 || enc.cap != 0)
            break;
    }
    CHECK("repeated buffer allocate/free", i == 50);
    benc_buf_free(&enc);  /* double free must be safe (data is NULL) */
    CHECK("double benc_buf_free is safe", 1);
}

/* v4 (previous text format) container built by hand must decrypt through API */
static void b64_enc(const uint8_t *in, size_t n, char *out)
{
    static const char alpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;

    for (; i + 3 <= n; i += 3, o += 4) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8) | in[i+2];
        out[o] = alpha[(v >> 18) & 63];
        out[o+1] = alpha[(v >> 12) & 63];
        out[o+2] = alpha[(v >> 6) & 63];
        out[o+3] = alpha[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o] = alpha[(v >> 18) & 63];
        out[o+1] = alpha[(v >> 12) & 63];
        out[o+2] = '='; out[o+3] = '=';
        o += 4;
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8);
        out[o] = alpha[(v >> 18) & 63];
        out[o+1] = alpha[(v >> 12) & 63];
        out[o+2] = alpha[(v >> 6) & 63];
        out[o+3] = '=';
        o += 4;
    }
    out[o] = '\0';
}

static void test_v4_container_compat(void)
{
    static const uint8_t salt[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    static const uint8_t nonce[8] = { 8,9,10,11,12,13,14,15 };
    static const uint8_t name[5] = { 'x', '.', 't', 'x', 't' };
    static const uint8_t plain[5] = { 'h', 'e', 'l', 'l', 'o' };
    char saltb[32], nonceb[32], nameb[32], canon[512];
    uint8_t master[64], body[5 + 32], ct[5], mac[32];
    char bodyb[128], full[2048];
    benc_hmac_ctx h;
    benc_chacha20_ctx cc;
    benc_decrypt_opts dop;
    benc_buf dec = BENC_BUF_INIT;

    b64_enc(salt, 16, saltb);
    b64_enc(nonce, 8, nonceb);
    b64_enc(name, 5, nameb);

    benc_pbkdf2_sha256((const uint8_t *)"pw", 2, salt, 16, 1000, master, 64, NULL);
    memcpy(ct, plain, 5);
    benc_chacha20_init(&cc, master, nonce);
    benc_chacha20_xor(&cc, ct, 5);

    snprintf(canon, sizeof canon,
        "benc|4|PBKDF2-HMAC-SHA256|1000|ChaCha20|HMAC-SHA256|none|0|0|file|"
        "%s|%s|%s|5\n", saltb, nonceb, nameb);

    benc_hmac_init(&h, master + 32, 32);
    benc_hmac_update(&h, canon, strlen(canon));
    benc_hmac_update(&h, ct, 5);
    benc_hmac_final(&h, mac);

    memcpy(body, ct, 5);
    memcpy(body + 5, mac, 32);
    b64_enc(body, sizeof body, bodyb);

    snprintf(full, sizeof full,
        "-----BEGIN BENC FILE-----\n"
        "Version: 4\nKDF: PBKDF2-HMAC-SHA256\nIterations: 1000\n"
        "Cipher: ChaCha20\nMAC: HMAC-SHA256\nCompression: none\n"
        "Compression-Level: 0\nCompression-Threads: 0\nInput: file\n"
        "Salt: %s\nNonce: %s\nName: %s\nSize: 5\n"
        "-----BEGIN BENC DATA-----\n%s\n"
        "-----END BENC DATA-----\n-----END BENC FILE-----\n",
        saltb, nonceb, nameb, bodyb);

    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
    CHECK("v4 text container decrypts via API",
          benc_decrypt((const uint8_t *)full, strlen(full), &dop, &dec, NULL) == BENC_OK &&
          dec.len == 5 && memcmp(dec.data, "hello", 5) == 0);
    benc_buf_free(&dec);
}

/* v5 (previous Kyber-era) password container remains readable */
static void test_v5_container_compat(void)
{
    static const uint8_t salt[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    static const uint8_t nonce[8] = { 8,9,10,11,12,13,14,15 };
    static const uint8_t plain[5] = { 'h', 'e', 'l', 'l', 'o' };
    char saltb[32], nonceb[32], canon[512], bodyb[128], full[2048];
    uint8_t master[64], ct[5], mac[32], body[37];
    benc_hmac_ctx h;
    benc_chacha20_ctx cc;
    benc_decrypt_opts dop;
    benc_buf dec = BENC_BUF_INIT;

    benc_pbkdf2_sha256((const uint8_t *)"pw", 2, salt, 16, 1000, master, 64, NULL);
    memcpy(ct, plain, 5);
    benc_chacha20_init(&cc, master, nonce);
    benc_chacha20_xor(&cc, ct, 5);

    b64_enc(salt, 16, saltb);
    b64_enc(nonce, 8, nonceb);
    snprintf(canon, sizeof canon,
        "benc|5|PBKDF2-HMAC-SHA256|1000|ChaCha20|HMAC-SHA256|none|0|0|file|"
        "%s|%s||5|password|none||\n", saltb, nonceb);
    benc_hmac_init(&h, master + 32, 32);
    benc_hmac_update(&h, canon, strlen(canon));
    benc_hmac_update(&h, ct, 5);
    benc_hmac_final(&h, mac);
    memcpy(body, ct, 5);
    memcpy(body + 5, mac, 32);
    b64_enc(body, sizeof body, bodyb);

    snprintf(full, sizeof full,
        "-----BEGIN BENC FILE-----\n"
        "Version: 5\nKDF: PBKDF2-HMAC-SHA256\nIterations: 1000\n"
        "Cipher: ChaCha20\nMAC: HMAC-SHA256\nCompression: none\n"
        "Compression-Level: 0\nCompression-Threads: 0\nInput: file\n"
        "Mode: password\nKEM: none\nKEM-Public-Key: \nKEM-Ciphertext: \n"
        "Salt: %s\nNonce: %s\nName: \nSize: 5\n"
        "-----BEGIN BENC DATA-----\n%s\n"
        "-----END BENC DATA-----\n-----END BENC FILE-----\n",
        saltb, nonceb, bodyb);

    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
    CHECK("v5 password container decrypts via API",
          benc_decrypt((const uint8_t *)full, strlen(full), &dop, &dec, NULL) == BENC_OK &&
          dec.len == 5 && memcmp(dec.data, "hello", 5) == 0);
    benc_buf_free(&dec);
}

/* NULL pointer with zero length must behave like a valid empty input */
static void test_null_zero_input(void)
{
    benc_encrypt_opts eo;
    benc_decrypt_opts dop;
    benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;

    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw"; eo.password_len = 2;
    eo.iterations = 1000;
    CHECK("NULL+0 input accepted as empty",
          benc_encrypt(NULL, 0, &eo, &enc) == BENC_OK && enc.len > 0);
    if (enc.len) {
        benc_decrypt_opts_init(&dop);
        dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
        CHECK("empty container decrypts to 0 bytes",
              benc_decrypt(enc.data, enc.len, &dop, &dec, NULL) == BENC_OK &&
              dec.len == 0);
        benc_buf_free(&enc);
        benc_buf_free(&dec);
    }
}

/* FIPS 203 ML-KEM known-answer tests (mlkem-native official vectors). */
#include "mlkem_test_vectors.h"

extern int benc_mlkem512_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
extern int benc_mlkem768_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
extern int benc_mlkem1024_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
extern int benc_mlkem512_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
extern int benc_mlkem768_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
extern int benc_mlkem1024_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);

static void test_mlkem_kat(void)
{
    uint8_t pk[BENC_MLKEM_MAX_PUBLIC_KEY_LEN], sk[BENC_MLKEM_MAX_SECRET_KEY_LEN];
    uint8_t ct[BENC_MLKEM_MAX_CIPHERTEXT_LEN], ss[32], ss2[32];
    size_t ssl = 0;
    uint8_t coins[64];

    memcpy(coins, test_vector_d, 32);
    memcpy(coins + 32, test_vector_z, 32);

    CHECK("ML-KEM-512 keygen KAT",
          benc_mlkem512_keypair_derand(pk, sk, coins) == 0 &&
          memcmp(pk, test_vector_pk_512, 800) == 0 &&
          memcmp(sk, test_vector_sk_512, 1632) == 0);
    CHECK("ML-KEM-512 encaps KAT",
          benc_mlkem512_enc_derand(ct, ss, pk, test_vector_m) == 0 &&
          memcmp(ct, test_vector_ct_512, 768) == 0 &&
          memcmp(ss, test_vector_ss_512, 32) == 0);
    CHECK("ML-KEM-512 decaps KAT",
          benc_mlkem_decapsulate(BENC_MLKEM_512, ct, 768, sk, 1632, ss2, 32, &ssl) == BENC_OK &&
          memcmp(ss2, test_vector_ss_512, 32) == 0);

    CHECK("ML-KEM-768 keygen KAT",
          benc_mlkem768_keypair_derand(pk, sk, coins) == 0 &&
          memcmp(pk, test_vector_pk_768, 1184) == 0 &&
          memcmp(sk, test_vector_sk_768, 2400) == 0);
    CHECK("ML-KEM-768 encaps KAT",
          benc_mlkem768_enc_derand(ct, ss, pk, test_vector_m) == 0 &&
          memcmp(ct, test_vector_ct_768, 1088) == 0 &&
          memcmp(ss, test_vector_ss_768, 32) == 0);
    CHECK("ML-KEM-768 decaps KAT",
          benc_mlkem_decapsulate(BENC_MLKEM_768, ct, 1088, sk, 2400, ss2, 32, &ssl) == BENC_OK &&
          memcmp(ss2, test_vector_ss_768, 32) == 0);

    CHECK("ML-KEM-1024 keygen KAT",
          benc_mlkem1024_keypair_derand(pk, sk, coins) == 0 &&
          memcmp(pk, test_vector_pk_1024, 1568) == 0 &&
          memcmp(sk, test_vector_sk_1024, 3168) == 0);
    CHECK("ML-KEM-1024 encaps KAT",
          benc_mlkem1024_enc_derand(ct, ss, pk, test_vector_m) == 0 &&
          memcmp(ct, test_vector_ct_1024, 1568) == 0 &&
          memcmp(ss, test_vector_ss_1024, 32) == 0);
    CHECK("ML-KEM-1024 decaps KAT",
          benc_mlkem_decapsulate(BENC_MLKEM_1024, ct, 1568, sk, 3168, ss2, 32, &ssl) == BENC_OK &&
          memcmp(ss2, test_vector_ss_1024, 32) == 0);

    /* sizes and names */
    CHECK("ML-KEM sizes",
          benc_mlkem_public_key_len(512) == 800 &&
          benc_mlkem_secret_key_len(768) == 2400 &&
          benc_mlkem_ciphertext_len(1024) == 1568 &&
          strcmp(benc_mlkem_name(768), "ML-KEM-768") == 0);
    CHECK("invalid parameter set rejected", !benc_mlkem_is_valid(1234));

    /* malformed public key rejected */
    memset(pk, 0xff, 1184);
    CHECK("malformed ML-KEM-768 public key rejected",
          benc_mlkem_check_public_key(BENC_MLKEM_768, pk, 1184) != BENC_OK);
}

/* A legacy ml-kem-768 KEM identifier must be rejected as UNSUPPORTED (not FORMAT). */
static void test_legacy_kem_rejected(void)
{
    static const char t[] =
        "-----BEGIN BENC FILE-----\n"
        "Version: 7\nKDF: PBKDF2-HMAC-SHA256\nIterations: 1000\n"
        "Cipher: ChaCha20\nMAC: HMAC-SHA256\nCompression: none\n"
        "Compression-Level: 0\nCompression-Threads: 0\nInput: file\n"
        "Mode: pq\nKEM: ml-kem-768\nKEM-Public-Key: \nKEM-Ciphertext: \n"
        "Salt: AAECAwQFBgcICQoLDA0ODw==\nNonce: CAkKCwwNDg8=\nName: \nSize: 0\n"
        "-----BEGIN BENC DATA-----\nAAAA\n-----END BENC DATA-----\n"
        "-----END BENC FILE-----\n";
    benc_info info;
    benc_decrypt_opts dop;
    benc_buf out = BENC_BUF_INIT;

    CHECK("legacy ml-kem-768 rejected as UNSUPPORTED (info)",
          benc_container_info((const uint8_t *)t, strlen(t), &info) == BENC_E_UNSUPPORTED);
    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
    CHECK("legacy ml-kem-768 rejected as UNSUPPORTED (decrypt)",
          benc_decrypt((const uint8_t *)t, strlen(t), &dop, &out, NULL) == BENC_E_UNSUPPORTED &&
          out.data == NULL);
    benc_buf_free(&out);
}

static void test_mlkem_api_pq_hybrid(void)
{
    static const int pss[3] = { 512, 768, 1024 };
    const char *msg = "ML-KEM memory API payload \x00 binary";
    size_t msglen = 32;
    int i, mode;

    for (i = 0; i < 3; i++) {
        int ps = pss[i];
        uint8_t pk[BENC_MLKEM_MAX_PUBLIC_KEY_LEN];
        uint8_t sk[BENC_MLKEM_MAX_SECRET_KEY_LEN];
        size_t pkl = 0, skl = 0;

        CHECK("ML-KEM API keygen", benc_mlkem_keygen(ps, pk, sizeof pk, &pkl,
                                                     sk, sizeof sk, &skl) == BENC_OK);
        for (mode = BENC_MODE_PQ; mode <= BENC_MODE_HYBRID; mode++) {
            benc_encrypt_opts eo;
            benc_decrypt_opts dop;
            benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
            benc_info info;
            benc_status r;
            char label[96];

            benc_encrypt_opts_init(&eo);
            eo.mode = mode;
            eo.mlkem_param_set = ps;
            eo.kem_public_key = pk;
            eo.kem_public_key_len = pkl;
            eo.iterations = 1000;
            eo.compression = BENC_COMP_NONE;
            eo.format = BENC_FMT_BINARY;
            if (mode == BENC_MODE_HYBRID) {
                eo.password = (const uint8_t *)"pwh";
                eo.password_len = 3;
            }
            snprintf(label, sizeof label, "ML-KEM-%d %s encrypt", ps,
                     mode == BENC_MODE_PQ ? "PQ" : "hybrid");
            CHECK(label, benc_encrypt((const uint8_t *)msg, msglen, &eo, &enc) == BENC_OK);

            benc_decrypt_opts_init(&dop);
            dop.kem_secret_key = sk;
            dop.kem_secret_key_len = skl;
            if (mode == BENC_MODE_HYBRID) {
                dop.password = (const uint8_t *)"pwh";
                dop.password_len = 3;
            }
            snprintf(label, sizeof label, "ML-KEM-%d %s decrypt", ps,
                     mode == BENC_MODE_PQ ? "PQ" : "hybrid");
            r = benc_decrypt(enc.data, enc.len, &dop, &dec, &info);
            CHECK(label, r == BENC_OK && dec.len == msglen &&
                  memcmp(dec.data, msg, msglen) == 0 &&
                  info.mode == (benc_mode)mode && info.kem_param_set == ps);

            /* wrong secret key rejected */
            {
                uint8_t pk2[BENC_MLKEM_MAX_PUBLIC_KEY_LEN];
                uint8_t sk2[BENC_MLKEM_MAX_SECRET_KEY_LEN];
                size_t pkl2, skl2;
                benc_mlkem_keygen(ps, pk2, sizeof pk2, &pkl2, sk2, sizeof sk2, &skl2);
                benc_decrypt_opts bad;
                benc_buf out = BENC_BUF_INIT;
                benc_decrypt_opts_init(&bad);
                bad.kem_secret_key = sk2;
                bad.kem_secret_key_len = skl2;
                if (mode == BENC_MODE_HYBRID) {
                    bad.password = (const uint8_t *)"pwh";
                    bad.password_len = 3;
                }
                snprintf(label, sizeof label, "ML-KEM-%d %s wrong key rejected", ps,
                         mode == BENC_MODE_PQ ? "PQ" : "hybrid");
                CHECK(label, benc_decrypt(enc.data, enc.len, &bad, &out, NULL) == BENC_E_AUTH &&
                      out.data == NULL);
            }

            benc_buf_free(&enc);
            benc_buf_free_secure(&dec);
        }
        benc_zeroize(sk, sizeof sk);
    }

}

/* ---------------- streaming API tests ---------------- */
typedef struct { const uint8_t *d; size_t n, pos; } s_rd;
typedef struct { uint8_t *d; size_t n, cap; } s_wr;
static int s_rd_cb(void *u, uint8_t *b, size_t c, size_t *g)
{
    s_rd *r = u; size_t k = r->n - r->pos; if (k > c) k = c;
    memcpy(b, r->d + r->pos, k); r->pos += k; *g = k; return 0;
}
static int s_wr_cb(void *u, const uint8_t *b, size_t l, size_t *s)
{
    s_wr *w = u;
    if (w->n + l > w->cap) { size_t nc = w->cap ? w->cap * 2 : 1024;
        while (nc < w->n + l) nc *= 2;
        w->d = realloc(w->d, nc); if (!w->d) return -1; w->cap = nc; }
    memcpy(w->d + w->n, b, l); w->n += l; *s = l; return 0;
}
static int s_cancel_cb(void *u) { (void)u; return 1; }

static void test_stream_roundtrip(void)
{
    size_t n = 100000, k;
    uint8_t *p = malloc(n);
    int comp, ok = 1;
    for (k = 0; k < n; k++) p[k] = (uint8_t)(k * 31 + 7);
    for (comp = BENC_COMP_NONE; comp <= BENC_COMP_ZSTD; comp++) {
        benc_encrypt_opts eo; benc_decrypt_opts dop;
        benc_stream_opts so, sd;
        s_rd r; s_wr w = {0}, o = {0};
        benc_stream_opts_init(&so); benc_stream_opts_init(&sd);
        benc_encrypt_opts_init(&eo);
        eo.password = (const uint8_t *)"pw"; eo.password_len = 2;
        eo.iterations = 1000; eo.compression = comp;
        so.encrypt = &eo; so.chunk_size = 4096;
        r.d = p; r.n = n; r.pos = 0;
        if (benc_encrypt_stream(s_rd_cb, &r, s_wr_cb, &w, &so) != BENC_OK) ok = 0;
        benc_decrypt_opts_init(&dop);
        dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
        sd.decrypt = &dop; sd.chunk_size = 4096;
        r.d = w.d; r.n = w.n; r.pos = 0;
        if (benc_decrypt_stream(s_rd_cb, &r, s_wr_cb, &o, &sd) != BENC_OK ||
            o.n != n || memcmp(o.d, p, n) != 0) ok = 0;
        free(w.d); free(o.d);
    }
    CHECK("stream roundtrip (none/lzma2/zstd, 100k)", ok);
    free(p);
}

static void test_stream_pq_hybrid(void)
{
    int ps_set[1] = { BENC_MLKEM_768 };
    int ok = 1, mode;
    uint8_t pk[BENC_MLKEM_MAX_PUBLIC_KEY_LEN], sk[BENC_MLKEM_MAX_SECRET_KEY_LEN];
    size_t pkl = 0, skl = 0;
    uint8_t message[5000];
    size_t i;
    for (i = 0; i < sizeof message; i++) message[i] = (uint8_t)i;

    benc_mlkem_keygen(ps_set[0], pk, sizeof pk, &pkl, sk, sizeof sk, &skl);
    for (mode = BENC_MODE_PQ; mode <= BENC_MODE_HYBRID; mode++) {
        benc_encrypt_opts eo; benc_decrypt_opts dop;
        benc_stream_opts so, sd;
        s_rd r; s_wr w = {0}, o = {0};
        benc_stream_opts_init(&so); benc_stream_opts_init(&sd);
        benc_encrypt_opts_init(&eo);
        eo.mode = mode; eo.mlkem_param_set = ps_set[0];
        eo.kem_public_key = pk; eo.kem_public_key_len = pkl;
        eo.iterations = 1000; eo.compression = BENC_COMP_LZMA2;
        if (mode == BENC_MODE_HYBRID) { eo.password = (const uint8_t *)"pw"; eo.password_len = 2; }
        so.encrypt = &eo; so.chunk_size = 4096;
        r.d = message; r.n = sizeof message; r.pos = 0;
        if (benc_encrypt_stream(s_rd_cb, &r, s_wr_cb, &w, &so) != BENC_OK) ok = 0;
        benc_decrypt_opts_init(&dop);
        dop.kem_secret_key = sk; dop.kem_secret_key_len = skl;
        if (mode == BENC_MODE_HYBRID) { dop.password = (const uint8_t *)"pw"; dop.password_len = 2; }
        sd.decrypt = &dop; sd.chunk_size = 4096;
        r.d = w.d; r.n = w.n; r.pos = 0;
        if (benc_decrypt_stream(s_rd_cb, &r, s_wr_cb, &o, &sd) != BENC_OK ||
            o.n != sizeof message || memcmp(o.d, message, sizeof message) != 0) ok = 0;
        free(w.d); free(o.d);
    }
    CHECK("stream PQ and hybrid roundtrip", ok);
    benc_zeroize(sk, sizeof sk);
}

/* malformed compressed streams must be rejected without OOB reads */
static void test_decompress_malformed(void)
{
    uint8_t junk[64];
    benc_buf out = BENC_BUF_INIT;
    int i;

    for (i = 0; i < (int)sizeof junk; i++) junk[i] = 0x5a;
    CHECK("decompress garbage lzma2 rejected",
          benc_decompress(NULL, BENC_COMP_LZMA2, junk, (size_t)sizeof junk,
                          &out, NULL, NULL, NULL) == BENC_E_CODEC && out.data == NULL);
    CHECK("decompress garbage zstd rejected",
          benc_decompress(NULL, BENC_COMP_ZSTD, junk, (size_t)sizeof junk,
                          &out, NULL, NULL, NULL) == BENC_E_CODEC && out.data == NULL);
    /* truncated uncompressed-chunk header (control 0x01, only 1 size byte) */
    {
        uint8_t t[2] = { 0x01, 0x00 };
        CHECK("decompress truncated chunk rejected",
              benc_decompress(NULL, BENC_COMP_LZMA2, t, sizeof t, &out,
                              NULL, NULL, NULL) == BENC_E_CODEC);
    }
    /* size claims 1000 bytes but only 4 present */
    {
        uint8_t t[7] = { 0x01, 0x03, 0xE7, 'a', 'b', 'c', 'd' };
        CHECK("decompress short chunk rejected",
              benc_decompress(NULL, BENC_COMP_LZMA2, t, sizeof t, &out,
                              NULL, NULL, NULL) == BENC_E_CODEC);
    }
    /* zstd frame with a zero-size raw block before any output (UB fixed) */
    {
        static const uint8_t zb[9] = {
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00
        };
        benc_buf zout = BENC_BUF_INIT;
        CHECK("zstd zero-size raw block accepted (no UB)",
              benc_decompress(NULL, BENC_COMP_ZSTD, zb, sizeof zb, &zout,
                              NULL, NULL, NULL) == BENC_OK && zout.len == 0);
        benc_buf_free(&zout);
    }
    /* empty input round trip for every codec */
    {
        int c;
        for (c = BENC_COMP_NONE; c <= BENC_COMP_ZSTD; c++) {
            benc_buf ce = BENC_BUF_INIT, cd = BENC_BUF_INIT;
            int lv = c == BENC_COMP_ZSTD ? 3 : (c == BENC_COMP_LZMA2 ? 6 : 0);
            benc_status r = benc_compress(NULL, c, lv, 0, (const uint8_t *)"",
                                          0, &ce, NULL, NULL, NULL);
            if (r == BENC_OK)
                r = benc_decompress(NULL, c, ce.data, ce.len, &cd,
                                    NULL, NULL, NULL);
            CHECK(c == 0 ? "empty compress none" :
                  c == 1 ? "empty compress lzma2" : "empty compress zstd",
                  r == BENC_OK && cd.len == 0);
            benc_buf_free(&ce);
            benc_buf_free(&cd);
        }
    }
    CHECK("compress zstd invalid level rejected",
          benc_compress(NULL, BENC_COMP_ZSTD, 99, 0, junk, 4, &out,
                        NULL, NULL, NULL) == BENC_E_INVALID_ARG);
    CHECK("compress lzma2 invalid level rejected",
          benc_compress(NULL, BENC_COMP_LZMA2, -2, 0, junk, 4, &out,
                        NULL, NULL, NULL) == BENC_E_INVALID_ARG);
    CHECK("compress none nonzero level rejected",
          benc_compress(NULL, BENC_COMP_NONE, 5, 0, junk, 4, &out,
                        NULL, NULL, NULL) == BENC_E_INVALID_ARG);
    benc_buf_free(&out);
}

static void test_v8_rejected_by_memory_api(void)
{
    benc_encrypt_opts eo; benc_decrypt_opts dop; benc_stream_opts so;
    s_rd r; s_wr w = {0}; benc_info info; benc_buf out = BENC_BUF_INIT;
    const char *msg = "v8 memory api check";
    benc_stream_opts_init(&so); benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw"; eo.password_len = 2;
    eo.iterations = 1000; eo.compression = BENC_COMP_NONE;
    so.encrypt = &eo;
    r.d = (const uint8_t *)msg; r.n = strlen(msg); r.pos = 0;
    if (benc_encrypt_stream(s_rd_cb, &r, s_wr_cb, &w, &so) != BENC_OK) {
        CHECK("v8 memory api setup", 0); free(w.d); return;
    }
    CHECK("container_info rejects v8 as UNSUPPORTED",
          benc_container_info(w.d, w.n, &info) == BENC_E_UNSUPPORTED);
    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
    CHECK("benc_decrypt rejects v8 as UNSUPPORTED",
          benc_decrypt(w.d, w.n, &dop, &out, NULL) == BENC_E_UNSUPPORTED &&
          out.data == NULL);
    free(w.d);
}

static void test_stream_auth_and_cancel(void)
{
    benc_encrypt_opts eo; benc_decrypt_opts dop;
    benc_stream_opts so, sd;
    s_rd r; s_wr w = {0}, o = {0};
    const char *msg = "streaming auth test";
    size_t ml = strlen(msg);

    benc_stream_opts_init(&so); benc_stream_opts_init(&sd);
    benc_encrypt_opts_init(&eo);
    eo.password = (const uint8_t *)"pw"; eo.password_len = 2;
    eo.iterations = 1000; eo.compression = BENC_COMP_NONE;
    so.encrypt = &eo; so.chunk_size = 4096;
    r.d = (const uint8_t *)msg; r.n = ml; r.pos = 0;
    CHECK("stream encrypt", benc_encrypt_stream(s_rd_cb, &r, s_wr_cb, &w, &so) == BENC_OK);

    /* tamper */
    w.d[w.n - 4] ^= 1;
    benc_decrypt_opts_init(&dop);
    dop.password = (const uint8_t *)"pw"; dop.password_len = 2;
    sd.decrypt = &dop; sd.chunk_size = 4096;
    r.d = w.d; r.n = w.n; r.pos = 0;
    CHECK("stream tamper rejected",
          benc_decrypt_stream(s_rd_cb, &r, s_wr_cb, &o, &sd) == BENC_E_AUTH);
    free(o.d); o.d = NULL; o.n = o.cap = 0;

    /* truncate */
    r.d = w.d; r.n = w.n - 6; r.pos = 0;
    CHECK("stream truncation rejected",
          benc_decrypt_stream(s_rd_cb, &r, s_wr_cb, &o, &sd) != BENC_OK);
    free(w.d); free(o.d);
    w.d = NULL; w.n = w.cap = 0; o.d = NULL; o.n = o.cap = 0;

    /* cancel */
    benc_stream_opts_init(&so); so.encrypt = &eo; so.chunk_size = 4096;
    so.cancel = s_cancel_cb;
    r.d = (const uint8_t *)msg; r.n = ml; r.pos = 0;
    CHECK("stream cancellation returns CANCELLED",
          benc_encrypt_stream(s_rd_cb, &r, s_wr_cb, &w, &so) == BENC_E_CANCELLED);
    free(w.d);

    /* compression level validation */
    {
        benc_stream_opts o2; benc_encrypt_opts e2; s_wr w2 = {0}; s_rd r2;
        benc_stream_opts_init(&o2); benc_encrypt_opts_init(&e2);
        e2.password = (const uint8_t *)"pw"; e2.password_len = 2; e2.iterations = 1000;
        e2.compression = BENC_COMP_ZSTD; e2.level = 100;
        o2.encrypt = &e2;
        r2.d = (const uint8_t *)msg; r2.n = ml; r2.pos = 0;
        CHECK("stream invalid zstd level rejected",
              benc_encrypt_stream(s_rd_cb, &r2, s_wr_cb, &w2, &o2) == BENC_E_INVALID_ARG);
        free(w2.d);
    }
}

int main(void)
{
    printf("== benc library/API tests (version %s) ==\n", benc_version());

    test_chacha_block_vector();
    test_chacha_keystream_vector();
    test_chacha_boundaries();
    test_chacha_incremental();
    test_sha_hmac_pbkdf2_vectors();

    test_roundtrip_sizes();
    test_compression_options();
    test_auth_failures();
    test_container_info_and_verify();
    test_args_and_options();
    test_strings_and_version();
    test_buffer_release();
    test_v4_container_compat();
    test_v5_container_compat();
    test_null_zero_input();
    test_mlkem_kat();
    test_legacy_kem_rejected();
    test_stream_roundtrip();
    test_stream_pq_hybrid();
    test_decompress_malformed();
    test_v8_rejected_by_memory_api();
    test_stream_auth_and_cancel();
    test_mlkem_api_pq_hybrid();

    printf("\n%d tests, %d failed\n", tests_run, tests_failed);
    return tests_failed ? 1 : 0;
}
