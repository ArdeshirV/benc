/*
 * mlkem_example.c - FIPS 203 ML-KEM example using the public API
 *
 * Demonstrates key generation, encapsulation, decapsulation and a
 * post-quantum encrypted memory container with benc_mlkem.h / benc.h.
 */

#include <benc/benc.h>
#include <benc/benc_mlkem.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t msg[] = "Hello from FIPS 203 ML-KEM!";
    uint8_t pk[BENC_MLKEM_MAX_PUBLIC_KEY_LEN];
    uint8_t sk[BENC_MLKEM_MAX_SECRET_KEY_LEN];
    size_t pkl = 0, skl = 0;
    benc_encrypt_opts eo;
    benc_decrypt_opts dop;
    benc_buf enc = BENC_BUF_INIT, dec = BENC_BUF_INIT;
    benc_info info;
    benc_status rc;

    rc = benc_mlkem_keygen(BENC_MLKEM_768, pk, sizeof pk, &pkl,
                           sk, sizeof sk, &skl);
    if (rc != BENC_OK) {
        fprintf(stderr, "keygen failed: %s\n", benc_strerror(rc));
        return 1;
    }
    printf("Generated %s key pair (pk=%zu, sk=%zu bytes)\n",
           benc_mlkem_name(BENC_MLKEM_768), pkl, skl);

    benc_encrypt_opts_init(&eo);
    eo.mode = BENC_MODE_PQ;
    eo.mlkem_param_set = BENC_MLKEM_768;
    eo.kem_public_key = pk;
    eo.kem_public_key_len = pkl;
    eo.iterations = 10000;
    eo.compression = BENC_COMP_LZMA2;
    eo.format = BENC_FMT_BINARY;

    rc = benc_encrypt(msg, sizeof msg, &eo, &enc);
    if (rc != BENC_OK) {
        fprintf(stderr, "encrypt failed: %s\n", benc_strerror(rc));
        benc_zeroize(sk, sizeof sk);
        return 1;
    }
    printf("Encrypted: %zu bytes\n", enc.len);

    benc_decrypt_opts_init(&dop);
    dop.kem_secret_key = sk;
    dop.kem_secret_key_len = skl;

    rc = benc_decrypt(enc.data, enc.len, &dop, &dec, &info);
    if (rc != BENC_OK) {
        fprintf(stderr, "decrypt failed: %s\n", benc_strerror(rc));
        benc_buf_free(&enc);
        benc_zeroize(sk, sizeof sk);
        return 1;
    }
    printf("Decrypted: %.*s (mode=%d, KEM=%s)\n", (int)dec.len,
           (const char *)dec.data, (int)info.mode,
           benc_mlkem_name(info.kem_param_set));

    if (dec.len != sizeof msg || memcmp(dec.data, msg, dec.len) != 0) {
        fprintf(stderr, "round-trip mismatch\n");
        rc = BENC_E_INTERNAL;
    } else {
        printf("SUCCESS: ML-KEM round-trip works!\n");
    }

    benc_buf_free_secure(&enc);
    benc_buf_free_secure(&dec);
    benc_zeroize(sk, sizeof sk);
    return rc == BENC_OK ? 0 : 1;
}
