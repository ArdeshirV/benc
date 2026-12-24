/*
 * basic_c_example.c - Basic C example using libbenc public API
 *
 * This example demonstrates how to use libbenc as a library
 * from a C program.
 */

#include <benc/benc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    const char *plaintext = "Hello, libbenc!";
    const char *password = "test password";
    
    benc_encrypt_opts enc_opts;
    benc_decrypt_opts dec_opts;
    benc_buf ciphertext = BENC_BUF_INIT;
    benc_buf plaintext_out = BENC_BUF_INIT;
    benc_status rc;
    
    /* Initialize options */
    benc_encrypt_opts_init(&enc_opts);
    enc_opts.password = (const uint8_t *)password;
    enc_opts.password_len = strlen(password);
    enc_opts.iterations = 1000;  /* Low for fast testing */
    enc_opts.compression = BENC_COMP_NONE;
    enc_opts.format = BENC_FMT_TEXT;
    enc_opts.mode = BENC_MODE_PASSWORD;
    
    benc_decrypt_opts_init(&dec_opts);
    dec_opts.password = (const uint8_t *)password;
    dec_opts.password_len = strlen(password);
    
    printf("Original text: %s\n", plaintext);
    
    /* Encrypt */
    rc = benc_encrypt((const uint8_t *)plaintext, strlen(plaintext), &enc_opts, &ciphertext);
    if (rc != BENC_OK) {
        fprintf(stderr, "Encryption failed: %s (code %d)\n", benc_strerror(rc), rc);
        return 1;
    }
    printf("Encrypted (%zu bytes):\n%.*s\n", ciphertext.len, (int)ciphertext.len, (char *)ciphertext.data);
    
    /* Decrypt */
    rc = benc_decrypt(ciphertext.data, ciphertext.len, &dec_opts, &plaintext_out, NULL);
    if (rc != BENC_OK) {
        fprintf(stderr, "Decryption failed: %s (code %d)\n", benc_strerror(rc), rc);
        benc_buf_free(&ciphertext);
        return 1;
    }
    printf("Decrypted text: %.*s\n", (int)plaintext_out.len, (char *)plaintext_out.data);
    
    /* Verify */
    if (plaintext_out.len != strlen(plaintext) || memcmp(plaintext_out.data, plaintext, plaintext_out.len) != 0) {
        fprintf(stderr, "Round-trip failed: data mismatch\n");
        benc_buf_free(&ciphertext);
        benc_buf_free(&plaintext_out);
        return 1;
    }
    
    printf("SUCCESS: Round-trip encryption/decryption works!\n");
    
    benc_buf_free(&ciphertext);
    benc_buf_free(&plaintext_out);
    return 0;
}