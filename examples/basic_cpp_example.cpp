/*
 * basic_cpp_example.cpp - Basic C++ example using libbenc public API
 *
 * This example demonstrates how to use libbenc as a library
 * from a C++ program.
 */

#include <benc/benc.h>
#include <iostream>
#include <string>
#include <vector>

int main()
{
    const std::string plaintext = "Hello, libbenc from C++!";
    const std::string password = "test password";
    
    benc_encrypt_opts enc_opts;
    benc_decrypt_opts dec_opts;
    benc_buf ciphertext = BENC_BUF_INIT;
    benc_buf plaintext_out = BENC_BUF_INIT;
    benc_status rc;
    
    /* Initialize options */
    benc_encrypt_opts_init(&enc_opts);
    enc_opts.password = reinterpret_cast<const uint8_t *>(password.data());
    enc_opts.password_len = password.size();
    enc_opts.iterations = 1000;  /* Low for fast testing */
    enc_opts.compression = BENC_COMP_NONE;
    enc_opts.format = BENC_FMT_TEXT;
    enc_opts.mode = BENC_MODE_PASSWORD;
    
    benc_decrypt_opts_init(&dec_opts);
    dec_opts.password = reinterpret_cast<const uint8_t *>(password.data());
    dec_opts.password_len = password.size();
    
    std::cout << "Original text: " << plaintext << std::endl;
    
    /* Encrypt */
    rc = benc_encrypt(reinterpret_cast<const uint8_t *>(plaintext.data()), plaintext.size(), &enc_opts, &ciphertext);
    if (rc != BENC_OK) {
        std::cerr << "Encryption failed: " << benc_strerror(rc) << " (code " << rc << ")" << std::endl;
        return 1;
    }
    std::cout << "Encrypted (" << ciphertext.len << " bytes):" << std::endl;
    std::cout.write(reinterpret_cast<const char *>(ciphertext.data), ciphertext.len);
    std::cout << std::endl;
    
    /* Decrypt */
    rc = benc_decrypt(ciphertext.data, ciphertext.len, &dec_opts, &plaintext_out, nullptr);
    if (rc != BENC_OK) {
        std::cerr << "Decryption failed: " << benc_strerror(rc) << " (code " << rc << ")" << std::endl;
        benc_buf_free(&ciphertext);
        return 1;
    }
    std::string decrypted(reinterpret_cast<const char *>(plaintext_out.data), plaintext_out.len);
    std::cout << "Decrypted text: " << decrypted << std::endl;
    
    /* Verify */
    if (decrypted != plaintext) {
        std::cerr << "Round-trip failed: data mismatch" << std::endl;
        benc_buf_free(&ciphertext);
        benc_buf_free(&plaintext_out);
        return 1;
    }
    
    std::cout << "SUCCESS: Round-trip encryption/decryption works!" << std::endl;
    
    benc_buf_free(&ciphertext);
    benc_buf_free(&plaintext_out);
    return 0;
}