/* stream_example.c - streaming file encryption with bounded memory (v8). */
#include <benc/benc.h>
#include <benc/benc_stream.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    benc_encrypt_opts eo;
    benc_decrypt_opts dop;
    benc_stream_opts so, sd;
    benc_status rc;
    const char *pw = "correct horse battery staple";

    if (argc != 4) {
        fprintf(stderr, "usage: %s e|d input output\n", argv[0]);
        return 2;
    }
    benc_stream_opts_init(&so);
    benc_stream_opts_init(&sd);
    so.chunk_size = 256 * 1024;

    if (argv[1][0] == 'e') {
        benc_encrypt_opts_init(&eo);
        eo.password = (const uint8_t *)pw;
        eo.password_len = (size_t)strlen(pw);
        eo.iterations = 100000;
        eo.compression = BENC_COMP_LZMA2;
        so.encrypt = &eo;
        rc = benc_encrypt_file(argv[2], argv[3], 1, &so);
    } else {
        benc_decrypt_opts_init(&dop);
        dop.password = (const uint8_t *)pw;
        dop.password_len = (size_t)strlen(pw);
        sd.decrypt = &dop;
        sd.chunk_size = 256 * 1024;
        rc = benc_decrypt_file(argv[2], argv[3], 1, &sd);
    }
    if (rc != BENC_OK) {
        fprintf(stderr, "failed: %s\n", benc_strerror(rc));
        return 1;
    }
    printf("%s: %s -> %s OK\n", argv[1][0] == 'e' ? "encrypted" : "decrypted",
           argv[2], argv[3]);
    return 0;
}
