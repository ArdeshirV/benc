/* benc_stream.h - Streaming and file encryption/decryption API
 *
 * Provides genuine incremental encryption/decryption with bounded memory
 * using the segmented v8 container format.  Plaintext never has to be held
 * in memory in its entirety.
 */
#ifndef BENC_STREAM_H
#define BENC_STREAM_H

#include <stddef.h>
#include <stdint.h>
#include "benc_export.h"
#include "benc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Read callback: fill [buf, buf+cap).  Return 0 and set *got to the number
 * of bytes read (0 means EOF); return a negative value on I/O error.
 * Short reads are allowed. */
typedef int (*benc_stream_read_fn)(void *user, uint8_t *buf, size_t cap,
                                   size_t *got);

/* Write callback: write len bytes from buf.  Return 0 and set *sent to the
 * number of bytes written (may be short); return a negative value on error. */
typedef int (*benc_stream_write_fn)(void *user, const uint8_t *buf,
                                    size_t len, size_t *sent);

/* Optional progress callback: return 0 to continue, non-zero to cancel. */
typedef int (*benc_stream_progress_fn)(void *user, uint64_t done,
                                       uint64_t total);

/* Optional cancellation callback: return non-zero to cancel. */
typedef int (*benc_stream_cancel_fn)(void *user);

typedef struct benc_stream_opts {
    uint32_t struct_size, flags;
    const benc_encrypt_opts *encrypt;   /* used by benc_encrypt_stream */
    const benc_decrypt_opts *decrypt;   /* used by benc_decrypt_stream */
    uint64_t chunk_size;                /* 0 = default (1 MiB), 4 KiB..16 MiB */
    benc_stream_progress_fn progress;
    void *progress_user;
    benc_stream_cancel_fn cancel;
    void *cancel_user;
} benc_stream_opts;

BENC_API void benc_stream_opts_init(benc_stream_opts *o);

/* Encrypt a stream to a version-8 segmented container.  Supported modes:
 * password, PQ and hybrid; compression none/lzma2/zstd (per chunk).
 * Returns BENC_E_CANCELLED if a callback requests cancellation. */
BENC_API benc_status benc_encrypt_stream(benc_stream_read_fn rd, void *rd_user,
                                         benc_stream_write_fn wr, void *wr_user,
                                         const benc_stream_opts *opts);

/* Decrypt a stream produced by benc_encrypt_stream.  Output for each chunk is
 * written only after that chunk's MAC verifies.  A truncated or modified
 * stream returns BENC_E_AUTH or BENC_E_FORMAT. */
BENC_API benc_status benc_decrypt_stream(benc_stream_read_fn rd, void *rd_user,
                                         benc_stream_write_fn wr, void *wr_user,
                                         const benc_stream_opts *opts);

/* File helpers: encrypt/decrypt path-to-path with bounded memory.  On failure
 * no output file is left at out_path.  If force is 0 an existing out_path is
 * rejected with BENC_E_OUTPUT. */
BENC_API benc_status benc_encrypt_file(const char *in_path, const char *out_path,
                                       int force,
                                       const benc_stream_opts *opts);
BENC_API benc_status benc_decrypt_file(const char *in_path, const char *out_path,
                                       int force,
                                       const benc_stream_opts *opts);

#ifdef __cplusplus
}
#endif

#endif /* BENC_STREAM_H */
