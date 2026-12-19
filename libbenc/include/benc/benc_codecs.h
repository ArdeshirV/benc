#ifndef BENC_CODECS_H
#define BENC_CODECS_H

#include "benc.h"

/* Progress callback is defined in benc.h as benc_progress_fn */

BENC_API int benc_lzma2_encode(const char *src, const char *dst, int preset, int threads,
                      benc_progress_fn cb, void *cb_ctx);
BENC_API int benc_lzma2_decode(const char *src, const char *dst,
                      benc_progress_fn cb, void *cb_ctx);
BENC_API int benc_zstd_encode(const char *src, const char *dst, int level, int threads,
                     benc_progress_fn cb, void *cb_ctx);
BENC_API int benc_zstd_decode(const char *src, const char *dst,
                     benc_progress_fn cb, void *cb_ctx);

#endif
