#ifndef BENC_TAR_H
#define BENC_TAR_H

#include "benc_export.h"
#include <stdint.h>

/* Minimal built-in tar (create + extract) for directory payloads.
 * No external library or command line tool is used. */

/* Progress callback invoked periodically while tar runs.
 * done/total are byte counts (total may be 0 if unknown).
 * Return non-zero to cancel. */
typedef int (*benc_tar_progress_fn)(uint64_t done, uint64_t total, void *ctx);

BENC_API int benc_tar_create(const char *dir, const char *name, const char *dst,
                    benc_tar_progress_fn cb, void *cb_ctx);
BENC_API int benc_tar_extract(const char *src, const char *dest,
                     benc_tar_progress_fn cb, void *cb_ctx);

#endif
