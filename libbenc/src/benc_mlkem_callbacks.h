#ifndef BENC_MLKEM_CALLBACKS_H
#define BENC_MLKEM_CALLBACKS_H

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include "src/sys.h"
#include "benc/benc_platform.h"

static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len)
{
    return benc_random(ptr, len) == 0 ? 0 : -1;
}

static MLK_INLINE void mlk_zeroize(void *ptr, size_t len)
{
    benc_wipe(ptr, len);
}

#endif
