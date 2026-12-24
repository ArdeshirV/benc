/* BENC configuration for the vendored mlkem-native FIPS 203 implementation. */
#ifndef BENC_MLKEM_CONFIG_H
#define BENC_MLKEM_CONFIG_H

/* Build all three FIPS 203 parameter sets in one multi-level build. */
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NAMESPACE_PREFIX benc_mlkem

/* Use the portable C backend; no native assembly backends. */
#define MLK_CONFIG_NO_ASM

/* Randomness and zeroization provided by BENC. */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#define MLK_CONFIG_CUSTOM_ZEROIZE
#include "benc_mlkem_callbacks.h"

#endif /* BENC_MLKEM_CONFIG_H */
