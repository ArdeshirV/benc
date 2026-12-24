#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * benc_mlkem_all.c - single compilation unit for all three FIPS 203 ML-KEM
 * parameter sets (ML-KEM-512, ML-KEM-768, ML-KEM-1024) from the vendored
 * mlkem-native v2.1.0 implementation.
 *
 * Public symbols are namespaced benc_mlkem{512,768,1024}_*.
 */
#define MLK_CONFIG_FILE "benc_mlkem_config.h"

/* Level-independent code is compiled once (ML-KEM-512 instance). */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
