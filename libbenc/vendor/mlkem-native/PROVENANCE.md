# mlkem-native provenance

Vendored from https://github.com/pq-code-package/mlkem-native
tag `v2.1.0` (commit 4d69d6b0358e).

License: Apache-2.0 OR ISC OR MIT (see LICENSE).

Only the library tree `mlkem/` is vendored.  Native assembly backends are
excluded; the portable C backend is used (`MLK_CONFIG_NO_ASM` / no native
backends).  Configuration is supplied by BENC in `benc_mlkem_config.h`.

WARNING: Do not modify files in this directory.  Make BENC-specific changes
through the adapter in `libbenc/src/benc_mlkem.c`.
