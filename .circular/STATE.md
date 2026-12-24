# BENC Project State

## Current: v2.1.2 (release complete)
- Branch main; HEAD/remote main = 4dd06cc (v2.1.2 tag c27d5f0; follow-up fix 4dd06cc after tag).
- Versions: libbenc/VERSION 2.1.2, benc_version.h 2.1.2, CMake 2.1.2.
- Container formats: v7 (memory API), v8 (streaming API). v5/v6 password containers
  still readable; legacy Kyber KEM rejected (`BENC_E_UNSUPPORTED`).
- ML-KEM: FIPS 203 ML-KEM-512/768/1024 via vendored mlkem-native v2.1.0.

### Verification
- CLI 155/155; API 86/86; API symbol snapshot 63/63; CTest 2/2.
- ASan/UBSan/leaks clean (API suite, CLI streaming).
- Cross-build 21 targets (compile-only); runtime verified Linux x86_64.

### Latest fixes (v2.1.2 + uncommitted follow-up)
- `--textout`/`-t` with `--stream` rejected (exit 3) on encrypt and decrypt.
- Streaming API validates compression levels (lzma2 0..9, zstd 1..19, none 0).
- Streaming temp output `O_EXCL` 0600 + atomic POSIX rename.
- api_symbols.txt / tests/check_symbols.sh; CI updated.

### Known limitations
- Not FIPS-validated; metadata authenticated not encrypted; decompression cap 1 GiB.
- Non-Linux runtime unverified; dependent-app migration external.
