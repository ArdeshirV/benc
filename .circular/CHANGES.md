# BENC Project Changes

## Summary
Complete implementation of libbenc public API enabling external C/C++ consumers to use the library independently.

## Files Added

### Source Files
- `libbenc/src/benc_api.c` - Public API implementation (new)
- `libbenc/src/benc_crypto.c` - Shared cryptographic primitives (new)
- `libbenc/include/benc/benc_crypto.h` - Public crypto API header (new)

### Build System
- `CMakeLists.txt` - Modern CMake build system (new)
- `cmake/benc-config.cmake.in` - CMake package configuration template (new)

### Examples
- `examples/basic_c_example.c` - C consumer example (new)
- `examples/basic_cpp_example.cpp` - C++ consumer example (new)
- `examples/CMakeLists.txt` - Example build configuration (new)

## Files Modified

### Headers (Fixed/Enhanced)
- `libbenc/include/benc/benc.h` - Added BENC_API visibility macros to all public declarations; included benc_export.h
- `libbenc/include/benc/benc_export.h` - Fixed: proper DLL export/import and visibility macros
- `libbenc/include/benc/benc_version.h` - Fixed: proper version constants (was corrupted)
- `libbenc/include/benc/benc_codecs.h` - Fixed: unified benc_progress_fn typedef with benc.h; added stdint.h
- `libbenc/include/benc/benc_kem.h` - Added BENC_API macros to all declarations
- `libbenc/include/benc/benc_tar.h` - Fixed: unified benc_tar_progress_fn typedef

### Source
- `libbenc/src/benc_kem.c` - Fixed include path from "api.h" to "vendor/kyber/api.h"

### Build Configuration
- `libbenc/Makefile` - Added benc_api.c and benc_crypto.c to SRCS

## API Functions Implemented

### Initialization
- `benc_encrypt_opts_init()` - Initialize encryption options with defaults
- `benc_decrypt_opts_init()` - Initialize decryption options with defaults
- `benc_env_init()` - Initialize custom allocator/environment
- `benc_limits_init()` - Initialize resource limits

### Buffer Management
- `benc_buf_free()` - Free buffer allocated by library
- `benc_buf_free_secure()` - Secure wipe and free buffer

### Version/Info
- `benc_version()` - Return version string "1.10.0"
- `benc_abi_version()` - Return ABI version (1)
- `benc_strerror()` - Convert status code to human-readable string
- `benc_status_to_exit_code()` - Convert status to CLI exit code
- `benc_license()` - Return license string "Apache-2.0"

### Cryptographic
- `benc_kem_keygen()` - Generate Kyber-768 keypair
- `benc_kem_fingerprint()` - Compute 8-byte fingerprint of public key
- `benc_zeroize()` - Secure memory wipe

### Memory Encryption/Decryption
- `benc_encrypt()` - Encrypt memory buffer, return allocated benc_buf
- `benc_decrypt()` - Decrypt memory buffer, return allocated benc_buf
- `benc_encrypt_bound()` - Calculate maximum output buffer size
- `benc_encrypt_into()` - Encrypt into caller-provided buffer
- `benc_decrypt_into()` - Decrypt into caller-provided buffer

### String Convenience
- `benc_encrypt_string()` - Encrypt C string with password
- `benc_decrypt_string()` - Decrypt container string with password

### Compression
- `benc_compress()` - Compress memory buffer (LZMA2/Zstd)
- `benc_decompress()` - Decompress memory buffer

### Container Inspection
- `benc_container_info()` - Get container metadata without decrypting
- `benc_container_verify()` - Verify container authenticity without output
- `benc_selftest()` - Run internal self-tests

## Behavioral Changes
- None - all changes are additive; existing CLI behavior preserved exactly

## Build System Enhancements
- CMake support for static and shared libraries
- Proper install rules with CMake package configuration
- Exported `benc::benc` target for find_package()
- Examples demonstrate external consumer usage

## Verification
- All 104 existing tests pass
- C and C++ external consumer examples compile, link, and run successfully
- Library symbols properly exported (verified via nm)
- Installation works independently of source tree

## v1.11.0
- FIX: ChaCha20 partial-block OOB read + big-endian keystream (benc_crypto.c)
- FIX: PBKDF2 64-byte output written into 32-byte buffer (benc_api.c)
- FIX: benc_buf_free / benc_buf_free_secure leaks
- CHG: memory API uses real BENC v5/v6 container (CLI interoperable)
- CHG: single canonical ChaCha20 for CLI and library
- ADD: in-memory codecs + benc_*_mem APIs; benc_compress/decompress use them
- ADD: tests/api_tests.c (37) + tests/CMakeLists.txt (CTest)
- FIX: CMake sources (benc_crypto.c), Kyber include path, output name libbenc
- FIX: benc_selftest real KATs; status->exit code mapping; version consistency
- DOC: README.md/README.fa.md API reference corrected


## v1.11.1
- B-016: consolidated duplicate crypto; CLI uses benc_crypto.c
- B-017: API decrypts v4 text containers (backward compatible)
- B-018: NULL+0 input accepted as empty (valid container)
- B-019: bounded LZMA2/Zstd decompression (1 GiB cap, overflow checks)
- B-020: clarified Kyber-768 vs ML-KEM naming in header/docs


## v2.0.0 (breaking)
- Implement FIPS 203 ML-KEM (mlkem-native v2.1.0): ML-KEM-512/768/1024
- Replace benc_kem API with benc_mlkem API; remove legacy Kyber round-3
- Container format v7 with unambiguous ML-KEM identifiers; v5/v6 rejected
- PQ/hybrid modes supported in the memory API (was CLI-only)
- Add benc_mlkem_fingerprint, input validation, implicit rejection
- Update CLI: --keygen[=512|768|1024], info shows KEM/mode/fp
