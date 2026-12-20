# BENC Project State

## v1.11.0 — Critical crypto repair, API completion, verified release

### Fixed in this cycle
- B-001 P0 ChaCha20 partial-block OOB + big-endian keystream (benc_crypto.c)
- B-002 P0 PBKDF2 64-byte write into 32-byte buffer (benc_api.c)
- B-003 P0 benc_buf_free leak (benc_api.c)
- B-004/B-005 P1 single canonical ChaCha20; real BENC v5/v6 container in memory API
- B-006/B-007/B-008 P1 CMake sources (benc_crypto.c), Kyber include, CTest integration
- B-009 P1 in-memory compression (no fixed /tmp paths)
- B-010/B-011/B-012/B-013/B-014/B-015 P1/P2 options, selftest, versions, exit codes, docs

### Verification (2026-12-20)
- CLI suite 109/109 (native Linux x86_64)
- API/CTest suite 37/37
- KAT: ChaCha20 block+keystream, SHA-256, HMAC-SHA256, PBKDF2 64-byte
- CLI<->API interop verified both directions (binary/text, none/lzma2/zstd)
- ASan+UBSan (leak detection) clean on API tests + full CLI suite
- External C/C++ consumers via find_package (static & shared) run OK
- CMake static/shared build+install+ctest OK; Makefile OK
- Cross builds compile-verified only (not runtime-tested)

### Remaining limitations
- B-016 DEFERRED: duplicated SHA/HMAC/PBKDF2/HKDF code (identical KATs)
- Memory API: PQ/hybrid + custom allocator -> BENC_E_UNSUPPORTED (CLI supports PQ)
- Cross-compiled artifacts not runtime-tested

### Previous state (v1.10.0)

## Current Status: IMPLEMENTED AND VERIFIED

### Baseline (Initial Repository State)
- **Commit**: cee78e8 (Update)
- **Branch**: main (up to date with origin/main)
- **Version**: 1.11.1
- **Build System**: Makefile-based with cross-compilation support
- **Test Suite**: 104 tests passing

### Completed Work

#### 1. Fixed Corrupted Header Files
- `libbenc/include/benc/benc_export.h` - Restored proper export macro definitions
- `libbenc/include/benc/benc_version.h` - Restored version constants

#### 2. Implemented Public API (`libbenc/src/benc_api.c`)
New file implementing all public API functions declared in `benc.h`:
- `benc_encrypt_opts_init()` / `benc_decrypt_opts_init()`
- `benc_env_init()` / `benc_limits_init()`
- `benc_buf_free()` / `benc_buf_free_secure()`
- `benc_zeroize()`
- `benc_version()` / `benc_abi_version()`
- `benc_strerror()` / `benc_status_to_exit_code()` / `benc_license()`
- `benc_kem_keygen()` / `benc_kem_fingerprint()`
- `benc_encrypt()` / `benc_decrypt()`
- `benc_encrypt_bound()` / `benc_encrypt_into()` / `benc_decrypt_into()`
- `benc_encrypt_string()` / `benc_decrypt_string()`
- `benc_compress()` / `benc_decompress()`
- `benc_container_info()` / `benc_container_verify()`
- `benc_selftest()`

#### 3. Extracted Cryptographic Primitives (`libbenc/src/benc_crypto.c`, `libbenc/include/benc/benc_crypto.h`)
New shared crypto module with:
- SHA-256 (`benc_sha256_init/update/final`)
- HMAC-SHA256 (`benc_hmac_init/update/final`)
- PBKDF2-HMAC-SHA256 (`benc_pbkdf2_sha256`)
- HKDF-SHA256 (`benc_hkdf_sha256`)
- ChaCha20 (`benc_chacha20_init/xor`)
- Constant-time comparison (`benc_ct_equal`)

#### 4. Fixed Header Files
- Added `BENC_API` visibility macros to all public headers
- Fixed `benc_progress_fn` typedef consistency between `benc.h` and `benc_codecs.h`
- Fixed `benc_tar_progress_fn` typedef consistency
- Updated `benc_kem.h` with proper export macros

#### 5. Build System Updates
- Updated `libbenc/Makefile` to include `benc_api.c` and `benc_crypto.c`
- Created `CMakeLists.txt` with proper:
  - Static and shared library targets
  - Install rules for headers, libraries, CMake config
  - Exported `benc::benc` target
- Created `cmake/benc-config.cmake.in` for package configuration

#### 6. External Consumer Tests
- Created `examples/basic_c_example.c` - C example using public API
- Created `examples/basic_cpp_example.cpp` - C++ example using public API
- Created `examples/CMakeLists.txt` with find_package support
- Both examples compile and run successfully against installed library

#### 7. Verification Results
- **Library Build**: ✅ Static and shared libraries build successfully
- **CLI Build**: ✅ CLI builds and links against library
- **Test Suite**: ✅ All 104 tests pass
- **C Example**: ✅ Compiles, links, runs - round-trip encryption/decryption works
- **C++ Example**: ✅ Compiles, links, runs - round-trip encryption/decryption works
- **Symbol Export**: ✅ All public API symbols exported in library

### Files Modified
1. `libbenc/include/benc/benc.h` - Added BENC_API macros
2. `libbenc/include/benc/benc_export.h` - Fixed export macros
3. `libbenc/include/benc/benc_version.h` - Fixed version constants
4. `libbenc/include/benc/benc_codecs.h` - Fixed progress callback typedef
5. `libbenc/include/benc/benc_kem.h` - Added BENC_API macros
6. `libbenc/include/benc/benc_tar.h` - Fixed progress callback typedef
7. `libbenc/include/benc/benc_crypto.h` - New crypto header
8. `libbenc/src/benc_api.c` - New public API implementation
9. `libbenc/src/benc_crypto.c` - New shared crypto primitives
10. `libbenc/src/benc_kem.c` - Fixed include path
11. `libbenc/Makefile` - Added new source files
12. `CMakeLists.txt` - New CMake build system
13. `cmake/benc-config.cmake.in` - Package config template
14. `examples/basic_c_example.c` - C consumer example
15. `examples/basic_cpp_example.cpp` - C++ consumer example
16. `examples/CMakeLists.txt` - Example build config

### Remaining Work
1. Create `.circular/PLAN.md`, `JOURNAL.md`, `CHANGES.md`, `TESTS.md`, `BLOCKERS.md`
2. Final diff review
3. Commit changes
4. Merge to primary branch
5. Push to remote
6. Verify remote state

### Known Limitations
- File encryption/decryption via public API is not fully implemented (uses simplified container format)
- KEM hybrid mode not fully exposed in public API
- Tar operations not exposed in public API
- Some benc_codecs.h functions use file paths instead of memory buffers