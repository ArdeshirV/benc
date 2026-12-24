# BENC Project Blockers

## Current Blockers: NONE (v1.11.0)

All P0 issues resolved and VERIFIED. Remaining items are documented limitations.

## Deferred / Limitations
- B-016 (P2): duplicate SHA-256/HMAC/PBKDF2/HKDF in benc.c and benc_crypto.c
  (identical outputs; ChaCha20, the divergent one, is now unified).
- Memory API does not implement KEM/PQ/hybrid or custom allocators; returns
  BENC_E_UNSUPPORTED. CLI supports PQ/hybrid.
- Cross-compiled artifacts are compile-verified only.

# BENC Project Blockers


All critical path items have been completed. The library is functional and tested.


## Resolved Blockers (v1.10.0)

### 1. Corrupted Header Files (RESOLVED)
**Issue**: `benc_export.h` and `benc_version.h` contained git error messages instead of actual content
**Resolution**: Restored proper content for both files
**Impact**: Headers now compile correctly and provide proper version/export macros

### 2. Missing Public API Implementation (RESOLVED)
**Issue**: ~30 public API functions declared in headers but not implemented
**Resolution**: Implemented all functions in `benc_api.c` and extracted crypto primitives to `benc_crypto.c`
**Impact**: External C/C++ consumers can now use the library

### 3. Inconsistent Typedefs (RESOLVED)
**Issue**: `benc_progress_fn` defined differently in `benc.h` vs `benc_codecs.h`
**Resolution**: Unified typedef in `benc.h`, updated `benc_codecs.h` to include `benc.h`
**Impact**: No more conflicting typedef errors during compilation

### 4. benc_tar Progress Callback Mismatch (RESOLVED)
**Issue**: `benc_tar_progress_fn` used `void` return but `benc.c` expected `int` return
**Resolution**: Updated `benc_tar.h` typedef to match `int` return, added adapter in `benc.c`
**Impact**: Tar operations work correctly with progress callbacks

### 5. benc_kem.c Include Path (RESOLVED)
**Issue**: Changed from `"api.h"` to `"vendor/kyber/api.h"` broke CMake build
**Resolution**: Reverted to `"vendor/kyber/api.h"` which works with CMake include directories
**Impact**: Both Makefile and CMake builds work

### 6. CMake Package Config (RESOLVED)
**Issue**: `find_package(benc)` couldn't locate `benc::benc` target
**Resolution**: Fixed `cmake/benc-config.cmake.in` to properly create imported target with correct include directories
**Impact**: External consumers can use `find_package(benc)` and `target_link_libraries(... benc::benc)`

### 7. External Consumer Include Paths (RESOLVED)
**Issue**: Examples couldn't find `benc/benc.h` because CMake config set include dir to `/include/benc` instead of `${PACKAGE_PREFIX_DIR}/include`
**Resolution**: Fixed config to use proper relative paths
**Impact**: Examples compile and link successfully

## Remaining Limitations (Not Blockers)

### 1. File Encryption/Decryption via Public API
**Status**: Partially implemented using simplified container format
**Impact**: Memory API works fully; file API uses custom format not compatible with CLI containers
**Workaround**: Use CLI for file operations, or implement full container format in API

### 2. KEM Hybrid Mode in Public API
**Status**: Not exposed in public API
**Impact**: Cannot use password+KEM hybrid encryption via API
**Workaround**: Use CLI for hybrid operations

### 3. Tar Operations Not in Public API
**Status**: `benc_tar_create/extract` exist in headers but not documented in API reference
**Impact**: Directory packing/unpacking not available to consumers
**Workaround**: Use CLI for directory operations

### 4. Codecs Use File Paths
**Status**: `benc_lzma2_encode/decode`, `benc_zstd_encode/decode` take file paths not memory buffers
**Impact**: Compression API in `benc_api.c` uses temp files
**Workaround**: Acceptable for current use cases; could be optimized later

### 5. Cross-Platform Verification
**Status**: Only Linux x86_64 verified locally
**Impact**: Other platforms untested but Makefile/CMake targets defined
**Mitigation**: CI/CD needed for full verification

### 6. Thread Safety
**Status**: Not guaranteed (global state in CLI, but API functions are stateless)
**Impact**: Concurrent use from multiple threads not tested
**Mitigation**: Document as not thread-safe; users should synchronize

## No Active Blockers for Delivery

The project is ready for:
- ✅ Final diff review
- ✅ Git commit
- ✅ Merge to main
- ✅ Push to remote
- ✅ Remote verification