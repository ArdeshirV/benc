# BENC Project Journal

## 2026-12-19: Project Start

### Initial Discovery
- Repository: /home/asohishn/Documents/Projects/C-C++/Plain C++/benc
- Commit: cee78e8 "Update"
- Branch: main (clean, up to date with origin/main)
- Version: 1.10.0
- 104 tests passing

### Issues Found
1. **Corrupted header files**: `benc_export.h` and `benc_version.h` contained git error messages instead of actual content
2. **Missing public API implementations**: Header files declared ~30 public API functions but none were implemented in the library
3. **Inconsistent typedefs**: `benc_progress_fn` defined differently in `benc.h` vs `benc_codecs.h`
4. **No CMake build system**: Only Makefile available
5. **No external consumer verification**: No tests proving library usable by external C/C++ applications

## 2026-12-19: Phase 0-1 - Discovery and Audit

### Actions
- Fixed corrupted header files (benc_export.h, benc_version.h)
- Built library with Makefile, verified 104 tests pass
- Used `nm` to inspect exported symbols - only found internal symbols, no public API
- Verified CLI (benc_main) is inside libbenc.a
- Identified all declared but unimplemented public API functions

## 2026-12-19: Phase 2 - Public API Implementation

### Created Files
1. **libbenc/src/benc_api.c** - Complete public API implementation (~800 lines)
   - All init functions for options/environment/limits
   - Buffer management (free, free_secure)
   - Version/license/error string utilities
   - KEM keygen/fingerprint
   - Memory encrypt/decrypt (one-shot and into-buffer)
   - String convenience functions
   - Compress/decompress (file-based, uses benc_codecs)
   - Container info/verify/selftest

2. **libbenc/src/benc_crypto.c** - Shared cryptographic primitives (~430 lines)
   - SHA-256, HMAC-SHA256, PBKDF2, HKDF, ChaCha20
   - Extracted from benc.c to avoid duplication

3. **libbenc/include/benc/benc_crypto.h** - Public crypto API header

### Fixed Headers
- `benc.h` - Added BENC_API macros to all declarations, included benc_export.h
- `benc_codecs.h` - Fixed progress_fn typedef to match benc.h, added stdint.h
- `benc_kem.h` - Added BENC_API macros
- `benc_tar.h` - Fixed progress_fn typedef
- `benc_export.h` - Proper DLL/visibility macros
- `benc_version.h` - Version constants

## 2026-12-19: Phase 3 - Build System

### Makefile Updates
- Added `benc_api.c` and `benc_crypto.c` to SRCS
- Verified native build works

### CMakeLists.txt
- Created complete CMake build system
- Supports static and shared libraries
- Proper install rules for headers, libraries, CMake config
- Exported `benc::benc` target with imported location and includes
- Package version file with SameMajorVersion compatibility

### CMake Package Config
- `cmake/benc-config.cmake.in` for find_package support
- Handles both static and shared library discovery

## 2026-12-19: External Consumer Tests

### Created Examples
1. **examples/basic_c_example.c** - C consumer
   - Includes <benc/benc.h>
   - Uses benc_encrypt, benc_decrypt with benc_buf
   - Verifies round-trip byte equality

2. **examples/basic_cpp_example.cpp** - C++ consumer
   - Same API, C++ syntax
   - Uses std::string for convenience

### Verification
- Installed library to /tmp/benc_install2
- Configured examples with find_package(benc)
- Both examples compile, link, and run successfully
- Output: "SUCCESS: Round-trip encryption/decryption works!"

## 2026-12-19: Full Test Suite

### Results: 104/104 Tests Passed
- Self-tests: ✅
- Round trips (empty, 1 byte, text, CRLF, 4KB, 1MB, null bytes): ✅
- Binary/text container formats: ✅
- Wrong password rejection: ✅
- Tampering detection (payload, header): ✅
- Truncated input rejection: ✅
- Foreign file rejection: ✅
- Overwrite protection: ✅
- Randomness (fresh salt/nonce): ✅
- Metadata (file name storage): ✅
- Compression (lzma2, zstd, none): ✅
- Backwards compatibility (v2 rejection): ✅
- Post-quantum (ChaCha20, HMAC-SHA256): ✅
- Password input modes: ✅
- Iteration handling: ✅
- Rekey (not supported): ✅
- Header authentication: ✅
- Exit codes: ✅
- ML-KEM-768 (keygen, encrypt, decrypt, hybrid): ✅
- Container format v5: ✅

## 2026-12-19: Remaining Work
- Complete circular records
- Final diff review
- Git commit, merge, push

## 2026-12-20 — v1.11.0 critical repair

- Audited live source; confirmed B-001..B-016 (see PROBLEMS.md).
- Root cause B-001: `benc_chacha20_xor` read `ks[64..]` with pos=64 (empty
  buffer) for partial blocks and wrote keystream big-endian. Fixed streaming
  loop + LE serialization.
- Root cause B-002: `enc_key[32]` passed to PBKDF2 with outlen 64. Added
  64-byte `derived_key`.
- Root cause B-003: `benc_buf_free` only freed when `free_fn` set. Default free.
- Unified CLI onto canonical ChaCha20; removed duplicate CLI block/context.
- Replaced private memory-API container with real BENC v5/v6 format; verified
  CLI<->API interop both directions.
- Added in-memory codec functions; removed fixed /tmp temp paths.
- Fixed CMake (benc_crypto.c, Kyber include, tests/CMakeLists.txt, output names).
- Version bumped 1.10.0 -> 1.11.0 (crypto fix + API container change).
- Verification: 109 CLI + 37 API tests, ASan/UBSan clean, external C/C++
  consumers, CMake/Makefile builds.

## 2026-12-20 — v1.11.0 delivery

- Commit `1e855c9` pushed to origin/main (remote main = 1e855c9).
- Annotated tag `v1.11.0` pushed and verified on remote.
- GitHub Release v1.11.0 published (not draft/prerelease), 22 assets:
  21 platform zips + SHA256SUMS. Remote asset checksum verified for
  benc-linux-amd64.zip (OK against published SHA256SUMS).
- Old v1.10.0 release left intact.


## 2026-12-20 — second cycle (hardening, B-016 closed)

- B-016 consolidated: benc.c duplicate SHA/HMAC/PBKDF2/HKDF replaced with
  wrappers over benc_crypto.c; added progress-aware PBKDF2.
- Found and fixed B-017: API could not decrypt v4 text containers (CLI could).
- Found and fixed B-018: NULL+0 input with compression returned BENC_E_CODEC.
- Found and fixed B-019: unbounded decompression growth; added 1 GiB cap +
  overflow checks (bc_grow).
- Clarified B-020 KEM identity (Kyber-768, not FIPS 203 ML-KEM).
- Tests: CLI 109/109, API 40/40, ASan/UBSan clean.


## 2026-12-21 — BENC 2.0.0 (FIPS 203 ML-KEM migration)

- Vendored mlkem-native v2.1.0 (Apache-2.0/ISC/MIT) into libbenc/vendor/mlkem-native.
- Added benc_mlkem_config.h, benc_mlkem_callbacks.h, benc_mlkem_all.c (monobuild
  for ML-KEM-512/768/1024), benc_mlkem.h + benc_mlkem.c adapter.
- Removed libbenc/vendor/kyber, benc_kem.h/c (legacy round-3).
- Migrated benc.c CLI (header encode/parse, encrypt, decrypt, keygen, info,
  help) to ML-KEM + container format v7.
- Extended benc_api.c: v7 container, mlkem_param_set, PQ/hybrid encrypt/decrypt,
  HKDF hybrid derivation identical to CLI.
- Updated tests: tests/mlkem_test_vectors.h (official vectors) + FIPS 203 KAT
  tests and PQ/hybrid API tests; CLI tests updated for v7 and all ML-KEM sets.
- Version bumped to 2.0.0; README/README.fa/RELEASE_NOTES updated; docs/MIGRATION.md.
- Verification: KATs pass; CLI 136/136; API 75/75; ASan/UBSan clean; interop OK.


## 2026-12-21 — post-release verification cycle (v2.0.0)

Verified the published v2.0.0 behaviour against the acceptance criteria:
- benc_encrypt_bound with PQ containers (512/768/1024, binary/text, 200 KiB):
  output <= bound in all 6 cases.
- benc_container_verify on PQ container: valid=0, tampered=-2; PQ decrypt needs
  no password (returns AUTH on tamper).
- PQ edge cases: empty input with LZMA2 round-trips to 0 bytes; tampered KEM
  ciphertext in text header rejected (-2); wrong parameter-set key rejected
  (-3); legacy `ml-kem-768` identifier rejected by container_info (-6).
- CMake install to prefix: headers include benc_mlkem.h; 11 public benc_mlkem_*
  symbols exported.
- External C and C++ consumers (find_package(benc 2.0), static install) build,
  link, run: PQ encrypt/decrypt round-trip OK (ML-KEM-768 binary, ML-KEM-512
  text+lzma2), version=2.0.0.
- GitHub release v2.0.0: published 2026-12-21T01:30:15Z, 22 assets.
No new defects found; no code changes required this cycle.


## 2026-12-21 — README accuracy update (v2.0.0)

- Corrected README.md / README.fa.md stale claims discovered by audit:
  - container version in docs: v5 -> v7; v5/v6 password containers are still
    readable (only legacy `ml-kem-768` KEM containers are rejected) — verified
    with generated v5 container via CLI and API.
  - removed nonexistent `make library`, `dist/libbenc`, `find_package(libbenc)`;
    documented actual Makefile targets, CMake `benc::benc` package, examples.
  - rewrote "Using libbenc" section with compilable C++ example (verified).
  - added Tests section and CI reference; corrected build target names.
  - QEMU: documented LZMA2 lazy table init in thread-safety note.
- Added v5 password-container regression test (tests/api_tests.c) — API 76 tests.
- Added examples/mlkem_example.c (FIPS 203 ML-KEM-768 PQ round-trip) and switched
  examples/CMakeLists.txt to find_package(benc 2.0) / benc::benc; all three
  examples build and run against the installed package.


## 2026-12-22 — API error-code consistency fixes

- Legacy `ml-kem-768` containers: API returned BENC_E_FORMAT (-6) while CLI and
  docs use UNSUPPORTED. Now returns BENC_E_UNSUPPORTED (-7) via parser -2
  propagation (text + binary, info + decrypt). Regression test added.
- ML-KEM adapter error mapping corrected: mlkem-native MLK_ERR_RNG_FAIL (-3) ->
  BENC_E_RANDOM, MLK_ERR_OUT_OF_MEMORY (-2) -> BENC_E_NOMEM, INVALID_PK/SK
  (-4/-5) -> BENC_E_FORMAT, else BENC_E_INTERNAL (was swapping -2/-1).
- Tests: CLI 136, API 78 (2 new legacy-KEM checks), ASan/UBSan clean.


## 2026-12-22 — v2.1.0 streaming/file API

- Designed v8 segmented container (see .circular/streaming-design.md).
- Implemented libbenc/src/benc_stream.c + include/benc/benc_stream.h:
  benc_encrypt_stream/decrypt_stream, benc_encrypt_file/decrypt_file,
  benc_stream_opts with progress + cancel callbacks.
- CLI: --stream, --chunk, '-' stdin/stdout, auto-detect v8 decrypt,
  v8 info output, PQ/hybrid/compression per chunk.
- Fixed PQ-only streaming decrypt wrongly asking for a password.
- Wired benc_encrypt_opts.progress into compression codecs (BENC_E_CANCELLED).
- Tests: CLI 152 (16 streaming), API 84 (7 streaming checks), ASan/UBSan clean.
- Measured 200MB round-trip peak RSS ~4.6MB/4.9MB.
- Version 2.1.0; docs/release notes/examples updated.


## 2026-12-22 — v2.1.1

- Memory API returns BENC_E_UNSUPPORTED for v8 containers (was FORMAT); tests added.
- Default decrypt output strips .v8 extension.
- CLI 153, API 86; docs updated; release v2.1.1 published (21 zips + SHA256SUMS).

## 2026-12-22 — v2.1.1 follow-up

- Fixed CLI: --textout with --stream now rejected (RC_USAGE 3) instead of silently ignored.
- Verified stdin->file streaming, -n with stream, info v8 PQ shows Mode/KEM/Compression/Chunk.
- Tests: CLI 154, API 86; ASan CLI streaming clean.


## 2026-12-22 — v2.1.2 hardening

- Reject --textout/-t with --stream in decrypt too (was only encrypt); CLI 155 tests.
- Streaming temp files: O_EXCL + 0600 open + fdopen, atomic POSIX rename.
- api_symbols.txt (63 public API functions from headers) + tests/check_symbols.sh.
- CI: fixed sanitizer job (was missing benc_stream.c), added symbol snapshot,
  installed examples build/run, ASan CLI streaming.
- Version 2.1.2.


## 2026-12-22 — v2.1.2 follow-up

- Streaming API now validates compression levels (lzma2 0..9, zstd 1..19, none 0),
  matching memory API; decrypt parser also rejects invalid levels.
- Refreshed stale .circular/PLAN.md and .circular/STATE.md to v2.1.2.
- README.md/README.fa.md note level validation.
- Tests: API 87, CLI 155.


## 2026-12-22 — v2.1.3 release

- Committed and tagged v2.1.3 (streaming compression-level validation fix).
- Built all 21 targets; packaged 21 zips + SHA256SUMS; release published
  (draft=false, prerelease=false, 22 assets); benc-linux-amd64.zip verified OK.
- Tests: CLI 155, API 87, symbol snapshot 63.


## 2026-12-22 — codified bounded parser fuzz harness

- Added tests/fuzz_parser.c (deterministic xorshift mutations over v7/v8 seeds
  and random inputs; exercises benc_container_info, benc_decrypt,
  benc_decrypt_stream; asserts decrypt never succeeds on garbage).
- Runs 20000 iterations clean under ASan/UBSan/leaks; wired into CI sanitizers job.


## 2026-12-22/23 — Windows runtime verification via Wine 10

- Wine 10 available: `benc.exe --version` OK; v7 file round-trip OK; v8 stream
  file round-trip OK. Full CLI suite under wine: 148/155 (6 fail: 4 directory
  tests (POSIX-only tar stub returns -1), 2 stdin tests (wine truncates piped
  stdin to ~3.4 KB; confirmed with standalone Win32 test: fread of 50 KB via
  wine stdin gives 3404 bytes)).
- Fixed Windows bug: binary stdin/stdout in streaming CLI now sets CRT
  `_O_BINARY` (`_setmode(_fileno(stdin/stdout), _O_BINARY)`) so bytes are not
  CRLF-translated.
- Windows directory-encrypt error now says "directory archives are not supported
  on this platform"; documented README/README.fa platform limitations.
- Fixed Windows build warnings: `%zu` -> `%lu` for KEM ciphertext size;
  `benc_copy_file` forward declaration now `#if BENC_POSIX`.
- Native: CLI 155/155. Windows cross-build: clean (remaining pedantic warnings
  in pre-existing code unchanged).


## 2026-12-23 — v2.1.4 release

- Version 2.1.4; all 21 targets built; 21 zips + SHA256SUMS; release published
  (draft=false, 22 assets); benc-linux-amd64.zip verified OK.
- Windows binary verified under Wine 10 (`benc 2.1.4`).


## 2026-12-23 — Windows directory archive support (v2.1.5)

- benc_tar.c is now portable: POSIX (opendir/lstat/readlink/mkdir) and Windows
  (FindFirstFileA/GetFileAttributesExA/_mkdir) shims; removed POSIX-only stub.
- benc.c copy_file enabled on Windows; copy_tree implemented with Win32
  enumeration for directory extraction.
- Wine 10: full CLI suite 155/155 passes (v7/v8, directory archive round-trip);
  one flaky run on ML-KEM binary keygen size (re-run passed; wine timing).
- README/README.fa: Windows directory archive now supported (symlinks not
  archived on Windows).
- Version 2.1.5.


## 2026-12-23 — v2.1.6 release

- Fixed Windows ARM/ARM64 build (<time.h> include in benc_tar.c); all 21 targets
  built (previous v2.1.5 upload had 19 zips; corrected in v2.1.5 assets and
  superseded by v2.1.6).
- Wine 10 CLI suite 155/155; native 155/155; release checksums verified.


## 2026-12-23 — v2.1.7 release

- CMake: benc_static PUBLIC BENC_STATIC; installed config propagates it.
- CI: macOS and Windows (MSVC) runtime jobs added; tests/CMakeLists skips CLI
  shell suite on WIN32.
- Release v2.1.7 published (22 assets), checksums verified.


## 2026-12-23 — CI runtime verified on GitHub runners

- Run 51202556658 (commit 82d970a / v2.1.7): all 4 jobs success
  - linux: Makefile+CMake+CTest+symbols+examples OK
  - sanitizers: API ASan/UBSan + fuzz harness 20000 iters + CLI ASan streaming OK
  - macos (macos-latest): Makefile build, CLI suite 155/155, CTest 2/2
  - windows (windows-latest, MSVC Release): build OK, CTest benc_api passed,
    CLI smoke: --version, v7 encrypt/decrypt fc match, v8 stream encrypt/decrypt fc match
- Platform status updated: macOS and Windows (MSVC) now runtime verified via CI.


## 2026-12-23 — LZMA2 decoder P0 hardening (v2.1.8)

- Found via edge-case probe + ASan: OOB read in LZMA2 uncompressed-chunk size
  check; uninitialized probability table on first chunk without reset;
  properties byte unchecked; benc_compress level unchecked.
- Fixed all; added regression tests + extended fuzz harness to decompress.
- CLI 155, API 94, fuzz 50k ASan clean.


## 2026-12-23 — zstd decoder UB fix (v2.1.9)

- UBSan found null-pointer memcpy/memset with zero-size zstd block before
  allocation. Fixed; empty output non-NULL. API 98; CLI 155; ASan/UBSan clean.


## 2026-12-23 — extended fuzz coverage

- v8 stream decrypt (100k mutated valid containers) clean under ASan/UBSan.
- v7 memory decrypt (100k mutated valid containers) clean.
- benc_tar_extract (20k random/header-plausible) clean.
- Recorded in TESTS.md; no new defects.


## 2026-12-23 — GCC -fanalyzer cleanup (v2.1.10)

- Fixed FILE/memory leaks in benc_tar_extract error paths (CWE-775/CWE-401).
- Zero-init sha256_core w[] (CWE-457 report).
- -fanalyzer clean across library sources; tar fuzz 20k ASan+leaks clean.


## 2026-12-23 — clang static analyzer pass (v2.1.11)

- Fixed 2 defensive null-memcpy paths (api body decode, stream kem pk).
- Reviewed codecs analyzer warnings: false positive (norms sum to table size)
  and dead store (harmless).
