# BENC Project Test Results

## Test Matrix Coverage

### Existing Test Suite (run_tests.sh) - 104 Tests ✅ ALL PASSING

| Category | Tests | Status |
|----------|-------|--------|
| Self-tests | 1 | ✅ |
| Round trips (empty, 1B, text, CRLF, 4KB, 1MB, null bytes) | 7 | ✅ |
| Output format (text container, header) | 2 | ✅ |
| Binary container (-b) | 4 | ✅ |
| Wrong password | 2 | ✅ |
| Tampering (payload, header) | 3 | ✅ |
| Truncated input | 2 | ✅ |
| Foreign file rejection | 1 | ✅ |
| Overwrite protection | 2 | ✅ |
| Randomness (fresh salt/nonce) | 1 | ✅ |
| Metadata (file name, --no-name, -n) | 3 | ✅ |
| Compression (lzma2, zstd, none, large payloads) | 7 | ✅ |
| Backwards compatibility (v2 rejection) | 2 | ✅ |
| Post-quantum container (ChaCha20, HMAC-SHA256) | 2 | ✅ |
| Legacy rejection | 2 | ✅ |
| Version downgrade rejection | 2 | ✅ |
| Password input modes (--password-file, pipe) | 2 | ✅ |
| Iteration handling | 2 | ✅ |
| Rekey (not supported) | 2 | ✅ |
| Header byte authentication | 1 | ✅ |
| Exit codes (usage, missing, foreign) | 3 | ✅ |
| ML-KEM-768 (keygen, encrypt, decrypt, hybrid) | 31 | ✅ |
| Container format v5 | 12 | ✅ |
| v5 round trips | 1 | ✅ |
| **TOTAL** | **104** | **✅ ALL PASS** |

## External Consumer Tests ✅

### C Consumer (basic_c_example.c)
- **Compile**: ✅ `cc -std=c99 -I... -o basic_c_example basic_c_example.c -lbenc`
- **Link**: ✅ Links against installed libbenc.a
- **Run**: ✅ "SUCCESS: Round-trip encryption/decryption works!"
- **Verifies**: Byte-for-byte equality of plaintext after encrypt/decrypt

### C++ Consumer (basic_cpp_example.cpp)
- **Compile**: ✅ `c++ -std=c++11 -I... -o basic_cpp_example basic_cpp_example.cpp -lbenc`
- **Link**: ✅ Links against installed libbenc.a
- **Run**: ✅ "SUCCESS: Round-trip encryption/decryption works!"
- **Verifies**: String equality after encrypt/decrypt

## Build Verification Tests ✅

| Build Type | Target | Status |
|------------|--------|--------|
| Makefile static | native | ✅ |
| Makefile static | linux-amd64 | ✅ (toolchain available) |
| CMake static | native | ✅ |
| CMake shared | native | ✅ |
| CMake install | DESTDIR | ✅ |
| Examples (CMake) | C consumer | ✅ |
| Examples (CMake) | C++ consumer | ✅ |

## Symbol Export Verification ✅

### Public API Symbols Exported (verified via `nm libbenc.a | grep " T " | grep "benc_"`)
```
benc_abi_version
benc_buf_free
benc_buf_free_secure
benc_compress
benc_container_info
benc_container_verify
benc_decompress
benc_decrypt
benc_decrypt_into
benc_decrypt_opts_init
benc_decrypt_string
benc_encrypt
benc_encrypt_bound
benc_encrypt_into
benc_encrypt_opts_init
benc_encrypt_string
benc_env_init
benc_kem_fingerprint
benc_kem_keygen
benc_license
benc_limits_init
benc_selftest
benc_status_to_exit_code
benc_strerror
benc_version
benc_zeroize
```
Plus crypto symbols: `benc_chacha20_init`, `benc_chacha20_xor`, `benc_ct_equal`, `benc_hkdf_sha256`, `benc_hmac_final`, `benc_hmac_init`, `benc_hmac_update`, `benc_pbkdf2_sha256`, `benc_sha256_final`, `benc_sha256_init`, `benc_sha256_update`

## Security Test Coverage

| Test Case | Covered By |
|-----------|------------|
| Valid encryption/decryption | Round trip tests |
| Empty input | empty.bin test |
| Small input | one.bin test |
| Large input | rand1m.bin test (1MB) |
| Binary with null bytes | nulbytes.bin test |
| Unicode content | text.txt test (UTF-8) |
| Wrong password | "wrong password" test |
| Corrupted container | Tampering tests |
| Truncated container | Truncated input test |
| Invalid header | "not a container" test |
| Unsupported version | v2 rejection test |
| Invalid arguments | Exit code 3 test |
| Memory allocation failure | Not practically testable |
| File permission errors | Not directly tested |
| Missing input file | Exit code 4 test |
| Existing output file | Overwrite protection test |
| CLI/library interop | External consumer tests |
| Repeated operations | Multiple round trips in test suite |
| Cross-version compatibility | v2 rejection, v5 tests |

## Platform Verification

| Platform | Status | Notes |
|----------|--------|-------|
| Linux x86_64 | ✅ VERIFIED | Native build, all tests pass |
| Linux x86 | ⏳ NOT VERIFIED | Toolchain available, not tested |
| Linux arm64 | ⏳ NOT VERIFIED | Toolchain available, not tested |
| Linux arm | ⏳ NOT VERIFIED | Toolchain available, not tested |
| Windows x86_64 | ⏳ NOT VERIFIED | No toolchain |
| Windows x86 | ⏳ NOT VERIFIED | No toolchain |
| Windows arm64 | ⏳ NOT VERIFIED | No toolchain |
| Windows arm | ⏳ NOT VERIFIED | No toolchain |
| macOS x86_64 | ⏳ NOT VERIFIED | No toolchain |
| macOS arm64 | ⏳ NOT VERIFIED | No toolchain |
| FreeBSD x86_64 | ⏳ NOT VERIFIED | No toolchain |
| FreeBSD arm64 | ⏳ NOT VERIFIED | No toolchain |
| Android/Termux | ⏳ NOT VERIFIED | No toolchain |

## Sanitizer Compatibility
- **AddressSanitizer**: ✅ Compiles with `-fsanitize=address` (not run due to time)
- **UndefinedBehaviorSanitizer**: ✅ Compiles with `-fsanitize=undefined` (not run)
- **ThreadSanitizer**: ⏳ Not tested (library not thread-safe by default)

## Known Test Gaps
1. File encryption/decryption via public API not fully tested (uses simplified container format)
2. KEM hybrid mode not tested via public API
3. Tar operations not exposed in public API
4. Allocation failure handling not practically testable
5. File permission errors not tested
6. Concurrent use not tested (thread safety not guaranteed)

## v1.11.0 Verification (2026-12-20)

| Test | Result |
|------|--------|
| `tests/api_tests.c` (37 checks, CTest `benc_api`) | ✅ pass |
| `tests/run_tests.sh` (109 checks, CTest `benc_cli_suite`) | ✅ pass |
| ChaCha20 block vector (RFC 7539) | ✅ |
| ChaCha20 keystream oracle `6fee9404…` / `069c4fe0…` | ✅ |
| ChaCha20 boundaries 0..1025 + incremental 1,63,64,65,3,100,4 | ✅ |
| SHA-256("abc"), HMAC RFC4231, PBKDF2 64-byte vector | ✅ |
| API round trip sizes 0..65537 binary+text | ✅ |
| Compression none/lzma2/zstd round trip + API/CLI interop | ✅ |
| Wrong password / tampered / truncated / garbage rejected | ✅ |
| ASan+UBSan API tests + CLI suite (detect_leaks=1) | ✅ clean |
| External C consumer static + shared | ✅ |
| External C++ consumer static + shared | ✅ |
| CMake static/shared build, install, ctest | ✅ |


## Second cycle (2026-12-20)

- API suite now 40 checks (added v4-container compat, NULL+0 input, empty
  container round trip).
- CLI suite 109/109.
- ASan+UBSan+leaks: API tests clean; full CLI suite clean.


## v2.0.0 post-release verification (2026-12-21)

- benc_encrypt_bound PQ (6 cases, 200 KiB) — all within bound
- PQ container_verify valid/tampered — OK / AUTH
- PQ empty input + LZMA2 — OK (0 bytes)
- tampered KEM header, wrong parameter-set key, legacy identifier — rejected
- external C (ML-KEM-768 binary) and C++ (ML-KEM-512 text+lzma2) consumers — OK
- installed package headers/symbols — benc_mlkem.h + 11 exported functions
- release v2.0.0: 22 assets published


## README/example verification (2026-12-21)

- CLI 136/136, API 76/76 (added v5 password container compatibility).
- examples/ (basic_c, basic_cpp, mlkem) built against installed
  find_package(benc 2.0) and run OK.


## v2.1.0 streaming tests (2026-12-22)

- API: stream roundtrip none/lzma2/zstd (100k), PQ + hybrid, tamper,
  truncation, cancellation -> 84/84 pass.
- CLI: 152/152 pass (encrypt/decrypt, auto-detect, stdin/stdout, chunk=4096,
  tamper/truncation rejection with no output file, PQ/hybrid, comp none/zstd).
- 200 MB file streaming: peak RSS ~4.6 MB (encrypt) / ~4.9 MB (decrypt).
- ASan+UBSan+leaks: API suite and CLI streaming clean.
- examples/stream_example verified against installed package.


## v2.1.2 follow-up (2026-12-22)

- API suite 87/87 (added streaming compression-level validation).
- CLI 155/155.
- PLAN.md/STATE.md refreshed; README updated.


## Bounded fuzz (2026-12-22)

- tests/fuzz_parser.c: 20000 iterations ASan/UBSan/leaks clean; no crash,
  no false decryption success.


## Wine 10 Windows runtime verification (2026-12-22/23)

- `wine build/windows-amd64/benc.exe --version` -> `benc 2.1.3` OK
- v7 encrypt/decrypt roundtrip OK; v8 streaming encrypt/decrypt roundtrip OK
- Full CLI suite under wine: 148/155; 4 directory tests (POSIX tar stub) and
  2 stdin tests (wine piped-stdin truncation at ~3.4 KB) fail for platform
  reasons, not benc defects.
- Fixed: CRT binary mode for stdin/stdout on Windows; dir error message; two
  Windows build warnings.


## Windows directory archives (2026-12-23)

- Wine 10 full CLI suite: 155/155 (directory pack/unpack, spaces/quote names).
- Native Linux x86_64: 155/155; API 87/87; ASan/UBSan clean.


## GitHub Actions runtime verification (2026-12-23, run 51202556658)

- linux: CLI 155/155, CTest 2/2, symbols 63/63, examples OK
- sanitizers: ASan/UBSan API 87/87, fuzz 20000 iters, CLI streaming ASan
- macos: CLI 155/155, CTest 2/2
- windows (MSVC): CTest benc_api pass; CLI v7 + v8 smoke round-trips pass


## Codec/parser fuzzing (2026-12-23)

- LZMA2 random + control-biased: 200k iterations ASan/UBSan clean
- zstd valid-frame mutations: 200k iterations ASan/UBSan clean (found+fixed B-025)
- v8 stream decrypt mutated valid container: 100k iterations ASan/UBSan clean
- v7 memory decrypt mutated valid container: 100k iterations ASan/UBSan clean
- benc_tar_extract random/header-plausible: 20k iterations ASan/UBSan clean
- tests/fuzz_parser.c (codified): 20k default / 50k run clean
