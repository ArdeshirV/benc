# BENC — Problem Inventory (Circular)

Statuses: OPEN · INVESTIGATING · PLANNED · IMPLEMENTING · BLOCKED · FIXED · VERIFIED · DEFERRED
Priorities: P0 (crypto/memory/data/security) · P1 (API/build/compat/functional) · P2 (reliability/portability/docs) · P3 (optional)

| ID | P | Description | Evidence | Affected files | Status |
|----|---|-------------|----------|----------------|--------|
| B-001 | P0 | Public ChaCha20 `benc_chacha20_xor` serialises keystream big-endian and reads `ks[64..]` out of bounds for partial final blocks (pos=64 on entry). | VERIFIED in `libbenc/src/benc_crypto.c:390-422`; oracle shows LE stream `6fee9404…` vs produced `0494ee6f…`; lengths <64 read past `ks[64]`. | `libbenc/src/benc_crypto.c`, `libbenc/include/benc/benc_crypto.h` | VERIFIED |
| B-002 | P0 | `benc_pbkdf2_sha256(..., enc_key, 64)` writes 64 bytes into `uint8_t enc_key[32]` in both encrypt and decrypt memory paths. | VERIFIED in `libbenc/src/benc_api.c:402,421` and `:496,508`. | `libbenc/src/benc_api.c` | VERIFIED |
| B-003 | P0 | `benc_buf_free()` only frees when `free_fn` is set; API-allocated buffers have `free_fn=NULL` → memory leak; `benc_buf_free_secure()` leaks too. | VERIFIED in `libbenc/src/benc_api.c:202-216`, output creation at `:582-587`. | `libbenc/src/benc_api.c` | VERIFIED |
| B-004 | P1 | Two divergent ChaCha20 implementations (CLI `benc.c` correct LE partial block vs `benc_crypto.c` broken). | VERIFIED: `benc.c:929-1014` correct; `benc_crypto.c:349-422` broken. | `libbenc/src/benc.c`, `libbenc/src/benc_crypto.c` | VERIFIED |
| B-005 | P1 | Memory API emits a private "BENC"+LE32 container that collides with CLI v6 magic and is not readable by the CLI; CLI containers are not readable by API. | VERIFIED `benc_api.c:342-570` vs `benc.c:3133-3210` / `:3740-3820`. | `libbenc/src/benc_api.c` | VERIFIED |
| B-006 | P1 | `CMakeLists.txt` omits `libbenc/src/benc_crypto.c`; version vars stale (1.9.5); `benc_crypto.h` not installed. | VERIFIED `CMakeLists.txt:20-38,60-73,18-20`. | `CMakeLists.txt` | VERIFIED |
| B-007 | P1 | `benc_kem.c` includes `"vendor/kyber/api.h"` which only resolves from the libbenc dir (Makefile); CMake fails to find it. | VERIFIED `benc_kem.c:23`; CMake include dirs are `libbenc/src` and `libbenc/vendor/kyber`. | `libbenc/src/benc_kem.c`, `libbenc/Makefile`, `CMakeLists.txt` | VERIFIED |
| B-008 | P1 | No `tests/CMakeLists.txt` although `BUILD_TESTS` adds `tests`. | VERIFIED `CMakeLists.txt:170-174`; `tests/` has no CMakeLists. | `tests/CMakeLists.txt`, `tests/api_tests.c` | VERIFIED |
| B-009 | P1 | `benc_compress`/`benc_decompress` use fixed `/tmp/benc_compress_{in,out}` paths (concurrency/symlink hazard). | VERIFIED `benc_api.c:687-781`. | `libbenc/src/benc_codecs.c`, `benc_api.c` | VERIFIED |
| B-010 | P1 | Public API silently ignores `compression`, `level`, `threads`, `format`, `mode`, KEM options, `limits`, `env`, `progress`, `name`. | VERIFIED `benc_api.c:api_encrypt_mem/opts`; `benc_container_verify` etc. | `libbenc/src/benc_api.c` | VERIFIED |
| B-011 | P1 | `benc_selftest` always returns `BENC_E_UNSUPPORTED`; `benc_container_info` only understands private format. | VERIFIED `benc_api.c:783-833`. | `libbenc/src/benc_api.c` | VERIFIED |
| B-012 | P2 | Version strings inconsistent: `benc.c` 1.9.5, `benc_api.c` 1.9.5, VERSION 1.10.0, CMake minor 9 patch 5. | VERIFIED. | all version sites | VERIFIED |
| B-013 | P2 | `benc_status_to_exit_code` mapping does not match documented CLI exit codes. | VERIFIED `benc_api.c:273-300` vs `benc.c:106-119`. | `libbenc/src/benc_api.c` | VERIFIED |
| B-014 | P2 | README references non-existent `benc_fs.h` file API and unexported `benc_tar_read`/`benc_kem_encapsulate` API names; memory API format not documented. | VERIFIED by grep. | `README.md`, `README.fa.md` | VERIFIED |
| B-015 | P2 | CMake `LIBBENC_VERSION_*`/SOVERSION stale; shared lib missing `benc_crypto.c`. | VERIFIED. | `CMakeLists.txt` | VERIFIED |
| B-016 | P2 | Duplicate SHA-256/HMAC/PBKDF2/HKDF in `benc.c` and `benc_crypto.c` (identical results; maintenance risk). | VERIFIED. | `benc.c`, `benc_crypto.c` | VERIFIED |

## Baseline (2026-12-20)

- HEAD `a5af239` (release v1.10.0), branch `main`, clean working tree except untracked `release_assets/` (build outputs, not committed).
- Existing CLI test suite: 109 tests.
- Makefile native build succeeds; CMake native build fails on `vendor/kyber/api.h` (B-007) and omits `benc_crypto.c` (B-006).
- Public API round trip succeeds but is cryptographically wrong vs standard ChaCha20 (B-001) and corrupts stack (B-002).


## Resolution evidence (2026-12-20, v1.11.0)

- **B-001** FIXED+VERIFIED: `benc_chacha20_xor` rewritten (LE keystream, fresh
  block for partial tail). Oracle keystream `6fee9404…` + block vector and all
  24 boundary lengths + incremental call test pass; CLI and API identical.
- **B-002** FIXED+VERIFIED: 64-byte `derived_key` buffer; enc/mac split; wiped on
  all paths. ASan/UBSan clean.
- **B-003** FIXED+VERIFIED: `benc_buf_free` frees default allocations and resets
  struct; `benc_buf_free_secure` wipes then frees. 50-cycle alloc/free test + ASan.
- **B-004** FIXED+VERIFIED: CLI `benc.c` uses the single implementation in
  `benc_crypto.c` (local CLI copy removed). CLI full suite 109/109 passes.
- **B-005** FIXED+VERIFIED: memory API now emits/reads real BENC v5/v6 container
  (canonical header + base64/raw body). CLI↔API verified both ways, binary/text,
  none/lzma2/zstd. `container_info`/`verify` understand the real containers.
- **B-006** FIXED+VERIFIED: `benc_crypto.c` added to CMake static/shared; version
  vars 1.11.0; `benc_crypto.h` installed; output names `libbenc`. CMake build+install OK.
- **B-007** FIXED+VERIFIED: include changed to `api.h`, Makefile adds
  `-Ivendor/kyber`; both Makefile and CMake build.
- **B-008** FIXED+VERIFIED: `tests/CMakeLists.txt` adds `benc_api_tests` (37 tests)
  and CLI suite to CTest; `ctest` runs both.
- **B-009** FIXED+VERIFIED: in-memory `benc_lzma2_*_mem` / `benc_zstd_*_mem`;
  `benc_compress`/`benc_decompress` use them — no fixed /tmp paths.
- **B-010** FIXED: options implemented (iterations/compression/level/threads/
  format/name/limits) or rejected with `BENC_E_UNSUPPORTED` (KEM/PQ/hybrid/custom
  allocator/unknown codec).
- **B-011** FIXED: `benc_selftest` runs real known-answer + round-trip checks.
- **B-012** FIXED: version 1.11.0 consistent across VERSION, benc_version.h,
  benc.c, benc_api.c, CMake, README.
- **B-013** FIXED: `benc_status_to_exit_code` matches documented CLI codes.
- **B-014** FIXED: README.md / README.fa.md API reference corrected (removed
  nonexistent benc_fs.h / benc_tar_read / file-API claims), memory API and
  ownership documented.
- **B-015** FIXED: CMake version vars + SOVERSION/OUTPUT_NAME aligned.
- **B-016** DEFERRED: duplicate SHA-256/HMAC/PBKDF2/HKDF remain in benc.c and
  benc_crypto.c; both produce identical KAT results; ChaCha20 was the divergent
  one and is now unified.


## 2026-12-20 (second cycle) — further hardening

- **B-016** FIXED+VERIFIED: removed duplicate SHA-256/HMAC/PBKDF2/HKDF from
  `benc.c`; CLI now calls the canonical `benc_crypto.c` via thin wrappers
  (added `benc_pbkdf2_sha256_progress` for the CLI progress bar). CLI 109/109,
  API 40/40, KATs unchanged.
- **B-017** FIXED+VERIFIED: memory API could not decrypt CLI v4 text containers
  (canonical header always emitted the v5 18-field layout). `api_header_canonical`
  now emits the v4 14-field layout for v4 and decrypts v4; regression test added.
- **B-018** FIXED+VERIFIED: `benc_encrypt(NULL, 0, ...)` returned `BENC_E_CODEC`
  with default/any compression. Zero-length input now normalised to a valid
  empty buffer and produces a valid container; regression test added.
- **B-019** FIXED+VERIFIED: LZMA2/Zstd decoders grew output without bound.
  Added `bc_grow()` with a 1 GiB cap (`BENC_DECODE_MAX`) and overflow checks;
  both decoders use it.
- **B-020** FIXED: KEM identity clarified — vendored backend is pq-crystals
  Kyber-768 (round-3), not FIPS 203 ML-KEM. Header/docs state this; the
  historical `"ml-kem-768"` container tag is kept for format compatibility.
  No signature/sender-auth claims.
- Verification: CLI 109/109, API 40/40 (CTest), ASan+UBSan clean (API + full
  CLI suite, leak detection on), Makefile + CMake builds clean.


## 2026-12-21 — BENC 2.0.0 FIPS 203 ML-KEM migration

- **B-020 (Kyber/ML-KEM identification) RESOLVED BY MIGRATION**: legacy Kyber
  round-3 implementation (`libbenc/vendor/kyber`, `benc_kem.{c,h}`) removed and
  replaced by vendored `mlkem-native` v2.1.0 implementing FIPS 203 ML-KEM-512,
  ML-KEM-768, ML-KEM-1024.
- **B-017 (legacy v4 API decryption) SUPERSEDED**: v4/v5/v6 containers are no
  longer produced or accepted; container format is now v7 only. Test updated to
  reject legacy v4.
- **New public API** `benc_mlkem.h`; `benc_encrypt_opts.mlkem_param_set`;
  PQ/hybrid modes implemented in the memory API (previously BENC_E_UNSUPPORTED).
- **Container format v7**: canonical header KEM field now `ML-KEM-512|768|1024`;
  CLI and API both emit/accept v7; v5/v6 rejected with BENC_E_UNSUPPORTED.
- **Verification**: FIPS 203 KATs (mlkem-native official vectors) pass for all
  three parameter sets; CLI 136/136, API 75/75, ASan/UBSan clean, CLI<->API
  PQ/hybrid interop verified both directions.
- **Version**: 2.0.0 (breaking).


## 2026-12-23 — LZMA2 decoder hardening (v2.1.8)

- **B-021 P0 FIXED**: `bc_lzma2_decode_stream` had an out-of-bounds read on a
  malformed uncompressed chunk (size check `ip + sz > in_len` was wrapped by
  `|| op + sz > out_cap`, then memcpy read `sz` bytes anyway). Rewrote checks
  with subtraction form; reject chunk if data missing.
- **B-022 P0 FIXED**: probability table was only initialized when
  reset_state/reset_dict; a first chunk without reset used uninitialized
  memory. Always `lzma_probs_init` on allocation.
- **B-023 P1 FIXED**: LZMA2 properties byte (0..224) now validated.
- **B-024 P1 FIXED**: `benc_compress` ignored invalid level (zstd 99, lzma2 -2,
  none 5). Now returns BENC_E_INVALID_ARG.
- Tests: API 94 (7 new malformed-decompress/level checks); fuzz harness now
  fuzzes benc_decompress for lzma2/zstd, 50k iterations ASan/UBSan clean.


## 2026-12-23 — zstd decoder UB (v2.1.9)

- **B-025 P0 FIXED**: `benc_zstd_decode_mem` passed NULL `out` to
  `memcpy`/`memset` when a zero-size raw/RLE block appeared before any output
  allocation (UBSan null-pointer). Guard size==0 and allocate a 1-byte output
  buffer so empty output is non-NULL.
- Regression tests: zstd zero-size raw block; empty-input round trip for
  none/lzma2/zstd. API 98.


## 2026-12-23 — GCC -fanalyzer findings (v2.1.10)

- **B-026 P1 FIXED**: benc_tar_extract leaked `FILE *f` and `char *in` on many
  early-return error paths; refactored all error paths through `fail:`/`fail_f:`
  (also fixed accidental double free introduced during refactor).
- **B-027 P2 FIXED**: sha256_core now zero-initializes `w[64]` (analyzer
  CWE-457 report; logically all elements were assigned).
- GCC -fanalyzer is clean on benc.c, benc_api.c, benc_stream.c, benc_codecs.c,
  benc_tar.c, benc_crypto.c.


## 2026-12-23 — clang static analyzer (v2.1.11)

- **B-028 P2 FIXED**: benc_api.c decode_text_body could pass NULL to memcpy
  if the first body line were empty and a later line non-empty (analyzer
  core.NonNullParamChecker); guarded.
- **B-029 P2 FIXED**: benc_stream.c memcpy(h.kem_pk, eo->kem_public_key, len)
  without NULL check (defensive); guarded.
- Clang --analyze clean on benc_api/benc_stream/benc_tar/benc_crypto; codecs
  warnings reviewed (FSE norms sums == table sizes; harmless dead store).
