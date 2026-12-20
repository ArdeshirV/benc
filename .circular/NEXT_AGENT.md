# NEXT AGENT — BENC continuation

## Current state
- Branch: main. HEAD: see `git log -1` (last: hardening cycle `5db6e03`).
- Version: 1.11.0 (released tag v1.11.0; follow-up hardening commits after tag).
- Working tree: clean unless noted.
- Latest release: v1.11.0 (21 platform zips + SHA256SUMS).

## Completed
- B-001 ChaCha20 partial-block/endianness, B-002 PBKDF2 buffer, B-003 buf leak,
  B-004 single chacha, B-005 real v5/v6 container interop, B-006/7/8 CMake,
  B-009 in-memory codecs, B-010/11/12/13/14/15 options/selftest/versions/docs.
- B-016 duplicate SHA/HMAC/PBKDF2/HKDF consolidated onto benc_crypto.c.
- B-017 API v4 text container compatibility.
- B-018 NULL+0 input.
- B-019 bounded decompression (1 GiB cap in benc_codecs.c bc_grow).
- B-020 KEM identity clarified (Kyber-768, tag "ml-kem-768").

## Verification
- CLI 109/109; API/CTest 40/40; ASan+UBSan clean; external C/C++ consumers pass.
- Makefile + CMake static/shared build + install + ctest pass.

## Remaining / next
1. Release the follow-up hardening (B-016..B-020) — bump to 1.11.1 or 1.12.0,
   rebuild all 21 platform zips, publish new GitHub release, update SHA256SUMS.
2. Consider implementing PQ/hybrid in the memory API (currently CLI-only,
   returns BENC_E_UNSUPPORTED) — needs API design + tests.
3. Cross-compiled targets remain compile-verified only (no runtime hosts).
4. Do NOT change KEM container tag ("ml-kem-768" kept for format compat).
5. Legacy 1.10.0 memory-API containers remain unrecoverable (documented warning).
