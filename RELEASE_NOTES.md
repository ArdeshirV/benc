# 🔐 benc v1.11.1 — Release Notes

**Tiny, dependency-free file & directory encryption — one password, one file.**
PBKDF2-HMAC-SHA256 · ChaCha20 · HMAC-SHA256 · LZMA2/Zstd · Kyber-768

---

## ✨ Highlights

- Consolidated duplicate cryptographic primitives (B-016)
- Memory API now decrypts previous-format **v4** text containers (B-017)
- `NULL` + zero-length input now yields a valid empty container (B-018)
- Bounded LZMA2/Zstd decompression (1 GiB cap, overflow-checked) (B-019)
- Clarified KEM backend identity: **Kyber-768 (round-3)**, not FIPS 203 ML-KEM (B-020)

---

## 🔐 Security & Cryptographic Fixes

### B-016 — Single canonical primitives
SHA-256, HMAC-SHA256, PBKDF2 and HKDF are now used from one implementation
(`benc_crypto.c`) by both the CLI and the public API. The CLI keeps thin
wrappers; no behavioral change (identical known-answer results).

### B-017 — v4 container compatibility in the memory API
The memory API always built the v5 18-field canonical header, so it rejected
valid CLI-produced v4 text containers with an authentication error. It now
emits the v4 14-field canonical header for v4 containers and decrypts them.

### B-018 — NULL + zero-length input
`benc_encrypt(NULL, 0, …)` with compression enabled returned `BENC_E_CODEC`.
Zero-length input is now normalised and produces a valid empty container.

### B-019 — Bounded decompression
LZMA2 and Zstd decoders grew output unbounded. Output growth is now capped at
1 GiB (`BENC_DECODE_MAX`) with overflow checks, guarding against
decompression bombs and integer overflow.

### B-020 — KEM identity
The vendored backend is the pq-crystals **Kyber-768** reference (round-3
style), not the final FIPS 203 ML-KEM. Header and docs now state this
explicitly; the historical `"ml-kem-768"` container tag is kept for format
compatibility. A KEM is not a signature and provides no sender identity.

---

## 🧩 Library & API
- Added `benc_pbkdf2_sha256_progress()` (progress-aware PBKDF2, used by CLI).
- Container format v5/v6 unchanged.
- No public API/ABI breaking change.

---

## 🧪 Testing & Verification

| Layer | Result |
|-------|--------|
| CLI suite (`tests/run_tests.sh`) | ✅ 109/109 pass |
| Library/API suite (CTest) | ✅ 40/40 pass (added v4 compat, NULL+0, empty container) |
| ASan + UBSan + leak detection | ✅ clean (API + full CLI suite) |
| External C/C++ consumers (`find_package`, static) | ✅ pass |
| Makefile + CMake static/shared build + install + ctest | ✅ clean |
| Known-answer vectors (ChaCha20, SHA-256, HMAC, PBKDF2) | ✅ unchanged |
| Cross-platform builds | compile-verified (not runtime-tested) |

---

## 📦 Downloads

All 21 platform archives plus `SHA256SUMS` are attached to this release,
matching the v1.10.0/v1.11.0 platform matrix:

| Platform | Architectures |
|----------|---------------|
| Linux | x86_64, x86, ARM64, ARM |
| Windows | x86_64, x86, ARM64, ARM |
| macOS | x86_64, ARM64, universal |
| FreeBSD | x86_64, x86, ARM64, ARM |
| Android | x86_64, ARM64, ARM |
| Termux | x86_64, ARM64, ARM |

Asset names: `benc-<platform>-<arch>.zip`.

---

## 🔎 Integrity Verification

```console
sha256sum -c SHA256SUMS
```

---

## ⚠️ Compatibility & Notes

- Container format v5 (text) / v6 (binary) unchanged; already-readable v4
  text containers are now also readable through the memory API.
- Legacy v1.10.0 *memory-API* containers remain unrecoverable (documented
  warning preserved).
- PQ/hybrid modes and custom allocators remain CLI-only in the memory API
  (`BENC_E_UNSUPPORTED`).
- Cross-compiled binaries are compile-verified only; runtime testing was on
  native Linux x86_64.

---

> 🌍 **Supports:** Windows · macOS · Linux · FreeBSD · Android/Termux
> 📄 **License:** Apache-2.0
