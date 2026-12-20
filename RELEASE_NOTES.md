# 🔐 benc v1.11.0 — Release Notes

**Tiny, dependency-free file & directory encryption — one password, one file.**
PBKDF2-HMAC-SHA256 · ChaCha20 · HMAC-SHA256 · LZMA2/Zstd · ML-KEM-768

---

## ✨ Highlights

- **Critical ChaCha20 correctness fix** in the public library API (`benc_crypto.c`)
- **Memory-safety fixes** in the public API (PBKDF2 key buffer, buffer release)
- **One canonical ChaCha20 implementation** shared by the CLI and the library
- **Real container-format interoperability**: the memory API now reads and writes
  the same BENC v5 (text) / v6 (binary) containers as the CLI in both directions
- **In-memory compression API** (`benc_compress` / `benc_decompress`) with no
  temporary files, plus `benc_lzma2_*_mem` / `benc_zstd_*_mem`
- **CMake build fixed** (library sources, Kyber include, CTest integration)
- **Version reporting unified** at `1.11.0` across CLI, library, headers and CMake

---

## 🔐 Security & Cryptographic Fixes

### ChaCha20 partial-block defect (fixed)

`benc_chacha20_xor()` in `libbenc/src/benc_crypto.c` had two defects:

1. **Out-of-bounds read on partial blocks.** The context starts with `pos = 64`
   (empty keystream). The final partial-block loop read `c->ks[c->pos++]`
   without first generating a new keystream block, reading past the 64-byte
   keystream array for any input length not a multiple of 64 (and for inputs
   shorter than 64 bytes).
2. **Wrong byte order.** Keystream words were serialized big-endian instead of
   the little-endian order used by the ChaCha20 construction and by the CLI,
   so the public API produced ciphertext incompatible with standard ChaCha20.

The fixed streaming loop generates a fresh block when the buffer is exhausted,
serializes words little-endian, advances the 64-bit counter, and XORs only the
available bytes. Verified against an independent reference implementation and
RFC 7539 block vector; boundary lengths `0, 1, 2, 15, 16, 31, 32, 63, 64, 65,
66, 79, 127, 128, 129, 191, 192, 193, 255, 256, 257, 1023, 1024, 1025` and
incremental calls (`1, 63, 64, 65, 3, 100, 4`) all match the single-call result.

### PBKDF2 output-buffer overflow (fixed)

`api_encrypt_mem` / `api_decrypt_mem` wrote a 64-byte PBKDF2 output into a
32-byte `enc_key` array. Encryption and decryption now derive into a properly
sized 64-byte buffer, split into encryption/MAC keys, and wipe it on every exit.

### Container format interoperability (fixed)

The memory API previously used a private `BENC` + little-endian header that
collided with the CLI v6 magic and was not readable by the CLI. It now uses the
CLI's canonical header and body encoding:
- text container (v5): readable header + base64 body
- binary container (v6): `BENC` + version + length + base64 canonical header + raw body

Verified both directions (CLI↔API) for binary and text containers, with and
without compression.

### Buffer memory leak (fixed)

`benc_buf_free()` only released buffers when `free_fn` was set, leaking all
memory-API outputs. It now falls back to the default deallocator, resets the
struct, and is safe to call on a zeroed buffer. `benc_buf_free_secure()` wipes
before releasing.

---

## 🧩 Library & API

- New `libbenc/include/benc/benc_crypto.h` public primitives header (SHA-256,
  HMAC-SHA256, PBKDF2, HKDF, ChaCha20 block, constant-time compare).
- `benc_selftest()` now performs real ChaCha20/SHA-256/HMAC/PBKDF2 known-answer
  checks plus a container round trip (was returning `BENC_E_UNSUPPORTED`).
- `benc_container_info()` / `benc_container_verify()` understand the real
  containers; `benc_status_to_exit_code()` matches documented CLI codes.
- Unsupported options (KEM/PQ/hybrid mode, custom allocators, unknown
  compression) now return `BENC_E_UNSUPPORTED` instead of being ignored.
- `benc_encrypt_string()` / `benc_decrypt_string()` always use a text container
  so the result is a NUL-terminated C string.
- Shared libraries are named `libbenc.so` / `libbenc.so.1` (SOVERSION 1).

---

## 🖥️ CLI

- Single canonical ChaCha20 implementation shared with the library
  (no duplicated crypto code); no CLI output change.
- Version output is `benc 1.11.0`.
- Directory extraction cleanup (`recursive_remove`) from the previous release
  is included.

---

## 🧪 Testing & Verification

| Layer | Result |
|-------|--------|
| CLI suite (`tests/run_tests.sh`) | ✅ 109/109 pass (native Linux x86_64) |
| Library/API tests (`tests/api_tests.c`, CTest) | ✅ 37/37 pass |
| Known-answer vectors (ChaCha20 block/keystream, SHA-256, HMAC, PBKDF2 64-byte) | ✅ pass |
| ChaCha20 boundary & incremental calls | ✅ pass |
| CLI↔API interoperability (binary/text, none/lzma2/zstd) | ✅ pass |
| ASan + UBSan (API tests + full CLI suite, leak detection on) | ✅ clean |
| External C consumer (static & shared, `find_package`) | ✅ runs |
| External C++ consumer (static & shared, `find_package`) | ✅ runs |
| Makefile native build | ✅ |
| CMake static/shared build + install + CTest | ✅ |
| Cross-platform builds | compile-verified for all release targets (not runtime-tested) |

---

## 📦 Downloads

| Platform | Architecture | Asset |
|----------|--------------|-------|
| Linux | x86_64 | `benc-linux-amd64.zip` |
| Linux | x86 | `benc-linux-x86.zip` |
| Linux | ARM64 | `benc-linux-arm64.zip` |
| Linux | ARM | `benc-linux-arm.zip` |
| Windows | x86_64 | `benc-windows-amd64.zip` |
| Windows | x86 | `benc-windows-x86.zip` |
| Windows | ARM64 | `benc-windows-arm64.zip` |
| Windows | ARM | `benc-windows-arm.zip` |
| macOS | x86_64 | `benc-macos-amd64.zip` |
| macOS | ARM64 | `benc-macos-arm64.zip` |
| macOS | universal | `benc-macos-universal.zip` |
| FreeBSD | x86_64 | `benc-BSD-amd64.zip` |
| FreeBSD | x86 | `benc-BSD-x86.zip` |
| FreeBSD | ARM64 | `benc-BSD-arm64.zip` |
| FreeBSD | ARM | `benc-BSD-arm.zip` |
| Android | x86_64 | `benc-android-amd64.zip` |
| Android | ARM64 | `benc-android-arm64.zip` |
| Android | ARM | `benc-android-arm.zip` |
| Termux | x86_64 | `benc-termux-amd64.zip` |
| Termux | ARM64 | `benc-termux-arm64.zip` |
| Termux | ARM | `benc-termux-arm.zip` |

All assets are downloadable from the release page linked above. SHA-256
checksums are provided in `SHA256SUMS`.

---

## 🔎 Integrity Verification

```console
sha256sum -c SHA256SUMS
```

---

## ⚠️ Compatibility & Notes

- **Container format unchanged**: v5 (text) and v6 (binary) containers are
  identical to 1.10.0. Existing containers remain readable.
- **API containers changed**: 1.10.0's private memory-API container is not
  readable by 1.11.0 (it was never interchangeable with the CLI). Memory-API
  users should re-encrypt data produced with 1.10.0's memory API.
- **ChaCha20 output changed**: data encrypted with 1.10.0's *memory API* used
  the incorrect big-endian keystream and cannot be recovered by 1.11.0. CLI
  containers are unaffected (the CLI already used the correct implementation).
- ML-KEM-768 is a KEM, not a digital signature; no sender authentication or
  non-repudiation is provided.
- Custom allocators (`benc_env`) and PQ/hybrid modes are CLI-only; the memory
  API returns `BENC_E_UNSUPPORTED` for them.
- Cross-compiled binaries are compile-verified only; runtime verification was
  performed on native Linux x86_64.

---

> 🌍 **Supports:** Windows · macOS · Linux · FreeBSD · Android/Termux
> 📄 **License:** Apache-2.0
