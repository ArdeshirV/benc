# 🔐 benc v2.1.8 — Streaming & File API (container v8), LZMA2 decoder hardening

**Tiny, dependency-free file & directory encryption — one password, one file.**
PBKDF2-HMAC-SHA256 · ChaCha20 · HMAC-SHA256 · LZMA2/Zstd · FIPS 203 ML-KEM · **Streaming**

---

## ✨ Highlights

- **Streaming & File API** in `libbenc` (`<benc/benc_stream.h>`) and `benc` CLI
- Genuine incremental, bounded-memory encryption/decryption (new **v8** segmented container)
- `--stream` / `--chunk` CLI options; `-` for stdin/stdout pipelines
- `benc_encrypt_stream`, `benc_decrypt_stream`, `benc_encrypt_file`, `benc_decrypt_file`
- Per-chunk authentication with hash chaining; truncation/reorder/tamper detection
- Atomic file output: failed or cancelled runs never leave a partial output file
- `benc info` understands v8 containers
- Existing v7 memory API, CLI and formats unchanged
- **2.1.8 fixes**: memory API returns `BENC_E_UNSUPPORTED` for v8 containers;
  default decrypt output strips `.v8`; CLI streaming auto-detect polish

---

## 🌊 Streaming (v8 container)

For large inputs and pipes, `--stream` processes the payload in fixed chunks:

```console
benc encrypt --stream -p pw big.iso big.v8
benc decrypt -p pw big.v8 big.iso            # auto-detected
benc encrypt --stream -p pw - - < big.iso > big.v8
benc decrypt --stream -p pw big.v8 - > big.iso
```

- Header (salt, nonce, mode, ML-KEM material, compression) is bound into the MAC chain.
- Each chunk: `HMAC(prev || idx || len || ciphertext)`; end record
  `HMAC(prev || "END" || nchunks || total_ct)` detects truncation, reordering,
  duplication and modification.
- Plaintext for a chunk is written **only after** that chunk's MAC verifies.
- File helpers write to a temp file and rename only after the end record verifies.
- Streaming to stdout emits verified chunks incrementally; failures are reported
  on stderr with a non-zero exit (documented trust model).
- Compression none/lzma2/zstd, password/PQ/hybrid modes supported per chunk.
- Measured peak RSS ~5 MB for a 200 MB file (default 1 MiB chunk).

---

## 🧩 Library & API

- New public header `<benc/benc_stream.h>` (installed, exported symbols).
- `benc_encrypt_opts.progress` is now invoked during compression; returns
  `BENC_E_CANCELLED` on cancellation.
- Options structs validated (`struct_size`).

---

## 🧪 Testing & Verification

| Layer | Result |
|-------|--------|
| CLI suite (`tests/run_tests.sh`) | ✅ 152/152 pass (16 new streaming tests) |
| Library/API suite (CTest `benc_api`) | ✅ 84/84 pass (stream none/lzma2/zstd, PQ, hybrid, tamper, truncation, cancel) |
| ASan + UBSan + leak detection | ✅ clean (API suite + CLI streaming) |
| 200 MB file streaming round-trip | ✅ peak RSS ~4.6 MB encrypt / ~4.9 MB decrypt |
| External C/C++/stream examples (`find_package(benc 2.1)`) | ✅ build and run |
| Makefile + CMake static/shared + install + ctest | ✅ clean |
| Cross-platform builds | compile-verified (not runtime-tested) |

---

## ⚠️ Compatibility

- **v8** is a new container version; v7/v5/v6 password containers remain readable
  by the memory API and CLI. Legacy Kyber KEM containers remain rejected.
- v8 is binary only (`--textout` not applicable).
- No public API/ABI break; additive functions only (version 2.1.0).
- Not NIST-validated / FIPS 140 certified (ML-KEM is tested against official
  FIPS 203 KAT vectors only).

---

> 🌍 **Supports:** Windows · macOS · Linux · FreeBSD · Android/Termux
> 📄 **License:** Apache-2.0
