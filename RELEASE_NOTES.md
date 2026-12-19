# 🔐 benc v1.10.0 — Release Notes

**Tiny, dependency-free file & directory encryption — one password, one file.**  
Binary-tight by default · ASCII-safe on request · Everywhere

---

## 📦 What's New in v1.10.0

### 🛡️ Safe Directory Cleanup

Failed directory extractions no longer leave behind temporary staging directories. A new portable `recursive_remove()` implementation replaces the previous `system("rm -rf ...")` approach:

| Platform | Implementation |
|----------|----------------|
| POSIX | `lstat` / `opendir` / `unlink` / `rmdir` |
| Windows | `FindFirstFileA` / `DeleteFileA` / `RemoveDirectoryA` |
| Fallback | `remove()` |

Cleanup now runs on **all** failure paths, including copy errors and early extraction aborts.

### 🧪 Regression Tests

5 new tests cover directory cleanup under edge cases:
- Nested directory extraction (`tree/sub/deep/file.txt`)
- Filenames with spaces and quotes (`a b's quote.txt`)
- Leftover staging directory detection
- Full encrypt → decrypt round-trip for directory archives

---

## 🚀 Features

- **One password** — PBKDF2-HMAC-SHA256 key derivation with ChaCha20 encryption and HMAC-SHA256 authentication
- **Post-quantum security** — ML-KEM-768 (Kyber-768) encapsulation for container format v5
- **Hybrid mode** — Password master + KEM shared secret via HKDF-SHA256
- **Compression** — LZMA2 (default) or Zstandard before encryption
- **Two output formats** — Binary `.bcb` (default) or ASCII `.bct` (text-safe via base64)
- **Directory support** — Whole directories packed into a tar and encrypted
- **Cross-platform** — Windows, macOS, Linux, FreeBSD, Android/Termux

---

## 📊 Library & CLI

| | Status |
|---|---|
| `libbenc` static library | ✅ Built & exported |
| `libbenc` shared library | ✅ Built & exported |
| `benc` CLI | ✅ Built & tested |
| External C consumer | ✅ Links & runs |
| External C++ consumer | ✅ Links & runs |
| All 18 platform targets | ✅ Build verified |
| Test suite | ✅ **109/109 pass** |

---

## 📖 Installation

### From source

```bash
git clone https://github.com/ArdeshirV/benc.git
cd benc
make
sudo make install
```

### Cross-compilation

```bash
make windows-amd64    # Windows 64-bit
make macos-arm64      # macOS Apple Silicon
make linux-arm64      # Linux ARM64
make android-arm64    # Android ARM64
make bsd-amd64        # FreeBSD AMD64
make termux-arm64     # Android/Termux ARM64
```

---

## 🔒 Security

- AES-free design — ChaCha20 stream cipher
- HMAC-SHA256 authentication (encrypt-then-MAC)
- PBKDF2-HMAC-SHA256 with 210,000 default iterations
- ML-KEM-768 post-quantum key encapsulation
- Constant-time comparison for authentication tags
- No external cryptographic dependencies — all primitives in-tree

---

## 📜 Changelog

### v1.10.0 (2026-12-19)
- Added `recursive_remove()` for safe, portable directory cleanup
- Directory extraction cleanup now runs on all failure paths
- Added 5 regression tests for directory cleanup edge cases
- Version bump: 1.9.5 → 1.10.0

### v1.9.5 (previous)
- Container format v5 with ML-KEM-768 post-quantum support
- Hybrid password + KEM mode
- Windows, macOS, Linux, FreeBSD, Android/Termux builds

---

> 💡 **Quick start:** `benc notes.pdf` encrypts; `benc notes.pdf.bcb` decrypts.  
> 🌍 **Supports:** Windows · macOS · Linux · FreeBSD · Android/Termux  
> 📄 **License:** Apache-2.0