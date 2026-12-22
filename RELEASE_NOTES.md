# 🔐 benc v2.0.1 — FIPS 203 ML-KEM (patch release)

**Tiny, dependency-free file & directory encryption — one password, one file.**
PBKDF2-HMAC-SHA256 · ChaCha20 · HMAC-SHA256 · LZMA2/Zstd · **FIPS 203 ML-KEM**

> ⚠️ **Breaking release.** Legacy Kyber round-3 support and v5/v6 containers
> are removed. See `docs/MIGRATION.md`.

---

## ✨ Highlights

- **Patch release** fixing API error-code consistency and adding CI
- **Genuine NIST FIPS 203 ML-KEM** — ML-KEM-512, ML-KEM-768, ML-KEM-1024
- **Unified ML-KEM public API** (`<benc/benc_mlkem.h>`) with parameter-set selection
- **PQ and hybrid modes in the memory API** (previously CLI-only)
- **Container format v7** with unambiguous FIPS 203 algorithm identifiers
- **Legacy Kyber round-3 removed** and rejected explicitly
- Verified against official mlkem-native FIPS 203 known-answer vectors

---

## 🔐 Cryptographic modernization

### FIPS 203 ML-KEM

| Parameter set | Public key | Secret key | Ciphertext | Shared secret |
|---------------|-----------:|-----------:|-----------:|--------------:|
| ML-KEM-512  | 800  | 1632 | 768  | 32 |
| ML-KEM-768  | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

Backend: vendored **mlkem-native v2.1.0** (`libbenc/vendor/mlkem-native/`,
Apache-2.0 OR ISC OR MIT), portable C backend, BENC platform RNG and wipe
callbacks.

### FIPS 203 verification

Known-answer tests (mlkem-native official vectors) pass for all three sets:
key generation, encapsulation, decapsulation and shared-secret agreement.
The API performs FIPS 203 input checks (public-key modulus check, key
encoding checks) and implicit rejection on invalid ciphertexts.

> This is **not** a formal NIST validation or FIPS 140 certification.

### Hybrid construction

PBKDF2-HMAC-SHA256 → 64-byte master. HKDF-SHA256(ikm = ML-KEM shared secret,
salt = master) → PRK; HKDF-SHA256(ikm = PRK, info = `"benc v1.3 hybrid key v1"`)
→ 64-byte key (32-byte ChaCha20 key + 32-byte HMAC key).

---

## 🧩 Library & API

### 2.0.1 fixes
- API returns `BENC_E_UNSUPPORTED` (-7) for legacy `ml-kem-768` containers
  (consistent with CLI exit code 7 and documentation).
- Exercise adapter error mapping fixed: mlkem-native `MLK_ERR_RNG_FAIL` →
  `BENC_E_RANDOM`, `OUT_OF_MEMORY` → `BENC_E_NOMEM`, `INVALID_PK/SK` →
  `BENC_E_FORMAT`.
- README/README.fa aligned with the implemented API; examples switched to
  `find_package(benc 2.0)`; new `mlkem_example.c`.
- CI workflow added (`.github/workflows/ci.yml`).

- New `benc_mlkem.h`: `benc_mlkem_keygen`, `benc_mlkem_encapsulate`,
  `benc_mlkem_decapsulate`, `benc_mlkem_check_public_key`,
  `benc_mlkem_check_secret_key`, `benc_mlkem_name`, size helpers,
  `benc_mlkem_fingerprint`.
- `benc_encrypt_opts` gains `mlkem_param_set`; `BENC_MODE_PQ` and
  `BENC_MODE_HYBRID` now work in `benc_encrypt` / `benc_decrypt`.
- `benc_info` exposes `kem_param_set`; `benc_selftest` covers ML-KEM.
- Removed: `benc_kem.h`, `benc_kem_*` functions, `BENC_KEM_*_LEN` macros.

---

## 🖥️ CLI

```
benc --keygen=512|768|1024 --output kem   # default ML-KEM-768
benc encrypt --kem kem.pub file           # PQ-only
benc encrypt --hybrid --kem kem.pub -p pw file
benc decrypt --key kem.priv file.bcb      # PQ-only
benc decrypt --hybrid --key kem.priv -p pw file.bcb
benc info file.bcb                        # Mode / KEM / pubkey fingerprint
```

`benc info` now reports the container mode, KEM parameter set, public-key
fingerprint and ciphertext size.

---

## 🧪 Testing & Verification

| Layer | Result |
|-------|--------|
| FIPS 203 ML-KEM KATs (512/768/1024) | ✅ pass |
| CLI suite (`tests/run_tests.sh`) | ✅ 136/136 pass |
| Library/API suite (CTest `benc_api`) | ✅ 78/78 pass |
| ASan + UBSan + leak detection | ✅ clean (API suite) |
| CLI ↔ API interop (PQ + hybrid, both ways) | ✅ verified |
| External C/C++ consumers (`find_package`) | ✅ pass |
| Makefile + CMake static/shared + install + ctest | ✅ clean |
| Cross-platform builds | compile-verified (not runtime-tested) |

---

## 📦 Downloads

All platform archives and `SHA256SUMS` are attached to this release.
Asset names follow `benc-<platform>-<arch>.zip`.

---

## 🔎 Integrity Verification

```console
sha256sum -c SHA256SUMS
```

---

## ⚠️ Compatibility

- **Container format v7 only**; v5/v6 (Kyber round-3) containers are rejected.
- **API breaking changes** — see `docs/MIGRATION.md`.
- PQ/hybrid key files: raw binary (`--binout`) or base64 text.
- Cross-compiled binaries are compile-verified only.

---

> 🌍 **Supports:** Windows · macOS · Linux · FreeBSD · Android/Termux
> 📄 **License:** Apache-2.0
