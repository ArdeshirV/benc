# BENC 2.0.0 Migration Guide (FIPS 203 ML-KEM)

## Summary of breaking changes

BENC 2.0.0 replaces the legacy Kyber round-3 backend (BENC 1.x) with genuine
**NIST FIPS 203 ML-KEM** (vendored `mlkem-native` v2.1.0) and redesigns the
container format.

| Area | BENC 1.x | BENC 2.0.0 |
|------|----------|------------|
| Post-quantum algorithm | Kyber-768 round-3 | FIPS 203 ML-KEM-512/768/1024 |
| Container version | v5 text / v6 binary | **v7** text & binary |
| PQ key sizes | 1184 / 2400 / 1088 | 800/1632/768, 1184/2400/1088, 1568/3168/1568 |
| KEM header tag | `ml-kem-768` | `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024` |
| KEM API | `benc_kem.h`, `benc_kem_*` | `benc_mlkem.h`, `benc_mlkem_*` |
| Memory API PQ/hybrid | unsupported (`BENC_E_UNSUPPORTED`) | **supported** |

## Removed APIs

- `libbenc/include/benc/benc_kem.h` (`benc_kem`, `benc_kem_new`, `benc_kem_free`,
  `benc_kem_keypair`, `benc_kem_encapsulate`, `benc_kem_decapsulate`)
- `benc_kem_keygen()`, `benc_kem_fingerprint()`
- `BENC_KEM_*_LEN` macros
- Constants `BENC_MODE_PQ`, `BENC_MODE_HYBRID` retained; `benc_encrypt_opts`
  gained `benc_mlkem_param_set mlkem_param_set`.

## New ML-KEM API (`<benc/benc_mlkem.h>`)

```c
typedef int32_t benc_mlkem_param_set;
#define BENC_MLKEM_512  512
#define BENC_MLKEM_768  768
#define BENC_MLKEM_1024 1024

int benc_mlkem_is_valid(benc_mlkem_param_set ps);
const char *benc_mlkem_name(benc_mlkem_param_set ps);
size_t benc_mlkem_public_key_len(benc_mlkem_param_set ps);
size_t benc_mlkem_secret_key_len(benc_mlkem_param_set ps);
size_t benc_mlkem_ciphertext_len(benc_mlkem_param_set ps);
int benc_mlkem_check_public_key(benc_mlkem_param_set ps, const uint8_t *pk, size_t pk_len);
int benc_mlkem_check_secret_key(benc_mlkem_param_set ps, const uint8_t *sk, size_t sk_len);
int benc_mlkem_keygen(benc_mlkem_param_set ps, uint8_t *pk, size_t pk_cap, size_t *pk_len,
                      uint8_t *sk, size_t sk_cap, size_t *sk_len);
int benc_mlkem_encapsulate(benc_mlkem_param_set ps, const uint8_t *pk, size_t pk_len,
                           uint8_t *ct, size_t ct_cap, size_t *ct_len,
                           uint8_t *ss, size_t ss_cap, size_t *ss_len);
int benc_mlkem_decapsulate(benc_mlkem_param_set ps, const uint8_t *ct, size_t ct_len,
                           const uint8_t *sk, size_t sk_len,
                           uint8_t *ss, size_t ss_cap, size_t *ss_len);
benc_status benc_mlkem_fingerprint(const uint8_t *pk, size_t pk_len, char out_hex[17]);
```

Return codes are the `BENC_E_*` status values. Caller owns all buffers;
capacities are checked and `BENC_E_BUFFER_TOO_SMALL` / `BENC_E_FORMAT` are
returned on mismatch. Invalid ciphertexts use FIPS 203 implicit rejection
(decapsulation returns a pseudorandom shared secret and succeeds).

## Memory API PQ / hybrid

```c
benc_encrypt_opts eo;
benc_encrypt_opts_init(&eo);
eo.mode = BENC_MODE_PQ;              /* or BENC_MODE_HYBRID (password + ML-KEM) */
eo.mlkem_param_set = BENC_MLKEM_768;
eo.kem_public_key = pk;  eo.kem_public_key_len = pk_len;
/* hybrid only: */ eo.password = pw; eo.password_len = pw_len;

benc_decrypt_opts dop;
benc_decrypt_opts_init(&dop);
dop.kem_secret_key = sk; dop.kem_secret_key_len = sk_len;
/* hybrid only: */ dop.password = pw; dop.password_len = pw_len;
```

Hybrid key derivation (identical in CLI and API): PBKDF2-HMAC-SHA256 produces
a 64-byte master secret; HKDF-SHA256(ikm = ML-KEM shared secret, salt = master)
→ 32-byte PRK; HKDF-SHA256(ikm = PRK, info = `"benc v1.3 hybrid key v1"`) →
64-byte key (first 32 = ChaCha20 key, last 32 = HMAC key).

## Container format v7

- Text container (`.bct`): `Version: 7`
- Binary container (`.bcb`): magic `BENC`, version byte `7`, BE32 header length,
  base64 canonical header, raw ciphertext||tag.
- Canonical header field 16 = KEM parameter set (`ML-KEM-512|768|1024` or `none`),
  fields 17/18 = base64 public key / ciphertext (as in v5).
- v5/v6 containers (Kyber round-3) are **rejected** with `BENC_E_UNSUPPORTED`
  / CLI exit 7 (`unsupported KEM`). There is no migration path: re-encrypt with
  BENC 2.0.0.

## CLI changes

```
benc --keygen[=512|768|1024] --output kem   # default ML-KEM-768
benc --keygen-512 | --keygen-768 | --keygen-1024
benc encrypt --kem kem.pub file             # PQ (no password)
benc encrypt --hybrid --kem kem.pub -p pw file
benc decrypt --key kem.priv file.bcb        # PQ
benc decrypt --hybrid --key kem.priv -p pw file.bcb
benc info file.bcb                          # now prints Mode / KEM / KEM pubkey fp
```

Key files remain raw binary (`--binout`) or base64 text (default); the
parameter set is inferred from the file size.

## Dependent applications

Consumers (e.g. Securitor) must:
1. Replace `benc_kem.h` usage with `benc_mlkem.h`; pass a parameter set.
2. Update key storage to FIPS 203 lengths for the chosen parameter set.
3. Re-encrypt existing BENC 1.x PQ containers (no backward compatibility).
4. Rebuild against `libbenc` 2.0.0 (`benc::benc` CMake target unchanged).

## FIPS 203 conformance statement

BENC 2.0.0 is **designed to conform** to FIPS 203 using the mlkem-native
reference implementation and is **tested against the mlkem-native FIPS 203
known-answer vectors** for ML-KEM-512/768/1024 (keygen, encapsulation,
decapsulation, shared-secret agreement). This is **not** a formal NIST
validation or FIPS 140 certification.
