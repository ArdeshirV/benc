# BENC Streaming v8 Design

## Why a new version
v7 authenticates the entire ciphertext with a single trailing HMAC, so a
decryptor must buffer all bytes before it can authenticate — unbounded memory.
v8 keeps v7's header and key schedule but wraps the payload in authenticated
chunks.

## Wire format
Header line (ASCII, one line, newline-terminated), 17 `|`-separated fields:
```
benc|8|PBKDF2-HMAC-SHA256|<iters>|ChaCha20|HMAC-SHA256|<comp>|<level>|<threads>|<mode>|<kem>|<chunk>|<salt_b64>|<nonce_b64>|<size|->|<kem_pk_b64>|<kem_ct_b64>
```
Then records (binary):
```
BE32 ciphertext_len   (0xFFFFFFFF = end record)
ciphertext bytes      (compressed chunk, ChaCha20 with continuing keystream)
32-byte HMAC
```
End record: `0xFFFFFFFF` + 32-byte HMAC.

- ChaCha20 keystream continues across chunks (same key/nonce, single counter).
- Keys: identical v7 derivation (PBKDF2-HMAC-SHA256 -> 64B master; hybrid uses
  HKDF-SHA256 with info "benc v1.3 hybrid key v1").
- MAC chain:
  - chunk i: `HMAC(mac_key, (i==0 ? header : prev_mac) || BE64(i) || BE32(len) || ct_i)`
  - end:   `HMAC(mac_key, (empty ? header : prev_mac) || "END" || BE64(n) || BE64(total_ct))`
- Chunk plaintext (<= chunk byte count) is independently compressed; the
  header's Size field is "-" (unknown for streaming) or optional.
- Decrypt: verify chunk MAC before emitting plaintext; reject truncation
  (missing end record), trailing data, reorder/dup (index in MAC), tamper.
- Limits: chunk 4096..16 MiB; CT record <= chunk+4 MiB; max 10M iterations.

## Rejected alternatives
- Single whole-file MAC with seek-back: not streaming, requires seekable
  output.
- Authenticate only at end: exposes unauthenticated plaintext; rejected.
- New cipher / AEAD dependency: not needed; HMAC-SHA256 chain is established
  encrypt-then-MAC with per-chunk binding to index and header.
