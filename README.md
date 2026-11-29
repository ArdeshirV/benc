<div align="center">

<img src="img/benc.png" alt="benc logo" width="160" />

# 🔐 benc

**Tiny, dependency-free file & directory encryption — one password, one file.**

<i>Binary-tight by default · ASCII-safe on request · Everywhere</i>

<p>
  <img alt="C99" src="https://img.shields.io/badge/language-C99-2b6cb0?style=for-the-badge&logo=c&logoColor=white" />
  <img alt="no dependencies" src="https://img.shields.io/badge/dependencies-none-38a169?style=for-the-badge" />
  <img alt="platforms" src="https://img.shields.io/badge/platforms-Windows%20·%20macOS%20·%20Linux%20·%20BSD%20·%20Termux-805ad5?style=for-the-badge" />
  <img alt="license" src="https://img.shields.io/badge/license-MIT-718096?style=for-the-badge" />
</p>

<sub>ChaCha20 · HMAC-SHA256 · PBKDF2 · LZMA2 · Zstd — all implemented in-tree</sub>

</div>

## 🔐 Technical Summary

> **benc** is a dependency-free C99 CLI that encrypts any file or directory with one password into a single portable container (binary `.bcb` by default, ASCII `.bct` on request), using **PBKDF2-HMAC-SHA256 → ChaCha20 → HMAC-SHA256** (encrypt-then-MAC) with LZMA2/Zstd compression, and supports **post-quantum Kyber-768** encapsulation with hybrid password+KEM key derivation via HKDF-SHA256 (container format v5). It builds and runs on **Windows, Linux, macOS, and FreeBSD** with **no runtime dependencies at all** — the pq-crystals Kyber-768 reference implementation is vendored in-tree.

> 📦 **libbenc is a fully independent library.** Everything benc does — encryption,
> decryption, compression, container format, tar, and post-quantum KEM — lives in
> **libbenc**, a self-contained C99 library with no external dependencies. The
> `benc` executable is just a thin CLI layer on top of it. You can link libbenc
> into your own C or C++ programs and use every capability on RAM buffers and
> strings, without ever touching the CLI. See [🧩 Using libbenc in your own C++
> code](#using-libbenc) and the [📚 libbenc API Reference](#libbenc-api).

---

## 📖 Table of contents

- [✨ What is benc?](#what-is-benc)
- [⚡ Quick start](#quick-start)
- [🧭 Usage](#usage)
- [🔑 Passwords & stdin](#passwords-stdin)
- [🗜️ Compression & directories](#compression-directories)
- [📜 Container format](#container-format)
- [🌌 Post-quantum container (version 5)](#post-quantum-container-v5)
- [🛡️ Security notes](#security-notes)
- [🚦 Exit codes](#exit-codes)
- [🏗️ Build](#build)
- [🗂️ Files](#files)
- [⚖️ License](#license)

---

<a id="what-is-benc"></a>
## ✨ What is benc?

`benc` turns **any file or directory** into a single encrypted container — and
back again — protected by one password. Payloads are compressed *before*
encryption (LZMA2 by default, or Zstd) and decompressed *after* decryption.

The default output is a **tight binary container**. Pass `--textout` to get a
**7-bit ASCII** container instead, which travels safely through e-mail, chat,
USB sticks, line-based editors, version control and printers. A binary file is
recognised by its magic and decrypted transparently.

<div align="center">

| 🎯 One password | 🧊 Zero dependencies | 🌍 Everywhere | 🧾 Text-safe |
|:---:|:---:|:---:|:---:|
| encrypt & decrypt files **and** folders | crypto + codecs in-tree | Windows → macOS → Linux → BSD → Termux | ASCII/base64 containers on demand |

</div>

> 🧬 **Self-contained by design.** SHA-256, HMAC, PBKDF2, ChaCha20, base64, the
> container parser **and** both LZMA2 and Zstd codecs live in this source tree.
> No OpenSSL, no libsodium, no `xz`/`zstd` binaries — just a C99 compiler. That
> is what lets the same code run on a low-end box and a modern Mac.

---

<a id="quick-start"></a>
## ⚡ Quick start

```console
$ benc notes.pdf
Password:
Repeat password:
Encrypted notes.pdf -> notes.pdf.bcb  (16 B, 0.2 s)

$ benc notes.pdf.bcb
Password:
Decrypted notes.pdf.bcb -> notes.pdf  (16 B, 0.2 s)

$ benc --textout notes.pdf
Password:
Repeat password:
Encrypted notes.pdf -> notes.pdf.bct  (16 B, 0.2 s)

$ benc --textout notes.pdf.bct
Password:
Decrypted notes.pdf.bct -> notes.pdf  (16 B, 0.2 s)

$ benc photos/                    # a directory is packed into a tar first
Password:
Repeat password:
Encrypted photos/ -> photos.bcb  (159 B, 0.2 s)

$ benc photos.bcb                  # ... and unpacked again afterwards
Password:
Extracted photos.bcb -> photos  (159 B, 0.2 s)
```

**Everything benc can do:**

```console
benc -c zstd -l 19 -T 8 notes.pdf         # compress with zstd level 19 on 8 threads
benc --no-compress -p secret notes.pdf   # store without compression
benc -i 1000 backup.tar                   # PBKDF2 iterations for new containers
benc -b notes.pdf                         # force binary container
benc -t notes.pdf                         # force ASCII text container
benc -n notes.pdf.bcb                    # restore the stored file name on decrypt
```

**Post-quantum (container format version 5, tool version 1.9.0):**

```console
$ benc --keygen --output kem                     # generate a Kyber-768 key pair (kem.pub / kem.priv)
$ benc --kem kem.pub notes.pdf                 # encrypt to a post-quantum recipient
$ benc --key kem.priv notes.pdf.bcb          # decrypt with the recipient private key

$ benc --hybrid --kem kem.pub notes.pdf      # hybrid: password master + KEM shared secret
$ benc --key kem.priv notes.pdf.bcb --hybrid # hybrid: decrypt with password + private key
```

> ℹ️ Sizes and timings vary with the input and machine. The default output is
> the binary `.bcb` container; `--textout` selects the ASCII `.bct` container.
> The interaction line is the only terminal output: the single status line is
> cleared and redrawn in place while a job runs, and the final result is printed
> once the job finishes.

---

<a id="usage"></a>
## 🧭 Usage

```console
benc [options] <input> [output]        encrypt or decrypt (auto)
benc encrypt [options] <input> [output]         # aliases: enc, e
benc decrypt [options] <input> [output]         # aliases: dec, d
benc info <file>
benc selftest
benc --help
benc --version
```

**Default output names**

- 🔒 `encrypt` → `<input>.bcb` (binary container, **default**), or `<input>.bct`
  with `--textout` (text container)
- 🔓 `decrypt` → input with `.bct` / `.bcb` (or legacy `.benc`) removed, or
  `<input>.dec` if none matches
- 📁 a directory keeps the same naming; encrypt reports it as `dir/` and decrypt
  reports `Extracted …`

If no command is given, `benc` detects the container by its header and encrypts
or decrypts accordingly.

### ⚙️ Options

| Option | Meaning |
| :--- | :--- |
| `-o, --output FILE` | write the result to `FILE` |
| `-p, --password PASS` | supply the password on the command line |
| `-P, --password-file F` | read the password from the first line of `F` |
| `-i, --iterations N` | PBKDF2 iteration count for new files (default `210000`) |
| `-c, --compress NAME` | `lzma2` (default), `zstd`, `none` |
| `--no-compress` | same as `--compress none` |
| `-b, --binout` | write a tight binary container (**default**) |
| `-t, --textout` | write the ASCII text/base64 container instead |
| `-l, --level N` | compression level (codec default when omitted) |
| `-T, --threads N` | worker threads for the compressor (`0` = all cores) |
| `-f, --force` | overwrite an existing output file |
| `-n, --use-header-name` | on decrypt, restore the original file name |
| `--no-name` | on encrypt, don't store the original file name |
| `-q, --quiet` | suppress progress and result messages |
| `-h, --help` | show the help text |
| `-v, --version` | show the version |
| `-k, --kem FILE` | post-quantum public key file (encrypt, Kyber-768) |
| `--key FILE` | post-quantum private key file (decrypt) |
| `--hybrid` | derive the file key via HKDF from password master + KEM shared secret |
| `--keygen` | generate a Kyber-768 key pair (output base from `--output`, default `kem`) |

---

<a id="passwords-stdin"></a>
## 🔑 Passwords & stdin

If **stdin is a terminal**, the password is read without echo and asked twice
when encrypting. If **stdin is a pipe** (scripts, CI), a single line is read:

```console
printf 'secret\nsecret\n' | benc encrypt -f backup.tar
```

> ⚠️ `-p` is convenient for scripts but exposes the password in the process
> list. Prefer the prompt, a pipe, or `--password-file`.

> ℹ️ `-i` only affects **newly created** containers. Decryption always uses the
> iteration count stored inside the file.

---

<a id="compression-directories"></a>
## 🗜️ Compression & directories

A directory given as input is packed with `tar` (storing the directory itself,
so it is recreated on decrypt), then compressed, then encrypted. On decrypt the
payload is decrypted, decompressed and unpacked into a new directory.

The payload is compressed with **LZMA2** by default; `-c/--compress zstd`
selects Zstd and `--no-compress` (or `-c none`) turns compression off. Tune
with `-l/--level` and `-T/--threads`:

```console
benc -c zstd -l 19 -T 8 project/       # zstd level 19 on 8 threads
benc --no-compress -p secret notes.txt
benc -c lzma notes.txt                 # alias for the default lzma2
```

| Codec | Levels | Threads | Backend |
| :--- | :--- | :--- | :--- |
| 🧱 `lzma2` (default) | `0-9` (`6`) | `-T` (accepted) | built in (`benc_codecs.c`) |
| ⚡ `zstd` | `1-19` (`3`) | `-T` (accepted) | built in (`benc_codecs.c`) |
| 🚫 `none` | — | no | built in (no compression) |

Both codecs run inside `benc_codecs.c`; no library or command line tool is
involved. The LZMA2 stream is byte-compatible with the `xz` tool, and Zstd
output is a standard Zstd frame readable by the `zstd` tool.

With `-T 0` (the default) thread-aware codecs use every core. The chosen codec,
level and thread count are stored in the authenticated header, so `benc info`
shows them **without the password**.

---

<a id="container-format"></a>
## 📜 Container format

```text
-----BEGIN BENC FILE-----
Version: 5
KDF: PBKDF2-HMAC-SHA256
Iterations: 210000
Cipher: ChaCha20
MAC: HMAC-SHA256
Compression: lzma2
Compression-Level: 6
Compression-Threads: 0
Input: file
Mode: password
KEM: none
KEM-Public-Key: <base64 or empty>
KEM-Ciphertext: <base64 or empty>
Salt: <base64>
Nonce: <base64>
Name: <base64>
Size: <bytes or ->
-----BEGIN BENC DATA-----
<base64 body>
-----END BENC DATA-----
-----END BENC FILE-----
```

- 🧂 `Salt` is 16 random bytes, `Nonce` 8 random bytes — both fresh for every file.
- 🏷️ `Name` is the base64-encoded base name of the source (file or directory);
  `Size` is the number of bytes handed to the cipher after compression (`-` when
  the platform cannot determine it).
- 🗜️ `Compression` names the codec, `Compression-Level` its level,
  `Compression-Threads` the requested worker count (`0` = all cores).
  `Input` is `tar` for a packed directory, otherwise `file`.
- 🕰️ **Version 1** containers (no compression fields) are still read and decrypted.
- 🧾 **Version 4** containers (the previous format) are still read and decrypted.
- 🚫 **Versions 2 and 3** are not produced by this tool: they belong to a
  different container lineage (PBKDF2-HMAC-SHA256+SHAKE256, ChaCha20-Cascade-512,
  KMAC256) and are rejected by `parse_header` with an *unsupported key
  derivation function* error.
- 📦 **Version 5** is the current container format written by tool version
  **1.9.0**: it extends the version 4 field order with the post-quantum fields
  `Mode`, `KEM`, `KEM-Public-Key` and `KEM-Ciphertext`. Older version 1 and 4
  containers are still readable.
- 📦 The body is the payload, encrypted, followed by a 32-byte tag, base64
  encoded in 64-character lines.

### 🧊 Binary container (`-b` / `--binout`, default)

The default output is the tight binary container: the canonical header line,
then the encrypted payload, then the 32-byte tag — all raw bytes. With
`--textout` the output is instead the ASCII text/base64 container (7-bit ASCII,
base64 body). The binary form starts with the canonical header magic
(`benc|<version>|...`) and is detected and decrypted transparently.

**Key schedule**

```text
key = PBKDF2-HMAC-SHA256(password, salt, iterations, 64)   # enc key = first 32, mac key = second 32
tag = HMAC-SHA256(mac_key, canonical_header || ciphertext)
```

For post-quantum containers (`Mode: pq` or `Mode: hybrid`) the file key is
derived through HKDF-SHA256 on top of the PBKDF2 master secret and the KEM shared
secret:

```text
prk = HKDF-Extract(salt = <pbkdf2 master secret>, ikm = <kem shared secret>)
key = HKDF-Expand(prk, info = "benc v1.3 hybrid key v1", length = 64)
     # -> enc_key[32] || mac_key[32]
```

The compression fields sit in the canonical header, so changing the recorded
codec, level or input kind invalidates the tag just like changing the salt.

---

<a id="post-quantum-container-v5"></a>
## 🌌 Post-quantum container (version 5)

Version **5** — written by tool version **1.9.0** — extends the version 4 header
with three post-quantum fields:

```text
Mode: password        # password based (default), pq-only, hybrid
KEM: none             # no KEM, or ml-kem-768
KEM-Public-Key: <base64>    # KEM public key, base64 encoded
KEM-Ciphertext: <base64>   # KEM encapsulated ciphertext, base64 encoded
```

- 🔐 `Mode: password` is the default and keeps the version 4 key schedule
  (PBKDF2-HMAC-SHA256 master split into cipher key and MAC key).
- 🔒 `Mode: pq` selects post-quantum key encapsulation for the payload key.
- 🔗 `Mode: hybrid` mixes the password master secret and the KEM shared secret
  with HKDF-SHA256 to derive the file key (see *Key schedule* above).

The KEM public key and ciphertext are base64 in the header and are covered by
the HMAC tag like every other authenticated header field. The matching command
line options are `--kem`, `--key`, `--hybrid` and `--keygen`.

> ℹ️ Kyber-768 is the official pq-crystals reference implementation, vendored
> under `vendor/kyber/` (public domain / Apache-2.0) and wrapped by
> `benc_kem.c` — no external library is required and the post-quantum options
> are always available. This is the Kyber round-3 encoding that ML-KEM-768 is
> based on, not the final FIPS 203 KDF, so keys are not interchangeable with
> other ML-KEM implementations. The password-based path remains the
> recommended, fully-verified mode.

---

<a id="security-notes"></a>
## 🛡️ Security notes

| Property | Detail |
| :--- | :--- |
| 🔐 **Confidentiality** | ChaCha20 with a 256-bit key and a fresh nonce per file. |
| 🧾 **Integrity** | Encrypt-then-MAC. The tag covers the entire header (salt, nonce, KDF parameters, name, size) and every ciphertext byte. Changing any character makes decryption fail. |
| 🫥 **No partial plaintext** | The whole container is authenticated *before* the output file is created. A wrong password or a modified file leaves no plaintext behind. Compressed payloads are decrypted and decompressed into private (`0600`) temporary files that are removed afterwards and by the interrupt handler. |
| 🗝️ **Password handling** | Passwords are never stored. Keys are wiped from memory after use. |
| 👁️ **Metadata** | Original file name and size live in the header and are covered by the tag, but are **not secret**: `benc info` shows them without the password. The size is always visible because it sets the payload length. |
| 🎲 **Randomness** | `/dev/urandom` on POSIX, `BCryptGenRandom` on Windows.  |
| 🧹 **Temp files** | The tar archive, compressed payload and staged output live on the OS RAM disk (`/dev/shm` on Linux, temp dir on Windows), so plaintext never lands on recoverable disk. The result is moved into place only after it is fully written. |
| 🕵️ **Indistinguishable errors** | A wrong password and a tampered file produce the same error on purpose. |

> 🧪 This is a compact, auditable implementation — **not** a substitute for
> `age` or `gpg` in high-assurance environments.

---

<a id="exit-codes"></a>
## 🚦 Exit codes

`benc` returns a specific, stable exit code for each failure class so scripts
can react without parsing messages.

| Code | Meaning |
| :---: | :--- |
| `0` | ✅ success |
| `1` | ⚠️ unspecified error (e.g. internal failure or weak-random path) |
| `2` | 🔑 authentication failure: wrong password or tampered container |
| `3` | 🧭 usage error: bad/unknown option, missing or extra arguments |
| `4` | 📥 input error: input cannot be opened or read, or input == output |
| `5` | 📤 output error: cannot create/write output, or it exists without `-f` |
| `6` | 📜 format error: not a benc file, malformed header, bad base64, truncated |
| `7` | 🚫 unsupported container: version, KDF, cipher, authenticator or codec |
| `8` | 💥 out of memory |
| `9` | 🗝️ password problem: missing, empty, too long or too many attempts |
| `10` | 🗜️ compression/decompression failure, or directory pack/unpack failure |
| `11` | 🧪 built-in self-test (`benc selftest`) reported failures |

A run interrupted by a signal keeps the conventional shell status of
`128 + signal` (for example `130` for `SIGINT`), after cleaning up any
half-written output.

---

<a id="using-libbenc"></a>
## 🧩 Using `libbenc` in your own C++ code

`benc` is built on top of **libbenc**, a self-contained, dependency-free C99
library. You can link it into your own C or C++ programs.

### 1. Get the library

```console
make library              # builds dist/libbenc/  (static + shared)
make library TYPE=static  # static only
make library TYPE=shared  # shared only
```

The distribution contains only:

```text
dist/libbenc/
├── include/benc/
│   ├── benc.h
│   ├── benc_export.h
│   └── benc_version.h
└── lib/
    ├── libbenc.a
    └── libbenc.so  (or .dylib / .dll)
```

### 2. Include and link

```cpp
#include <benc/benc.h>
#include <cstdio>
#include <cstring>

int main() {
    const char *msg = "hello, libbenc";
    const char *pw  = "correct horse battery staple";

    benc_encrypt_opts eo;
    benc_encrypt_opts_init(&eo);
    eo.password = reinterpret_cast<const uint8_t *>(pw);
    eo.password_len = std::strlen(pw);
    eo.compression = BENC_COMP_ZSTD;

    benc_buf ct = BENC_BUF_INIT, pt = BENC_BUF_INIT;
    benc_status s = benc_encrypt(
        reinterpret_cast<const uint8_t *>(msg), std::strlen(msg), &eo, &ct);
    if (s != BENC_OK) {
        std::fprintf(stderr, "encrypt: %s\n", benc_strerror(s));
        return 1;
    }

    benc_decrypt_opts dopt;
    benc_decrypt_opts_init(&dopt);
    dopt.password = reinterpret_cast<const uint8_t *>(pw);
    dopt.password_len = std::strlen(pw);
    s = benc_decrypt(ct.data, ct.len, &dopt, &pt, nullptr);
    if (s != BENC_OK) {
        benc_buf_free(&ct);
        std::fprintf(stderr, "decrypt: %s\n", benc_strerror(s));
        return 2;
    }

    std::printf("%.*s\n", (int)pt.len, reinterpret_cast<const char *>(pt.data));
    benc_buf_free(&ct);
    benc_buf_free_secure(&pt);
    return 0;
}
```

### 3. Compile

```console
# static link (self-contained executable)
g++ -std=c++17 -O2 -I dist/libbenc/include example.cpp dist/libbenc/lib/libbenc.a -o example

# dynamic link
g++ -std=c++17 -O2 -I dist/libbenc/include example.cpp -L dist/libbenc/lib -lbenc -o example
export LD_LIBRARY_PATH=dist/libbenc/lib:$LD_LIBRARY_PATH
./example
```

### 4. CMake

```cmake
find_package(libbenc REQUIRED)
target_link_libraries(myapp PRIVATE libbenc::libbenc)
```

### Notes for C++ users

- `benc_buf` is a plain C struct; free it with `benc_buf_free()` /
  `benc_buf_free_secure()` (the latter zeroises secret plaintext).
- All functions return `benc_status` (negative on failure); use
  `benc_strerror()` for a human-readable message.
- The library is **thread-safe**: independent operations may run concurrently
  with no shared mutable state and no locks.
- No global state, no hidden configuration — pass `benc_env`/`benc_limits`
  explicitly (or `NULL` for defaults).
- The library never throws; it only returns status codes.

---

---

<a id="libbenc-api"></a>
## 📚 libbenc API Reference

All functions are declared in `<benc/benc.h>` (and `<benc/benc_fs.h>` for
filesystem helpers). Everything is C99, `extern "C"`-safe, and thread-safe.

### Status codes

| Constant | Value | Meaning |
| :--- | :---: | :--- |
| `BENC_OK` | 0 | success |
| `BENC_E_INTERNAL` | -1 | internal error |
| `BENC_E_AUTH` | -2 | wrong password/key or tampered container |
| `BENC_E_INVALID_ARG` | -3 | bad argument / option / struct |
| `BENC_E_INPUT` | -4 | input unreadable |
| `BENC_E_OUTPUT` | -5 | output not writable / exists without force |
| `BENC_E_FORMAT` | -6 | not a benc container / malformed / truncated |
| `BENC_E_UNSUPPORTED` | -7 | unsupported version / KDF / cipher / codec |
| `BENC_E_NOMEM` | -8 | out of memory |
| `BENC_E_PASSWORD` | -9 | missing / empty / too long password |
| `BENC_E_CODEC` | -10 | (de)compression or tar failure |
| `BENC_E_SELFTEST` | -11 | built-in self-test failure |
| `BENC_E_CANCELLED` | -12 | cancelled by callback |
| `BENC_E_LIMIT` | -13 | size / entry limit exceeded |
| `BENC_E_RANDOM` | -14 | entropy source unavailable |
| `BENC_E_BUFFER_TOO_SMALL` | -15 | caller buffer too small |

### Constants

| Constant | Value | Description |
| :--- | :--- | :--- |
| `BENC_KEM_PUBLIC_KEY_LEN` | 1184 | Kyber-768 public key size |
| `BENC_KEM_SECRET_KEY_LEN` | 2400 | Kyber-768 secret key size |
| `BENC_KEM_CIPHERTEXT_LEN` | 1088 | Kyber-768 ciphertext size |
| `BENC_KEM_SHARED_SECRET_LEN` | 32 | shared secret size |
| `BENC_UNLIMITED` | `UINT64_MAX` | no limit |

### Enums

```c
benc_comp:    BENC_COMP_NONE (0), BENC_COMP_LZMA2 (1), BENC_COMP_ZSTD (2)
benc_format:  BENC_FMT_BINARY (0, .bcb), BENC_FMT_TEXT (1, .bct)
benc_mode:    BENC_MODE_PASSWORD (0), BENC_MODE_PQ (1), BENC_MODE_HYBRID (2)
```

### Core types

```c
typedef struct benc_buf {
    uint8_t *data; size_t len, cap;
    void (*free_fn)(void*, void*, size_t); void *free_ctx;
} benc_buf;
#define BENC_BUF_INIT {0,0,0,0,0}

typedef struct benc_env {          /* allocator + randomness (all optional) */
    uint32_t struct_size, flags;
    void *(*alloc)(void*, size_t);
    void *(*realloc)(void*, void*, size_t, size_t);
    void (*free)(void*, void*, size_t);
    void *alloc_ctx;
    int  (*random)(void*, uint8_t*, size_t);  /* 0 = ok */
    void *random_ctx;
} benc_env;

typedef struct benc_limits {       /* 0 = safe default, BENC_UNLIMITED = no limit */
    uint32_t struct_size, flags;
    uint64_t max_input_bytes;     /* default 1 GiB */
    uint64_t max_output_bytes;    /* default 1 GiB (decompression-bomb guard) */
    uint32_t max_iterations;      /* default 10,000,000 */
    uint32_t max_tar_entries;     /* default 1,000,000 */
    uint32_t max_path_len;        /* default 4096 */
} benc_limits;

typedef int (*benc_progress_fn)(uint64_t done, uint64_t total, void *user);
/* non-zero return cancels the operation (BENC_E_CANCELLED) */
```

### One-shot RAM API

```c
benc_status benc_encrypt(const uint8_t *in, size_t in_len,
                        const benc_encrypt_opts *opts, benc_buf *out);
benc_status benc_decrypt(const uint8_t *in, size_t in_len,
                        const benc_decrypt_opts *opts, benc_buf *out, void *info);
size_t      benc_encrypt_bound(size_t in_len, const benc_encrypt_opts *opts);
benc_status benc_encrypt_into(const uint8_t *in, size_t in_len,
    const benc_encrypt_opts *opts, uint8_t *out, size_t out_cap, size_t *out_len);
benc_status benc_decrypt_into(const uint8_t *in, size_t in_len,
    const benc_decrypt_opts *opts, uint8_t *out, size_t out_cap,
    size_t *out_len, void *info);
```

### Options

```c
typedef struct benc_encrypt_opts {
    uint32_t struct_size, flags;
    const benc_env    *env;
    const benc_limits *limits;
    const uint8_t *password;  size_t password_len;
    uint32_t iterations;               /* 0 = 210000 */
    benc_comp compression;  int32_t level;  int32_t threads;
    benc_format format;  benc_mode mode;
    const uint8_t *kem_public_key;  size_t kem_public_key_len;
    const char *name;  size_t name_len;
    benc_progress_fn progress;  void *progress_user;
} benc_encrypt_opts;

typedef struct benc_decrypt_opts {
    uint32_t struct_size, flags;
    const benc_env    *env;
    const benc_limits *limits;
    const uint8_t *password;  size_t password_len;
    const uint8_t *kem_secret_key;  size_t kem_secret_key_len;
    benc_progress_fn progress;  void *progress_user;
} benc_decrypt_opts;
```

### String convenience

```c
benc_status benc_encrypt_string(const char *plaintext, const char *password,
    const benc_encrypt_opts *opts, benc_buf *out);   /* always emits text container */
benc_status benc_decrypt_string(const char *container, const char *password,
    benc_buf *out);
```

### Compression only

```c
benc_status benc_compress(const void *env, int comp, int level, int threads,
    const uint8_t *in, size_t in_len, benc_buf *out, void *limits,
    benc_progress_fn progress, void *user);
benc_status benc_decompress(const void *env, int comp,
    const uint8_t *in, size_t in_len, benc_buf *out, void *limits,
    benc_progress_fn progress, void *user);
```

### Inspection

```c
benc_status benc_container_info(const uint8_t *in, size_t in_len, void *info);
benc_status benc_container_verify(const uint8_t *in, size_t in_len,
    const benc_decrypt_opts *opts);   /* authenticate only, write nothing */
```

### Tar in RAM

```c
benc_status benc_tar_read(const void *env, const uint8_t *tar, size_t len,
    int (*visit)(const void*, void*), void *user, void *limits);
```

### Keys

```c
benc_status benc_kem_keygen(const void *env,
    uint8_t pk[BENC_KEM_PUBLIC_KEY_LEN], uint8_t sk[BENC_KEM_SECRET_KEY_LEN]);
benc_status benc_kem_encapsulate(const void *env, uint8_t *ct, size_t *ctlen,
    uint8_t *ss, size_t *sslen, const uint8_t *pk, size_t pklen);
benc_status benc_kem_decapsulate(const void *env, uint8_t *ss, size_t *sslen,
    const uint8_t *ct, size_t ctlen, const uint8_t *sk, size_t sklen);
benc_status benc_kem_fingerprint(const uint8_t pk[BENC_KEM_PUBLIC_KEY_LEN],
    char out_hex[17]);
```

### Utilities

```c
benc_status benc_selftest(char *report, size_t cap, size_t *report_len);
void        benc_zeroize(void *p, size_t n);
const char *benc_version(void);
uint32_t    benc_abi_version(void);
const char *benc_strerror(benc_status s);
int         benc_status_to_exit_code(benc_status s, int cancelled_by_signal);
const char *benc_license(void);
void        benc_buf_free(benc_buf *b);
void        benc_buf_free_secure(benc_buf *b);
void        benc_env_init(benc_env *e);
void        benc_limits_init(benc_limits *l);
void        benc_encrypt_opts_init(benc_encrypt_opts *o);
void        benc_decrypt_opts_init(benc_decrypt_opts *o);
```

### Filesystem module (`benc_fs.h`, `WITH_FS=1`)

```c
benc_status benc_encrypt_file(const char *in, const char *out,
    const benc_encrypt_opts *opts, const void *fs_opts);
benc_status benc_decrypt_file(const char *in, const char *out,
    const benc_decrypt_opts *opts, const void *fs_opts);
benc_status benc_encrypt_dir(const char *dir, const char *out,
    const benc_encrypt_opts *opts, const void *fs_opts);
benc_status benc_decrypt_dir(const char *in, const char *dest,
    const benc_decrypt_opts *opts, const void *fs_opts);
```

### Environment variables

| Variable | Meaning |
| :--- | :--- |
| `BENC_PASSWORD_FILE` | read password from this file |
| `BENC_TMPDIR` | staging directory for temp files |
| `BENC_THREADS` | worker threads for compression |
| `NO_COLOR` | disable color/progress output |

---

---

<a id="build"></a>
## 🏗️ Build

The Makefile knows how to build for every supported platform and prints a clear
message when a toolchain is missing.

```console
make                  # native build, produces ./benc (alias for `make native`)
make native           # native build, produces ./benc
make native-optimized # native build with -march=native (host CPU tuning) -> ./benc
make linux            # -> build/linux/benc
make linux-386        # -> build/linux-386/benc
make linux-amd64      # -> build/linux-amd64/benc
make linux-arm        # -> build/linux-arm/benc
make linux-arm64      # -> build/linux-arm64/benc
make macos            # -> build/macos/benc
make macos-amd64      # -> build/macos-amd64/benc
make macos-arm64      # -> build/macos-arm64/benc
make macos-universal  # macOS universal, arm64 + amd64 -> build/macos-universal/benc
make termux           # -> build/termux/benc
make termux-arm64     # -> build/termux-arm64/benc
make bsd              # -> build/bsd/benc
make bsd-386          # -> build/bsd-386/benc
make bsd-amd64        # -> build/bsd-amd64/benc
make bsd-arm          # -> build/bsd-arm/benc
make bsd-arm64        # -> build/bsd-arm64/benc
make windows          # -> build/windows-amd64/benc.exe + build/windows-386/benc.exe
make windows-amd64    # -> build/windows-amd64/benc.exe
make windows-386      # -> build/windows-386/benc.exe
make windows-arm      # -> build/windows-arm/benc.exe
make windows-arm64    # -> build/windows-arm64/benc.exe
make windows-msvc     # build with MSVC (cl) from a VS developer prompt
make nace-drex        # optional Nace Drex client -> build/nace/nace-drex
make all-platforms    # build every platform whose toolchain is installed
make check            # show which toolchains were detected
make test             # run the test suite with the native build
make install          # install into $(PREFIX)/bin (default /usr/local)
make clean            # remove all build products
make distclean        # same as clean
make help             # show this target list
```

> ⚡ `make native-optimized` appends `-march=native`, tuning the binary for the
> CPU it was built on. It may not run on older or different processors — use
> plain `make` for a portable binary.

> 🪟 The Windows executables embed the application icon (`img/benc.ico`) and a
> version resource through `benc.rc`, compiled with `windres` (from
> `binutils-mingw-w64`) and linked into every `windows-*` build.

> 🧩 `make nace-drex` builds the optional Nace Drex helper from `nace_drex*.c`.
> Those sources are not part of this repository, so the target only works when
> you provide them.

### 🧰 Cross toolchains

Cross compilers are picked up automatically when they are on `PATH`; override
any of them on the command line.

| Target | Toolchain variable | Debian/Ubuntu package |
| :--- | :--- | :--- |
| `windows-amd64` | `WIN64_CC` (`x86_64-w64-mingw32-gcc`) | `gcc-mingw-w64-x86-64` |
| `windows-386` | `WIN32_CC` (`i686-w64-mingw32-gcc`) | `gcc-mingw-w64-i686` |
| `macos` | `MACOS_CC` (osxcross `o64-clang`) | osxcross |
| `termux` | `TERMUX_CC` (`aarch64-linux-android21-clang`) | Android NDK |
| `linux` from a non-Linux host | `LINUX_CC` | any Linux cross gcc |

```console
make windows WIN64_CC=/opt/mingw/bin/x86_64-w64-mingw32-gcc
make termux TERMUX_CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang
make linux STATIC=1          # fully static binary, handy for old distros
make DEBUG=1                 # -O0 -g3
```

### 🧱 Direct build (no make)

| Platform | Command |
| :--- | :--- |
| Linux, macOS, Termux, *BSD | `cc -std=c99 -O2 -o benc benc.c benc_codecs.c benc_tar.c` |
| Windows, MSVC | `cl /O2 /W3 benc.c benc_codecs.c benc_tar.c bcrypt.lib /Fe:benc.exe` |
| Windows, MinGW | `gcc -std=c99 -O2 -o benc.exe benc.c benc_codecs.c benc_tar.c -lbcrypt` |

Only a C99 compiler is needed; all three source files are compiled together. The
the default tiny model is too small. Because `size_t` is 16 bits there, Zstd
payloads are stored uncompressed and only small files fit in memory — see

---

<a id="files"></a>
## 🗂️ Files

```text
benc.c               CLI, container format and encryption core
benc_platform.h      platform abstraction layer (OS, tty, file, path, entropy)
benc_kem.c           Kyber-768 adapter over the vendored reference implementation
benc_kem.h           KEM public interface
benc_codecs.c        native LZMA2 and Zstd codecs
benc_codecs.h        codec interface
benc_tar.c           built-in tar for directory payloads
benc_tar.h           tar interface
benc.rc              Windows resource script (icon + version info)
img/benc.ico         Windows application icon
img/benc.png         project icon used in this README
Makefile             cross-platform build
tests/run_tests.sh   end-to-end test suite (make test)
tests/data/          compatibility fixtures (version 2 and 3 lineage)
```

## Please Donate!

We truly appreciate and thank you for any donation you can give to our project.

<img src="data:image/png;base64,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" alt="Ethereum donation QR code" width="195" />

Ethereum `0x6E6465394D14975956cd1BD37ab4E35F2C60300E`

Copyright&copy; 2026 [ArdeshirV](mailto:ArdeshirV@protonmail.com), Licensed under GPL<sup>v3+</sup>

---

<a id="license"></a>
## ⚖️ License

MIT License. See [`LICENSE`](LICENSE) for details.

<div align="center"><sub>Made with love and a stubborn refusal to link an external library.</sub></div>
