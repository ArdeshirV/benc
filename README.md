[فارسی](README.fa.md)

<div align="center">

<img src="img/benc.png" alt="benc logo" width="160" />

# 🔐 benc

**Tiny, dependency-free file & directory encryption — one password, one file.**

<i>Binary-tight by default · ASCII-safe on request · Everywhere</i>

<p>
  <img alt="C99" src="https://img.shields.io/badge/language-C99-2b6cb0?style=for-the-badge&logo=c&logoColor=white" />
  <img alt="no dependencies" src="https://img.shields.io/badge/dependencies-none-38a169?style=for-the-badge" />
  <img alt="platforms" src="https://img.shields.io/badge/platforms-Windows%20·%20macOS%20·%20Linux%20·%20BSD%20·%20Termux-805ad5?style=for-the-badge" />
  <img alt="license" src="https://img.shields.io/badge/license-Apache%202.0-718096?style=for-the-badge" />
</p>

<sub>ChaCha20 · HMAC-SHA256 · PBKDF2 · LZMA2 · Zstd — all implemented in-tree</sub>

</div>

## 🔐 Technical Summary

> **benc** is a dependency-free C99 CLI that encrypts any file or directory with one password into a single portable container (binary `.bcb` by default, ASCII `.bct` on request), using **PBKDF2-HMAC-SHA256 → ChaCha20 → HMAC-SHA256** (encrypt-then-MAC) with LZMA2/Zstd compression, and supports **FIPS 203 ML-KEM (ML-KEM-512/768/1024)** encapsulation with hybrid password+KEM key derivation via HKDF-SHA256 (container format v7). It builds and runs on **Windows, Linux, macOS, and FreeBSD** with **no runtime dependencies at all** — the mlkem-native FIPS 203 implementation is vendored in-tree.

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
- [🌊 Streaming & large files](#streaming)
- [📜 Container format](#container-format)
- [🌌 Post-quantum container (version 7)](#post-quantum-container-v7)
- [🛡️ Security notes](#security-notes)
- [🚦 Exit codes](#exit-codes)
- [🏗️ Build](#build)
- [🧪 Tests](#tests)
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

**Post-quantum (container format version 7, tool version 2.1.11):**

```console
$ benc --keygen --output kem                     # generate an ML-KEM-768 key pair (kem.pub / kem.priv)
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
| `-k, --kem FILE` | post-quantum ML-KEM public key file (encrypt) |
| `--key FILE` | post-quantum private key file (decrypt) |
| `--hybrid` | derive the file key via HKDF from password master + KEM shared secret |
| `--keygen` | generate an ML-KEM key pair; `--keygen=512|768|1024` selects the parameter set (default ML-KEM-768) |
| `--stream` | use the segmented v8 streaming container with bounded memory (large files; `-` for stdin/stdout) |
| `--chunk N` | streaming chunk size in bytes (4096..16777216, default 1 MiB) |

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

<a id="streaming"></a>
## 🌊 Streaming & large files

For large inputs and pipes, `--stream` uses the **version 8 segmented
container**, which processes the payload in fixed-size chunks with bounded
memory (no full-file buffering):

```console
benc encrypt --stream -p pw big.iso big.v8      # bounded memory
benc decrypt -p pw big.v8 big.iso                 # auto-detected
benc encrypt --stream -p pw - - < big.iso > big.v8   # stdin -> stdout
benc decrypt --stream -p pw big.v8 - > big.iso       # stream to stdout
benc encrypt --stream --chunk 65536 --kem k.pub big.iso big.v8
```

- Every chunk is authenticated (HMAC-SHA256, chained) **before** its plaintext
  is written; the header (salt, nonce, mode, KEM material, compression) is
  bound in. Truncation, reordering, duplication and modification are detected.
- File decryption writes to a temporary file and only renames it into place
  after the end record verifies, so a failed or cancelled run never leaves a
  partial output file.
- Streaming to stdout (`-`) emits each verified chunk immediately; a failure
  after some chunks were written is reported on stderr with a non-zero exit.
- Compression (none/lzma2/zstd), password, ML-KEM and hybrid modes are all
  supported per chunk. The v8 container is binary; `--textout`/`-t` with
  `--stream` is rejected with a usage error (exit 3), never silently ignored.
- `benc info` understands v8 containers; default decrypt output strips `.v8`.
- The whole-buffer memory API (`benc_encrypt`/`benc_decrypt`/`benc_container_info`)
  rejects v8 containers with `BENC_E_UNSUPPORTED` — use the streaming API for
  v8, or the memory API for v7.

The streaming API validates compression levels the same way as the memory
API: `lzma2` 0..9, `zstd` 1..19, `none` 0 (invalid values return
`BENC_E_INVALID_ARG`).

The library exposes the same capability:

```c
#include <benc/benc_stream.h>

benc_stream_opts so;
benc_encrypt_opts eo;
benc_stream_opts_init(&so);
benc_encrypt_opts_init(&eo);
eo.password = (const uint8_t *)"pw"; eo.password_len = 2;
so.encrypt = &eo; so.chunk_size = 1u << 20;

/* path-to-path (bounded memory) */
benc_encrypt_file("in.bin", "out.v8", 1, &so);
benc_decrypt_file("out.v8", "in.bin", 1, &sd);

/* or callback-based streams */
benc_encrypt_stream(read_cb, rd_user, write_cb, wr_user, &so);
benc_decrypt_stream(read_cb, rd_user, write_cb, wr_user, &sd);
```

Callback contract: read callback fills `buf[0..cap)` and sets `*got` (0 = EOF);
write callback writes `len` bytes and sets `*sent` (short writes are retried by
the library). Both return 0 on success, negative on I/O error. Optional
`progress`/`cancel` callbacks return 0 to continue / non-zero to cancel
(`BENC_E_CANCELLED`). Peak memory is a small multiple of `chunk_size`
(measured ~5 MB RSS for a 200 MB file at the default 1 MiB chunk).

<a id="container-format"></a>
## 📜 Container format

```text
-----BEGIN BENC FILE-----
Version: 7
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
- 📦 **Version 7** is the current container format written by tool version
  **2.1.11**: it extends the version 4 field order with the post-quantum fields
  `Mode`, `KEM`, `KEM-Public-Key` and `KEM-Ciphertext` (FIPS 203 ML-KEM).
- 🗄️ **Version 5 and 6** (previous Kyber-era format) are still readable for
  **password** containers; a legacy `ml-kem-768` KEM identifier is rejected.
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

<a id="post-quantum-container-v7"></a>
## 🌌 Post-quantum container (version 7)

Version **7** — written by BENC 2.1.11 — extends the canonical header with four
FIPS 203 ML-KEM fields:

```text
Mode: password        # password based (default), pq-only, hybrid
KEM: none             # none, or ML-KEM-512 / ML-KEM-768 / ML-KEM-1024
KEM-Public-Key: <base64>    # ML-KEM encapsulation key, base64 encoded
KEM-Ciphertext: <base64>   # ML-KEM ciphertext, base64 encoded
```

- 🔐 `Mode: password` is the default and keeps the version 4 key schedule
  (PBKDF2-HMAC-SHA256 master split into cipher key and MAC key).
- 🔒 `Mode: pq` selects post-quantum key encapsulation for the payload key.
- 🔗 `Mode: hybrid` mixes the password master secret and the KEM shared secret
  with HKDF-SHA256 to derive the file key (see *Key schedule* above).

The KEM public key and ciphertext are base64 in the header and are covered by
the HMAC tag like every other authenticated header field. The matching command
line options are `--kem`, `--key`, `--hybrid` and `--keygen`.

> ℹ️ **FIPS 203 ML-KEM** is provided by the vendored `mlkem-native` v2.1.0
> reference implementation (`vendor/mlkem-native/`, Apache-2.0 OR ISC OR MIT)
> wrapped by `benc_mlkem.c`. All three standardized parameter sets are
> supported: **ML-KEM-512**, **ML-KEM-768**, **ML-KEM-1024**. No external
> library is required.
>
> ⚠️ Legacy Kyber round-3 KEM containers (the `ml-kem-768` identifier in old
> v5/v6 containers) are **not** supported and are rejected explicitly.
> Password-only v5/v6 containers remain readable. BENC 2.1.11 uses FIPS 203
> ML-KEM with container format **v7**.
>
> A KEM is not a digital signature and provides no sender identity.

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
## 🧩 Using `libbenc` in your own C or C++ code

`benc` is a thin CLI on top of **libbenc**, a self-contained, dependency-free
C99 library. You can link it into your own C or C++ programs.

### 1. Build and install the library

```console
# Build with CMake and install (recommended)
cmake -S . -B build -DBUILD_CLI=OFF -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build build
cmake --install build

# Or with the Makefile: the static library appears at
make TARGET=native
#   libbenc/dist/native/libbenc.a   headers in libbenc/include/
```

The installed tree contains the public headers under
`include/benc/` (`benc.h`, `benc_mlkem.h`, `benc_codecs.h`, `benc_tar.h`,
`benc_crypto.h`, `benc_export.h`, `benc_version.h`) and the library
(`libbenc.a` static, or `libbenc.so`/`.dylib`/`.dll` with
`-DBUILD_SHARED_LIBS=ON`).

### 2. Include and link

```cpp
#include <benc/benc.h>
#include <benc/benc_mlkem.h>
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
# static link against the Makefile build
g++ -std=c++17 -O2 -Ilibbenc/include example.cpp \
    libbenc/dist/native/libbenc.a -o example

# or against an installed CMake package
g++ -std=c++17 -O2 -I/usr/local/include example.cpp -L/usr/local/lib -lbenc -o example
```

### 4. CMake

```cmake
find_package(benc 2.0 REQUIRED)
target_link_libraries(myapp PRIVATE benc::benc)
```

### 5. Examples

Compiling examples (using an installed package):

```console
cmake -S examples -B examples/build -DCMAKE_PREFIX_PATH=/usr/local
cmake --build examples/build
./examples/build/basic_c_example
./examples/build/basic_cpp_example
./examples/build/mlkem_example       # FIPS 203 ML-KEM-768 PQ round trip
./examples/build/stream_example e in.bin out.v8   # streaming (bounded memory)
```

### Notes for C++ users

- `benc_buf` is a plain C struct; free it with `benc_buf_free()` /
  `benc_buf_free_secure()` (the latter zeroises secret plaintext first).
- All functions return `benc_status` (negative on failure); use
  `benc_strerror()` for a human-readable message.
- **Thread safety**: the API keeps no per-call global state, so independent
  operations can run concurrently. The one exception is the LZMA2 codec, which
  lazily builds its lookup tables on first use; two threads compressing for the
  very first time simultaneously can race on that initialisation (the writes
  are idempotent). Call `benc_compress()`/`benc_encrypt()` once before spawning
  threads to avoid it. The `benc` CLI process is not thread-safe.
- No hidden configuration: pass `benc_env`/`benc_limits` explicitly (or `NULL`
  for defaults). Custom allocators are not yet supported (`BENC_E_UNSUPPORTED`).
- The library never throws; it only returns status codes.

---

<a id="libbenc-api"></a>
## 📚 libbenc API Reference

All functions are declared in the public headers under `include/benc/`:
`benc.h` (core / memory API), `benc_stream.h` (streaming/file API),
`benc_mlkem.h` (FIPS 203 ML-KEM),
`benc_codecs.h` (compression), `benc_tar.h` (tar helpers),
`benc_crypto.h` (primitives), `benc_version.h` and `benc_export.h`.  Everything is C99, `extern "C"`-safe,
and operates on explicit inputs/outputs with no hidden global state.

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
| `BENC_E_UNSUPPORTED` | -7 | unsupported version / option / mode |
| `BENC_E_NOMEM` | -8 | out of memory |
| `BENC_E_PASSWORD` | -9 | missing / empty / too long password |
| `BENC_E_CODEC` | -10 | (de)compression failure |
| `BENC_E_SELFTEST` | -11 | built-in self-test failure |
| `BENC_E_CANCELLED` | -12 | cancelled by callback |
| `BENC_E_LIMIT` | -13 | size / iteration limit exceeded |
| `BENC_E_RANDOM` | -14 | entropy source unavailable |
| `BENC_E_BUFFER_TOO_SMALL` | -15 | caller buffer too small |

### Constants

| Constant | Value | Description |
| :--- | :--- | :--- |
| `BENC_MLKEM_512_*_LEN` | pk 800 / sk 1632 / ct 768 | ML-KEM-512 sizes |
| `BENC_MLKEM_768_*_LEN` | pk 1184 / sk 2400 / ct 1088 | ML-KEM-768 sizes |
| `BENC_MLKEM_1024_*_LEN` | pk 1568 / sk 3168 / ct 1568 | ML-KEM-1024 sizes |
| `BENC_MLKEM_SHARED_SECRET_LEN` | 32 | shared secret size |
| `BENC_MLKEM_MAX_*_LEN` | 1568 / 3168 / 1568 | max across parameter sets |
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

typedef struct benc_env {          /* allocator/randomness override */
    uint32_t struct_size, flags;
    void *(*alloc)(void*, size_t);
    void *(*realloc)(void*, void*, size_t, size_t);
    void (*free)(void*, void*, size_t);
    void *alloc_ctx;
    int  (*random)(void*, uint8_t*, size_t);  /* 0 = ok */
    void *random_ctx;
} benc_env;

typedef struct benc_limits {
    uint32_t struct_size, flags;
    uint64_t max_input_bytes;
    uint64_t max_output_bytes;
    uint32_t max_iterations;
    uint32_t max_tar_entries;
    uint32_t max_path_len;
} benc_limits;

typedef int (*benc_progress_fn)(uint64_t done, uint64_t total, void *user);
```

### Memory API

The memory API produces and consumes the **same BENC v7 container format** as
the CLI (text and binary), so files can be exchanged freely between the library
and `benc`. Older v4/v5/v6 password containers remain readable; containers with
a legacy `ml-kem-768` KEM identifier are rejected with `BENC_E_UNSUPPORTED`.

```c
benc_status benc_encrypt(const uint8_t *in, size_t in_len,
                        const benc_encrypt_opts *opts, benc_buf *out);
benc_status benc_decrypt(const uint8_t *in, size_t in_len,
                        const benc_decrypt_opts *opts, benc_buf *out, benc_info *info);
size_t      benc_encrypt_bound(size_t in_len, const benc_encrypt_opts *opts);
benc_status benc_encrypt_into(const uint8_t *in, size_t in_len,
    const benc_encrypt_opts *opts, uint8_t *out, size_t out_cap, size_t *out_len);
benc_status benc_decrypt_into(const uint8_t *in, size_t in_len,
    const benc_decrypt_opts *opts, uint8_t *out, size_t out_cap,
    size_t *out_len, benc_info *info);
```

Ownership: `benc_encrypt()`/`benc_decrypt()` return a `benc_buf` whose `data`
is allocated by the library and must be released with `benc_buf_free()` (or
`benc_buf_free_secure()` to wipe first).  Custom allocators may be supplied via
`benc_buf.free_fn`.  `benc_buf_free()` is safe to call on a zeroed buffer and
resets the structure to `BENC_BUF_INIT`.

Implemented options: password, iterations, compression (none/lzma2/zstd),
level, threads, format (binary/text), stored `name`, `limits`, and PQ/hybrid
modes (`BENC_MODE_PQ` / `BENC_MODE_HYBRID` with `mlkem_param_set` and
`kem_public_key` / `kem_secret_key`). Custom allocators (`benc_env->alloc/free`)
are not yet supported and return `BENC_E_UNSUPPORTED`.

### Options

```c
typedef struct benc_encrypt_opts {
    uint32_t struct_size, flags;
    const benc_env    *env;
    const benc_limits *limits;
    const uint8_t *password;  size_t password_len;
    uint32_t iterations;               /* default 210000 */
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
/* Both always use a text container; output is NUL-terminated. */
benc_status benc_encrypt_string(const char *plaintext, const char *password,
    const benc_encrypt_opts *opts, benc_buf *out);
benc_status benc_decrypt_string(const char *container, const char *password,
    benc_buf *out);
```

Decompression is bounded: a single decompressed output buffer is capped at
1 GiB (`BENC_DECODE_MAX` in `benc_codecs.c`), and growth arithmetic is
overflow-checked, guarding against decompression bombs.

### Compression only (in memory, no temp files)

```c
benc_status benc_compress(void *ctx, int codec, int level, int threads,
    const uint8_t *in, size_t in_len, benc_buf *out, void *progress_ctx,
    benc_progress_fn progress, void *user);
benc_status benc_decompress(void *ctx, int codec,
    const uint8_t *in, size_t in_len, benc_buf *out, void *progress_ctx,
    benc_progress_fn progress, void *user);
```

### Inspection

```c
benc_status benc_container_info(const uint8_t *in, size_t in_len, benc_info *info);
benc_status benc_container_verify(const uint8_t *in, size_t in_len,
    const benc_decrypt_opts *opts);   /* authenticate only, write nothing */
```

### Streaming & file API (`<benc/benc_stream.h>`)

```c
typedef int (*benc_stream_read_fn)(void *user, uint8_t *buf, size_t cap, size_t *got);
typedef int (*benc_stream_write_fn)(void *user, const uint8_t *buf, size_t len, size_t *sent);
typedef int (*benc_stream_progress_fn)(void *user, uint64_t done, uint64_t total);
typedef int (*benc_stream_cancel_fn)(void *user);

typedef struct benc_stream_opts {
    uint32_t struct_size, flags;
    const benc_encrypt_opts *encrypt;
    const benc_decrypt_opts *decrypt;
    uint64_t chunk_size;        /* 0 = 1 MiB */
    benc_stream_progress_fn progress; void *progress_user;
    benc_stream_cancel_fn cancel; void *cancel_user;
} benc_stream_opts;

void benc_stream_opts_init(benc_stream_opts *o);
benc_status benc_encrypt_stream(benc_stream_read_fn, void*, benc_stream_write_fn, void*, const benc_stream_opts*);
benc_status benc_decrypt_stream(benc_stream_read_fn, void*, benc_stream_write_fn, void*, const benc_stream_opts*);
benc_status benc_encrypt_file(const char *in, const char *out, int force, const benc_stream_opts*);
benc_status benc_decrypt_file(const char *in, const char *out, int force, const benc_stream_opts*);
```

### ML-KEM (FIPS 203, `<benc/benc_mlkem.h>`)

All three standardized parameter sets are supported.  Parameter-set
identifiers are `BENC_MLKEM_512` (512), `BENC_MLKEM_768` (768) and
`BENC_MLKEM_1024` (1024).

```c
typedef int32_t benc_mlkem_param_set;

int benc_mlkem_is_valid(benc_mlkem_param_set ps);
const char *benc_mlkem_name(benc_mlkem_param_set ps);   /* "ML-KEM-768" */
size_t benc_mlkem_public_key_len(benc_mlkem_param_set ps);
size_t benc_mlkem_secret_key_len(benc_mlkem_param_set ps);
size_t benc_mlkem_ciphertext_len(benc_mlkem_param_set ps);

int benc_mlkem_check_public_key(benc_mlkem_param_set ps,
                                const uint8_t *pk, size_t pk_len);
int benc_mlkem_check_secret_key(benc_mlkem_param_set ps,
                                const uint8_t *sk, size_t sk_len);

int benc_mlkem_keygen(benc_mlkem_param_set ps,
                      uint8_t *pk, size_t pk_cap, size_t *pk_len,
                      uint8_t *sk, size_t sk_cap, size_t *sk_len);
int benc_mlkem_encapsulate(benc_mlkem_param_set ps,
                           const uint8_t *pk, size_t pk_len,
                           uint8_t *ct, size_t ct_cap, size_t *ct_len,
                           uint8_t *ss, size_t ss_cap, size_t *ss_len);
int benc_mlkem_decapsulate(benc_mlkem_param_set ps,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t *sk, size_t sk_len,
                           uint8_t *ss, size_t ss_cap, size_t *ss_len);

benc_status benc_mlkem_fingerprint(const uint8_t *pk, size_t pk_len,
                                   char out_hex[17]);   /* 8-byte hex */
```

Ownership: the caller provides every output buffer and its capacity; on
success the exact FIPS 203 length is written to `*pk_len`, `*sk_len`,
`*ct_len`, `*ss_len`.  `BENC_E_BUFFER_TOO_SMALL` is returned when a buffer is
too small; malformed keys return `BENC_E_FORMAT`.  Decapsulation of an invalid
ciphertext follows FIPS 203 implicit rejection (a pseudorandom shared secret is
returned and the call succeeds).

The memory API supports PQ and hybrid modes via `benc_encrypt_opts`:
set `mode = BENC_MODE_PQ` (no password) or `BENC_MODE_HYBRID` (password +
ML-KEM), `mlkem_param_set`, `kem_public_key`/`kem_public_key_len`, and on
decryption `benc_decrypt_opts.kem_secret_key`/`kem_secret_key_len`.
`BENC_MODE_HYBRID` derives the key with HKDF-SHA256 over the ML-KEM shared
secret and the PBKDF2 master secret.

### Utilities

```c
benc_status benc_selftest(char *report, size_t cap, size_t *report_len);
void        benc_zeroize(void *p, size_t n);
const char *benc_version(void);
uint32_t    benc_abi_version(void);
const char *benc_strerror(benc_status s);
int         benc_status_to_exit_code(benc_status s, int is_cli);
const char *benc_license(void);
void        benc_buf_free(benc_buf *b);
void        benc_buf_free_secure(benc_buf *b);
void        benc_env_init(benc_env *e);
void        benc_limits_init(benc_limits *l);
void        benc_encrypt_opts_init(benc_encrypt_opts *o);
void        benc_decrypt_opts_init(benc_decrypt_opts *o);
```

### File and directory operations

File and directory encryption are provided by the `benc` CLI (which links
against the same `libbenc` code and uses the same container format).  There is
no separate `benc_fs.h` file API in the library: use the CLI for path-based
operations, or the memory API plus your own file I/O.

### Environment variables

| Variable | Meaning |
| :--- | :--- |
| `BENC_PASSWORD_FILE` | read password from this file |
| `BENC_TMPDIR` | staging directory for temp files |
| `BENC_THREADS` | worker threads for compression |
| `NO_COLOR` | disable color/progress output |

---

<a id="build"></a>
## 🏗️ Build

The Makefile knows how to build for every supported platform and prints a clear
message when a toolchain is missing.

```console
make                  # native build -> build/native/benc
make TARGET=native    # same as `make`
make native-optimized # -march=native (host CPU tuning) -> build/native/benc
make linux-x86        # -> build/linux-x86/benc
make linux-amd64      # -> build/linux-amd64/benc
make linux-arm        # -> build/linux-arm/benc
make linux-arm64      # -> build/linux-arm64/benc
make macos-amd64      # -> build/macos-amd64/benc
make macos-arm64      # -> build/macos-arm64/benc
make macos-universal  # macOS universal, arm64 + amd64 -> build/macos-universal/benc
make termux-arm       # -> build/termux-arm/benc
make termux-arm64     # -> build/termux-arm64/benc
make termux-amd64     # -> build/termux-amd64/benc
make android-arm      # -> build/android-arm/benc
make android-arm64    # -> build/android-arm64/benc
make android-amd64    # -> build/android-amd64/benc
make bsd-x86          # -> build/bsd-x86/benc
make bsd-amd64        # -> build/bsd-amd64/benc
make bsd-arm          # -> build/bsd-arm/benc
make bsd-arm64        # -> build/bsd-arm64/benc
make windows-x86      # -> build/windows-x86/benc.exe
make windows-amd64    # -> build/windows-amd64/benc.exe
make windows-arm      # -> build/windows-arm/benc.exe
make windows-arm64    # -> build/windows-arm64/benc.exe
make all-platforms    # build every target whose toolchain is installed
make test             # run the CLI test suite (tests/run_tests.sh)
make clean            # remove build products for the current TARGET
```

> ⚡ `make native-optimized` appends `-march=native`, tuning the binary for the
> CPU it was built on. It may not run on older or different processors — use
> plain `make` for a portable binary.

### 🧰 Cross toolchains

Cross compilers are selected automatically by target. The library and CLI use
the same toolchain naming; install the corresponding cross compiler or provide
it on `PATH`.

| Target family | Compiler |
| :--- | :--- |
| `linux-*` | native or `*-linux-gnu-gcc` |
| `windows-*` | `x86_64-w64-mingw32-gcc`, `i686-w64-mingw32-gcc`, `armv7-w64-mingw32-gcc`, `aarch64-w64-mingw32-gcc` |
| `macos-*` | osxcross clang (`x86_64-apple-darwin24.1-clang`, `arm64-apple-darwin24.1-clang`) |
| `termux-*`, `android-*` | Android NDK clang |
| `bsd-*` | `clang` / cross gcc |

### 🧱 CMake

```console
cmake -S . -B build-cmake -DBUILD_TESTS=ON -DBUILD_CLI=ON
cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure
cmake --install build-cmake --prefix /usr/local
```

The CMake package exports `benc::benc` (static by default; set
`-DBUILD_SHARED_LIBS=ON` for a shared `libbenc.so`).

---


### Platform support matrix

| Platform | Build | Runtime verification |
| :--- | :--- | :--- |
| Linux x86_64 | native | ✅ CLI 155/155, API 98/98, CTest 2/2, ASan/UBSan |
| macOS (x86_64/arm64) | native (CI macos-latest) | ✅ CLI 155/155, CTest 2/2 |
| Windows x86_64 | MSVC + MinGW | ✅ MSVC: CTest API, CLI v7+v8 smoke; Wine 10: CLI 155/155 |
| Windows x86/ARM/ARM64 | MinGW cross-build | cross-build only |
| Linux x86/ARM/ARM64 | cross-build | cross-build only |
| FreeBSD x86/x86_64/ARM/ARM64 | cross-build | cross-build only |
| Android x86_64/ARM/ARM64, Termux | NDK cross-build | cross-build only |

A successful cross-build is **not** runtime verification; only rows marked ✅
were executed.  CI (`.github/workflows/ci.yml`) runs Linux (Makefile + CMake +
CTest + examples + symbol snapshot), sanitizers + fuzz, macOS runtime, and
Windows MSCV runtime jobs.

### Platform-specific limitations

- **Directory/archive encryption** is supported on POSIX (Linux, macOS, FreeBSD,
  Termux/Android) and on Windows (Win32 directory enumeration). Verified on
  Linux x86_64 and Windows x64 (MSVC CI + Wine 10 directory round-trip).
  Symlinks are not archived on Windows.
- **Binary stdin/stdout** (`-`) on Windows switches the CRT to `_O_BINARY`, so
  byte pipes are not CRLF-translated.
- Wine 10 truncates piped stdin to ~3.4 KB (Wine limitation, not `benc`); all
  155 CLI tests still pass with file-based I/O.

<a id="files"></a>
## 🗂️ Files

```text
libbenc/             self-contained library (all core functionality)
  include/benc/      public API headers (benc.h, benc_version.h, ...)
  src/               library implementation (crypto, codec, container, tar, kem, platform)
  vendor/mlkem-native/ vendored FIPS 203 ML-KEM (v2.1.0, Apache-2.0/ISC/MIT)
  Makefile           library build (21 cross-build targets + native)
  VERSION            single source of version
cli/                 thin CLI wrapper
  src/main.c         entry point (calls libbenc public API only)
tests/               unit/integration tests + CLI test suite + fixtures
img/                 project icons
Makefile             top-level build (builds libbenc then cli)
README.md            this file (English)
README.fa.md         this file (Persian)
RELEASE_NOTES.md     release notes
docs/MIGRATION.md    v2.0.0 ML-KEM migration guide
LICENSE              Apache-2.0 license
```

## Please Donate!

We truly appreciate and thank you for any donation you can give to our project.

![Ethereum donation QR code](https://raw.githubusercontent.com/ArdeshirV/benc/refs/heads/main/img/Donation-on-Ethereum-0x6E6465394D14975956cd1BD37ab4E35F2C60300E.png)

Ethereum `0x6E6465394D14975956cd1BD37ab4E35F2C60300E`

Copyright&copy; 2026 [ArdeshirV](mailto:ArdeshirV@protonmail.com), Licensed under Apache License 2.0

---

<a id="license"></a>
## ⚖️ License

Apache License 2.0. See [`LICENSE`](LICENSE) for details.

<div align="center"><sub>Made with love and a stubborn refusal to link an external library.</sub></div>
