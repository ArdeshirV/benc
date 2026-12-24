# BENC Project Plan (current — v2.1.2)

## Status: RELEASE COMPLETE

### Shipped milestones
- **v1.11.0** — ChaCha20 partial-block/endianness fix, PBKDF2 buffer fix,
  buffer ownership, real v5/v6 container in memory API, CMake/CTest.
- **v2.0.0** — FIPS 203 ML-KEM migration (mlkem-native v2.1.0), ML-KEM-512/768/1024
  public API, container v7, legacy Kyber removed.
- **v2.1.0** — Streaming & File API (`benc_stream.h/.c`), v8 segmented container,
  CLI `--stream`/`--chunk`, stdin/stdout, atomic temp+rename.
- **v2.1.1** — Memory API returns `BENC_E_UNSUPPORTED` for v8; `.v8` default output.
- **v2.1.2** — `--textout`/`-t` rejected with `--stream` (encrypt+decrypt);
  `O_EXCL` 0600 temp files + atomic POSIX rename; `api_symbols.txt` snapshot;
  CI fixes (sanitizer source list, symbol check, examples, ASan CLI stream).

### Current verification baseline
- CLI 155/155; API 86/86; API symbol snapshot 63/63; CTest 2/2.
- ASan+UBSan+leaks clean (API suite, CLI streaming).
- 200 MB streaming round-trip peak RSS ~4.6 MB encrypt / ~4.9 MB decrypt.
- Runtime verified: Linux x86_64. Cross-build compiled: 21 targets.
- Releases published: v2.0.0, v2.1.0, v2.1.1, v2.1.2 (21 zips + SHA256SUMS).

### Remaining (non-blocking / external)
1. Runtime verification on Windows/macOS/ARM/Android (needs runners/hardware).
2. Formal FIPS 203 validation / FIPS 140 certification (not pursued; KAT-tested).
3. Dependent-app migration (Securitor etc.) — out of repo; `docs/MIGRATION.md`.
4. Optional: codified fuzz harness for v7/v8 parsers.

### Working method
UREP + Circular; `.circular/PROBLEMS.md` holds the defect inventory (B-001..B-020
resolved/superseded); `JOURNAL.md` and `TESTS.md` hold evidence.
