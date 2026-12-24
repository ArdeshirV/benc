# NEXT AGENT — BENC continuation

## Current state (v2.1.11)
- Branch main; HEAD 1451c13+ (see git log); remote main synced; working tree clean.
- Annotated tag v2.1.11 -> 832b38b, pushed.
- GitHub release v2.1.11 published: 21 zips + SHA256SUMS (22 assets), checksum verified.
- Version 2.1.11. Container formats: v7 (memory API), v8 (streaming API).
- Tests: CLI 155/155, API 98/98, API symbol snapshot 63/63, ASan/UBSan clean,
  CTest 2/2, GCC -fanalyzer and clang --analyze clean, fuzz harness in CI.
- Platform runtime: Linux x86_64 (native), macOS (CI macos-latest), Windows
  x86_64 (CI MSVC + Wine 10 155/155). Cross-builds: 21 targets compiled.

## Completed
- v2.0.0: FIPS 203 ML-KEM (mlkem-native v2.1.0), ML-KEM API, v7 format.
- v2.1.0: streaming/file API (benc_stream.h/.c), v8 segmented container.
- v2.1.1-2.1.11: v8 memory-API UNSUPPORTED, --textout+--stream rejection,
  O_EXCL temp files + atomic rename, Windows directory archives, CMake
  BENC_STATIC propagation, macOS/Windows CI runtime, LZMA2 decoder P0 fixes
  (OOB read, uninit probs, props), zstd null-pointer UB, tar extract leaks,
  sha256 init, clang analyzer null checks, fuzz harness.

## Next (optional / external)
1. Dependent app migration (Securitor etc.) — outside this repo; docs/MIGRATION.md.
2. ARM/Android/FreeBSD runtime — needs hardware/emulators.
3. Formal FIPS 203 validation — not pursued; KAT-tested only.
4. CI macOS queue occasionally backs up on GitHub runners (not failing).
