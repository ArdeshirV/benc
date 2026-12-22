# NEXT AGENT — BENC continuation

## Current state (v2.1.2)
- Branch main; HEAD c27d5f0; remote main = c27d5f0; working tree clean.
- Annotated tag v2.1.2 → c27d5f0, pushed.
- GitHub release v2.1.2 published: 21 zips + SHA256SUMS (22 assets), checksum verified.
- Version 2.1.2. Container formats: v7 (memory API), v8 (streaming API).
- Tests: CLI 155/155, API 86/86, API symbol snapshot 63/63, ASan/UBSan clean,
  CTest 2/2, CI (Linux + sanitizers) updated.
- Cross-builds: 21 targets compiled; runtime verified Linux x86_64 only.

## Completed
- v2.0.0: FIPS 203 ML-KEM (mlkem-native v2.1.0), ML-KEM API, v7 format,
  removed legacy Kyber.
- v2.1.0: streaming/file API (benc_stream.h/.c), v8 segmented container,
  CLI --stream/--chunk, stdin/stdout, atomic temp+rename.
- v2.1.1: memory API returns BENC_E_UNSUPPORTED for v8; .v8 default output.
- v2.1.2: --textout/-t rejected with --stream on encrypt+decrypt; streaming
  temp files O_EXCL 0600 + atomic POSIX rename; api_symbols.txt; CI fixes
  (added benc_stream.c to sanitizers, symbols, examples, ASan CLI stream).

## Next (optional / external)
1. Dependent app migration (Securitor etc.) — outside this repo; docs/MIGRATION.md.
2. Runtime verification on Windows/macOS/ARM/Android — needs runners/hardware.
3. Formal FIPS 203 validation — not pursued; KAT-tested only.
4. Optional: codify a small fuzz harness for v7/v8 parsers (bounded).
