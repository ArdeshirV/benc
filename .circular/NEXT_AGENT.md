# NEXT AGENT — BENC continuation

## Current state (v2.0.0)
- Branch main; HEAD 22f0081 (pushed); annotated tag v2.0.0 (pushed).
- GitHub release v2.0.0 published: 21 zips + SHA256SUMS (22 assets).
- Version 2.0.0 (breaking). Container format v7 only.

## Completed
- FIPS 203 ML-KEM via vendored mlkem-native v2.1.0 (ML-KEM-512/768/1024).
- Public API benc_mlkem.h; PQ/hybrid in memory API; legacy Kyber removed.
- v5/v6 containers rejected; v7 canonical header KEM field ML-KEM-*.
- Tests: CLI 136/136, API 75/75, FIPS 203 KATs, ASan/UBSan clean.
- Cross-builds: all 21 targets built (compile-verified only).

## Next
1. Migration of dependent apps (Securitor etc.) — out of this repo; see
   docs/MIGRATION.md.
2. Optional: formal FIPS 203 validation (not done; only KAT-tested).
3. Optional: more native runtime testing on Windows/macOS hosts.
