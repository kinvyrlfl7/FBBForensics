# FBBForensics V2 Scope

This working copy is the isolated V2 development line for repeated-signature and repeated-structure hidden-area validation.

## Layout

- `cpp/`: Qt GUI, native CLI, project files, tools, and the physical native dependency snapshot.
- `python/`: independent read-only Python CLI implementation.
- `Review/`: shared experiments and verification artifacts.

## Baseline

- Source baseline commit: `b6aca71`
- Development branch: `v2/repeated-structure-validation`
- The V2 copy includes the source tree and current uncommitted source changes present at copy time.
- Generated build outputs and prior E1/E3 raw experiment outputs are intentionally excluded.

## Implemented V2 Detection Path

1. Scan the complete evidence image in 4 MiB chunks while evaluating every 512-byte sector.
2. Treat `-ELM` at offset `0x47` and `FBBF` at offset `0x1B4` as candidates only.
3. Measure signature, counter, distance, and `AA55` runs from each candidate base LBA. A 32-sector run is required before structure validation.
4. Confirm Bootice only after the repeated topology, sectors 96 and 249 metadata match, sector 99 marker, and hidden FAT32 structures validate.
5. Confirm FbinstTool only after the repeated topology, sector 64 Sub-MBR, file-list metadata, and primary/extended layout validate.
6. Persist every candidate in `partition.db` as `WeakCandidate`, `Suspected`, `StrongCandidate`, `Confirmed`, `Rejected`, or `WipedOrDestroyed`.
7. Preserve read-only evidence handling and record validation evidence and failures in `HiddenAreaCandidates`.

## Non-Goals

- Do not modify the original FBBForensics working copy as part of V2 development.
- Do not treat a single signature hit as a confirmed hidden area.
