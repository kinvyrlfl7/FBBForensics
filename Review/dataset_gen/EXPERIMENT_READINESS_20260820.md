# Experiment Readiness Plan

## Scope and safety rules

- Original E01 files are read-only. Perturbations are memory-only.
- E1 is a recomputation only. It must not open an E01 file.
- The GUI application is not modified for these experiments. New harnesses belong in `tools/`.
- Report counts with their denominators. Do not use confidence intervals, standard deviations, or ranking claims.
- Human-owned physical USB steps require an explicit target-disk confirmation immediately before execution.

## Audited inventory

| Item | Status | Evidence |
|---|---|---|
| E1 source result | Ready | `ShowcaseQt/Review/dataset_gen/out/E1_real/results/summary.json` exists. |
| V2 positive E01 corpus | Ready | 16 E01 files: 8 FbinstTool and 8 Bootice. |
| Carving originals | Ready | 31 files in `ShowcaseQt/FileCarving_TestImages/Original_Files`. |
| Negative-media corpus | Ready | 40 E01 files: N1-N10 x 4 capacities. |
| FBBForensics source | Ready | Visual Studio solution, Qt props, benchmark recorder, and three existing CLI harnesses exist. |
| Qt and Visual Studio | Ready | Qt 6.10.2 MSVC 2022 and VS 2022 MSBuild are installed. |
| Python E01 reader | Ready | Python 3.13 and `pyewf` are installed. |
| V3 E6 corpus | Missing | `C:\Test_Images\V3` does not exist. |
| TSK command-line tools | Missing from PATH | `mmls`, `fls`, and `icat` are unavailable. |
| PhotoRec and Scalpel | Missing from PATH | `photorec` and `scalpel` are unavailable. |
| EWF acquisition tools | Missing from PATH | `ewfacquire`, `ewfverify`, and `ewfinfo` are unavailable. |
| Elevated physical-media session | Pending | Current shell is not elevated. |
| Three independent USB devices | Pending | Inventory must be confirmed by a human. |

## Execution order

1. Run the read-only preflight script and archive its JSON output.
2. Execute E1 recomputation from the existing JSON only.
3. Implement and run E5 Phase 0. Confirm its baseline input-to-original hash mapping before interpreting output.
4. Collect E3 Part A CFTT reports. Do not rerun CFTT-covered standard tests.
5. Install and version-pin E3 CLI dependencies, then implement the CLI harnesses and GUI worksheet.
6. Complete E6 Stage 1 documents and scripts. Stop before any physical-media operation.
7. A human creates the V3 media and acquires E01 images. Codex then validates, analyzes, and aggregates E6.
8. Run E3 Part B only after E6 yields the required hidden-area media and extracted Bootice volumes.

## Experiment gates

### E1: recomputation

Status: ready now.

Required input: `E:/Codex/Projects/ShowcaseQt/Review/dataset_gen/out/E1_real/results/summary.json`.

Outputs: `out/E1_v2/` with the ten files specified in `E1_recompute_codex_prompt.md`.

Gate: verify that the recomputation script does not import `pyewf`, enumerate E01 files, or write into the source results directory.

### E5: parameter sensitivity

Status: Phase 0 can start after a harness is added. Phases 1-3 require approval because they expose new operational parameters.

Required implementation:

- Add `tools/e5_param_sweep.cpp`; do not change `src/main.cpp`.
- Build it with the same Qt, libtsk, libewf, zlib, and bzip2 settings as the application.
- Accept `--scan-stride`, `--image`, `--original-dir`, `--output-dir`, and `--logical-area` arguments.
- Copy only the selected FbinstTool Extended Area into an analysis buffer. Keep the E01 read-only.
- Emit one CSV row per configuration and original file, including MD5 comparison and candidate provenance.

Phase 0 values: 512, 4096, and 1 byte. The baseline is 512 bytes.

Gates before Phase 0:

- Verify the 31 original-file MD5 values and persist them as a baseline manifest.
- Verify the selected V2 `*_Carving.E01` image can expose the Extended Area without changing the image.
- Record all missing, partial, extra, and merged outputs. Do not use elapsed time as an E5 metric.

### E3: tool comparison

Status: Part A is ready. Part B is blocked by missing external tools and human-operated GUI tools.

Part A: collect only verified CFTT reports and their direct URLs. Record an unavailable report as unavailable.

Part B installation contract:

| Component | Required command | Required recorded value |
|---|---|---|
| The Sleuth Kit | `mmls`, `fls`, `icat` | version and executable path |
| PhotoRec/TestDisk | `photorec` | version and executable path |
| Scalpel | `scalpel` | version and executable path |
| EWF tools | `ewfacquire`, `ewfverify`, `ewfinfo` | version and executable path |
| GUI tools | EnCase, X-Ways, FTK Imager, Autopsy | version and completed worksheet |

Use a dedicated external-tools directory or PATH entries that are recorded in `e3_summary.json`. Do not silently substitute a different major version.

The CLI harness must record five raw runs, cold/warm cache mode, host identity, command line, input hash, output directory, elapsed seconds, and peak working set. GUI results remain `Not measured` until a human completes the worksheet.

### E6: repeated media analysis

Status: Stage 1 can be prepared now. Stage 2 requires hardware and V3 acquisition.

The 18 physical media are two tools times the following nine rows:

| Row | Device | Capacity | Configuration | Role |
|---|---|---:|---|---|
| 1 | D1 | 128 GB | C1 baseline | baseline |
| 2 | D2 | 128 GB | C1 baseline | device axis |
| 3 | D3 | 128 GB | C1 baseline | device axis |
| 4 | D1 | 4 GB | C1 baseline | capacity axis |
| 5 | D1 | 64 GB | C1 baseline | capacity axis |
| 6 | D1 | 256 GB | C1 baseline | capacity axis |
| 7 | D1 | 128 GB | C2 reduced hidden area | configuration axis |
| 8 | D1 | 128 GB | C3 shifted hidden-area start | configuration axis |
| 9 | D2 | 256 GB | C3 shifted hidden-area start | cross-check |

Before physical creation, freeze the exact C2 size and C3 offset separately for FbinstTool and Bootice. The existing creation scripts do not supply those exact values, so they must not be inferred or fabricated.

Human handoff conditions:

- D1, D2, and D3 have different manufacturer/model identifiers.
- The operator runs an elevated PowerShell session.
- The displayed disk number, USB bus type, friendly name, and capacity match the physical target.
- The operator confirms the literal word `YES` only after inspecting the target list.
- E01 acquisition uses EnCase6 format, best compression, and records image hashes and an immutable manifest.

Codex acceptance conditions after handoff:

- V3 contains a manifest for every acquired medium.
- Acquisition logs do not contain `incomplete`.
- Manifest geometry matches the planned C1/C2/C3 geometry.
- Each run records extraction and carving results as recovered/31 and per-file hashes.

## Open decisions

1. The prompt references 240 real-negative runs, while the currently discovered N1-N10 corpus contains 40 E01 files. The unit of 240 must be documented before using that denominator in a manuscript.
2. Select and record the exact version and installation locations for TSK, PhotoRec, Scalpel, and EWF tools.
3. Freeze the C2 and C3 geometry for both hidden-area implementations before writing a physical disk.
4. Confirm whether the existing V2 source location is the canonical experiment source or whether a new immutable copy is required.
