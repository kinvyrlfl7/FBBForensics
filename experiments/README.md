# experiments: scripts for the manuscript's adversarial-corpus results

These scripts reproduce the results of the FSI:DI manuscript that were measured on
the adversarial-corpus base images: the perturbation experiment (Table 16) and the
file-level results across capacities (Table 14(b)). They take their input images
from the evaluation dataset and run the CLI built from [`cpp/`](../cpp/README.md)
at the same tag.

The E01 images are only read. Perturbations are applied to an in-memory copy of
the first 8 MiB of each image; the result is written to a sparse raw file in the
output directory and analyzed there.

## Contents

| File | Manuscript result | What it does |
|---|---|---|
| `perturbation_cli.py` | Table 16, condition rows (clean, A1–A7, A2A5, A3A5, A3A6, A3A7), columns F and B | Applies each condition to the 8 FbinstTool and 8 Bootice base images and runs `FBBForensicsCLI analyze` on the result. A run counts as detected when the expected tool's candidate is `Confirmed`. |
| `perturbation_rule_variants.py` | Table 16, rows D0–D3 | Applies the same conditions in memory and evaluates the four rule variants in `rule_variants/detector.py`. Evasion recall is taken over A1, A2, A3, A4 and A6 (denominator 40 per tool). |
| `rule_variants/` | — | Rule variants D0–D3 (`detector.py`) and the on-disk offsets they use (`structures.py`). |
| `capacity_recovery.py` | Table 14(b), FbinstTool extraction and carving columns | Analyzes each base image, compares the detected hidden-area start and size with the provisioned configuration, then extracts (metadata present) or carves (metadata deleted) the FbinstTool files and checks each file's MD5. For Bootice images it runs the same delegation as `bootice_delegation.py`. |
| `bootice_delegation.py` | Table 14(b), Bootice delegation column; Section 7.4 | Extracts the Bootice hidden FAT32 volume of each metadata-present image as a raw file and runs The Sleuth Kit on it: `fsstat` (file-system type), `fls` (file listing) and `icat` (file export), then checks each file's MD5. |
| `cfreds_31_md5.csv` | Section 6, the 31 NIST CFReDS files | File name, size and MD5 of the 31 original files; the reference for every MD5 check above. |

The other results were produced by run drivers that are kept with their result
records in the dataset archive `scripts.zip`, under `scripts/analysis/`. These are the RQ1 runs on P1–P4
and N1–N10 (`RQ1_config_rerun/`), the aligned-collision cases (`X1X3/`) and the
Path A/B rows of Table 16 (`AB/`). Those drivers contain the paths of the
measurement host.

## Requirements

- Windows: the scripts call the CLI and The Sleuth Kit as `.exe` files.
- Python 3.10 or later.
- `pyewf` (libewf Python bindings), for `perturbation_cli.py` and `perturbation_rule_variants.py`.
- `FBBForensicsCLI.exe` built from `cpp/` at this tag, with its Qt runtime reachable.
  If another Qt installation comes first on `PATH`, pass `--qt-bin` to `perturbation_cli.py`.
- The Sleuth Kit for Windows (`fls.exe`, `icat.exe`, `fsstat.exe`), for `capacity_recovery.py` and `bootice_delegation.py`.

## Input images

The images are in the FBBForensics Evaluation Dataset, shared as eight ZIP archives
at <https://drive.google.com/drive/folders/1F9EHNnFvP5mcEiTUeG7xhGRltmdWcQZp>.
These scripts need only `images_extraction_carving.zip` (4.65 GB; SHA-256
`82cfe22acfeca64ac8e80d23e79b25e5fc496c8515dd34c686eb8e5f0b411556`, also listed in
`SHA256SUMS_archives.txt` beside the archives). It extracts to
`images/extraction_carving/`; pass that folder as `--images` (`--src` for
`bootice_delegation.py`). All four scripts read the 16 adversarial-corpus base images
in it:

```
Fbinst_{4,64,128,256}GB_{Extract,Carving}.E01
Bootice_{4,64,128,256}GB_{Extract,Carving}.E01
```

`Extract` holds the 31 files with their metadata present; `Carving` holds them with
their metadata deleted. The FAT16 images in the same folder are not used here.

## Running

Run from `experiments/`. Replace `<images>`, `<cli>` and `<tsk-bin>` with the
image folder, the path of `FBBForensicsCLI.exe` and The Sleuth Kit `bin` folder.

```
python perturbation_cli.py --images <images> --cli <cli> --out out/perturbation
python perturbation_rule_variants.py --images <images> --out out/rule_variants
python capacity_recovery.py --images <images> --cli <cli> --tsk-bin <tsk-bin> --truth cfreds_31_md5.csv --out out/capacity
python bootice_delegation.py --src <images> --cli <cli> --tsk-bin <tsk-bin> --truth cfreds_31_md5.csv --out out/delegation
```

Useful options:

- `perturbation_cli.py`: `--mutations A3A6,A3A7` runs a subset of conditions,
  `--families Bootice/EasyBoot` runs one tool family, and `--workers N` sets the
  number of concurrent CLI runs (default 4).
- `capacity_recovery.py` and `bootice_delegation.py`: `--only 128GB` limits the
  run to the images whose name contains the given text.

## Outputs

| Script | Main output files |
|---|---|
| `perturbation_cli.py` | `perturbation_cli.json` (one row per image and condition), `perturbation_cli.md`, `runtime.json`; raw files under `fixtures/` and case folders under `cases/` |
| `perturbation_rule_variants.py` | `perturbation_rule_variants.json`, `perturbation_rule_variants.md` |
| `capacity_recovery.py` | `capacity_recovery.json` (location, extraction, carving and delegation per image) |
| `bootice_delegation.py` | `bootice_delegation.md`, `bootice_delegation_status.json` (source hashes before and after, TSK version, per-image results), `bootice_delegation_note.md`, `bootice_delegation_runtime.md` |

## Disk space

- `perturbation_cli.py` writes one sparse raw file per image and condition (192 for the
  full run). Each file's logical size reaches the end of the medium's normal partition, but only 8 MiB
  hold data (from the start, or from 64 MiB in for A7 and A3A7).
- When `analyze` hands a Bootice volume in an E01 to The Sleuth Kit, the CLI first copies
  the whole medium to a raw file in `TEMP`. `capacity_recovery.py` therefore needs free space in
  `TEMP` equal to the medium size, up to 256 GB. `bootice_delegation.py` writes one
  1,000 MiB raw file per image to its output folder.
