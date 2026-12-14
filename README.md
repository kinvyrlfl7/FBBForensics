# FBBForensics V2

FBBForensics V2 keeps its C/C++ and Python implementations as separate,
independently runnable projects.

| Implementation | Location | Primary use |
| --- | --- | --- |
| C/C++ / Qt | [`cpp/`](cpp/README.md) | Visual Studio 2022 GUI, native CLI, full extraction, and carving workflows |
| Python | [`python/`](python/README.md) | Read-only V2 detection, SQLite case records, and hidden-area extraction CLI |

The native libraries the C/C++ project links against (The Sleuth Kit, libewf, zlib,
bzip2) are not in the repository; [`cpp/README.md`](cpp/README.md) lists where the
project expects them.

## Experiments

[`experiments/`](experiments/README.md) holds the Python scripts that reproduce the
results of the FSI:DI manuscript measured on the adversarial-corpus images, using
the CLI built from `cpp/`:

| Script | Manuscript result |
| --- | --- |
| `run_e1_cpp_cli.py` | Table 16: CLI decisions under the 12 perturbation conditions |
| `run_d0d3_current_numbering.py` | Table 16: rule variants D0–D3 (reference detectors in `af_dataset/`) |
| `run_e7_capacity_extension.py` | Table 14(b): FbinstTool extraction and carving at 4, 64, 128 and 256 GB |
| `run_e3_delegation.py` | Table 14(b) and Section 7.4: Bootice hidden volume handed to The Sleuth Kit |

The input images are in the FBBForensics Evaluation Dataset, shared as eight ZIP
archives at <https://drive.google.com/drive/folders/1F9EHNnFvP5mcEiTUeG7xhGRltmdWcQZp>.
The scripts need only `images_extraction_carving.zip`, which extracts to
`images/extraction_carving/`. `cfreds_31_md5.csv` gives the MD5 of the 31 original
files every recovered file is checked against. Requirements, options, outputs and disk-space needs are in
[`experiments/README.md`](experiments/README.md). Run drivers for the other results
(RQ1 runs, aligned collisions, Path A/B) are kept with their result records in the
dataset archive `scripts.zip`, under `scripts/analysis/`.
