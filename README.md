# FBBForensics V2

FBBForensics V2 keeps its C/C++ and Python implementations as separate,
independently runnable projects.

| Implementation | Location | Primary use |
| --- | --- | --- |
| C/C++ / Qt | [`cpp/`](cpp/README.md) | Visual Studio 2022 GUI, native CLI, full extraction, and carving workflows |
| Python | [`python/`](python/README.md) | Read-only V2 detection, SQLite case records, and hidden-area extraction CLI |

The scripts that reproduce the manuscript's adversarial-corpus results are in
[`experiments/`](experiments/README.md). The C/C++ project carries its own physical
`cpp/third-party` dependency snapshot; it is not a link to another project.
