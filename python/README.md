# FBBForensics Python CLI

This is an independent, read-only Python implementation of the V2 hidden-area
detector. It scans sector-aligned 4 MiB chunks, evaluates repeated `FBBF` and
`-ELM` signatures, validates their topology, and requires tool-specific
metadata and layout chains before recording `Confirmed`.

## Requirements

Python 3.13 is recommended. Raw images need no package. E01 support requires
`pyewf`; `pytsk3` is included as an optional forensic interoperability
dependency.

```powershell
py -3.13 -m pip install -r python\requirements.txt
```

## Commands

```powershell
py -3.13 python\run.py analyze --source C:\evidence\image.E01 --case-dir C:\case
py -3.13 python\run.py summary --case-dir C:\case
py -3.13 python\run.py list --case-dir C:\case --db partition
py -3.13 python\run.py extract-fbinst --source C:\evidence\image.E01 --case-dir C:\case --output C:\out --all
py -3.13 python\run.py extract-bootice-volume --source C:\evidence\image.E01 --case-dir C:\case --output C:\out\bootice_hidden.dd
```

The Python CLI creates `partition.db`, `bootice.db`, and `fbinsttool.db` in the
case directory. It intentionally opens all evidence inputs in read-only mode.
