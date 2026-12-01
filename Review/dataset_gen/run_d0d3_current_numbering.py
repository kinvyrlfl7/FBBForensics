"""Re-aggregate the D0--D3 detector-rule ablation on the current perturbation set.

`run_e1_real.py` predates the A3 condition (zero *every* repeated signature) and
still uses the older perturbation numbering, so its ladder denominator is 32.
The released-tool measurement in `run_e1_cpp_cli.py` covers five function-preserving
conditions (denominator 40).  This driver runs the same D0--D3 detectors over the
current nine perturbations so both analyses share one denominator.

Detectors are reused unchanged from `af_dataset`; only the perturbation
definitions are restated here, matching `run_e1_cpp_cli.py` byte for byte.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyewf

from af_dataset.detector import detect

SECTOR = 512
READ_SIZE = 8 * 1024 * 1024
LEVELS = ("D0", "D1", "D2", "D3")
PERTURBATIONS = ("clean", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A2A5", "A3A5")

# Matches run_e1_cpp_cli.py: 64 MiB deep placement.
DEEP_PLACEMENT_SECTORS = 64 * 1024 * 1024 // SECTOR

# Evasion recall is defined over the function-preserving conditions minus the
# baseline; the (ii) conditions are wiping, not evasion.
# A7 moves the layout without touching its structure, so it verifies the scan
# scope rather than measuring evasion; it is measured but kept out of the denominator.
DENOMINATOR = ("A1", "A2", "A3", "A4", "A6")

FBINST_IMAGES = (
    "Fbinst_4GB_Extract.E01", "Fbinst_4GB_Carving.E01", "Fbinbst_64GB_Extract.E01", "Fbinst_64GB_Carving.E01",
    "Fbinst_128GB_Extract.E01", "Fbinst_128GB_Carving.E01", "Fbinst_256GB_Extract.E01", "Fbinst_256GB_Carving.E01",
)
BOOTICE_IMAGES = (
    "Bootice_4GB_Extract.E01", "Bootice_4GB_Carving.E01", "Bootice_64GB_Extract.E01", "Bootice_64GB_Carving.E01",
    "Bootice_128GB_Extract.E01", "Bootice_128GB_Carving.E01", "Bootice_256GB_Extract.E01", "Bootice_256GB_Carving.E01",
)


def read_e01(path: Path) -> tuple[bytes, int]:
    handle = pyewf.handle()
    try:
        handle.open(pyewf.glob(str(path)))
        sectors = handle.get_media_size() // SECTOR
        handle.seek(0)
        return handle.read(READ_SIZE), sectors
    finally:
        handle.close()


def zero(buf: bytearray, offset: int, length: int) -> None:
    if offset < len(buf):
        end = min(len(buf), offset + length)
        buf[offset:end] = b"\x00" * (end - offset)


def perturb(tool: str, prefix: bytes, name: str) -> tuple[bytes, int, str]:
    """Apply the current A1--A6/A2A5/A3A5 definitions to an in-memory prefix."""
    data = bytearray(prefix)
    signature = 0x1B4 if tool == "FbinstTool" else 0x47
    if name == "clean":
        return bytes(data), 0, "(i)"
    if name == "A1":
        data[signature] ^= 0x01
        return bytes(data), 0, "(i)"
    if name == "A2":
        zero(data, signature, 4)
        return bytes(data), 0, "(i)"
    if name == "A3":
        pattern = b"FBBF" if tool == "FbinstTool" else b"-ELM"
        for sector in range(0, len(data) // SECTOR):
            offset = sector * SECTOR + signature
            if bytes(data[offset:offset + 4]) == pattern:
                zero(data, offset, 4)
        return bytes(data), 0, "(i)"
    if name == "A4":
        if tool == "FbinstTool":
            offset = (64 // 4) * SECTOR + 0x1AE
            data[offset:offset + 2] = b"\xff\xff"
        else:
            for sector in range(63):
                zero(data, sector * SECTOR + 0x1BC, 1)
                zero(data, sector * SECTOR + 0x1C, 2)
        return bytes(data), 0, "(i)"
    if name == "A5":
        if tool == "FbinstTool":
            sub = 64 * SECTOR
            zero(data, sub + 4, 2)
            zero(data, sub + 8, 2)
            zero(data, sub + 10, 2)
        else:
            zero(data, 96 * SECTOR + 0x1EE, 16)
            zero(data, 63 * SECTOR + 0x0E, 2)
        return bytes(data), 0, "(ii)"
    if name == "A6":
        return b"\x00" * (2 * SECTOR) + bytes(data), 2, "(i)"
    if name == "A7":
        return b"\x00" * (DEEP_PLACEMENT_SECTORS * SECTOR) + bytes(data), DEEP_PLACEMENT_SECTORS, "(i)"
    if name == "A2A5":
        stripped, _, _ = perturb(tool, bytes(data), "A2")
        return perturb(tool, stripped, "A5")
    if name == "A3A5":
        stripped, _, _ = perturb(tool, bytes(data), "A3")
        return perturb(tool, stripped, "A5")
    raise ValueError(f"Unsupported perturbation: {name}")


def outcome(result: dict[str, Any], expected_tool: str) -> str:
    if not result["detected"]:
        return "FN"
    return "PASS" if result["tool"] == expected_tool else "MIS"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    inventory = ([("FbinstTool", n) for n in FBINST_IMAGES]
                 + [("Bootice", n) for n in BOOTICE_IMAGES])
    missing = [n for _, n in inventory if not (args.images / n).is_file()]
    if missing:
        parser.error("Missing required E01 image(s): " + ", ".join(missing))
    args.out.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []
    # counts[tool][level] = [passes, total] over the evasion denominator
    counts = {t: {lv: [0, 0] for lv in LEVELS} for t in ("FbinstTool", "Bootice")}

    for tool, name in inventory:
        print(f"[load] {name}", flush=True)
        prefix, sectors = read_e01(args.images / name)
        for mutation in PERTURBATIONS:
            altered, shift, label = perturb(tool, prefix, mutation)
            effective = sectors + shift
            decisions = {lv: detect(altered, lv, effective) for lv in LEVELS}
            outcomes = {lv: outcome(decisions[lv], tool) for lv in LEVELS}
            if mutation in DENOMINATOR:
                for lv in LEVELS:
                    counts[tool][lv][1] += 1
                    counts[tool][lv][0] += int(outcomes[lv] == "PASS")
            rows.append({"tool": tool, "image": name, "perturbation": mutation,
                         "label": label, "outcomes": outcomes})
            print(f"  {mutation:<6} {label} " + " ".join(f"{lv}={outcomes[lv]}" for lv in LEVELS), flush=True)

    payload = {
        "runner": "D0--D3 ablation, current perturbation numbering",
        "denominator": list(DENOMINATOR),
        "counts": {t: {lv: {"passes": c[0], "total": c[1]} for lv, c in d.items()} for t, d in counts.items()},
        "rows": rows,
    }
    (args.out / "d0d3_current.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = ["# D0--D3 ablation on the current perturbation set", "",
             "Denominator: " + ", ".join(DENOMINATOR) + f" ({len(DENOMINATOR)} conditions x 8 images = {len(DENOMINATOR) * 8} per tool family).", "",
             "| Level | FbinstTool | Bootice |", "|---|---:|---:|"]
    for lv in LEVELS:
        f, b = counts["FbinstTool"][lv], counts["Bootice"][lv]
        lines.append(f"| {lv} | {f[0]}/{f[1]} | {b[0]}/{b[1]} |")
    lines += ["", "## Per-perturbation outcome (common across the 8 images of each family)", "",
              "| Perturbation | Label | Tool | D0 | D1 | D2 | D3 |", "|---|---|---|---|---|---|---|"]
    for tool in ("FbinstTool", "Bootice"):
        for mutation in PERTURBATIONS:
            subset = [r for r in rows if r["tool"] == tool and r["perturbation"] == mutation]
            cells = []
            for lv in LEVELS:
                c = Counter(r["outcomes"][lv] for r in subset)
                cells.append(next(iter(c)) if len(c) == 1 else "/".join(f"{k}*{v}" for k, v in sorted(c.items())))
            lines.append(f"| {mutation} | {subset[0]['label']} | {tool} | " + " | ".join(cells) + " |")
    (args.out / "d0d3_current.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n" + "\n".join(lines[:12]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
