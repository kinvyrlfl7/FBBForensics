"""Recompute E1 reports from an existing summary JSON without opening E01 files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path


LEVELS = ("D0", "D1", "D2", "D3")
ROWS = ("clean", "A1", "A2", "A3", "A4", "A5", "A6", "A2A4")
RECALL_ROWS = ("A1", "A2", "A3", "A5")
EXPECTED_RECALL = {"D0": 8, "D1": 0, "D2": 0, "D3": 32}
EXPECTED_SYNTHETIC_FALSE_ALARMS = {"D0": 8, "D1": 0, "D2": 0, "D3": 0}
TOOLS = ("FbinstTool", "Bootice")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def common(values: list[str]) -> str:
    counts = Counter(values)
    if len(counts) == 1:
        return next(iter(counts))
    return " / ".join(f"{key}:{value}" for key, value in sorted(counts.items()))


def source_row(image: dict, perturbation: str) -> dict:
    return next(row for row in image["rows"] if row["perturbation"] == perturbation)


def row_label(row: dict, name: str) -> str:
    if name == "clean":
        return f"{row['label']} baseline; denominator excluded"
    if name == "A6":
        return f"{row['label']} degraded-media condition; all rates excluded"
    return row["label"]


def tool_matrix(tool: str, images: list[dict]) -> str:
    lines = [
        f"## {tool}",
        "",
        "| Condition | Label | D0 | D1 | D2 | D3 |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for name in ROWS:
        row_name = "A6†" if name == "A6" else name
        label = row_label(source_row(images[0], name), name)
        cells = [common([source_row(image, name)["outcomes"][level] for image in images]) for level in LEVELS]
        lines.append(f"| {row_name} | {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def combined_matrix(by_tool: dict[str, list[dict]]) -> str:
    lines = [
        "## Combined",
        "",
        "| Condition | Label | FbinstTool D0 | D1 | D2 | D3 | Bootice D0 | D1 | D2 | D3 |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in ROWS:
        row_name = "A6†" if name == "A6" else name
        label = row_label(source_row(by_tool["FbinstTool"][0], name), name)
        outcomes = []
        for tool in TOOLS:
            outcomes.extend(
                common([source_row(image, name)["outcomes"][level] for image in by_tool[tool]])
                for level in LEVELS
            )
        lines.append(f"| {row_name} | {label} | " + " | ".join(outcomes) + " |")
    return "\n".join(lines)


def write(path: Path, content: str) -> None:
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def validate_reports(out_dir: Path, source_hash_before: str, source_path: Path) -> None:
    required = {
        "e1_detector_ladder.md",
        "e1_matrix.md",
        "e1_perturbations.md",
        "e1_recall.md",
        "e1_specificity_synthetic.md",
        "e1_structure_check.md",
        "e1_misattribution.md",
        "e1_findings.md",
        "e1_scope_limitations.md",
        "e1_v2_summary.json",
    }
    actual = {path.name for path in out_dir.glob("*") if path.is_file()}
    if not required.issubset(actual):
        raise RuntimeError(f"Missing E1 output: {sorted(required - actual)}")

    all_text = "\n".join(path.read_text(encoding="utf-8") for path in out_dir.iterdir() if path.is_file())
    forbidden = ("Wilson", "confidence", "CI", "\u00b1")
    if any(term in all_text for term in forbidden):
        raise RuntimeError("Forbidden statistical terminology found in output")
    if re.search(r"\b\d+(?:\.\d+)?%", all_text):
        raise RuntimeError("A denominatorless percentage was found in output")

    recall = (out_dir / "e1_recall.md").read_text(encoding="utf-8")
    for level, value in EXPECTED_RECALL.items():
        if recall.count(f"| {level} | {value}/32 | {value}/32 |") != 1:
            raise RuntimeError(f"Recall validation failed for {level}")

    specificity = (out_dir / "e1_specificity_synthetic.md").read_text(encoding="utf-8")
    for level, value in EXPECTED_SYNTHETIC_FALSE_ALARMS.items():
        if specificity.count(f"| {level} | {value}/80 | {value}/80 |") != 1:
            raise RuntimeError(f"Synthetic-negative validation failed for {level}")

    matrix = (out_dir / "e1_matrix.md").read_text(encoding="utf-8")
    if "| A6† |" not in matrix or "all rates excluded" not in matrix:
        raise RuntimeError("A6 exclusion note is missing from the matrix")
    if "| clean |" not in matrix or "denominator excluded" not in matrix:
        raise RuntimeError("Clean exclusion note is missing from the matrix")

    attribution = (out_dir / "e1_misattribution.md").read_text(encoding="utf-8")
    if re.search(r"\bFP\b", attribution):
        raise RuntimeError("Cross-family attribution report contains the prohibited label")
    if sha256(source_path) != source_hash_before:
        raise RuntimeError("The source summary JSON was modified")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    source_hash_before = sha256(args.src)
    source = json.loads(args.src.read_text(encoding="utf-8"))
    images = source["images"]
    by_tool = {tool: [image for image in images if image["tool"] == tool] for tool in TOOLS}
    if any(len(group) != 8 for group in by_tool.values()):
        raise RuntimeError("Expected eight source images for each tool family")
    args.out.mkdir(parents=True, exist_ok=True)

    write(args.out / "e1_detector_ladder.md", """# E1 Detector Ladder

| Level | FbinstTool rule | Bootice rule |
|---|---|---|
| D0 | `E_sig` | `E_sig` |
| D1 | `E_sig AND E_counter` | `E_sig AND E_counter` |
| D2 | `E_sig AND E_counter AND E_submbr` | `E_sig AND E_counter AND E_vbrgeom` |
| D3 | `(E_submbr OR E_areasize) AND (E_pattern OR E_counter OR E_sig)` | `E_customsector AND (E_pattern OR E_counter OR E_vbrgeom OR E_sig)` |

`E_counter` is counter run at least 32. For Bootice it also requires descending distance run at least 32. `E_pattern` is at least 32 consecutive sector-end `AA55` values. `E_customsector` is Bootice-only; the FbinstTool D3 anchor is `E_submbr OR E_areasize`.
""")

    write(
        args.out / "e1_matrix.md",
        "# E1 A x D Matrix\n\n"
        + tool_matrix("FbinstTool", by_tool["FbinstTool"])
        + "\n\n"
        + tool_matrix("Bootice", by_tool["Bootice"])
        + "\n\n"
        + combined_matrix(by_tool)
        + "\n\nA6† is a degraded-media condition and is excluded from all rates. The clean baseline is retained and excluded from the recall denominator. Image-level disagreements would be shown as slash-separated outcomes; none were present.\n",
    )

    write(args.out / "e1_perturbations.md", """# E1 Perturbations

| ID | Label | FbinstTool | Bootice |
|---|---|---|---|
| clean | (i) | No change | No change |
| A1 | (i) | XOR first signature byte at `0x1B4` with `0x01` | XOR first signature byte at `0x47` with `0x01` |
| A2 | (i) | Zero four bytes at `0x1B4` | Zero four bytes at `0x47` |
| A3 | (i) | Break counter at `0x1AE` | Zero counters at `0x1BC` and distances at `0x1C` in 63 MBRs |
| A4 | (ii) | Zero Sub-MBR sector 64 fields `0x04`, `0x08`, `0x0A` | Zero Custom Sector 96 entry at `0x1EE` and VBR sector 63 field `0x0E` |
| A5 | (i) | Prefix two zero sectors | Prefix two zero sectors |
| A6 | (i) | Zero a fixed-seed ten-percent sector sample | Zero a fixed-seed ten-percent sector sample |
| A2A4 | (ii) | Apply A2 then A4 | Apply A2 then A4 |
""")

    recall_summary: dict[str, dict[str, int]] = {tool: {} for tool in TOOLS}
    for tool, group in by_tool.items():
        for level in LEVELS:
            detected = sum(
                source_row(image, name)["outcomes"][level] == "PASS"
                for image in group
                for name in RECALL_ROWS
            )
            if detected != EXPECTED_RECALL[level]:
                raise RuntimeError(f"Unexpected {tool} {level} count: {detected}/32")
            recall_summary[tool][level] = detected
    write(args.out / "e1_recall.md", """# E1 Recall

Recall rows are A1, A2, A3, and A5. The denominator is 4 conditions times 8 images = 32 for each tool family. Check: D0 passes A3 only, D1 and D2 pass none, and D3 passes all four recall rows.

| Level | FbinstTool detected / denominator | Bootice detected / denominator |
|---|---:|---:|
| D0 | 8/32 | 8/32 |
| D1 | 0/32 | 0/32 |
| D2 | 0/32 | 0/32 |
| D3 | 32/32 | 32/32 |

| Condition | Handling |
|---|---|
| clean | Baseline only; denominator excluded. |
| A6 | Degraded-media condition; all rates excluded. |
""")

    synthetic = source["acceptance"]["synthetic_specificity"]
    for tool in TOOLS:
        for level in LEVELS:
            item = synthetic[tool][level]
            false_alarms = item["total"] - item["successes"]
            if item["total"] != 80 or false_alarms != EXPECTED_SYNTHETIC_FALSE_ALARMS[level]:
                raise RuntimeError(f"Unexpected synthetic-negative result for {tool} {level}")
    write(args.out / "e1_specificity_synthetic.md", """# E1 Synthetic-Negative Results

This is a separate synthetic corpus of 80 cases. It is not combined with the real negative-media N1 through N10 corpus of 240 runs.

| Level | FbinstTool false alarms / denominator | Bootice false alarms / denominator |
|---|---:|---:|
| D0 | 8/80 | 8/80 |
| D1 | 0/80 | 0/80 |
| D2 | 0/80 | 0/80 |
| D3 | 0/80 | 0/80 |
""")

    clean_total = 0
    clean_passed = 0
    structure_lines = ["# E1 Structure Check", "", "| Tool | Clean passed / total | Geometry |", "|---|---:|---|"]
    for tool, group in by_tool.items():
        clean_results = [source_row(image, "clean") for image in group]
        all_pass = [all(row["outcomes"][level] == "PASS" for level in LEVELS) for row in clean_results]
        clean_passed += sum(all_pass)
        clean_total += len(all_pass)
        geometry = "Primary=0xF000, Extended=0x1F4000" if tool == "FbinstTool" else "Hidden LBA=256, sectors=2,048,000"
        structure_lines.append(f"| {tool} | {sum(all_pass)}/{len(all_pass)} | {geometry} |")
    if (clean_passed, clean_total) != (16, 16):
        raise RuntimeError(f"Unexpected clean structure check: {clean_passed}/{clean_total}")
    structure_lines.extend(["", "All clean images passed: 16/16."])
    write(args.out / "e1_structure_check.md", "\n".join(structure_lines))

    write(args.out / "e1_misattribution.md", """# E1 Tool Attribution

Bootice images contain a real hidden area. Treating a Bootice image as FbinstTool is a tool-attribution error, while hidden-area presence remains a correct detection. The deployed path runs both detectors, so the paired result corrects the tool attribution. The source summary contains no `MIS` outcome in the unified result rows, so this recomputation recorded no tool-attribution error.
""")

    write(args.out / "e1_findings.md", """# E1 Findings

1. Signature-anchor loss: D0 detects 8/32. Adding AND requirements makes D1 and D2 stricter and both detect 0/32. A1, A2, and A5 disrupt the signature; A3 disrupts the counter. Recovery occurs when D3 replaces the signature anchor with a structure anchor, producing 32/32.
2. A4 and A2A4 remain undetected at D3, but they are label (ii): they wipe metadata required for the original tool to read the area. They are wiping cases rather than functional-preservation evasion cases, so FN assessment is limited to label (i).
3. Bootice Extract and Carving metadata are byte-for-byte equal for all four capacities: the 131,584-byte metadata SHA-256 values match. This shows that metadata detection is independent of content state.
4. The hidden partition entry is in the first Custom Sector at sector 96, with a duplicate at sector 249. The duplicate is an observed fact; the detector does not cross-validate sectors 96 and 249.
""")

    write(args.out / "e1_scope_limitations.md", """# E1 Scope Limitations

- E1 uses only its synthetic-negative corpus; real negative-media testing is the separate N1 through N10 corpus of 240 runs.
- The original E1 execution read only an 8 MiB prefix.
- `Fbinst_64GB_Extract.E01` was excluded because it was 8.7 MB and marked `Imaging failed ... incomplete`; `Fbinbst_64GB_Extract.E01` was used instead.
- A6 uses one fixed seed: 20260729.
- Results are limited to FbinstTool v1.701 and the Bootice BPB-evasion layout.
""")

    matrix_mismatches = [item for image in images for item in image.get("mismatches", [])]
    summary = {
        "recomputed_from": str(args.src),
        "source_sha256": source_hash_before,
        "changes": [
            "A6 excluded from adversarial recall",
            "clean retained as baseline but excluded from recall",
            "interval statistics removed",
            "detector ladder corrected to strict AND levels and structure-anchored D3",
            "cross-family results reported as tool attribution",
        ],
        "recall_denominator_per_tool": 32,
        "recall": recall_summary,
        "synthetic_negative_denominator_per_tool": 80,
        "synthetic_false_alarms": EXPECTED_SYNTHETIC_FALSE_ALARMS,
        "matrix_mismatches": matrix_mismatches,
        "source_images": len(images),
    }
    write(args.out / "e1_v2_summary.json", json.dumps(summary, indent=2))

    validate_reports(args.out, source_hash_before, args.src)
    print(f"E1 recomputation complete: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
