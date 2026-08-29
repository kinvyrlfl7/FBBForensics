"""Run the unified E1 adversarial detection study on real FbinstTool/Bootice E01s."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pyewf

from af_dataset.bootice_perturb import apply_perturbation as apply_bootice_perturbation
from af_dataset.builder import build_negative
from af_dataset.detector import detect
from af_dataset.perturb import FUNCTION_PRESERVING, apply_perturbation as apply_fbinst_perturbation
from af_dataset.structures import SECTOR_SIZE, read_sub_mbr

READ_SIZE = 8 * 1024 * 1024
LEVELS = ("D0", "D1", "D2", "D3")
PERTURBATIONS = ("clean", "A1", "A2", "A3", "A4", "A5", "A6", "A2A4")
FBINST_IMAGES = (
    "Fbinst_4GB_Extract.E01", "Fbinst_4GB_Carving.E01", "Fbinbst_64GB_Extract.E01", "Fbinst_64GB_Carving.E01",
    "Fbinst_128GB_Extract.E01", "Fbinst_128GB_Carving.E01", "Fbinst_256GB_Extract.E01", "Fbinst_256GB_Carving.E01",
)
BOOTICE_IMAGES = (
    "Bootice_4GB_Extract.E01", "Bootice_4GB_Carving.E01", "Bootice_64GB_Extract.E01", "Bootice_64GB_Carving.E01",
    "Bootice_128GB_Extract.E01", "Bootice_128GB_Carving.E01", "Bootice_256GB_Extract.E01", "Bootice_256GB_Carving.E01",
)
EXCLUDED_IMAGES = {"Fbinst_64GB_Extract.E01": "Incomplete 8.7 MB image; replaced by verified Fbinbst_64GB_Extract.E01."}
EXPECTED_MATRIX = {
    "clean": ("PASS", "PASS", "PASS", "PASS"), "A1": ("FN", "FN", "FN", "PASS"),
    "A2": ("FN", "FN", "FN", "PASS"), "A3": ("PASS", "FN", "FN", "PASS"),
    "A4": ("PASS", "PASS", "FN", "FN"), "A5": ("FN", "FN", "FN", "PASS"),
    "A6": ("PASS", "PASS", "PASS", "PASS"), "A2A4": ("FN", "FN", "FN", "FN"),
}


def read_e01(path: Path) -> tuple[bytes, int]:
    handle = pyewf.handle()
    try:
        handle.open(pyewf.glob(str(path)))
        sectors = handle.get_media_size() // SECTOR_SIZE
        handle.seek(0)
        return handle.read(READ_SIZE), sectors
    finally:
        handle.close()


def u16(buf: bytes, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 2], "little") if offset + 2 <= len(buf) else 0


def u32(buf: bytes, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 4], "little") if offset + 4 <= len(buf) else 0


def wilson(successes: int, total: int) -> dict[str, float | int]:
    if not total:
        return {"successes": 0, "total": 0, "rate": 0.0, "lower": 0.0, "upper": 0.0}
    z = 1.959963984540054
    rate = successes / total
    denominator = 1 + z * z / total
    center = (rate + z * z / (2 * total)) / denominator
    margin = z * math.sqrt((rate * (1 - rate) + z * z / (4 * total)) / total) / denominator
    return {"successes": successes, "total": total, "rate": rate, "lower": max(0.0, center - margin), "upper": min(1.0, center + margin)}


def fbinst_structure(buf: bytes) -> dict[str, Any]:
    sub = read_sub_mbr(buf, 0)
    observed = {
        "signature": buf[0x1B4:0x1B8].decode("ascii", errors="replace"), "vbr_size": buf[0x1AD],
        "counter_start": u16(buf, 0x1AE), "counter_end": u16(buf, 63 * SECTOR_SIZE + 0x1AE),
        "version": sub.version, "used_file_list": sub.used_file_list, "file_list_size": sub.file_list_size,
        "mbr_to_primary": sub.mbr_to_primary, "extended_size": sub.extended_size,
        "primary_offset": (68 + (sub.file_list_size or 0)) * SECTOR_SIZE,
        "primary_size": ((sub.mbr_to_primary or 0) - 68 - (sub.file_list_size or 0)) * SECTOR_SIZE,
        "extended_offset": (sub.mbr_to_primary or 0) * SECTOR_SIZE,
        "extended_size_bytes": (sub.extended_size or 0) * SECTOR_SIZE,
        "normal_partition_lba": u32(buf, 0x1C6),
    }
    expected = {"signature": "FBBF", "vbr_size": 63, "counter_start": 0, "counter_end": 63, "version": 0x0701,
                "file_list_size": 0x380, "mbr_to_primary": 0xF000, "extended_size": 0x1F4000,
                "primary_offset": 493568, "primary_size": 30963712, "extended_offset": 31457280,
                "extended_size_bytes": 1048576000, "normal_partition_lba": 0x203000}
    return {"passed": all(observed[key] == value for key, value in expected.items()), "observed": observed, "comparisons": {key: observed[key] == value for key, value in expected.items()}}


def bootice_structure(buf: bytes) -> dict[str, Any]:
    custom = 96 * SECTOR_SIZE
    hidden_lba, hidden_total = u32(buf, custom + 0x1F6), u32(buf, custom + 0x1FA)
    vbr1, hidden_vbr = 63 * SECTOR_SIZE, hidden_lba * SECTOR_SIZE
    pattern_run = 0
    for sector in range(len(buf) // SECTOR_SIZE):
        if buf[sector * SECTOR_SIZE + 510 : sector * SECTOR_SIZE + 512] != b"\x55\xaa":
            break
        pattern_run += 1
    observed = {
        "signature": buf[0x47:0x4B].decode("ascii", errors="replace"), "counter_start": buf[0x1BC],
        "counter_end": buf[62 * SECTOR_SIZE + 0x1BC], "distance_start": u16(buf, 0x1C),
        "distance_end": u16(buf, 62 * SECTOR_SIZE + 0x1C), "pattern_run": pattern_run,
        "vbr1_bps": u16(buf, vbr1 + 0x0B), "vbr1_reserved": u16(buf, vbr1 + 0x0E),
        "vbr1_fat_count": buf[vbr1 + 0x10], "vbr1_fat_size": u32(buf, vbr1 + 0x24),
        "hidden_lba": hidden_lba, "hidden_total": hidden_total, "hidden_offset": hidden_lba * SECTOR_SIZE,
        "hidden_size": hidden_total * SECTOR_SIZE, "hidden_bps": u16(buf, hidden_vbr + 0x0B),
        "hidden_reserved": u16(buf, hidden_vbr + 0x0E), "hidden_fat_count": buf[hidden_vbr + 0x10],
        "hidden_fat_size": u32(buf, hidden_vbr + 0x24), "hidden_root_cluster": u32(buf, hidden_vbr + 0x2C),
        "normal_partition_lba": u32(buf, 0x1C6),
    }
    expected = {"signature": "-ELM", "counter_start": 0, "counter_end": 62, "distance_start": 256,
                "distance_end": 194, "pattern_run": 251, "vbr1_bps": 0, "vbr1_reserved": 225,
                "vbr1_fat_count": 2, "vbr1_fat_size": 1999, "hidden_lba": 256, "hidden_total": 2048000,
                "hidden_offset": 131072, "hidden_size": 1048576000, "hidden_bps": 512, "hidden_reserved": 32,
                "hidden_fat_count": 2, "hidden_fat_size": 1999, "hidden_root_cluster": 2,
                "normal_partition_lba": 0x1F4100}
    return {"passed": all(observed[key] == value for key, value in expected.items()), "observed": observed, "comparisons": {key: observed[key] == value for key, value in expected.items()}}


def outcome(result: dict[str, Any], expected_tool: str) -> str:
    if not result["detected"]:
        return "FN"
    return "PASS" if result["tool"] == expected_tool else "MIS"


def tool_matrix_markdown(tool: str, images: list[dict[str, Any]]) -> str:
    lines = [f"# E1 {tool} Aggregate Matrix", "", "Each cell is the common result across eight images. A mismatch is rendered as result counts followed by `*`.", "", "| Perturbation | Label | D0 | D1 | D2 | D3 |", "|---|---:|---:|---:|---:|---:|"]
    for perturbation in PERTURBATIONS:
        row = next(row for row in images[0]["rows"] if row["perturbation"] == perturbation)
        cells = []
        for level in LEVELS:
            values = [next(row for row in image["rows"] if row["perturbation"] == perturbation)["outcomes"][level] for image in images]
            counts = Counter(values)
            cells.append(next(iter(counts)) if len(counts) == 1 else "/".join(f"{value}*{count}" for value, count in sorted(counts.items())))
        lines.append(f"| {perturbation} | {row['label']} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def image_matrix_markdown(image: dict[str, Any]) -> str:
    lines = [f"# E1 Matrix: {image['name']}", "", f"- Tool: `{image['tool']}`", f"- Total sectors: `{image['total_sectors']}`", f"- Read-only E01 prefix: `{image['buffer_bytes']}` bytes", "", "| Perturbation | Label | D0 | D1 | D2 | D3 |", "|---|---:|---:|---:|---:|---:|"]
    for row in image["rows"]:
        lines.append(f"| {row['perturbation']} | {row['label']} | " + " | ".join(row["outcomes"][level] for level in LEVELS) + " |")
    if image["mismatches"]:
        lines.extend(["", "## Acceptance mismatches", "", *(f"- {item}" for item in image["mismatches"])])
    else:
        lines.extend(["", "All observed rows match the E1 acceptance matrix."])
    return "\n".join(lines) + "\n"


def bootice_negative_fixtures() -> list[dict[str, object]]:
    fixtures = build_negative(8)
    for fixture in fixtures:
        if fixture["name"] == "N10_SignatureCollision":
            buffer = bytearray(fixture["buffer"])
            buffer[0x47:0x4B] = b"-ELM"
            buffer[0x1B4:0x1B8] = b"\x00" * 4
            fixture["buffer"] = bytes(buffer)
            fixture["name"] = "N10_BooticeSignatureCollision"
    return fixtures


def metric_markdown(title: str, rows: dict[str, dict[str, float | int]], recall: bool) -> str:
    header = "TP / positives" if recall else "FP | TN | FPR"
    divider = "|---|---:|---:|" if recall else "|---|---:|---:|---:|---:|"
    lines = [f"# {title}", "", f"| Level | {header} | 95% Wilson CI |", divider]
    for level in LEVELS:
        item = rows[level]
        if recall:
            value = f"{item['successes']}/{item['total']} ({item['rate']:.2%})"
        else:
            fp = item["total"] - item["successes"]
            value = f"{fp} | {item['successes']} | {fp / item['total']:.2%}"
        lines.append(f"| {level} | {value} | [{(item['lower'] if recall else 1 - item['upper']):.2%}, {(item['upper'] if recall else 1 - item['lower']):.2%}] |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    inventory = [("FbinstTool", name) for name in FBINST_IMAGES] + [("Bootice", name) for name in BOOTICE_IMAGES]
    missing = [name for _, name in inventory if not (args.images / name).is_file()]
    if missing:
        parser.error("Missing required E01 image(s): " + ", ".join(missing))
    results_dir = args.out / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    images: list[dict[str, Any]] = []
    counts = {tool: {level: [0, 0] for level in LEVELS} for tool in ("FbinstTool", "Bootice")}
    specificity_counts = {tool: {level: [0, 0] for level in LEVELS} for tool in ("FbinstTool", "Bootice")}
    for tool, name in inventory:
        print(f"[load] {name}", flush=True)
        buffer, sectors = read_e01(args.images / name)
        structure = fbinst_structure(buffer) if tool == "FbinstTool" else bootice_structure(buffer)
        perturb = apply_fbinst_perturbation if tool == "FbinstTool" else apply_bootice_perturbation
        rows, mismatches = [], []
        for mutation in PERTURBATIONS:
            altered, effective_sectors, label = perturb(buffer, sectors, mutation)
            decisions = {level: detect(altered, level, effective_sectors) for level in LEVELS}
            outcomes = {level: outcome(decisions[level], tool) for level in LEVELS}
            expected = dict(zip(LEVELS, EXPECTED_MATRIX[mutation], strict=True))
            for level in LEVELS:
                if outcomes[level] != expected[level]:
                    mismatches.append(f"{mutation}/{level}: expected {expected[level]}, observed {outcomes[level]}")
            if label == FUNCTION_PRESERVING and mutation != "clean":
                for level in LEVELS:
                    counts[tool][level][1] += 1
                    counts[tool][level][0] += int(outcomes[level] == "PASS")
            rows.append({"perturbation": mutation, "label": label, "effective_total_sectors": effective_sectors, "outcomes": outcomes, "results": decisions})
        fixtures = build_negative(8) if tool == "FbinstTool" else bootice_negative_fixtures()
        for fixture in fixtures:
            for level in LEVELS:
                decision = detect(fixture["buffer"], level, fixture["total_sectors"])
                specificity_counts[tool][level][1] += 1
                specificity_counts[tool][level][0] += int(not decision["detected"])
        novelty = sum(next(row for row in rows if row["perturbation"] == mutation)["outcomes"]["D0"] == "FN" and next(row for row in rows if row["perturbation"] == mutation)["outcomes"]["D3"] == "PASS" for mutation in ("A1", "A2", "A5"))
        image = {"name": name, "tool": tool, "total_sectors": sectors, "buffer_bytes": len(buffer), "structure": structure, "rows": rows, "mismatches": mismatches, "novelty": novelty}
        images.append(image)
        (results_dir / f"matrix_{Path(name).stem}.md").write_text(image_matrix_markdown(image), encoding="utf-8")
        print(f"[done] {name}: structure={'PASS' if structure['passed'] else 'FAIL'}, novelty={novelty}, mismatches={len(mismatches)}", flush=True)

    by_tool = {tool: [image for image in images if image["tool"] == tool] for tool in ("FbinstTool", "Bootice")}
    recall = {tool: {level: wilson(*counts[tool][level]) for level in LEVELS} for tool in by_tool}
    specificity = {tool: {level: wilson(*specificity_counts[tool][level]) for level in LEVELS} for tool in by_tool}
    (results_dir / "matrix_fbinst.md").write_text(tool_matrix_markdown("FbinstTool", by_tool["FbinstTool"]), encoding="utf-8")
    (results_dir / "matrix_bootice.md").write_text(tool_matrix_markdown("Bootice", by_tool["Bootice"]), encoding="utf-8")
    (results_dir / "matrix_all.md").write_text("# E1 Aggregate Matrices\n\n" + tool_matrix_markdown("FbinstTool", by_tool["FbinstTool"]) + "\n" + tool_matrix_markdown("Bootice", by_tool["Bootice"]), encoding="utf-8")
    (results_dir / "recall.md").write_text(metric_markdown("E1 FbinstTool Recall", recall["FbinstTool"], True) + "\n" + metric_markdown("E1 Bootice Recall", recall["Bootice"], True), encoding="utf-8")
    (results_dir / "specificity.md").write_text("Synthetic negatives only; real normal media without hidden areas remains required.\n\n" + metric_markdown("E1 FbinstTool Specificity", specificity["FbinstTool"], False) + "\n" + metric_markdown("E1 Bootice Specificity", specificity["Bootice"], False), encoding="utf-8")
    structure_lines = ["# E1 Clean Structure Check", "", "| Tool | Image | Result | Key geometry |", "|---|---|---:|---|"]
    for image in images:
        data = image["structure"]["observed"]
        geometry = f"Primary=0x{data['mbr_to_primary']:X}, Extended=0x{data['extended_size']:X}" if image["tool"] == "FbinstTool" else f"Hidden LBA={data['hidden_lba']}, sectors={data['hidden_total']}"
        structure_lines.append(f"| {image['tool']} | {image['name']} | {'PASS' if image['structure']['passed'] else 'FAIL'} | {geometry} |")
    (results_dir / "structure_check.md").write_text("\n".join(structure_lines) + "\n", encoding="utf-8")
    bootice_pairs = []
    for capacity in ("4GB", "64GB", "128GB", "256GB"):
        left = next(image for image in by_tool["Bootice"] if f"_{capacity}_Extract" in image["name"])
        right = next(image for image in by_tool["Bootice"] if f"_{capacity}_Carving" in image["name"])
        left_buffer, _ = read_e01(args.images / left["name"])
        right_buffer, _ = read_e01(args.images / right["name"])
        bootice_pairs.append({"capacity": capacity, "metadata_bytes": 257 * SECTOR_SIZE, "identical": left_buffer[:257 * SECTOR_SIZE] == right_buffer[:257 * SECTOR_SIZE], "extract_sha256": hashlib.sha256(left_buffer[:257 * SECTOR_SIZE]).hexdigest(), "carving_sha256": hashlib.sha256(right_buffer[:257 * SECTOR_SIZE]).hexdigest()})
    correction = ["# Paper Correction: Bootice Custom Sector", "", "The hidden-partition entry was observed in the first Custom Sector (sector 96; duplicate at 249), not in the last Custom Sector as stated in draft section 3.2.3.", "", "| Field | Observed value |", "|---|---:|", "| Custom Sector | 96 |", "| Duplicate Custom Sector | 249 |", "| Hidden LBA (`0x1F6`) | 256 (`0x100`) |", "| Hidden total (`0x1FA`) | 2,048,000 (`0x1F4000`) |"]
    (results_dir / "paper_correction.md").write_text("\n".join(correction) + "\n", encoding="utf-8")
    all_mismatches = [f"{image['name']}: {item}" for image in images for item in image["mismatches"]]
    summary = {"experiment": "E1 real FbinstTool and Bootice adversarial detection", "excluded_images": EXCLUDED_IMAGES, "images": images,
               "bootice_extract_carving_metadata": bootice_pairs,
               "acceptance": {"clean_all_levels_pass": all(all(row["outcomes"][level] == "PASS" for level in LEVELS) for image in images for row in image["rows"] if row["perturbation"] == "clean"), "matrix_matches": not all_mismatches, "matrix_mismatches": all_mismatches, "novelty_per_tool": {tool: sorted(set(image["novelty"] for image in values)) for tool, values in by_tool.items()}, "novelty_total": sum(image["novelty"] for image in images) // 8, "structure_all_pass": all(image["structure"]["passed"] for image in images), "recall": recall, "synthetic_specificity": specificity},
               "scope_limitations": ["Negatives are synthetic; real normal media without hidden areas remains necessary.", "The incomplete Fbinst_64GB_Extract.E01 is excluded.", "The data covers FbinstTool v1.701 and Bootice BPB-evasion layouts only.", "Bootice Extract and Carving metadata areas are identical, so detection cannot distinguish their content state."],
               "paper_correction": "Bootice Custom Sector partition metadata is at sector 96 (duplicate 249), not the last Custom Sector."}
    (results_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    mismatch_text = "# E1 Matrix Mismatches\n\n" + ("No image-level matrix mismatches were observed.\n" if not all_mismatches else "\n".join(f"- {item}" for item in all_mismatches) + "\n")
    (results_dir / "matrix_mismatches.md").write_text(mismatch_text, encoding="utf-8")
    print(f"[report] {results_dir}")
    return 0 if not all_mismatches and summary["acceptance"]["structure_all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
