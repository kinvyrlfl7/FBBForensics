"""Released-tool decisions on the perturbed adversarial corpus (Table 16, condition rows).

The original E01 files are opened only with pyewf and only their first 8 MiB
are read.  Each mutation is stored in a separate sparse raw fixture large
enough for the C++ structural range checks, then analyzed by the native CLI.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from collections import Counter

import shutil
import time

import pyewf


SECTOR = 512
PREFIX_BYTES = 8 * 1024 * 1024
PERTURBATIONS = ("clean", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A2A5", "A3A5", "A3A6", "A3A7")

# A7 moves the whole layout this far in, crossing sixteen 4 MiB scan chunks.
DEEP_PLACEMENT_SECTORS = 64 * 1024 * 1024 // SECTOR
FBINST_IMAGES = (
    "Fbinst_4GB_Extract.E01", "Fbinst_4GB_Carving.E01", "Fbinst_64GB_Extract.E01", "Fbinst_64GB_Carving.E01",
    "Fbinst_128GB_Extract.E01", "Fbinst_128GB_Carving.E01", "Fbinst_256GB_Extract.E01", "Fbinst_256GB_Carving.E01",
)
BOOTICE_IMAGES = (
    "Bootice_4GB_Extract.E01", "Bootice_4GB_Carving.E01", "Bootice_64GB_Extract.E01", "Bootice_64GB_Carving.E01",
    "Bootice_128GB_Extract.E01", "Bootice_128GB_Carving.E01", "Bootice_256GB_Extract.E01", "Bootice_256GB_Carving.E01",
)


def u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def read_e01_prefix(path: Path) -> tuple[bytes, int]:
    handle = pyewf.handle()
    try:
        names = pyewf.glob(str(path)) or [str(path)]
        handle.open(names)
        size = int(handle.get_media_size())
        handle.seek(0)
        return handle.read(min(PREFIX_BYTES, size)), size // SECTOR
    finally:
        handle.close()


def zero(data: bytearray, offset: int, size: int) -> None:
    if offset < len(data):
        data[offset:min(len(data), offset + size)] = b"\0" * min(size, len(data) - offset)


def perturb(tool: str, prefix: bytes, name: str) -> tuple[bytes, int, str]:
    """Apply one Table 16 condition to an in-memory prefix; returns (data, shift in sectors, class)."""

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
        # Zero every repeated signature across the whole prefix, sector 0
        # included.  Only the 4 bytes that currently hold the signature are
        # cleared, so no unrelated structure is collaterally damaged.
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
        return bytes(data), 2, "(i)"
    if name == "A7":
        # Deep placement: the layout is unchanged, only its position moves.
        return bytes(data), DEEP_PLACEMENT_SECTORS, "(i)"
    if name == "A2A5":
        no_signature, _, _ = perturb(tool, bytes(data), "A2")
        return perturb(tool, no_signature, "A5")
    if name == "A3A5":
        no_signature, _, _ = perturb(tool, bytes(data), "A3")
        return perturb(tool, no_signature, "A5")
    # Composed like A3A5: strip every repeated signature, then apply the A6 (2-sector)
    # or A7 (64 MiB) layout shift; shift and class come from the second step.
    if name == "A3A6":
        no_signature, _, _ = perturb(tool, bytes(data), "A3")
        return perturb(tool, no_signature, "A6")
    if name == "A3A7":
        no_signature, _, _ = perturb(tool, bytes(data), "A3")
        return perturb(tool, no_signature, "A7")
    raise ValueError(f"Unsupported perturbation: {name}")


def required_sectors(tool: str, clean_prefix: bytes, shift: int) -> int:
    """Logical size the fixture must expose.

    The CLI validates the *normal* MBR partition entry against the image
    size as well as the hidden area, so a fixture sized to the hidden area alone
    makes every in-range check fail on an otherwise untouched image.  Take the
    farthest end of either region.
    """

    if tool == "FbinstTool":
        sub = 64 * SECTOR
        area = u16(clean_prefix, sub + 10) + u32(clean_prefix, sub + 12)
    else:
        custom = 96 * SECTOR
        area = u32(clean_prefix, custom + 502) + u32(clean_prefix, custom + 506)

    # Normal partition entry in the MBR (offset 0x1BE); its extent is what the
    # detector's range checks compare against.
    mbr_entry = 0x1BE
    normal_end = u32(clean_prefix, mbr_entry + 8) + u32(clean_prefix, mbr_entry + 12)
    area = max(area, normal_end)

    return max(area + shift, (len(clean_prefix) + shift * SECTOR + SECTOR - 1) // SECTOR)


def set_sparse(path: Path) -> None:
    """Mark the fixture sparse when Windows exposes fsutil; normal truncation remains safe."""

    if os.name == "nt":
        subprocess.run(["fsutil", "sparse", "setflag", str(path)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)


def write_fixture(path: Path, content: bytes, logical_sectors: int, shift: int = 0) -> None:
    """Write `content` at sector `shift`, leaving the gap sparse."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb"):
        pass
    set_sparse(path)
    with path.open("r+b") as output:
        output.seek(shift * SECTOR)
        output.write(content)
        output.seek(logical_sectors * SECTOR - 1)
        output.write(b"\0")


def native_outcome(case_dir: Path, expected_tool: str) -> tuple[str, str]:
    database = sqlite3.connect(case_dir / "partition.db")
    try:
        status_row = database.execute("SELECT Summary_Value FROM AnalysisSummary WHERE Summary_Key='verification_status'").fetchone()
        candidates = database.execute("SELECT Tool, Base_LBA, Final_Status, Reason FROM HiddenAreaCandidates ORDER BY Candidate_ID").fetchall()
    finally:
        database.close()
    if any(tool == expected_tool and status == "Confirmed" for tool, _, status, _ in candidates):
        return "Confirmed", "native C++ structural chain passed"
    matching = [candidate for candidate in candidates if candidate[0] == expected_tool]
    if matching:
        _, _, status, reason = min(matching, key=lambda candidate: candidate[1])
        return str(status), str(reason)
    return "NoCandidate", "no native repeated-signature candidate was recorded"


def aggregate_cell(values: list[str]) -> str:
    counts = Counter(values)
    return next(iter(counts)) if len(counts) == 1 else " / ".join(f"{key}:{value}" for key, value in sorted(counts.items()))


def write_report(out_dir: Path, rows: list[dict[str, object]]) -> None:
    payload = {"runner": "FBBForensicsCLI", "rows": rows}
    (out_dir / "perturbation_cli.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# CLI results under the perturbation conditions", "",
        "Each case was analyzed by `cpp/bin/Release/FBBForensicsCLI.exe` using a sparse raw fixture generated from a read-only 8 MiB E01 prefix.",
        "The cells are the CLI's final states; the D0--D3 rule variants come from perturbation_rule_variants.py.", "",
    ]
    for tool in ("FbinstTool", "Bootice/EasyBoot"):
        group = [row for row in rows if row["tool"] == tool]
        image_count = len({str(row["image"]) for row in group})
        lines.extend([f"## {tool}", "", f"| Mutation | Label | Native Result Across {image_count} Image(s) | MBR-unallocated dump |", "|---|---|---|---|"])
        for mutation in PERTURBATIONS:
            subset = [row for row in group if row["mutation"] == mutation]
            if not subset:  # condition not selected with --mutations
                continue
            dumps = aggregate_cell([str(row["dump_result"]) for row in subset])
            lines.append(f"| {mutation} | {subset[0]['label']} | {aggregate_cell([str(row['result']) for row in subset])} | {dumps} |")
        lines.append("")
    lines.extend(["## Interpretation", "", "`Confirmed` requires both tool-specific structure chains to validate. Other states are retained as forensic evidence and are not treated as confirmation."])
    (out_dir / "perturbation_cli.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--max-images-per-tool", type=int, default=8,
                        help="Run the first N images of each family; default: all 8.")
    parser.add_argument("--workers", type=int, default=4,
                        help="Maximum concurrent C++ CLI analyses; default: 4.")
    parser.add_argument("--dump-unallocated", action="store_true",
                        help="For A5/A2A5/A3A5 only, dump every MBR-unallocated range after analysis. May require substantial disk space.")
    parser.add_argument("--mutations", default=",".join(PERTURBATIONS),
                        help="Comma-separated subset of conditions (default: all 12).")
    parser.add_argument("--families", default="FbinstTool,Bootice/EasyBoot",
                        help="Comma-separated tool families to run (default: both).")
    parser.add_argument("--qt-bin", type=Path,
                        help="Qt bin directory to put first on PATH for the CLI (only needed if another Qt is on PATH).")
    args = parser.parse_args()
    if args.qt_bin:
        os.environ["PATH"] = str(args.qt_bin) + os.pathsep + os.environ.get("PATH", "")
    parser_families = [family.strip() for family in args.families.split(",") if family.strip()]
    selected = [m.strip() for m in args.mutations.split(",") if m.strip()]
    if any(m not in PERTURBATIONS for m in selected):
        parser.error("unknown mutation in --mutations")
    wall_start = time.perf_counter()
    if not args.cli.is_file():
        parser.error(f"C++ CLI not found: {args.cli}")
    if not 1 <= args.max_images_per_tool <= 8:
        parser.error("--max-images-per-tool must be between 1 and 8")
    if not 1 <= args.workers <= 8:
        parser.error("--workers must be between 1 and 8")
    inventory = ([("FbinstTool", name) for name in FBINST_IMAGES[:args.max_images_per_tool]]
                 + [("Bootice/EasyBoot", name) for name in BOOTICE_IMAGES[:args.max_images_per_tool]])
    # Optional family filter (--families).
    inventory = [(tool, name) for tool, name in inventory if tool in parser_families]
    missing = [name for _, name in inventory if not (args.images / name).is_file()]
    if missing:
        parser.error("Missing required E01 image(s): " + ", ".join(missing))

    fixtures = args.out / "fixtures"
    cases = args.out / "cases"
    args.out.mkdir(parents=True, exist_ok=True)
    jobs: list[tuple[str, str, str, bytes, int, str, Path, Path, int]] = []
    for tool, image_name in inventory:
        source = args.images / image_name
        print(f"[load] {image_name}", flush=True)
        prefix, _ = read_e01_prefix(source)
        for mutation in selected:
            altered, shift, label = perturb(tool, prefix, mutation)
            stem = f"{source.stem}_{mutation}"
            fixture = fixtures / tool.replace("/", "_").replace(" ", "_") / f"{stem}.raw"
            case_dir = cases / tool.replace("/", "_").replace(" ", "_") / stem
            jobs.append((tool, image_name, mutation, altered, required_sectors(tool, prefix, shift), label, fixture, case_dir, shift))

    def run_job(job: tuple[str, str, str, bytes, int, str, Path, Path, int]) -> dict[str, object]:
        tool, image_name, mutation, altered, sectors, label, fixture, case_dir, shift = job
        write_fixture(fixture, altered, sectors, shift)
        process = None
        started = time.perf_counter()
        for _attempt in range(2):
            # Start each attempt from an empty case dir (the CLI appends to an
            # existing partition.db); case dirs are kept after the run.
            if case_dir.exists():
                shutil.rmtree(case_dir)
            process = subprocess.run([str(args.cli), "analyze", "--source", str(fixture), "--case-dir", str(case_dir)],
                                     text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, check=False)
            if process.returncode == 0:
                break
        assert process is not None
        if process.returncode:
            result, detail = "ExecutionError", (process.stderr or process.stdout).strip()
        else:
            result, detail = native_outcome(case_dir, tool)
        dump_result = "Not requested"
        if process.returncode == 0 and args.dump_unallocated and mutation in ("A5", "A2A5", "A3A5"):
            dump_dir = case_dir / "mbr_unallocated_dump"
            dump = subprocess.run([str(args.cli), "dump-unallocated", "--source", str(fixture), "--output", str(dump_dir)],
                                  text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, check=False)
            dump_result = "Completed" if dump.returncode == 0 else f"Failed: {(dump.stderr or dump.stdout).strip()}"
        elapsed = time.perf_counter() - started
        (case_dir / "cli_stdout.log").write_text(process.stdout or "", encoding="utf-8")
        (case_dir / "cli_stderr.log").write_text(process.stderr or "", encoding="utf-8")
        return {"tool": tool, "image": image_name, "mutation": mutation, "label": label,
                "fixture": str(fixture), "result": result, "detail": detail, "dump_result": dump_result,
                "exit_code": process.returncode, "case_dir": str(case_dir), "shift_sectors": shift,
                "fixture_sectors": sectors, "elapsed_s": round(elapsed, 3)}

    rows: list[dict[str, object]] = []
    worker_count = 1 if args.dump_unallocated else args.workers
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [executor.submit(run_job, job) for job in jobs]
        for future in as_completed(futures):
            row = future.result()
            rows.append(row)
            print(f"[done] {row['image']} {row['mutation']}: {row['result']}", flush=True)
    write_report(args.out, rows)
    wall = time.perf_counter() - wall_start
    (args.out / "runtime.json").write_text(json.dumps({"wall_clock_s": round(wall, 1), "workers": worker_count,
                                                        "jobs": len(rows)}, indent=2), encoding="utf-8")
    print(f"[report] {args.out} wall={wall:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
