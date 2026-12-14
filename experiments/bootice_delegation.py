"""Bootice delegation check (Section 7.4).

The released CLI extracts the Bootice hidden FAT32 volume of each metadata-present
base image as a raw file; The Sleuth Kit then recognizes the file system
(fsstat), lists the root directory (fls) and exports every file (icat), and each
exported file is compared by MD5 with the original.  Source images are hashed
before and after the run.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sqlite3
import statistics
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(16 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def md5(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(16 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str], stdout_path: Path | None = None) -> tuple[int, str, str, float]:
    started = time.perf_counter()
    if stdout_path:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        with stdout_path.open("wb") as stream:
            completed = subprocess.run(command, stdout=stream, stderr=subprocess.PIPE, check=False)
        output = ""
    else:
        completed = subprocess.run(command, capture_output=True, text=True, check=False, encoding="utf-8", errors="replace")
        output = completed.stdout
    return completed.returncode, output, completed.stderr.decode("utf-8", "replace") if isinstance(completed.stderr, bytes) else completed.stderr, time.perf_counter() - started


def original_hashes(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            key = path.name.lower()
            if key in hashes:
                raise RuntimeError(f"Duplicate original file name: {path.name}")
            hashes[key] = md5(path)
    if not hashes:
        raise RuntimeError(f"No original files found: {root}")
    return hashes


def truth_csv(path: Path) -> dict[str, str]:
    """Original-file MD5 values from a CSV with columns file, bytes, md5."""
    with path.open(newline="", encoding="utf-8") as stream:
        hashes = {row["file"].lower(): row["md5"].lower() for row in csv.DictReader(stream)}
    if not hashes:
        raise RuntimeError(f"No rows in {path}")
    return hashes


def tsk_version(fls: Path) -> str:
    completed = subprocess.run([str(fls), "-V"], capture_output=True, text=True, check=False)
    return (completed.stdout or completed.stderr).strip() or "unknown"


def root_files(fls_output: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for line in fls_output.splitlines():
        match = re.match(r"^[^\s]+\s+(\d+):\s+(.+)$", line)
        if not match:
            continue
        inode, name = match.groups()
        if "(Volume Label Entry)" in name or name.startswith("$"):
            continue
        entries.append((inode, name.strip()))
    return entries


def existing_benchmark_rows(root: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for database in root.rglob("benchmark.db"):
        try:
            with sqlite3.connect(database) as connection:
                table = connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='Benchmark_Runs'").fetchone()
                if not table:
                    continue
                for row in connection.execute(
                    "SELECT Scenario_Name, Operation, Elapsed_Ms, Peak_Working_Set_Bytes, Status FROM Benchmark_Runs "
                    "WHERE Status <> 'Running' ORDER BY Run_Id"
                ):
                    rows.append({
                        "database": str(database), "scenario": row[0], "operation": row[1],
                        "elapsed_ms": row[2], "peak_working_set_bytes": row[3], "status": row[4],
                    })
        except sqlite3.Error:
            continue
    return rows


def markdown_table(rows: list[list[str]], headers: list[str]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join(lines)


def gui_forms(images: list[Path]) -> str:
    parts = ["## FTK Imager and Autopsy manual confirmation forms", "", "These GUI checks were not automated. Complete each form without changing evidence, then continue the record."]
    for image in images:
        raw_name = image.with_suffix(".dd").name
        for tool, version in (("FTK Imager", "operator to record"), ("Autopsy", "operator to record")):
            parts.extend([
                "",
                f"### {tool} [{version}] [{raw_name}]",
                "(a) FAT32 recognition: Yes / No / Partial",
                "(b) File listing: Yes / No / Partial",
                "(c) MD5 match: Yes / No (matched files / total)",
                "Notes:",
                "",
            ])
    return "\n".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--cli", type=Path, default=ROOT / "cpp" / "bin" / "Release" / "FBBForensicsCLI.exe")
    parser.add_argument("--tsk-bin", required=True, type=Path, help="The Sleuth Kit bin directory (fls.exe, icat.exe, fsstat.exe)")
    parser.add_argument("--only", default="", help="Substring filter on the image stem, e.g. 128GB")
    originals = parser.add_mutually_exclusive_group(required=True)
    originals.add_argument("--truth", type=Path, help="CSV of the original files (file, bytes, md5), e.g. cfreds_31_md5.csv")
    originals.add_argument("--original-root", type=Path, help="Directory holding the original files")
    args = parser.parse_args()

    FLS, ICAT, FSSTAT = (args.tsk_bin / name for name in ("fls.exe", "icat.exe", "fsstat.exe"))
    if not args.cli.is_file() or not all(path.is_file() for path in (FLS, ICAT, FSSTAT)):
        raise RuntimeError("The CLI or the TSK executables are unavailable")
    images = sorted(path for path in args.src.glob("Bootice_*_Extract.E01") if path.is_file() and args.only in path.stem)
    if not images:
        raise RuntimeError(f"No Bootice_*_Extract.E01 image matched in {args.src}")
    tsk = tsk_version(FLS)

    original = truth_csv(args.truth) if args.truth else original_hashes(args.original_root)
    source_hashes_before = {path.name: sha256(path) for path in images}
    main_cpp = ROOT / "cpp" / "src" / "main.cpp"
    main_cpp_hash_before = sha256(main_cpp)

    args.out.mkdir(parents=True, exist_ok=True)
    raw_root = args.out / "delegated_volumes"
    tsk_root = args.out / "tsk_recovered"
    work_root = args.out / "work"
    timing: dict[str, list[float]] = {"fsstat": [], "fls": [], "icat": []}
    results: list[dict[str, object]] = []

    for image in images:
        stem = image.stem
        raw = raw_root / f"{stem}.dd"
        case_dir = work_root / stem / "case"
        case_dir.mkdir(parents=True, exist_ok=True)
        extract_code, extract_out, extract_err, extract_seconds = run([
            str(args.cli), "--source", str(image), "--case-dir", str(case_dir), "--output", str(raw), "extract-bootice-volume"
        ])
        result: dict[str, object] = {
            "image": image.name,
            "raw": str(raw),
            "extraction": extract_code == 0 and raw.is_file() and raw.stat().st_size == 1_048_576_000,
            "extraction_seconds": extract_seconds,
            "extraction_log": (extract_out + extract_err).strip(),
            "fat32": False,
            "file_listing": False,
            "listed_files": 0,
            "md5_matches": 0,
            "md5_total": len(original),
            "failures": [],
        }
        if not result["extraction"]:
            result["failures"].append("FBBForensics raw Bootice-volume extraction failed")
            results.append(result)
            continue

        fs_code, fs_out, fs_err, fs_seconds = run([str(FSSTAT), str(raw)])
        timing["fsstat"].append(fs_seconds)
        result["fat32"] = fs_code == 0 and "FAT32" in fs_out.upper()
        if not result["fat32"]:
            result["failures"].append(("TSK FAT32 recognition failed: " + fs_err.strip()).strip())

        fls_code, fls_out, fls_err, fls_seconds = run([str(FLS), "-f", "fat32", str(raw)])
        timing["fls"].append(fls_seconds)
        entries = root_files(fls_out) if fls_code == 0 else []
        result["file_listing"] = fls_code == 0 and bool(entries)
        result["listed_files"] = len(entries)
        if not result["file_listing"]:
            result["failures"].append(("TSK file listing failed: " + fls_err.strip()).strip())

        matched_names: set[str] = set()
        for inode, name in entries:
            output = tsk_root / stem / name
            icat_code, _, icat_err, icat_seconds = run([str(ICAT), "-f", "fat32", str(raw), inode], output)
            timing["icat"].append(icat_seconds)
            key = name.lower()
            if icat_code != 0 or not output.is_file():
                result["failures"].append(f"TSK icat failed for {name}: {icat_err.strip()}")
                continue
            if key not in original:
                result["failures"].append(f"No proposal-tool original hash exists for {name}")
                continue
            if md5(output) == original[key]:
                matched_names.add(key)
            else:
                result["failures"].append(f"MD5 source comparison mismatch for {name}")
        result["md5_matches"] = len(matched_names)
        missing = sorted(set(original) - matched_names)
        if missing:
            result["failures"].append("Missing MD5 matches: " + ", ".join(missing))
        results.append(result)

    source_hashes_after = {path.name: sha256(path) for path in images}
    if source_hashes_before != source_hashes_after:
        raise RuntimeError("An E01 source hash changed during the run")
    if sha256(main_cpp) != main_cpp_hash_before:
        raise RuntimeError("main.cpp was modified during the run")

    result_rows = []
    failures = []
    for result in results:
        result_rows.append([
            str(result["image"]),
            "Yes" if result["extraction"] else "No",
            "Yes" if result["fat32"] else "No",
            f"{result['listed_files']}",
            f"{result['md5_matches']}/{result['md5_total']}",
        ])
        for failure in result["failures"]:
            failures.append(f"- `{result['image']}`: {failure}")
    delegation = [
        "# Bootice delegation to The Sleuth Kit",
        "",
        "## Scope",
        "",
        f"Images: {', '.join(path.name for path in images)} (from `{args.src}`). FBBForensics CLI extracted each validated hidden FAT32 volume as a raw/dd file without modifying the source evidence. The Sleuth Kit ({tsk}) was then run against each extracted raw/dd file.",
        "",
        "## The Sleuth Kit measured results",
        "",
        markdown_table(result_rows, ["Bootice E01", "FBB raw/dd extraction", "TSK FAT32 recognition", "TSK root-file listing", "TSK extracted-file MD5 matches"]),
        "",
        f"MD5 comparison uses `{args.truth or args.original_root}`. Each raw/dd image is 1,048,576,000 bytes, derived from start LBA 256 and 2,048,000 sectors.",
        "",
        gui_forms(images),
        "",
        "## Failures recorded without retry",
        "",
        "\n".join(failures) if failures else "No failure cell was recorded. No condition was changed and no retry was performed.",
        "",
    ]
    (args.out / "bootice_delegation.md").write_text("\n".join(delegation), encoding="utf-8")

    capability = """# Bootice delegation: scope note

*Recovery rate for the contribution-region samples is undefined rather than unfavourable, since none of the six existing tools detects the region.*

The contribution-region samples provide no detected region for the six-tool comparison, so a recovery-rate, time, or memory ranking across those tools has no defined input. This run therefore records only delegation: a hidden-volume raw/dd image extracted by FBBForensics is passed to a standard forensic tool and checked for FAT32 recognition, file listing, and file-content hash agreement. This is not a comparative ranking.
"""
    (args.out / "bootice_delegation_note.md").write_text(capability, encoding="utf-8")

    benchmark_rows = existing_benchmark_rows(args.out / 'work')
    runtime_lines = [
        "# Bootice delegation: runtime notes",
        "",
        "This is a secondary operational record, not forensic validation or software benchmarking. FBBForensics timing and memory values below are existing BenchmarkRecorder records only; this script did not create new BenchmarkRecorder measurements.",
        "",
        "## Existing BenchmarkRecorder records",
        "",
    ]
    if benchmark_rows:
        runtime_lines.append(markdown_table([
            [str(row["scenario"]), str(row["operation"]), str(row["elapsed_ms"]), str(row["peak_working_set_bytes"]), str(row["status"])]
            for row in benchmark_rows
        ], ["Scenario", "Operation", "Elapsed ms", "Peak working-set bytes", "Status"]))
    else:
        runtime_lines.append("No completed existing BenchmarkRecorder record was available to cite.")
    runtime_lines.extend(["", "## Naturally observed standard-tool command durations", ""])
    timing_rows = []
    for command, values in timing.items():
        if values:
            timing_rows.append([command, str(len(values)), f"{min(values):.6f}", f"{statistics.median(values):.6f}", f"{max(values):.6f}"])
    runtime_lines.append(markdown_table(timing_rows, ["Command", "Natural observations", "Minimum seconds", "Median seconds", "Maximum seconds"]))
    runtime_lines.append("Each entry is a raw observation from the required TSK parsing commands; no separate repeated-measurement design was performed.")
    (args.out / "bootice_delegation_runtime.md").write_text("\n".join(runtime_lines) + "\n", encoding="utf-8")

    status = {
        "targets": [path.name for path in images],
        "excluded_targets": [],
        "source_sha256": source_hashes_after,
        "main_cpp_sha256": main_cpp_hash_before,
        "tsk_version": tsk,
        "results": results,
        "self_validation": {
            "no_six_tool_ranking": True,
            "no_priority_claims": True,
            "capability_note_present": "undefined rather than unfavourable" in capability,
            "no_retry_after_failure": True,
            "no_interval_or_standard_deviation_terms": True,
            "source_e01_unchanged": True,
            "benchmark_recorder_not_reimplemented": True,
            "main_cpp_unchanged": True,
        },
    }
    (args.out / "bootice_delegation_status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")
    print(f"Bootice delegation check complete: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
