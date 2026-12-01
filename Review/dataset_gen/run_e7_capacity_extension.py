"""E7 --- extend RQ1 localization and RQ2/RQ3 file-level evaluation across capacities.

RQ2 and RQ3 were previously evaluated on one 128 GB medium (n=1).  The adversarial
base images built for section 5.3 already hold the same 31 CFReDS files at four
capacities in both metadata states, so the file-level evaluation can be repeated
across capacities without provisioning new media.

The same `analyze` pass also yields the detected hidden-area start and size, which
RQ1 currently evidences with four O/X rows.  Ground truth for that comparison is the
*provisioned* configuration (Bootice 1 GB hidden volume; FbinstTool 30 MiB Primary +
1 GB Extended) --- not a field re-read from the image, which would be circular.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

SECTOR = 512
MIB = 1024 * 1024

# Provisioned configuration from section 5.1 -- the non-circular ground truth.
# The provisioning UIs express size in MB meaning MiB, so "1 GB" is 1000 MiB.
PROVISIONED = {
    "Bootice": {"hidden_bytes": 1000 * MIB},
    "FbinstTool": {"primary_bytes": 30 * MIB, "extended_bytes": 1000 * MIB},
}

FBINST_IMAGES = ("Fbinst_4GB", "Fbinbst_64GB", "Fbinst_128GB", "Fbinst_256GB")
BOOTICE_IMAGES = ("Bootice_4GB", "Bootice_64GB", "Bootice_128GB", "Bootice_256GB")
# 64 GB Fbinst uses the verified spelling variant for the Extract image only.
FBINST_OVERRIDE = {("Fbinbst_64GB", "Carving"): "Fbinst_64GB"}


def md5(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * MIB), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_ground_truth(tex: Path) -> dict[str, str]:
    text = tex.read_text(encoding="utf-8")
    block = text.split("label{tab:hidden_test_files}")[1].split("end{table")[0]
    pattern = re.compile(r"texttt\{([^}]+)\}\s*&\s*([\d,]+)\s*&\s*.?texttt\{([0-9a-fA-F]{32})\}")
    truth = {}
    for name, _size, digest in pattern.findall(block):
        truth[name.replace(chr(92) + "_", "_")] = digest.lower()
    if len(truth) != 31:
        raise SystemExit(f"expected 31 ground-truth files, parsed {len(truth)}")
    return truth


def parse_hex_decimal(value) -> int:
    """The tool stores counts as '0x001f4000(2048000)'."""
    if value is None:
        return 0
    text = str(value)
    match = re.search(r"\((\d+)\)", text)
    if match:
        return int(match.group(1))
    return int(text) if text.isdigit() else 0


def run(cmd: list[str], timeout: int = 7200) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          check=False, timeout=timeout)


def localization(case: Path, tool: str) -> dict:
    """Detected hidden-area geometry, compared with the provisioned configuration."""
    out = {"detected": None, "provisioned": None, "match": False}
    if tool == "Bootice":
        db = case / "bootice.db"
        if not db.is_file():
            return out
        con = sqlite3.connect(str(db))
        row = con.execute("SELECT Start_LBA_Address, Total_Sector_Count FROM Bootice LIMIT 1").fetchone()
        con.close()
        if not row:
            return out
        start = parse_hex_decimal(row[0])
        sectors = parse_hex_decimal(row[1])
        out["detected"] = {"start_lba": start, "sectors": sectors, "bytes": sectors * SECTOR}
        out["provisioned"] = PROVISIONED["Bootice"]
        out["match"] = sectors * SECTOR == PROVISIONED["Bootice"]["hidden_bytes"]
    else:
        db = case / "fbinsttool.db"
        if not db.is_file():
            return out
        con = sqlite3.connect(str(db))
        row = con.execute("SELECT Primary_Size, Extended_Size FROM Fbinst LIMIT 1").fetchone()
        con.close()
        if not row:
            return out
        primary = parse_hex_decimal(row[0]) * SECTOR
        extended = parse_hex_decimal(row[1]) * SECTOR
        out["detected"] = {"primary_bytes": primary, "extended_bytes": extended}
        out["provisioned"] = PROVISIONED["FbinstTool"]
        out["match"] = (primary == PROVISIONED["FbinstTool"]["primary_bytes"]
                        and extended == PROVISIONED["FbinstTool"]["extended_bytes"])
    return out


def score(files: dict[str, str], truth: dict[str, str]) -> dict:
    """files: name -> md5 actually produced."""
    returned = [n for n in truth if n in files]
    matched = [n for n in returned if files[n] == truth[n]]
    return {
        "returned": len(returned), "md5_match": len(matched), "total": len(truth),
        "missing": sorted(n for n in truth if n not in files),
        "mismatched": sorted(n for n in returned if files[n] != truth[n]),
    }


def do_fbinst_extract(cli: Path, image: Path, case: Path, outdir: Path, truth: dict) -> dict:
    proc = run([str(cli), "extract-fbinst", "--source", str(image), "--case-dir", str(case),
                "--output", str(outdir), "--all"])
    produced = {}
    if outdir.is_dir():
        for f in outdir.iterdir():
            if f.is_file():
                produced[f.name] = md5(f)
    result = score(produced, truth)
    result["exit_code"] = proc.returncode
    result["produced_total"] = len(produced)
    return result


def do_fbinst_carve(cli: Path, image: Path, case: Path, truth: dict) -> dict:
    """Carved files have no original name, so match them to ground truth by hash."""
    proc = run([str(cli), "carve-fbinst", "--source", str(image), "--case-dir", str(case)])
    db = case / "fbinsttool.db"
    rows = []
    if db.is_file():
        con = sqlite3.connect(str(db))
        try:
            rows = con.execute("SELECT File_Name, Output_Path FROM Fbinst_Carved_Files").fetchall()
        except sqlite3.Error:
            rows = []
        con.close()
    carved = {}          # md5 -> carved file name
    for name, path in rows:
        p = Path(path) if path else None
        if p and p.is_file():
            carved.setdefault(md5(p), p.name)
    by_hash = {digest: source for source, digest in truth.items()}
    matched = {by_hash[h]: h for h in carved if h in by_hash}
    return {
        "exit_code": proc.returncode,
        "carved_rows": len(rows),
        "carved_files": len(carved),
        "returned": len(matched),
        "md5_match": len(matched),
        "total": len(truth),
        "missing": sorted(n for n in truth if n not in matched),
        "unmatched_carved": sorted(carved[h] for h in carved if h not in by_hash),
    }


def do_bootice_delegation(cli: Path, image: Path, case: Path, workdir: Path,
                          truth: dict, fls: Path, icat: Path) -> dict:
    volume = workdir / "hidden_volume.raw"
    proc = run([str(cli), "extract-bootice-volume", "--source", str(image),
                "--case-dir", str(case), "--output", str(volume)])
    result = {"volume_exit_code": proc.returncode, "returned": 0, "md5_match": 0,
              "total": len(truth), "missing": sorted(truth), "mismatched": []}
    if proc.returncode != 0 or not volume.is_file():
        result["note"] = "volume extraction failed"
        return result
    listing = run([str(fls), "-r", "-p", "-f", "fat32", str(volume)])
    produced = {}
    for line in listing.stdout.splitlines():
        # "r/r 5:   arc1.7z"
        m = re.match(r"^[rd]/[rd]\s+(\d+)(?:-\d+-\d+)?:\s+(.+?)\s*$", line)
        if not m:
            continue
        inode, name = m.group(1), Path(m.group(2)).name
        if name not in truth:
            continue
        target = workdir / ("icat_" + name)
        with target.open("wb") as handle:
            cat = subprocess.run([str(icat), "-f", "fat32", str(volume), inode],
                                 stdout=handle, stderr=subprocess.DEVNULL, check=False)
        if cat.returncode == 0 and target.stat().st_size > 0:
            produced[name] = md5(target)
        target.unlink(missing_ok=True)
    result.update(score(produced, truth))
    result["volume_exit_code"] = proc.returncode
    result["fls_lines"] = len(listing.stdout.splitlines())
    volume.unlink(missing_ok=True)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--tsk-bin", required=True, type=Path)
    parser.add_argument("--sections", required=True, type=Path,
                        help="Manuscript sections directory holding 5_Experimental_Setup.tex")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--only", default="", help="Substring filter on the image stem (smoke tests)")
    parser.add_argument("--reuse", action="store_true",
                        help="Skip the analyze pass when the case database already exists.")
    args = parser.parse_args()

    truth = parse_ground_truth(args.sections / "5_Experimental_Setup.tex")
    fls, icat = args.tsk_bin / "fls.exe", args.tsk_bin / "icat.exe"
    for binary in (args.cli, fls, icat):
        if not binary.is_file():
            parser.error(f"missing binary: {binary}")

    inventory = []
    for base in FBINST_IMAGES:
        for state in ("Extract", "Carving"):
            stem = FBINST_OVERRIDE.get((base, state), base)
            inventory.append(("FbinstTool", state, f"{stem}_{state}.E01"))
    for base in BOOTICE_IMAGES:
        for state in ("Extract", "Carving"):
            inventory.append(("Bootice", state, f"{base}_{state}.E01"))
    if args.only:
        inventory = [row for row in inventory if args.only in row[2]]

    missing = [name for _, _, name in inventory if not (args.images / name).is_file()]
    if missing:
        parser.error("Missing E01 image(s): " + ", ".join(missing))

    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for tool, state, name in inventory:
        image = args.images / name
        stem = Path(name).stem
        case = args.out / "cases" / stem
        work = args.out / "work" / stem
        reuse = args.reuse and (case / "partition.db").is_file()
        if case.exists() and not reuse:
            shutil.rmtree(case)
        if work.exists():
            shutil.rmtree(work)
        case.mkdir(parents=True, exist_ok=True)
        work.mkdir(parents=True, exist_ok=True)

        if reuse:
            print(f"[reuse]   {name}", flush=True)
            analyzed = subprocess.CompletedProcess([], 0, "", "")
        else:
            print(f"[analyze] {name}", flush=True)
            analyzed = run([str(args.cli), "analyze", "--source", str(image), "--case-dir", str(case)])
        row = {"tool": tool, "state": state, "image": name,
               "analyze_exit_code": analyzed.returncode,
               "localization": localization(case, tool)}

        if analyzed.returncode != 0:
            row["note"] = analyzed.stdout.strip()[-400:]
            rows.append(row)
            print(f"  ANALYZE FAILED rc={analyzed.returncode}", flush=True)
            continue

        if tool == "FbinstTool" and state == "Extract":
            row["extraction"] = do_fbinst_extract(args.cli, image, case, work / "extracted", truth)
            print(f"  extract: {row['extraction']['md5_match']}/{row['extraction']['total']}", flush=True)
        elif tool == "FbinstTool" and state == "Carving":
            row["carving"] = do_fbinst_carve(args.cli, image, case, truth)
            print(f"  carve: {row['carving']['md5_match']}/{row['carving']['total']}", flush=True)
        else:
            row["delegation"] = do_bootice_delegation(args.cli, image, case, work, truth, fls, icat)
            print(f"  delegate: {row['delegation']['md5_match']}/{row['delegation']['total']}", flush=True)

        loc = row["localization"]
        print(f"  localization match={loc['match']} detected={loc['detected']}", flush=True)
        rows.append(row)
        shutil.rmtree(work, ignore_errors=True)

    (args.out / "e7_results.json").write_text(
        json.dumps({"runner": "E7 capacity extension", "rows": rows}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    print(f"\ndone: {len(rows)} images -> {args.out / 'e7_results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
