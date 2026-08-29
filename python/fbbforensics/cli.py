"""Command-line entry point for the Python implementation."""

from __future__ import annotations

import argparse
from pathlib import Path
import sqlite3
import sys

from .analyzer import FBBForensicsAnalyzer, extract_bootice_volume, extract_fbinst


def _progress(value: int, message: str) -> None:
    print(f"[{value:3d}%] {message}", flush=True)


def _open_case_db(case_dir: str, key: str) -> sqlite3.Connection:
    names = {"partition": "partition.db", "bootice": "bootice.db", "fbinst": "fbinsttool.db"}
    if key not in names:
        raise ValueError("--db must be partition, bootice, or fbinst")
    return sqlite3.connect(str(Path(case_dir) / names[key]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only FBBForensics V2 Python CLI")
    parser.add_argument("command", choices=("analyze", "summary", "list", "extract-fbinst", "extract-bootice-volume"))
    parser.add_argument("--source", help="Raw image, E01 image, or \\.\\PhysicalDriveN")
    parser.add_argument("--case-dir", required=True, help="Directory containing case SQLite databases")
    parser.add_argument("--output", help="Destination directory or raw volume file")
    parser.add_argument("--db", choices=("partition", "bootice", "fbinst"))
    parser.add_argument("--table", help="Table name for list")
    parser.add_argument("--id", type=int, action="append", dest="ids", help="Fbinst rowid to extract; repeat as needed")
    parser.add_argument("--all", action="store_true", help="Extract all Fbinst file-list entries")
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            if not args.source:
                parser.error("analyze requires --source")
            result = FBBForensicsAnalyzer(args.source, _progress).analyze(args.case_dir)
            print(f"Analysis complete. verification_status={result['verification_status']}")
            for key in ("partition", "bootice", "fbinst"):
                print(f"{key}.db={result[key]}")
            return 0
        if args.command == "summary":
            with _open_case_db(args.case_dir, "partition") as db:
                for key, value in db.execute("SELECT Summary_Key, Summary_Value FROM AnalysisSummary ORDER BY Summary_Key"):
                    print(f"{key}={value}")
            return 0
        if args.command == "list":
            if not args.db:
                parser.error("list requires --db")
            with _open_case_db(args.case_dir, args.db) as db:
                table = args.table or {"partition": "HiddenAreaCandidates", "bootice": "Bootice", "fbinst": "Fbinst_List"}[args.db]
                if not table.replace("_", "").isalnum():
                    raise ValueError("Invalid table name")
                cursor = db.execute(f"SELECT rowid AS Row_Id, * FROM {table}")
                print("\t".join(column[0] for column in cursor.description))
                for row in cursor:
                    print("\t".join("" if value is None else str(value) for value in row))
            return 0
        if args.command == "extract-fbinst":
            if not args.source or not args.output or (not args.ids and not args.all):
                parser.error("extract-fbinst requires --source, --output, and --id or --all")
            paths = extract_fbinst(args.source, args.case_dir, args.output, None if args.all else args.ids)
            for path in paths:
                print(f"Extracted Fbinst file: {path}")
            return 0
        if not args.source or not args.output:
            parser.error("extract-bootice-volume requires --source and --output")
        print(f"Extracted Bootice hidden volume: {extract_bootice_volume(args.source, args.case_dir, args.output)}")
        return 0
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
