"""V2 repeated-signature hidden-area detector and SQLite result writer."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import struct
from typing import Callable, Iterable

from .reader import EvidenceReader, open_evidence


SECTOR_SIZE = 512
SCAN_CHUNK_BYTES = 4 * 1024 * 1024
STRUCTURAL_SCAN_CHUNK_BYTES = 64 * 1024 * 1024
TOPOLOGY_SECTORS = 64
MAX_RECOVERABLE_SIGNATURE_LEAD_GAP = 31
BOOTICE_VBR_WINDOW_START = 0x3F
BOOTICE_VBR_WINDOW_END = 0x5F
MBR_PARTITION_ENTRY_OFFSET = 0x1BE
BOOTICE_PARTITION_ENTRY_OFFSET = 0x1EE
BOOTICE_PARTITION_ENTRY_SIZE = 16


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def is_power_of_two(value: int) -> bool:
    return value > 0 and value & (value - 1) == 0


def hex_decimal(value: int, width: int = 8) -> str:
    return f"0x{value:0{width}X} ({value})"


def format_unix_time(value: int) -> str:
    """Match Qt's empty display for zero or platform-invalid epoch values."""

    if value == 0:
        return ""
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


PARTITION_TYPES = {
    0x01: "FAT12, CHS", 0x04: "FAT16 16-32MB, CHS", 0x05: "Microsoft Extended",
    0x06: "FAT16 32MB, CHS", 0x07: "NTFS", 0x0B: "FAT32, CHS",
    0x0C: "FAT32, LBA", 0x0E: "FAT16, LBA", 0x0F: "Microsoft Extended, LBA",
    0x83: "Linux", 0xEE: "EFI GPT Disk", 0xEF: "EFI System Partition",
}


@dataclass(frozen=True)
class CandidateEvidence:
    tool: str
    base_lba: int
    signature_run: int
    signature_lead_gap: int
    counter_run: int
    distance_run: int
    aa55_run: int
    normal_partition_run: int
    signature_evidence: str
    structural_anchor: str
    topology_status: str
    reason: str


@dataclass(frozen=True)
class StructureProbe:
    metadata_chain: bool
    filesystem_chain: bool
    reason: str


@dataclass(frozen=True)
class FbinstEntry:
    name: str
    area_type: int
    start_lba: int
    size: int
    modified_time: int


class FBBForensicsAnalyzer:
    """Python implementation of the V2 hidden-area candidate decision chain."""

    def __init__(self, source: str, progress: Callable[[int, str], None] | None = None) -> None:
        self.source = str(Path(source).resolve()) if not source.startswith("\\\\.\\") else source
        self._progress = progress or (lambda _value, _message: None)
        self.reader: EvidenceReader | None = None

    @property
    def total_sectors(self) -> int:
        assert self.reader is not None
        return self.reader.size // SECTOR_SIZE

    def _read_sectors(self, lba: int, count: int = 1) -> bytes:
        assert self.reader is not None
        return self.reader.read_at(lba * SECTOR_SIZE, count * SECTOR_SIZE)

    def analyze(self, case_dir: str) -> dict[str, str]:
        case_path = Path(case_dir)
        case_path.mkdir(parents=True, exist_ok=True)
        paths = {
            "partition": str(case_path / "partition.db"),
            "bootice": str(case_path / "bootice.db"),
            "fbinst": str(case_path / "fbinsttool.db"),
        }
        self._progress(5, "Resetting analysis state...")
        partition = sqlite3.connect(paths["partition"])
        bootice = sqlite3.connect(paths["bootice"])
        fbinst = sqlite3.connect(paths["fbinst"])
        try:
            self._reset_schemas(partition, bootice, fbinst)
            self._progress(38, "Opening evidence image reader...")
            self.reader = open_evidence(self.source)
            self._summary(partition, "source_path", self.source)
            self._summary(partition, "image_reader", self.reader.backend_name)
            self._progress(45, "Enumerating partitions...")
            self._enumerate_mbr_partitions(partition)
            self._progress(62, "Scanning sector-aligned chunks for repeated hidden-area signatures...")
            signature_candidates = self._scan_signature_candidates()
            self._summary(partition, "repeated_signature_candidates", str(len(signature_candidates)))
            structural_candidates = self._scan_structural_candidates()
            self._summary(partition, "structural_candidates", str(len(structural_candidates)))
            merged = {(candidate.tool, candidate.base_lba): candidate for candidate in signature_candidates}
            for candidate in structural_candidates:
                key = (candidate.tool, candidate.base_lba)
                merged[key] = replace(merged[key], structural_anchor=candidate.structural_anchor) if key in merged else candidate
            candidates = list(merged.values())
            self._summary(partition, "merged_hidden_area_candidates", str(len(candidates)))
            confirmed: list[str] = []
            analyst_reason = ""
            for candidate in candidates:
                candidate_id = self._persist_candidate(partition, candidate)
                structural_candidate = candidate.structural_anchor != "None"
                if not structural_candidate and candidate.topology_status == "WeakCandidate":
                    continue
                probe = self._probe(candidate)
                reason = probe.reason
                strong = self._is_strong(candidate)
                if not probe.metadata_chain or not probe.filesystem_chain:
                    status = "Rejected" if structural_candidate or strong else candidate.topology_status
                    if 2 <= candidate.signature_run < TOPOLOGY_SECTORS:
                        status = "Suspected"
                        reason = f"Partial repeated signature with surviving topology, but a required structure chain is destroyed: {probe.reason}"
                    self._update_candidate(partition, candidate_id, status, probe, reason)
                    if status == "Suspected" and not analyst_reason:
                        analyst_reason = reason
                    continue
                try:
                    if candidate.tool == "Bootice/EasyBoot":
                        self._record_bootice(candidate.base_lba, bootice)
                    else:
                        self._record_fbinst(candidate.base_lba, fbinst)
                except (OSError, ValueError, sqlite3.Error) as exc:
                    self._update_candidate(partition, candidate_id, "Rejected", probe, f"Tool-specific parsing failed: {exc}")
                    continue
                status = "Confirmed"
                reason = ("64-sector -ELM coverage, normal MBR partition entries, VBR window 0x3F..0x5F, sector 64 MBR, full sector 96/249 partition-entry consistency, and FAT32 structures validated."
                          if strong and candidate.tool == "Bootice/EasyBoot" else
                          "64-sector FBBF coverage, sector 64 Sub-MBR, file-list metadata, and area layout validated."
                          if strong else "Signature evidence is absent or insufficient; independent metadata and filesystem structure chains validated.")
                self._update_candidate(partition, candidate_id, status, probe, reason)
                confirmed.append(f"{candidate.tool} at LBA {candidate.base_lba} ({status})")

            if confirmed:
                self._summary(partition, "hidden_boot_type", f"Confirmed {len(confirmed)} hidden area(s)")
                self._summary(partition, "hidden_boot_validation", "; ".join(confirmed))
                self._summary(partition, "verification_status", "Passed")
            elif analyst_reason:
                self._summary(partition, "hidden_boot_type", "Candidate requires analyst review")
                self._summary(partition, "hidden_boot_validation", analyst_reason)
                self._summary(partition, "verification_status", "Needs analyst review")
            else:
                self._summary(partition, "hidden_boot_type", "No confirmed hidden area")
                self._summary(partition, "verification_status", "Not applicable")
            partition.commit(); bootice.commit(); fbinst.commit()
            self._progress(100, "Analysis data has been recorded.")
            return {**paths, "verification_status": self._get_summary(partition, "verification_status")}
        finally:
            if self.reader is not None:
                self.reader.close()
                self.reader = None
            partition.close(); bootice.close(); fbinst.close()

    def _reset_schemas(self, partition: sqlite3.Connection, bootice: sqlite3.Connection, fbinst: sqlite3.Connection) -> None:
        for db, tables in ((partition, ("Partitions", "AnalysisSummary", "HiddenAreaCandidates")),
                           (bootice, ("Bootice", "Bootice_Signatures", "Bootice_Fat32_Info")),
                           (fbinst, ("Fbinst", "Fbinst_List"))):
            for table in tables:
                db.execute(f"DROP TABLE IF EXISTS {table}")
        partition.executescript("""
            CREATE TABLE Partitions(Number INTEGER, Type TEXT, Start_LBA_Address INTEGER,
                Total_Sector_Count INTEGER, Partition_Size INTEGER, Partition_Size_MB_GB TEXT);
            CREATE TABLE AnalysisSummary(Summary_Key TEXT PRIMARY KEY, Summary_Value TEXT);
            CREATE TABLE HiddenAreaCandidates(
                Candidate_ID INTEGER PRIMARY KEY AUTOINCREMENT, Tool TEXT NOT NULL, Base_LBA INTEGER NOT NULL,
                Signature_Run INTEGER NOT NULL, Signature_Lead_Gap INTEGER NOT NULL, Counter_Run INTEGER NOT NULL,
                Distance_Run INTEGER NOT NULL, AA55_Run INTEGER NOT NULL, Normal_Partition_Run INTEGER NOT NULL,
                Detection_Mode TEXT NOT NULL, Signature_Evidence TEXT NOT NULL, Structural_Anchor TEXT NOT NULL,
                Topology_Status TEXT NOT NULL, Metadata_Chain TEXT NOT NULL, Filesystem_Chain TEXT NOT NULL,
                Structure_Status TEXT NOT NULL, Final_Status TEXT NOT NULL, Reason TEXT);
        """)
        bootice.executescript("""
            CREATE TABLE Bootice(Type TEXT, Start_LBA_Address TEXT, Start_LBA_Offset TEXT,
                Total_Sector_Count TEXT, Partition_Size TEXT);
            CREATE TABLE Bootice_Signatures(Bootice_Signature TEXT, EasyBoot_Signature TEXT, Classification TEXT);
            CREATE TABLE Bootice_Fat32_Info(Volume_Start_LBA INTEGER, Volume_Sector_Count INTEGER,
                Bytes_Per_Sector INTEGER, Sectors_Per_Cluster INTEGER, Reserved_Sectors INTEGER, FAT_Count INTEGER,
                FAT_Size_Sectors INTEGER, Root_Cluster INTEGER, FAT_Start_LBA INTEGER, Data_Start_LBA INTEGER,
                Cluster_Count INTEGER);
        """)
        fbinst.executescript("""
            CREATE TABLE Fbinst(Fbinst_Version TEXT, List_Used INTEGER, List_Size INTEGER,
                Primary_Size INTEGER, Extended_Size INTEGER);
            CREATE TABLE Fbinst_List(File_Names TEXT, Type_Of_DataArea TEXT, File_Start_Sector TEXT,
                File_Start_Offset TEXT, File_Size TEXT, Modified_Time TEXT);
        """)

    @staticmethod
    def _summary(db: sqlite3.Connection, key: str, value: str) -> None:
        db.execute("INSERT OR REPLACE INTO AnalysisSummary VALUES (?, ?)", (key, value))

    @staticmethod
    def _get_summary(db: sqlite3.Connection, key: str) -> str:
        row = db.execute("SELECT Summary_Value FROM AnalysisSummary WHERE Summary_Key=?", (key,)).fetchone()
        return "" if row is None else str(row[0])

    def _enumerate_mbr_partitions(self, db: sqlite3.Connection) -> None:
        mbr = self._read_sectors(0)
        self._summary(db, "mbr_signature", f"0x{u16(mbr, 510):04X}")
        for number in range(4):
            entry = mbr[446 + number * 16:462 + number * 16]
            partition_type, start_lba, sectors = entry[4], u32(entry, 8), u32(entry, 12)
            if partition_type == 0 or sectors == 0:
                continue
            size = sectors * SECTOR_SIZE
            db.execute("INSERT INTO Partitions VALUES (?, ?, ?, ?, ?, ?)", (
                number + 1, PARTITION_TYPES.get(partition_type, f"Unknown (0x{partition_type:02X})"),
                start_lba, sectors, size, f"{size / 1048576:.2f} MB ({size / 1073741824:.2f} GB)"))

    @staticmethod
    def _signature(tool: str) -> tuple[int, bytes]:
        return (0x47, b"-ELM") if tool == "Bootice/EasyBoot" else (0x1B4, b"FBBF")

    def _signature_at(self, tool: str, lba: int) -> bool:
        if lba < 0 or lba >= self.total_sectors:
            return False
        offset, signature = self._signature(tool)
        sector = self._read_sectors(lba)
        return sector[offset:offset + len(signature)] == signature

    def _scan_signature_candidates(self) -> list[CandidateEvidence]:
        candidates: list[CandidateEvidence] = []
        observed: set[tuple[str, int]] = set()
        sectors_per_chunk = SCAN_CHUNK_BYTES // SECTOR_SIZE
        last_progress = -1

        def append_candidate(tool: str, base_lba: int) -> None:
            key = (tool, base_lba)
            if key in observed:
                return
            observed.add(key)
            available = min(TOPOLOGY_SECTORS + MAX_RECOVERABLE_SIGNATURE_LEAD_GAP, self.total_sectors - base_lba)
            candidates.append(self._measure_candidate(tool, base_lba, self._read_sectors(base_lba, available)))

        for chunk_lba in range(0, self.total_sectors, sectors_per_chunk):
            count = min(sectors_per_chunk, self.total_sectors - chunk_lba)
            chunk = self._read_sectors(chunk_lba, count)
            for index in range(count):
                lba = chunk_lba + index
                sector = chunk[index * SECTOR_SIZE:(index + 1) * SECTOR_SIZE]
                for tool in ("Bootice/EasyBoot", "FbinstTool"):
                    offset, signature = self._signature(tool)
                    if sector[offset:offset + len(signature)] != signature:
                        continue
                    previous_matches = (chunk[(index - 1) * SECTOR_SIZE + offset:(index - 1) * SECTOR_SIZE + offset + len(signature)] == signature
                                        if index else self._signature_at(tool, lba - 1))
                    if not previous_matches:
                        for backtrack in range(min(MAX_RECOVERABLE_SIGNATURE_LEAD_GAP, lba) + 1):
                            append_candidate(tool, lba - backtrack)
            progress = 62 + ((chunk_lba + count) * 12 // max(1, self.total_sectors))
            if progress != last_progress:
                self._progress(progress, "Scanning sector-aligned chunks for repeated hidden-area signatures...")
                last_progress = progress
        return candidates

    def _scan_structural_candidates(self) -> list[CandidateEvidence]:
        candidates: list[CandidateEvidence] = []
        observed: set[tuple[str, int]] = set()
        lookahead = 251
        sectors_per_chunk = STRUCTURAL_SCAN_CHUNK_BYTES // SECTOR_SIZE
        last_progress = -1

        def append(tool: str, base_lba: int, anchor: str, reason: str) -> None:
            key = (tool, base_lba)
            if key not in observed:
                observed.add(key)
                candidates.append(CandidateEvidence(tool, base_lba, 0, 0, 0, 0, 0, 0,
                                                    "Absent", anchor, "StructureCandidate", reason))

        for chunk_lba in range(0, self.total_sectors, sectors_per_chunk):
            base_count = min(sectors_per_chunk, self.total_sectors - chunk_lba)
            sector_count = min(base_count + lookahead, self.total_sectors - chunk_lba)
            chunk = self._read_sectors(chunk_lba, sector_count)
            for index in range(base_count):
                lba = chunk_lba + index
                offset = index * SECTOR_SIZE
                sector = chunk[offset:offset + SECTOR_SIZE]
                if lba >= 64 and index + 4 < sector_count:
                    version, list_used, list_size = u16(sector, 4), u16(sector, 6), u16(sector, 8)
                    primary_size, extended_size = u16(sector, 10), u32(sector, 12)
                    major, minor = version & 0xFF, (version >> 8) & 0xFF
                    base_lba = lba - 64
                    total_area = primary_size + extended_size
                    first_file_entry = chunk[(index + 4) * SECTOR_SIZE] != 0
                    if (0 < major <= 9 and minor <= 99 and list_used > 0 and list_used <= list_size and first_file_entry
                            and primary_size >= 68 + list_size and total_area > 0 and total_area <= self.total_sectors - base_lba):
                        append("FbinstTool", base_lba, "FbinstSubMBR",
                               f"Sector {lba} is a plausible Fbinst Sub-MBR; base LBA was derived as sector - 64.")
                if lba + lookahead < self.total_sectors:
                    sector96 = chunk[(index + 96) * SECTOR_SIZE:(index + 97) * SECTOR_SIZE]
                    sector249 = chunk[(index + 249) * SECTOR_SIZE:(index + 250) * SECTOR_SIZE]
                    partition_type = sector96[BOOTICE_PARTITION_ENTRY_OFFSET + 4]
                    relative_start, sector_count = u32(sector96, BOOTICE_PARTITION_ENTRY_OFFSET + 8), u32(sector96, BOOTICE_PARTITION_ENTRY_OFFSET + 12)
                    volume_start = lba + relative_start
                    range_valid = (partition_type != 0 and relative_start != 0 and sector_count != 0
                                   and volume_start < self.total_sectors and sector_count <= self.total_sectors - volume_start)
                    duplicate_matches = (sector96[BOOTICE_PARTITION_ENTRY_OFFSET:BOOTICE_PARTITION_ENTRY_OFFSET + BOOTICE_PARTITION_ENTRY_SIZE]
                                         == sector249[BOOTICE_PARTITION_ENTRY_OFFSET:BOOTICE_PARTITION_ENTRY_OFFSET + BOOTICE_PARTITION_ENTRY_SIZE])
                    if range_valid and duplicate_matches:
                        append("Bootice/EasyBoot", lba, "BooticeMetadataGroups96_98_99_249_251",
                               "Bootice metadata groups +96..+98 and +249..+251 are present; the full 16-byte hidden-partition entries at +96/+249 match and FAT32 validation is pending.")
            progress = 74 + ((chunk_lba + base_count) * 10 // max(1, self.total_sectors))
            if progress != last_progress:
                self._progress(progress, "Scanning structural hidden-area anchors regardless of signature evidence...")
                last_progress = progress
        return candidates

    def _measure_candidate(self, tool: str, base_lba: int, sectors: bytes) -> CandidateEvidence:
        signature_offset, signature = self._signature(tool)
        counter_offset = 0x1BC if tool == "Bootice/EasyBoot" else 0x1AE
        first_counter = sectors[counter_offset] if tool == "Bootice/EasyBoot" else u16(sectors, counter_offset)
        first_distance = u16(sectors, 0x1C)
        signature_run = signature_lead_gap = counter_run = distance_run = aa55_run = normal_partition_run = 0
        current_signature_run = current_signature_start = 0
        for index in range(len(sectors) // SECTOR_SIZE):
            sector = sectors[index * SECTOR_SIZE:(index + 1) * SECTOR_SIZE]
            if sector[signature_offset:signature_offset + 4] == signature:
                if current_signature_run == 0:
                    current_signature_start = index
                current_signature_run += 1
                if current_signature_run > signature_run:
                    signature_run, signature_lead_gap = current_signature_run, current_signature_start
            else:
                current_signature_run = 0
            counter = sector[counter_offset] if tool == "Bootice/EasyBoot" else u16(sector, counter_offset)
            expected_counter = (first_counter + index) & (0xFF if tool == "Bootice/EasyBoot" else 0xFFFF)
            if counter == expected_counter and counter_run == index:
                counter_run += 1
            if tool == "Bootice/EasyBoot" and u16(sector, 0x1C) == ((first_distance - index) & 0xFFFF) and distance_run == index:
                distance_run += 1
            if u16(sector, 510) == 0xAA55 and aa55_run == index:
                aa55_run += 1
            if tool == "Bootice/EasyBoot":
                partition_type = sector[MBR_PARTITION_ENTRY_OFFSET + 4]
                partition_start, partition_sectors = u32(sector, MBR_PARTITION_ENTRY_OFFSET + 8), u32(sector, MBR_PARTITION_ENTRY_OFFSET + 12)
                normal = (partition_type != 0 and partition_start != 0 and partition_sectors != 0
                          and partition_start < self.total_sectors and partition_sectors <= self.total_sectors - partition_start)
                if normal and normal_partition_run == index:
                    normal_partition_run += 1
        evidence = CandidateEvidence(tool, base_lba, signature_run, signature_lead_gap, counter_run, distance_run,
                                     aa55_run, normal_partition_run, "Absent", "None", "WeakCandidate", "")
        if self._is_strong(evidence):
            return replace(evidence, signature_evidence="Present", topology_status="StrongCandidate",
                           reason=("64-sector signature coverage, counter, AA55, and normal MBR partition runs are consistent."
                                   if signature_lead_gap == 0 else
                                   f"64-sector signature coverage begins after {signature_lead_gap} damaged leading sector(s); counter, AA55, and normal MBR partition topology remain anchored at the recovered base."))
        if signature_run >= 2:
            return replace(evidence, signature_evidence="Partial", topology_status="Suspected",
                           reason="Repeated signature exists, but the 64-sector coverage requirement is not met.")
        if counter_run >= 32 or aa55_run >= 32:
            return replace(evidence, signature_evidence="Partial" if signature_run == 1 else "Absent",
                           topology_status="Suspected", reason="Only a partial signature remains while a core repeated structure persists.")
        return replace(evidence, signature_evidence="Partial" if signature_run == 1 else "Absent",
                       reason="Only one tool signature was found.")

    @staticmethod
    def _is_strong(candidate: CandidateEvidence) -> bool:
        if (candidate.signature_run < TOPOLOGY_SECTORS
                or candidate.signature_lead_gap > MAX_RECOVERABLE_SIGNATURE_LEAD_GAP
                or candidate.signature_lead_gap + candidate.signature_run < TOPOLOGY_SECTORS
                or candidate.aa55_run < TOPOLOGY_SECTORS):
            return False
        return (candidate.counter_run >= TOPOLOGY_SECTORS if candidate.tool == "FbinstTool" else
                candidate.counter_run >= TOPOLOGY_SECTORS and candidate.distance_run >= 32
                and candidate.normal_partition_run >= TOPOLOGY_SECTORS)

    def _probe(self, candidate: CandidateEvidence) -> StructureProbe:
        return self._probe_bootice(candidate.base_lba) if candidate.tool == "Bootice/EasyBoot" else self._probe_fbinst(candidate.base_lba)

    def _probe_bootice(self, base_lba: int) -> StructureProbe:
        try:
            sector64, sector96, sector249 = (self._read_sectors(base_lba + index) for index in (64, 96, 249))
            partition_type = sector96[BOOTICE_PARTITION_ENTRY_OFFSET + 4]
            relative_start, sector_count = u32(sector96, BOOTICE_PARTITION_ENTRY_OFFSET + 8), u32(sector96, BOOTICE_PARTITION_ENTRY_OFFSET + 12)
            duplicate_matches = (sector96[BOOTICE_PARTITION_ENTRY_OFFSET:BOOTICE_PARTITION_ENTRY_OFFSET + BOOTICE_PARTITION_ENTRY_SIZE]
                                 == sector249[BOOTICE_PARTITION_ENTRY_OFFSET:BOOTICE_PARTITION_ENTRY_OFFSET + BOOTICE_PARTITION_ENTRY_SIZE])
            start_lba = base_lba + relative_start
            range_valid = partition_type != 0 and relative_start != 0 and sector_count != 0 and start_lba < self.total_sectors and sector_count <= self.total_sectors - start_lba
            if sector64[510:512] != b"\x55\xAA" or not duplicate_matches or not range_valid:
                return StructureProbe(False, False, "Bootice structural metadata chain failed: sector 64 MBR, full sector 96/249 partition-entry consistency, or hidden range is invalid.")
            boot = self._read_sectors(start_lba)
            bps, spc, reserved, fats = u16(boot, 11), boot[13], u16(boot, 14), boot[16]
            total = u16(boot, 19) or u32(boot, 32)
            fat_size = u16(boot, 22) or u32(boot, 36)
            root_cluster = u32(boot, 44)
            data_start = reserved + fats * fat_size
            effective_total = min(total, sector_count) if total else sector_count
            clusters = (effective_total - data_start) // spc if data_start < effective_total and spc else 0
            fat_start_lba = start_lba + reserved
            vbr_window = self._read_sectors(base_lba + BOOTICE_VBR_WINDOW_START,
                                            BOOTICE_VBR_WINDOW_END - BOOTICE_VBR_WINDOW_START + 1)
            vbr_window_valid = True
            for index in range(BOOTICE_VBR_WINDOW_END - BOOTICE_VBR_WINDOW_START + 1):
                sector = vbr_window[index * SECTOR_SIZE:(index + 1) * SECTOR_SIZE]
                entry_type = sector[MBR_PARTITION_ENTRY_OFFSET + 4]
                entry_start, entry_count = u32(sector, MBR_PARTITION_ENTRY_OFFSET + 8), u32(sector, MBR_PARTITION_ENTRY_OFFSET + 12)
                visible_reserved = u16(sector, 0x0E)
                vbr_window_valid = (sector[0x47:0x4B] == b"-ELM" and entry_type != 0 and entry_start != 0
                                    and entry_count != 0 and entry_start < self.total_sectors
                                    and entry_count <= self.total_sectors - entry_start and visible_reserved != 0
                                    and base_lba + BOOTICE_VBR_WINDOW_START + index + visible_reserved == fat_start_lba)
                if not vbr_window_valid:
                    break
            if not vbr_window_valid:
                return StructureProbe(False, False, "Bootice VBR window 0x3F..0x5F does not preserve the -ELM, normal partition, and Reserved-Area-to-FAT relationship.")
            filesystem = (boot[510:512] == b"\x55\xAA" and bps == SECTOR_SIZE and is_power_of_two(spc)
                          and reserved > 0 and fats > 0 and fat_size > 0 and clusters > 0 and 2 <= root_cluster <= clusters + 1)
            return StructureProbe(True, filesystem,
                                  "Bootice metadata and FAT32 BPB/layout chains passed." if filesystem else "Bootice metadata passed, but the hidden FAT32 BPB/layout chain failed.")
        except (OSError, ValueError) as exc:
            return StructureProbe(False, False, f"Bootice metadata sectors could not be read: {exc}")

    def _fbinst_header(self, base_lba: int) -> tuple[int, int, int, int, int]:
        sub_mbr = self._read_sectors(base_lba + 64, 4)
        return u16(sub_mbr, 4), u16(sub_mbr, 6), u16(sub_mbr, 8), u16(sub_mbr, 10), u32(sub_mbr, 12)

    def _read_fbinst_entries(self, base_lba: int, version: int, list_used: int, list_size: int,
                             primary_size: int, extended_size: int) -> list[FbinstEntry]:
        if list_used == 0:
            return []
        sectors = self._read_sectors(base_lba + 68, list_used)
        stream = b"".join(sectors[index * SECTOR_SIZE:index * SECTOR_SIZE + 510] for index in range(list_used))
        major, minor = version & 0xFF, (version >> 8) & 0xFF
        header_size = 18 if (major > 1 or (major == 1 and minor >= 7)) else 14
        primary_start, extended_end = 68 + list_size, primary_size + extended_size
        entries: list[FbinstEntry] = []
        offset = 0
        while offset < len(stream) and stream[offset] != 0:
            if offset + header_size > len(stream):
                raise ValueError("Fbinst file-list entry header is truncated")
            area, file_start = stream[offset + 1], u32(stream, offset + 2)
            # v1.701 (18-byte header): 8-byte size, 4-byte time; v1.607 (14-byte header): 4-byte size and time.
            file_size = struct.unpack_from("<Q" if header_size == 18 else "<I", stream, offset + 6)[0]
            modified = u32(stream, offset + (14 if header_size == 18 else 10))
            if area not in (0, 1) or file_size == 0:
                raise ValueError("Fbinst file-list entry has invalid area type or zero size")
            sectors_used = (file_size + (509 if area == 0 else 511)) // (510 if area == 0 else 512)
            end = file_start + sectors_used
            valid = primary_start <= file_start and end <= primary_size if area == 0 else primary_size <= file_start and end <= extended_end
            if not valid:
                raise ValueError("Fbinst file-list entry points outside its declared data area")
            name_start = offset + header_size
            name_end = stream.find(b"\0", name_start)
            if name_end == -1 or name_end == name_start:
                raise ValueError("Fbinst file-list entry has an empty or unterminated file name")
            entries.append(FbinstEntry(stream[name_start:name_end].decode("latin-1"), area, base_lba + file_start, file_size, modified))
            offset = name_end + 1
        return entries

    def _probe_fbinst(self, base_lba: int) -> StructureProbe:
        try:
            version, list_used, list_size, primary_size, extended_size = self._fbinst_header(base_lba)
            major, minor = version & 0xFF, (version >> 8) & 0xFF
            total = primary_size + extended_size
            metadata = (0 < major <= 9 and minor <= 99 and list_size > 0 and list_used <= list_size
                        and primary_size >= 68 + list_size and total > 0 and base_lba < self.total_sectors
                        and total <= self.total_sectors - base_lba)
            if not metadata:
                return StructureProbe(False, False, "Fbinst Sub-MBR/version/list-size/area-boundary chain failed.")
            self._read_fbinst_entries(base_lba, version, list_used, list_size, primary_size, extended_size)
            return StructureProbe(True, True, "Fbinst Sub-MBR and file-list/area-layout chains passed.")
        except (OSError, ValueError, struct.error) as exc:
            return StructureProbe(False, False, f"Fbinst Sub-MBR or file-list/area-layout chain failed: {exc}")

    @staticmethod
    def _persist_candidate(db: sqlite3.Connection, candidate: CandidateEvidence) -> int:
        detection_mode = ("SignatureCandidate" if candidate.structural_anchor == "None" else
                          "StructureOnly" if candidate.signature_evidence == "Absent" else "SignatureAndStructure")
        cursor = db.execute("""INSERT INTO HiddenAreaCandidates(
            Tool, Base_LBA, Signature_Run, Signature_Lead_Gap, Counter_Run, Distance_Run, AA55_Run,
            Normal_Partition_Run, Detection_Mode, Signature_Evidence, Structural_Anchor, Topology_Status,
            Metadata_Chain, Filesystem_Chain, Structure_Status, Final_Status, Reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NotEvaluated', 'NotEvaluated', 'NotEvaluated', ?, ?)""",
            (candidate.tool, candidate.base_lba, candidate.signature_run, candidate.signature_lead_gap,
             candidate.counter_run, candidate.distance_run, candidate.aa55_run, candidate.normal_partition_run,
             detection_mode, candidate.signature_evidence, candidate.structural_anchor, candidate.topology_status,
             candidate.topology_status, candidate.reason))
        return int(cursor.lastrowid)

    @staticmethod
    def _update_candidate(db: sqlite3.Connection, candidate_id: int, status: str, probe: StructureProbe, reason: str) -> None:
        structure = "Passed" if status == "Confirmed" else "Failed" if status == "Rejected" else "Partial"
        db.execute("""UPDATE HiddenAreaCandidates SET Metadata_Chain=?, Filesystem_Chain=?,
            Structure_Status=?, Final_Status=?, Reason=? WHERE Candidate_ID=?""",
            ("Passed" if probe.metadata_chain else "Failed", "Passed" if probe.filesystem_chain else "Failed",
             structure, status, reason, candidate_id))

    def _record_bootice(self, base_lba: int, db: sqlite3.Connection) -> None:
        sector96, sector99, sector249 = (self._read_sectors(base_lba + index) for index in (96, 99, 249))
        if (sector96[BOOTICE_PARTITION_ENTRY_OFFSET:BOOTICE_PARTITION_ENTRY_OFFSET + BOOTICE_PARTITION_ENTRY_SIZE]
                != sector249[BOOTICE_PARTITION_ENTRY_OFFSET:BOOTICE_PARTITION_ENTRY_OFFSET + BOOTICE_PARTITION_ENTRY_SIZE]):
            raise ValueError("Bootice sector 249 full partition entry does not match sector 96")
        partition_type = sector96[BOOTICE_PARTITION_ENTRY_OFFSET + 4]
        relative_start, count = u32(sector96, BOOTICE_PARTITION_ENTRY_OFFSET + 8), u32(sector96, BOOTICE_PARTITION_ENTRY_OFFSET + 12)
        start_lba = base_lba + relative_start
        db.execute("INSERT INTO Bootice VALUES (?, ?, ?, ?, ?)", (
            PARTITION_TYPES.get(partition_type, f"Unknown (0x{partition_type:02X})"), hex_decimal(start_lba),
            hex_decimal(start_lba * SECTOR_SIZE), hex_decimal(count), hex_decimal(count * SECTOR_SIZE)))
        boot_sig, easy_sig = sector99[71:75].hex(" ").upper(), sector99[480:484].hex(" ").upper()
        classification = ("EasyBoot(Deep_Hidden)" if sector99[480:484] == b"-ELC" else
                          "Bootice(Deep_Hidden)" if sector99[71:75] == b"-ELM" else
                          "Bootice/EasyBoot(Structural_Hidden)")
        db.execute("INSERT INTO Bootice_Signatures VALUES (?, ?, ?)", (boot_sig, easy_sig, classification))
        boot = self._read_sectors(start_lba)
        bps, spc, reserved, fats = u16(boot, 11), boot[13], u16(boot, 14), boot[16]
        total, fat_size, root = u16(boot, 19) or u32(boot, 32), u16(boot, 22) or u32(boot, 36), u32(boot, 44)
        data_start = reserved + fats * fat_size
        clusters = (min(total, count) - data_start) // spc
        db.execute("INSERT INTO Bootice_Fat32_Info VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (start_lba, count, bps, spc, reserved, fats, fat_size, root, start_lba + reserved,
                    start_lba + data_start, clusters))

    def _record_fbinst(self, base_lba: int, db: sqlite3.Connection) -> None:
        version, used, size, primary, extended = self._fbinst_header(base_lba)
        db.execute("INSERT INTO Fbinst VALUES (?, ?, ?, ?, ?)", (f"{version & 0xFF}.{(version >> 8) & 0xFF}", used, size, primary, extended))
        for entry in self._read_fbinst_entries(base_lba, version, used, size, primary, extended):
            db.execute("INSERT INTO Fbinst_List VALUES (?, ?, ?, ?, ?, ?)", (
                entry.name, "Primary" if entry.area_type == 0 else "Extended", hex_decimal(entry.start_lba),
                hex_decimal(entry.start_lba * SECTOR_SIZE), hex_decimal(entry.size), format_unix_time(entry.modified_time)))


def extract_fbinst(source: str, case_dir: str, output_dir: str, row_ids: Iterable[int] | None = None) -> list[Path]:
    """Extract selected Fbinst entries using its 510-byte primary-sector rule."""
    database = sqlite3.connect(str(Path(case_dir) / "fbinsttool.db"))
    try:
        query = "SELECT rowid, File_Names, Type_Of_DataArea, File_Start_Sector, File_Size FROM Fbinst_List"
        params: tuple[object, ...] = ()
        if row_ids is not None:
            ids = tuple(row_ids)
            if not ids:
                return []
            query += " WHERE rowid IN (" + ",".join("?" for _ in ids) + ")"
            params = ids
        rows = database.execute(query, params).fetchall()
    finally:
        database.close()
    target = Path(output_dir); target.mkdir(parents=True, exist_ok=True)
    reader = open_evidence(source)
    paths: list[Path] = []
    try:
        for row_id, name, area, start_text, size_text in rows:
            start_lba = int(str(start_text).split()[0], 16)
            size = int(str(size_text).split()[0], 16)
            safe_name = Path(str(name)).name or f"fbinst_{row_id:06d}.bin"
            destination = target / safe_name
            with destination.open("wb") as out:
                remaining, current = size, start_lba
                while remaining:
                    sector = reader.read_at(current * SECTOR_SIZE, SECTOR_SIZE)
                    payload = sector[:510] if area == "Primary" else sector
                    take = min(remaining, len(payload))
                    out.write(payload[:take]); remaining -= take; current += 1
            paths.append(destination)
    finally:
        reader.close()
    return paths


def extract_bootice_volume(source: str, case_dir: str, output_file: str) -> Path:
    """Copy the confirmed Bootice hidden FAT32 volume as a raw image."""
    database = sqlite3.connect(str(Path(case_dir) / "bootice.db"))
    try:
        row = database.execute("SELECT Start_LBA_Address, Total_Sector_Count FROM Bootice LIMIT 1").fetchone()
    finally:
        database.close()
    if row is None:
        raise ValueError("No confirmed Bootice hidden volume exists in bootice.db")
    start_lba, count = (int(str(value).split()[0], 16) for value in row)
    destination = Path(output_file); destination.parent.mkdir(parents=True, exist_ok=True)
    reader = open_evidence(source)
    try:
        with destination.open("wb") as out:
            for lba in range(start_lba, start_lba + count, SCAN_CHUNK_BYTES // SECTOR_SIZE):
                sectors = min(SCAN_CHUNK_BYTES // SECTOR_SIZE, start_lba + count - lba)
                out.write(reader.read_at(lba * SECTOR_SIZE, sectors * SECTOR_SIZE))
    finally:
        reader.close()
    return destination
