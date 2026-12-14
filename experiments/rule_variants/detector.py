"""Single-path D0--D3 rule variants for FbinstTool and Bootice (Table 16, rows D0--D3)."""

from __future__ import annotations

from typing import Any

from .structures import (
    BOOT_SIGNATURE_OFFSET,
    COUNTER_OFFSET,
    COUNTER_SECTORS,
    PATTERN_SECTORS,
    SECTOR_SIZE,
    SIGNATURE_OFFSET,
    SUPPORTED_VERSIONS,
    read_sub_mbr,
    read_u16_le,
)

_LEVELS = frozenset(("D0", "D1", "D2", "D3"))
_TOOLS = frozenset(("FbinstTool", "Bootice"))
_BOOTICE_MARKER_OFFSET = 0x47
_BOOTICE_COUNTER_OFFSET = 0x1BC
_BOOTICE_DISTANCE_OFFSET = 0x1C
_BOOTICE_CUSTOM_SECTOR = 96
_BOOTICE_VBR_SECTOR = 63
_BOOTICE_VBR_WINDOW = 33


def _bytes_at(buf: bytes, offset: int, size: int) -> bytes:
    return buf[offset : offset + size] if 0 <= offset and offset + size <= len(buf) else b""


def _read_u32_le(buf: bytes, offset: int) -> int | None:
    data = _bytes_at(buf, offset, 4)
    return int.from_bytes(data, "little") if len(data) == 4 else None


def _sector_end_signature(buf: bytes, sector: int) -> bool:
    return _bytes_at(buf, sector * SECTOR_SIZE + BOOT_SIGNATURE_OFFSET, 2) == b"\x55\xaa"


def _pattern_run(buf: bytes, base: int) -> int:
    run = 0
    for index in range(PATTERN_SECTORS):
        if not _sector_end_signature(buf, base + index):
            break
        run += 1
    return run


def _pattern_candidates(buf: bytes) -> list[int]:
    count = len(buf) // SECTOR_SIZE
    candidates = {0}
    for base in range(max(0, count - PATTERN_SECTORS + 1)):
        if base > 0 and _sector_end_signature(buf, base - 1):
            continue
        if _pattern_run(buf, base) >= PATTERN_SECTORS:
            candidates.add(base)
    return sorted(candidates)


def _fbinst_counter_run(buf: bytes, base: int) -> int:
    first = read_u16_le(buf, base * SECTOR_SIZE + COUNTER_OFFSET)
    if first is None:
        return 0
    run = 0
    for index in range(COUNTER_SECTORS):
        value = read_u16_le(buf, (base + index) * SECTOR_SIZE + COUNTER_OFFSET)
        if value != ((first + index) & 0xFFFF):
            break
        run += 1
    return run


def _bootice_counter_runs(buf: bytes, base: int) -> tuple[int, int]:
    first_counter = _bytes_at(buf, base * SECTOR_SIZE + _BOOTICE_COUNTER_OFFSET, 1)
    first_distance = read_u16_le(buf, base * SECTOR_SIZE + _BOOTICE_DISTANCE_OFFSET)
    if not first_counter or first_distance is None:
        return 0, 0
    counter_run = 0
    distance_run = 0
    for index in range(63):
        counter = _bytes_at(buf, (base + index) * SECTOR_SIZE + _BOOTICE_COUNTER_OFFSET, 1)
        distance = read_u16_le(buf, (base + index) * SECTOR_SIZE + _BOOTICE_DISTANCE_OFFSET)
        if counter and counter[0] == ((first_counter[0] + index) & 0xFF):
            counter_run += 1
        if distance == ((first_distance - index) & 0xFFFF):
            distance_run += 1
    return counter_run, distance_run


def _evaluate_fbinst(buf: bytes, base: int, total_sectors: int) -> dict[str, Any]:
    start = base * SECTOR_SIZE
    signature = _bytes_at(buf, start + SIGNATURE_OFFSET, 4) == b"FBBF"
    counter_run = _fbinst_counter_run(buf, base)
    pattern_run = _pattern_run(buf, base)
    sub = read_sub_mbr(buf, base)
    submbr = sub.version in SUPPORTED_VERSIONS and bool(sub.file_list_size)
    primary_start_valid = (
        sub.mbr_to_primary is not None
        and sub.file_list_size is not None
        and sub.mbr_to_primary >= 68 + sub.file_list_size
    )
    area_start_in_range = sub.mbr_to_primary is not None and sub.mbr_to_primary > 0 and base + sub.mbr_to_primary <= total_sectors
    file_list_end_in_range = sub.file_list_size is not None and sub.file_list_size > 0 and base + 68 + sub.file_list_size <= total_sectors
    area_size = bool(sub.file_list_size) and primary_start_valid and area_start_in_range and file_list_end_in_range
    return {
        "base": base,
        "E_sig": signature,
        "E_counter": counter_run >= 32,
        "E_pattern": pattern_run >= PATTERN_SECTORS,
        "E_submbr": submbr,
        "E_areasize": area_size,
        "counter_run": counter_run,
        "pattern_run": pattern_run,
        "submbr": {"version": sub.version, "used_file_list": sub.used_file_list, "file_list_size": sub.file_list_size, "mbr_to_primary": sub.mbr_to_primary, "extended_size": sub.extended_size},
        "primary_start_valid": primary_start_valid,
        "area_start_in_range": area_start_in_range,
        "file_list_end_in_range": file_list_end_in_range,
    }


def _evaluate_bootice(buf: bytes, base: int, total_sectors: int) -> dict[str, Any]:
    start = base * SECTOR_SIZE
    signature = _bytes_at(buf, start + _BOOTICE_MARKER_OFFSET, 4) == b"-ELM"
    counter_run, distance_run = _bootice_counter_runs(buf, base)
    pattern_run = _pattern_run(buf, base)
    custom = (base + _BOOTICE_CUSTOM_SECTOR) * SECTOR_SIZE
    hidden_lba = _read_u32_le(buf, custom + 0x1F6)
    hidden_total = _read_u32_le(buf, custom + 0x1FA)
    customsector = (
        hidden_lba is not None and hidden_total is not None and hidden_lba > 0 and hidden_total > 0
        and base + hidden_lba <= total_sectors and base + hidden_lba + hidden_total <= total_sectors
    )
    vbr = (base + _BOOTICE_VBR_SECTOR) * SECTOR_SIZE
    reserved = read_u16_le(buf, vbr + 0x0E)
    fat_count_data = _bytes_at(buf, vbr + 0x10, 1)
    fat_count = fat_count_data[0] if fat_count_data else None
    # Reserved and fat_count are fields the BPB evasion rewrites, so they are recorded only
    # (see vbr_geometry below) and never gate any level. The gate is the normal partition
    # entry at 0x1BE in every sector of the 33-sector VBR window (63..95), as in the C++ rule.
    vbrentry = True
    for sector in range(_BOOTICE_VBR_SECTOR, _BOOTICE_VBR_SECTOR + _BOOTICE_VBR_WINDOW):
        entry = (base + sector) * SECTOR_SIZE + 0x1BE
        etype = _bytes_at(buf, entry + 4, 1)
        estart = _read_u32_le(buf, entry + 8)
        esize = _read_u32_le(buf, entry + 12)
        if not (
            etype and etype[0] != 0 and estart is not None and esize is not None
            and estart != 0 and esize != 0 and estart < total_sectors and esize <= total_sectors - estart
        ):
            vbrentry = False
            break
    return {
        "base": base,
        "E_sig": signature,
        "E_counter": counter_run >= 32 and distance_run >= 32,
        "E_pattern": pattern_run >= PATTERN_SECTORS,
        "E_customsector": customsector,
        "E_vbrentry": vbrentry,
        "counter_run": counter_run,
        "distance_run": distance_run,
        "pattern_run": pattern_run,
        "custom_sector": {"hidden_lba": hidden_lba, "hidden_total": hidden_total},
        "vbr_geometry": {"reserved_sectors": reserved, "fat_count": fat_count},
    }


def _select(evaluations: list[dict[str, Any]], level: str, tool: str) -> dict[str, Any] | None:
    default = evaluations[0]
    if tool == "FbinstTool":
        if level == "D0":
            return default if default["E_sig"] else None
        if level == "D1":
            return default if default["E_sig"] and default["E_counter"] else None
        if level == "D2":
            return default if default["E_sig"] and default["E_counter"] and default["E_submbr"] else None
        return next((item for item in evaluations if (item["E_submbr"] or item["E_areasize"]) and (item["E_pattern"] or item["E_counter"] or item["E_sig"])), None)
    if level == "D0":
        return default if default["E_sig"] else None
    if level == "D1":
        return default if default["E_sig"] and default["E_counter"] else None
    if level == "D2":
        return default if default["E_sig"] and default["E_counter"] and default["E_vbrentry"] else None
    return next((item for item in evaluations if item["E_customsector"] and (item["E_pattern"] or item["E_counter"] or item["E_vbrentry"] or item["E_sig"])), None)


def _detect_one(buf: bytes, level: str, total_sectors: int, tool: str) -> dict[str, Any]:
    evaluator = _evaluate_fbinst if tool == "FbinstTool" else _evaluate_bootice
    evaluations = [evaluator(buf, base, total_sectors) for base in _pattern_candidates(buf)]
    selected = _select(evaluations, level, tool)
    return {
        "detected": selected is not None,
        "tool": tool if selected is not None else None,
        "base_sector": selected["base"] if selected is not None else None,
        "evidence": {"total_sectors": total_sectors, "buffer_sectors": len(buf) // SECTOR_SIZE, "base_candidates": [item["base"] for item in evaluations], "evaluations": evaluations, "decision_level": level},
    }


def detect(buf: bytes, level: str, total_sectors: int, tool: str | None = None) -> dict[str, Any]:
    """Detect FbinstTool and/or Bootice under rule variant `level` (D0--D3)."""
    if level not in _LEVELS:
        raise ValueError(f"Unsupported detection level: {level}")
    if total_sectors <= 0:
        return {"detected": False, "tool": None, "base_sector": None, "evidence": {"reason": "invalid_total_sectors"}}
    if tool is not None:
        if tool not in _TOOLS:
            raise ValueError(f"Unsupported tool: {tool}")
        return _detect_one(buf, level, total_sectors, tool)
    fbinst = _detect_one(buf, level, total_sectors, "FbinstTool")
    return fbinst if fbinst["detected"] else _detect_one(buf, level, total_sectors, "Bootice")
