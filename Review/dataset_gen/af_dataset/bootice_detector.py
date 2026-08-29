"""Single-path D0--D3 Bootice/EasyBoot detector used by the Bootice E1 study."""

from __future__ import annotations

from typing import Any

SECTOR_SIZE = 512
MBR_MARKER_OFFSET = 71
MBR_MARKER = b"-ELM"
MBR_SIGNATURE_OFFSET = 0x1FE
METADATA_SECTOR = 96
DEEP_MARKER_SECTOR = 99
DEEP_MARKER_OFFSETS = (71, 480)

_LEVELS = frozenset(("D0", "D1", "D2", "D3"))


def _u16(buf: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 2 > len(buf):
        return None
    return int.from_bytes(buf[offset : offset + 2], "little")


def _u32(buf: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(buf):
        return None
    return int.from_bytes(buf[offset : offset + 4], "little")


def _bytes_at(buf: bytes, offset: int, size: int) -> bytes:
    return buf[offset : offset + size] if 0 <= offset and offset + size <= len(buf) else b""


def _evaluate_base(buf: bytes, base: int, total_sectors: int) -> dict[str, Any]:
    mbr = base * SECTOR_SIZE
    marker = _bytes_at(buf, mbr + MBR_MARKER_OFFSET, 4)
    mbr_signature = _bytes_at(buf, mbr + MBR_SIGNATURE_OFFSET, 2) == b"\x55\xAA"
    e_sig = marker == MBR_MARKER

    metadata = (base + METADATA_SECTOR) * SECTOR_SIZE
    partition_type = _bytes_at(buf, metadata + 498, 1)
    start_lba = _u32(buf, metadata + 502)
    sector_count = _u32(buf, metadata + 506)
    e_partition = (
        bool(partition_type and partition_type[0])
        and start_lba is not None
        and sector_count is not None
        and start_lba > 0
        and sector_count > 0
        and base + start_lba < total_sectors
        and base + start_lba + sector_count <= total_sectors
    )

    deep = (base + DEEP_MARKER_SECTOR) * SECTOR_SIZE
    deep_markers = [_bytes_at(buf, deep + offset, 4) for offset in DEEP_MARKER_OFFSETS]
    e_deep = any(value in (b"-ELM", b"-ELC") for value in deep_markers)

    fat: dict[str, int | bool | None] = {
        "bytes_per_sector": None,
        "sectors_per_cluster": None,
        "reserved_sectors": None,
        "fat_count": None,
        "fat_size_sectors": None,
        "root_cluster": None,
        "vbr_signature": False,
        "data_start_relative": None,
        "cluster_count": None,
    }
    e_fat = False
    if e_partition and start_lba is not None and sector_count is not None:
        vbr = (base + start_lba) * SECTOR_SIZE
        bytes_per_sector = _u16(buf, vbr + 0x0B)
        sectors_per_cluster_raw = _bytes_at(buf, vbr + 0x0D, 1)
        reserved = _u16(buf, vbr + 0x0E)
        fat_count_raw = _bytes_at(buf, vbr + 0x10, 1)
        fat_size_16 = _u16(buf, vbr + 0x16)
        fat_size_32 = _u32(buf, vbr + 0x24)
        root_cluster = _u32(buf, vbr + 0x2C)
        sectors_per_cluster = sectors_per_cluster_raw[0] if sectors_per_cluster_raw else None
        fat_count = fat_count_raw[0] if fat_count_raw else None
        fat_size = fat_size_32 if fat_size_32 else fat_size_16
        vbr_signature = _bytes_at(buf, vbr + MBR_SIGNATURE_OFFSET, 2) == b"\x55\xAA"
        data_start_relative = reserved + fat_count * fat_size if reserved is not None and fat_count is not None and fat_size else None
        cluster_count = (
            (sector_count - data_start_relative) // sectors_per_cluster
            if data_start_relative is not None and sectors_per_cluster and data_start_relative < sector_count
            else None
        )
        fat.update({
            "bytes_per_sector": bytes_per_sector,
            "sectors_per_cluster": sectors_per_cluster,
            "reserved_sectors": reserved,
            "fat_count": fat_count,
            "fat_size_sectors": fat_size,
            "root_cluster": root_cluster,
            "vbr_signature": vbr_signature,
            "data_start_relative": data_start_relative,
            "cluster_count": cluster_count,
        })
        e_fat = (
            bytes_per_sector in (512, 1024, 2048, 4096)
            and sectors_per_cluster is not None
            and sectors_per_cluster > 0
            and sectors_per_cluster & (sectors_per_cluster - 1) == 0
            and reserved is not None
            and reserved > 0
            and fat_count is not None
            and fat_count > 0
            and fat_size is not None
            and fat_size > 0
            and root_cluster is not None
            and root_cluster >= 2
            and vbr_signature
            and cluster_count is not None
            and cluster_count > 0
        )

    return {
        "base": base,
        "E_sig": e_sig,
        "E_mbr_signature": mbr_signature,
        "E_partition": e_partition,
        "E_deep": e_deep,
        "E_fat": e_fat,
        "partition": {
            "type": partition_type[0] if partition_type else None,
            "start_lba": start_lba,
            "sector_count": sector_count,
        },
        "fat32": fat,
    }


def _candidate_bases(buf: bytes) -> list[int]:
    """Try base zero, then shifted sector-zero marker locations for A5."""
    candidates = {0}
    for base in range(len(buf) // SECTOR_SIZE):
        offset = base * SECTOR_SIZE
        if _bytes_at(buf, offset + MBR_MARKER_OFFSET, 4) == MBR_MARKER:
            candidates.add(base)
    return sorted(candidates)


def detect(buf: bytes, level: str, total_sectors: int, tool: str = "Bootice") -> dict[str, Any]:
    """Evaluate Bootice D0--D3 from one evidence path.

    D3 is signature-independent but requires a hidden-volume geometry anchor
    and a FAT32 corroborator, plus either the sector-zero or sector-99 marker.
    """
    if level not in _LEVELS:
        raise ValueError(f"Unsupported detection level: {level}")
    if tool != "Bootice" or total_sectors <= 0:
        return {"detected": False, "tool": None, "base_sector": None, "evidence": {"reason": "invalid_input"}}

    evaluations = [_evaluate_base(buf, base, total_sectors) for base in _candidate_bases(buf)]
    selected = None
    # As in the FbinstTool E1 specification, only D3 performs global base
    # recovery. D0--D2 are baseline sector-zero detectors for fair ablation.
    if level == "D0":
        item = evaluations[0]
        selected = item if item["E_sig"] else None
    elif level == "D1":
        item = evaluations[0]
        selected = item if item["E_sig"] and item["E_partition"] else None
    elif level == "D2":
        item = evaluations[0]
        selected = item if item["E_sig"] and item["E_partition"] and item["E_deep"] and item["E_fat"] else None
    else:
        for item in evaluations:
            if item["E_partition"] and item["E_fat"] and (item["E_sig"] or item["E_deep"]):
                selected = item
                break

    return {
        "detected": selected is not None,
        "tool": tool if selected is not None else None,
        "base_sector": selected["base"] if selected is not None else None,
        "evidence": {
            "total_sectors": total_sectors,
            "buffer_sectors": len(buf) // SECTOR_SIZE,
            "base_candidates": [item["base"] for item in evaluations],
            "evaluations": evaluations,
            "decision_level": level,
        },
    }
