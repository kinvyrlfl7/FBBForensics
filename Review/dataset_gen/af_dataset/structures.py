"""FbinstTool layout constants shared by the E1 generator and detector."""

from __future__ import annotations

from dataclasses import dataclass

SECTOR_SIZE = 512
SIGNATURE_OFFSET = 0x1B4
COUNTER_OFFSET = 0x1AE
BOOT_SIGNATURE_OFFSET = 0x1FE
SUB_MBR_SECTOR = 64
SUB_MBR_VERSION_OFFSET = 0x04
SUB_MBR_USEDFL_OFFSET = 0x06
SUB_MBR_FILE_LIST_SIZE_OFFSET = 0x08
SUB_MBR_MBR_TO_PRIMARY_OFFSET = 0x0A
SUB_MBR_EXTENDED_SIZE_OFFSET = 0x0C
SUPPORTED_VERSIONS = frozenset((0x0601, 0x0701))
COUNTER_SECTORS = 64
PATTERN_SECTORS = 32


def read_u16_le(buf: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 2 > len(buf):
        return None
    return int.from_bytes(buf[offset : offset + 2], "little")


@dataclass(frozen=True)
class SubMbrFields:
    version: int | None
    used_file_list: int | None
    file_list_size: int | None
    mbr_to_primary: int | None
    extended_size: int | None


def read_sub_mbr(buf: bytes, base_sector: int) -> SubMbrFields:
    start = (base_sector + SUB_MBR_SECTOR) * SECTOR_SIZE
    return SubMbrFields(
        version=read_u16_le(buf, start + SUB_MBR_VERSION_OFFSET),
        used_file_list=read_u16_le(buf, start + SUB_MBR_USEDFL_OFFSET),
        file_list_size=read_u16_le(buf, start + SUB_MBR_FILE_LIST_SIZE_OFFSET),
        mbr_to_primary=read_u16_le(buf, start + SUB_MBR_MBR_TO_PRIMARY_OFFSET),
        extended_size=(
            int.from_bytes(buf[start + SUB_MBR_EXTENDED_SIZE_OFFSET : start + SUB_MBR_EXTENDED_SIZE_OFFSET + 4], "little")
            if start + SUB_MBR_EXTENDED_SIZE_OFFSET + 4 <= len(buf)
            else None
        ),
    )
