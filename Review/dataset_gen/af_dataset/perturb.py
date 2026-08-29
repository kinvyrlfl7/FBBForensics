"""Deterministic in-memory perturbations used by the E1 experiment."""

from __future__ import annotations

import random

from .structures import (
    COUNTER_OFFSET,
    COUNTER_SECTORS,
    SECTOR_SIZE,
    SIGNATURE_OFFSET,
    SUB_MBR_FILE_LIST_SIZE_OFFSET,
    SUB_MBR_MBR_TO_PRIMARY_OFFSET,
    SUB_MBR_SECTOR,
    SUB_MBR_VERSION_OFFSET,
)

FUNCTION_PRESERVING = "(i)"
NON_TARGET = "(ii)"


def _zero(buf: bytearray, offset: int, length: int) -> None:
    if offset < len(buf):
        buf[offset : min(len(buf), offset + length)] = b"\x00" * min(length, len(buf) - offset)


def _a1(buf: bytearray) -> None:
    buf[SIGNATURE_OFFSET] ^= 0x01


def _a2(buf: bytearray) -> None:
    _zero(buf, SIGNATURE_OFFSET, 4)


def _a3(buf: bytearray) -> None:
    # Break the sequential counter without touching the Sub-MBR semantics.
    sector = COUNTER_SECTORS // 4
    offset = sector * SECTOR_SIZE + COUNTER_OFFSET
    buf[offset : offset + 2] = (0xFFFF).to_bytes(2, "little")


def _a4(buf: bytearray) -> None:
    start = SUB_MBR_SECTOR * SECTOR_SIZE
    _zero(buf, start + SUB_MBR_VERSION_OFFSET, 2)
    _zero(buf, start + SUB_MBR_FILE_LIST_SIZE_OFFSET, 2)
    _zero(buf, start + SUB_MBR_MBR_TO_PRIMARY_OFFSET, 2)


def _a5(buf: bytearray, total_sectors: int) -> tuple[bytes, int]:
    shift_sectors = 2
    return (b"\x00" * (shift_sectors * SECTOR_SIZE) + bytes(buf), total_sectors + shift_sectors)


def _a6(buf: bytearray) -> None:
    # Preserve sectors 0..64, which are necessary for a still-functional
    # FbinstTool layout. Randomly remove 10% of the remaining metadata area.
    first_sector = SUB_MBR_SECTOR + 1
    last_sector = min(1000, len(buf) // SECTOR_SIZE - 1)
    if last_sector < first_sector:
        return
    candidates = list(range(first_sector, last_sector + 1))
    rng = random.Random(20260729)
    for sector in rng.sample(candidates, max(1, len(candidates) // 10)):
        _zero(buf, sector * SECTOR_SIZE, SECTOR_SIZE)


def apply_perturbation(buf: bytes, total_sectors: int, name: str) -> tuple[bytes, int, str]:
    """Return a modified copy, effective sector count, and experiment label."""
    work = bytearray(buf)
    if name == "clean":
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A1":
        _a1(work)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A2":
        _a2(work)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A3":
        _a3(work)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A4":
        _a4(work)
        return bytes(work), total_sectors, NON_TARGET
    if name == "A5":
        shifted, shifted_total = _a5(work, total_sectors)
        return shifted, shifted_total, FUNCTION_PRESERVING
    if name == "A6":
        _a6(work)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A2A4":
        _a2(work)
        _a4(work)
        return bytes(work), total_sectors, NON_TARGET
    raise ValueError(f"Unknown E1 perturbation: {name}")
