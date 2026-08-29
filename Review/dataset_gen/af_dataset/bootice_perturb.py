"""Bootice wrappers for the E1 A1--A6 and A2A4 in-memory perturbations."""

from __future__ import annotations

import random

from .structures import SECTOR_SIZE

FUNCTION_PRESERVING = "(i)"
NON_TARGET = "(ii)"
_MARKER_OFFSET = 0x47
_COUNTER_OFFSET = 0x1BC
_DISTANCE_OFFSET = 0x1C
_CUSTOM_SECTOR = 96
_VBR_SECTOR = 63


def _zero(buf: bytearray, offset: int, size: int) -> None:
    if offset < len(buf):
        end = min(len(buf), offset + size)
        buf[offset:end] = b"\x00" * (end - offset)


def _sector(sector: int) -> int:
    return sector * SECTOR_SIZE


def apply_perturbation(buf: bytes, total_sectors: int, name: str) -> tuple[bytes, int, str]:
    work = bytearray(buf)
    if name == "clean":
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A1":
        work[_MARKER_OFFSET] ^= 0x01
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A2":
        _zero(work, _MARKER_OFFSET, 4)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A3":
        # Break both independent Bootice monotonic sequences in all 63 MBRs.
        for sector in range(63):
            offset = _sector(sector)
            _zero(work, offset + _COUNTER_OFFSET, 1)
            _zero(work, offset + _DISTANCE_OFFSET, 2)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A4":
        # Wipe the Custom Sector partition entry and VBR#1 Reserved field.
        _zero(work, _sector(_CUSTOM_SECTOR) + 0x1EE, 16)
        _zero(work, _sector(_VBR_SECTOR) + 0x0E, 2)
        return bytes(work), total_sectors, NON_TARGET
    if name == "A5":
        return b"\x00" * (2 * SECTOR_SIZE) + bytes(work), total_sectors + 2, FUNCTION_PRESERVING
    if name == "A6":
        candidates = list(range(0, min(1000, len(work) // SECTOR_SIZE - 1) + 1))
        rng = random.Random(20260729)
        for sector in rng.sample(candidates, max(1, len(candidates) // 10)):
            _zero(work, _sector(sector), SECTOR_SIZE)
        return bytes(work), total_sectors, FUNCTION_PRESERVING
    if name == "A2A4":
        without_signature, _, _ = apply_perturbation(bytes(work), total_sectors, "A2")
        return apply_perturbation(without_signature, total_sectors, "A4")
    raise ValueError(f"Unknown E1 perturbation: {name}")
