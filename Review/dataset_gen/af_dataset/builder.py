"""Synthetic negative media used to measure E1 false-positive behaviour."""

from __future__ import annotations

from .structures import BOOT_SIGNATURE_OFFSET, SECTOR_SIZE, SIGNATURE_OFFSET


def _boot_sector(label: bytes) -> bytes:
    buf = bytearray(8 * SECTOR_SIZE)
    buf[3 : 3 + len(label)] = label
    buf[BOOT_SIGNATURE_OFFSET : BOOT_SIGNATURE_OFFSET + 2] = b"\x55\xaa"
    return bytes(buf)


def build_negative(total_sectors: int) -> list[dict[str, object]]:
    """Build stable FAT/NTFS/exFAT and FBBF-like negative fixtures.

    The caller supplies the real image size so all detector range checks run
    against the same sector count used for that image's positive cases.
    """
    fixtures: list[dict[str, object]] = []
    for name, label in (("N01_FAT32", b"MSDOS5.0"), ("N02_NTFS", b"NTFS    "), ("N03_exFAT", b"EXFAT   ")):
        fixtures.append({"name": name, "buffer": _boot_sector(label), "total_sectors": total_sectors})

    for index in range(4, 10):
        buf = bytearray(_boot_sector(b"NORMAL  "))
        if index in (5, 7):
            buf[BOOT_SIGNATURE_OFFSET : BOOT_SIGNATURE_OFFSET + 2] = b"\x00\x00"
        if index in (6, 8):
            buf[0x1B4 : 0x1B8] = b"FBB\x00"
        fixtures.append({"name": f"N{index:02d}_Malformed", "buffer": bytes(buf), "total_sectors": total_sectors})

    collision = bytearray(_boot_sector(b"COLLIDE "))
    collision[SIGNATURE_OFFSET : SIGNATURE_OFFSET + 4] = b"FBBF"
    fixtures.append({"name": "N10_SignatureCollision", "buffer": bytes(collision), "total_sectors": total_sectors})
    return fixtures
