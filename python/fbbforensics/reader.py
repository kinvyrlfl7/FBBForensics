"""Read-only random-access evidence readers for raw and E01 images."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol


class EvidenceReader(Protocol):
    """Minimal random-access interface used by the analyzer."""

    @property
    def size(self) -> int: ...

    @property
    def backend_name(self) -> str: ...

    def read_at(self, offset: int, size: int) -> bytes: ...

    def close(self) -> None: ...


class RawEvidenceReader:
    """Uses binary read mode only, including for Windows physical-drive paths."""

    backend_name = "raw"

    def __init__(self, source: str) -> None:
        self._file = open(source, "rb", buffering=0)
        self._file.seek(0, 2)
        self._size = self._file.tell()

    @property
    def size(self) -> int:
        return self._size

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self._size:
            raise ValueError(f"Read outside evidence range: offset={offset}, size={size}")
        self._file.seek(offset)
        data = self._file.read(size)
        if len(data) != size:
            raise OSError(f"Short read at offset {offset}: requested {size}, got {len(data)}")
        return data

    def close(self) -> None:
        self._file.close()


class EwfEvidenceReader:
    """Reads E01 segment sets with the optional native pyewf module."""

    backend_name = "libewf/pyewf"

    def __init__(self, source: str) -> None:
        try:
            import pyewf  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "E01 support requires pyewf. Install it with: py -3.13 -m pip install pyewf"
            ) from exc

        source_path = Path(source)
        names = pyewf.glob(str(source_path))
        if not names:
            # Some pyewf builds return no glob match for a one-segment E01.
            names = [str(source_path)]
        self._handle = pyewf.handle()
        self._handle.open(names)
        self._size = int(self._handle.get_media_size())

    @property
    def size(self) -> int:
        return self._size

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self._size:
            raise ValueError(f"Read outside E01 range: offset={offset}, size={size}")
        self._handle.seek(offset)
        data = self._handle.read(size)
        if len(data) != size:
            raise OSError(f"Short E01 read at offset {offset}: requested {size}, got {len(data)}")
        return data

    def close(self) -> None:
        self._handle.close()


def open_evidence(source: str) -> EvidenceReader:
    """Open evidence without any write capability."""

    if Path(source).suffix.lower() in {".e01", ".ex01", ".s01"}:
        return EwfEvidenceReader(source)
    return RawEvidenceReader(source)
