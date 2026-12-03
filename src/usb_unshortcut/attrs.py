"""Windows 파일 속성(숨김/시스템/읽기전용) 읽기·해제.

Windows가 아닌 환경에서는 속성을 읽을 수 없으므로 None을 돌려주고,
해제 요청은 아무 것도 하지 않는다(테스트에서는 백엔드를 교체해 쓴다).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

FILE_ATTRIBUTE_READONLY = 0x1
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_DIRECTORY = 0x10
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

HIDE_MASK = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY


class AttributeBackend:
    """속성 조작 인터페이스."""

    def get(self, path: Path) -> Optional[int]:
        raise NotImplementedError

    def set(self, path: Path, attrs: int) -> None:
        raise NotImplementedError

    def from_entry(self, entry: "os.DirEntry") -> Optional[int]:
        """폴더를 읽으며 받은 항목(os.scandir)의 속성. 가능하면 추가 시스템 호출 없이 얻는다."""
        return self.get(Path(entry.path))

    def is_hidden(self, path: Path) -> bool:
        a = self.get(path)
        return a is not None and bool(a & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))

    def unhide(self, path: Path) -> bool:
        """숨김/시스템/읽기전용 속성을 지운다. 변경했으면 True."""
        a = self.get(path)
        if a is None or not (a & HIDE_MASK):
            return False
        self.set(path, a & ~HIDE_MASK)
        return True


class WindowsBackend(AttributeBackend):
    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._get = k32.GetFileAttributesW
        self._get.argtypes = [wintypes.LPCWSTR]
        self._get.restype = wintypes.DWORD
        self._set = k32.SetFileAttributesW
        self._set.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        self._set.restype = wintypes.BOOL
        self._ctypes = ctypes

    @staticmethod
    def _long(path: Path) -> str:
        p = os.path.abspath(str(path))
        if not p.startswith("\\\\?\\") and len(p) >= 240:
            p = "\\\\?\\" + p
        return p

    def from_entry(self, entry: "os.DirEntry") -> Optional[int]:
        # Windows의 scandir는 폴더를 읽을 때 속성까지 받아 두므로 파일마다 다시 묻지 않아도 된다
        return entry.stat(follow_symlinks=False).st_file_attributes

    def get(self, path: Path) -> Optional[int]:
        a = self._get(self._long(path))
        if a == INVALID_FILE_ATTRIBUTES:
            return None
        return int(a)

    def set(self, path: Path, attrs: int) -> None:
        # FILE_ATTRIBUTE_DIRECTORY 비트는 Set 시 무시되지만 명시적으로 제거
        attrs &= ~FILE_ATTRIBUTE_DIRECTORY
        if attrs == 0:
            attrs = 0x80  # FILE_ATTRIBUTE_NORMAL
        if not self._set(self._long(path), attrs):
            err = self._ctypes.get_last_error()
            raise OSError(err, f"SetFileAttributesW 실패: {path}")


class NullBackend(AttributeBackend):
    """속성을 지원하지 않는 OS용."""

    def get(self, path: Path) -> Optional[int]:
        st = os.stat(path, follow_symlinks=False)
        return getattr(st, "st_file_attributes", None)

    def from_entry(self, entry: "os.DirEntry") -> Optional[int]:
        return getattr(entry.stat(follow_symlinks=False), "st_file_attributes", None)

    def set(self, path: Path, attrs: int) -> None:
        pass


class MemoryBackend(AttributeBackend):
    """테스트용: 경로별 속성을 메모리에 보관."""

    def __init__(self) -> None:
        self.attrs: dict = {}

    def _key(self, path: Path) -> str:
        return os.path.normcase(os.path.abspath(str(path)))

    def get(self, path: Path) -> Optional[int]:
        if not os.path.lexists(path):
            return None
        return self.attrs.get(self._key(path), 0)

    def from_entry(self, entry: "os.DirEntry") -> Optional[int]:
        return self.attrs.get(self._key(entry.path), 0)

    def set(self, path: Path, attrs: int) -> None:
        self.attrs[self._key(path)] = attrs

    def hide(self, path: Path) -> None:
        self.set(path, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)


def default_backend() -> AttributeBackend:
    if sys.platform == "win32":
        return WindowsBackend()
    return NullBackend()
