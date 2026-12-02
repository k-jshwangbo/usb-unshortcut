"""Windows 쪽 편의 기능: 이동식 드라이브 판별, 안전하게 제거, Windows 보안 열기."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import webbrowser
from pathlib import Path

DRIVE_REMOVABLE = 2
CREATE_NO_WINDOW = 0x08000000
_DRIVE_ROOT = re.compile(r"^[A-Za-z]:\\?$")


def drive_root(path: Path) -> str:
    """'G:\\some\\dir' → 'G:\\'. 드라이브 문자가 없으면 빈 문자열."""
    m = re.match(r"^([A-Za-z]:)(?:[\\/]|$)", str(path))
    return m.group(1) + "\\" if m else ""


def is_drive_root(path: Path) -> bool:
    return bool(_DRIVE_ROOT.match(str(path)))


def is_removable(path: Path) -> bool:
    if sys.platform != "win32":
        return False
    root = drive_root(path)
    if not root:
        return False
    try:
        import ctypes

        return ctypes.windll.kernel32.GetDriveTypeW(root) == DRIVE_REMOVABLE
    except Exception:
        return False


def eject(path: Path) -> bool:
    """탐색기의 '꺼내기'와 같은 방법으로 이동식 드라이브를 안전하게 제거한다.

    요청만 보내고 바로 돌아온다. 실제로 빠졌는지는 drive_present()로 확인한다.
    """
    root = drive_root(path)
    if sys.platform != "win32" or not root or not _DRIVE_ROOT.match(root):
        return False
    script = (
        "$d=(New-Object -ComObject Shell.Application).Namespace(17).ParseName('%s');"
        "if($d){$d.InvokeVerb('Eject'); Start-Sleep -Milliseconds 1500}" % root
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=os.environ.get("SystemRoot", "C:\\"),  # USB를 작업 폴더로 잡지 않도록
        )
        return True
    except OSError:
        return False


def drive_present(path: Path) -> bool:
    root = drive_root(path) or str(path)
    return os.path.exists(root)


def open_windows_security() -> bool:
    """Windows 보안의 '바이러스 및 위협 방지' 화면을 연다."""
    if sys.platform != "win32":
        return False
    for uri in ("windowsdefender://threat", "ms-settings:windowsdefender"):
        try:
            os.startfile(uri)  # type: ignore[attr-defined]
            return True
        except OSError:
            continue
    return False


def open_url(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:
        pass
