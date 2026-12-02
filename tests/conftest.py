from pathlib import Path

import pytest

from usb_unshortcut.attrs import MemoryBackend
from usb_unshortcut.lnk import build_lnk


@pytest.fixture
def backend():
    return MemoryBackend()


@pytest.fixture
def infected_usb(tmp_path: Path, backend: MemoryBackend):
    """전형적인 바로가기 바이러스 감염 상태의 USB를 재현한다."""
    root = tmp_path / "usb"
    root.mkdir()

    # 원본 폴더/파일 - 숨김+시스템
    docs = root / "문서"
    docs.mkdir()
    (docs / "보고서.hwp").write_bytes(b"hwp")
    backend.hide(docs)
    photo = root / "photo.jpg"
    photo.write_bytes(b"jpg")
    backend.hide(photo)

    # 악성 스크립트(숨김)
    payload = root / "a1b2c3.vbs"
    payload.write_text("WScript.Echo 1")
    backend.hide(payload)

    # 가짜 바로가기
    args = '/c start a1b2c3.vbs & start explorer "문서" & exit'
    (root / "문서.lnk").write_bytes(
        build_lnk(r"C:\Windows\System32\cmd.exe", arguments=args,
                  icon_location=r"%SystemRoot%\System32\shell32.dll")
    )
    (root / "photo.jpg.lnk").write_bytes(
        build_lnk(r"C:\Windows\System32\cmd.exe", arguments="/c start a1b2c3.vbs & photo.jpg")
    )

    # autorun.inf
    (root / "autorun.inf").write_text("[autorun]\nopen=wscript a1b2c3.vbs\n")

    # 정상 파일
    (root / "readme.txt").write_text("hello")
    return root
