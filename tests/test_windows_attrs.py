"""실제 Windows 파일 속성으로 하는 통합 테스트(Windows CI에서만 실행)."""

import sys

import pytest

from usb_unshortcut.lnk import build_lnk

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows 전용")


def test_real_attributes_roundtrip(tmp_path):
    from usb_unshortcut.attrs import WindowsBackend
    from usb_unshortcut.cleaner import clean
    from usb_unshortcut.scanner import scan

    be = WindowsBackend()
    root = tmp_path / "usb"
    root.mkdir()
    docs = root / "문서"
    docs.mkdir()
    (docs / "a.txt").write_text("a")
    be.set(docs, 0x2 | 0x4 | 0x1)
    assert be.is_hidden(docs)

    (root / "문서.lnk").write_bytes(
        build_lnk(r"C:\Windows\System32\cmd.exe", arguments="/c start x.vbs")
    )
    (root / "x.vbs").write_text("")
    be.set(root / "x.vbs", 0x2 | 0x4)

    r = scan(root, be)
    assert [p.name for p in r.hidden_items] == ["문서"]
    res = clean(r, be)
    assert not res.errors
    assert not be.is_hidden(docs)
    assert not (root / "x.vbs").exists()
    assert scan(root, be).clean
