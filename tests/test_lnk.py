import pytest

from usb_unshortcut.lnk import LnkParseError, build_lnk, parse_bytes


def test_roundtrip_fields():
    data = build_lnk(
        r"C:\Windows\System32\cmd.exe",
        arguments="/c start x.vbs",
        icon_location=r"%SystemRoot%\System32\shell32.dll",
        relative_path=r"..\Windows\System32\cmd.exe",
        working_dir=r"C:\Windows",
    )
    info = parse_bytes(data)
    assert info.local_base_path == r"C:\Windows\System32\cmd.exe"
    assert info.arguments == "/c start x.vbs"
    assert info.icon_location == r"%SystemRoot%\System32\shell32.dll"
    assert info.relative_path == r"..\Windows\System32\cmd.exe"
    assert info.working_dir == r"C:\Windows"
    assert info.target == r"C:\Windows\System32\cmd.exe"


def test_unicode_target():
    info = parse_bytes(build_lnk(r"E:\문서\보고서.hwp"))
    assert info.local_base_path == r"E:\문서\보고서.hwp"


def test_rejects_non_lnk():
    with pytest.raises(LnkParseError):
        parse_bytes(b"not a shortcut" * 10)


def test_truncated_does_not_crash():
    data = build_lnk(r"C:\Windows\System32\cmd.exe", arguments="/c start evil.vbs")
    info = parse_bytes(data[:-30])
    # 구조 파싱이 중간에 끊겨도 raw 문자열로 판별 가능해야 함
    assert "cmd.exe" in info.all_text()
