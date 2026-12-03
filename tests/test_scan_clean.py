from datetime import datetime
from pathlib import Path

from usb_unshortcut.cleaner import QUARANTINE_DIR, clean
from usb_unshortcut.cli import main
from usb_unshortcut.lnk import build_lnk
from usb_unshortcut.scanner import is_invisible_name, scan

NOW = datetime(2026, 12, 2, 12, 0, 0)


def names(findings):
    return sorted(f.path.name for f in findings)


def test_scan_detects_infection(infected_usb, backend):
    r = scan(infected_usb, backend)
    assert names(r.malicious_lnks) == ["photo.jpg.lnk", "문서.lnk"]
    assert names(r.autoruns) == ["autorun.inf"]
    assert names(r.payloads) == ["a1b2c3.vbs"]
    assert sorted(p.name for p in r.hidden_items) == ["photo.jpg", "문서"]
    assert r.infected


def test_scan_is_read_only(infected_usb, backend):
    before = sorted(p.name for p in infected_usb.rglob("*"))
    scan(infected_usb, backend)
    assert sorted(p.name for p in infected_usb.rglob("*")) == before


def test_clean_restores_and_quarantines(infected_usb, backend):
    r = scan(infected_usb, backend)
    res = clean(r, backend, now=NOW)
    assert not res.errors

    # 원본은 그대로, 숨김 해제됨
    assert (infected_usb / "문서" / "보고서.hwp").read_bytes() == b"hwp"
    assert not backend.is_hidden(infected_usb / "문서")
    assert not backend.is_hidden(infected_usb / "photo.jpg")

    # 악성 파일은 루트에서 사라지고 격리 폴더에 있음
    for n in ("문서.lnk", "photo.jpg.lnk", "autorun.inf", "a1b2c3.vbs"):
        assert not (infected_usb / n).exists()
    q = infected_usb / QUARANTINE_DIR / "20261202-120000"
    assert (q / "a1b2c3.vbs.quarantined").read_text() == "WScript.Echo 1"
    assert (q / "report.txt").exists()

    # 정상 파일은 건드리지 않음
    assert (infected_usb / "readme.txt").read_text() == "hello"

    # 다시 검사하면 깨끗함
    assert scan(infected_usb, backend).clean


def test_dry_run_changes_nothing(infected_usb, backend):
    before = sorted(str(p) for p in infected_usb.rglob("*"))
    r = scan(infected_usb, backend)
    res = clean(r, backend, dry_run=True, now=NOW)
    assert len(res.quarantined) == 4
    assert sorted(str(p) for p in infected_usb.rglob("*")) == before
    assert backend.is_hidden(infected_usb / "문서")


def test_invisible_container_is_emptied(tmp_path, backend):
    root = tmp_path / "usb"
    root.mkdir()
    box = root / "\u00a0"
    box.mkdir()
    backend.hide(box)
    (box / "과제").mkdir()
    (box / "과제" / "a.docx").write_bytes(b"d")
    (box / "desktop.ini").write_text("[.ShellClassInfo]")
    (root / "readme.txt").write_text("x")
    (box / "readme.txt").write_text("from box")
    (root / "USB.lnk").write_bytes(
        build_lnk(r"C:\Windows\System32\rundll32.exe", arguments=r"~$WQKD.FAT32,_ldr@16")
    )
    (root / "~$WQKD.FAT32").write_bytes(b"MZ")

    r = scan(root, backend)
    assert r.containers == [box]
    assert "desktop.ini" in names(r.payloads)
    assert "~$WQKD.FAT32" in names(r.payloads)

    res = clean(r, backend, now=NOW)
    assert not res.errors
    assert not box.exists()
    assert (root / "과제" / "a.docx").read_bytes() == b"d"
    assert (root / "readme.txt").read_text() == "x"
    assert (root / "readme (복구됨).txt").read_text() == "from box"
    assert not (root / "desktop.ini").exists()
    assert not (root / "~$WQKD.FAT32").exists()


def test_legit_shortcut_is_kept(tmp_path, backend):
    root = tmp_path / "usb"
    root.mkdir()
    (root / "보고서.lnk").write_bytes(build_lnk(r"E:\문서\보고서.hwp"))
    r = scan(root, backend)
    assert r.clean


def test_autorun_folder_vaccine_is_kept(tmp_path, backend):
    root = tmp_path / "usb"
    root.mkdir()
    (root / "autorun.inf").mkdir()
    backend.hide(root / "autorun.inf")
    r = scan(root, backend)
    assert not r.autoruns


def test_protected_folders_untouched(tmp_path, backend):
    root = tmp_path / "usb"
    root.mkdir()
    svi = root / "System Volume Information"
    svi.mkdir()
    backend.hide(svi)
    (svi / "x.vbs").write_text("")
    r = scan(root, backend)
    assert r.clean


def test_payload_outside_drive_not_touched(tmp_path, backend):
    outside = tmp_path / "evil.vbs"
    outside.write_text("")
    root = tmp_path / "usb"
    root.mkdir()
    (root / "a.lnk").write_bytes(
        build_lnk(r"C:\Windows\System32\wscript.exe", arguments=r"..\evil.vbs")
    )
    r = scan(root, backend)
    assert names(r.malicious_lnks) == ["a.lnk"]
    assert r.payloads == []


def test_invisible_name():
    assert is_invisible_name("\u00a0")
    assert is_invisible_name(" ")
    assert is_invisible_name("\uf029")
    assert is_invisible_name("\u3164")
    assert not is_invisible_name("_")
    assert not is_invisible_name("문서")
    assert not is_invisible_name("")


def test_cli_scan_and_clean(infected_usb, backend, capsys):
    assert main(["scan", str(infected_usb), "--force"], backend=backend) == 0
    out = capsys.readouterr().out
    assert "악성 바로가기 2개" in out
    assert main(["clean", str(infected_usb), "--yes", "--force"], backend=backend) == 0
    assert scan(infected_usb, backend).clean


def test_cli_missing_path(tmp_path, backend):
    assert main(["scan", str(tmp_path / "nope")], backend=backend) == 2


def test_cli_refuses_system_drive(infected_usb, backend, monkeypatch):
    import usb_unshortcut.cli as cli
    monkeypatch.setattr(cli, "_is_system_drive", lambda p: True)
    assert main(["clean", str(infected_usb), "--yes"], backend=backend) == 2
    assert (infected_usb / "autorun.inf").exists()


def test_describe_oserror():
    from usb_unshortcut.scanner import describe_oserror

    e = OSError(22, "x")
    e.winerror = 225
    assert "백신" in describe_oserror(e)
    assert "접근이 거부" in describe_oserror(PermissionError(13, "denied"))
    assert describe_oserror(OSError(2, "nope")) == str(OSError(2, "nope"))


def test_scan_reports_progress_in_phase_order(infected_usb, backend):
    seen = []
    scan(infected_usb, backend, progress=lambda ph, d, t, p: seen.append((ph, d, t)))
    phases = [s[0] for s in seen]
    # 단계는 walk(목록·크기·속성 한 번에) → lnk 순서로만 진행
    order = [ph for i, ph in enumerate(phases) if i == 0 or phases[i - 1] != ph]
    assert order == ["walk", "lnk"]
    assert max(d for ph, d, _ in seen if ph == "walk") == len(list(infected_usb.rglob("*")))
    assert ("lnk", 2, 2) in seen


def test_scan_can_be_cancelled(infected_usb, backend):
    import pytest

    from usb_unshortcut.scanner import ScanCancelled

    for stop_at in ("walk", "lnk"):
        def stop(ph, d, t, p, stop_at=stop_at):
            if ph == stop_at:
                raise ScanCancelled()

        with pytest.raises(ScanCancelled):
            scan(infected_usb, backend, progress=stop)


def test_quick_prefilter_skips_benign_shortcuts(tmp_path, backend, monkeypatch):
    """정상 바로가기는 정밀 분석 없이 넘어가고, 악성은 그대로 잡힌다."""
    from usb_unshortcut import scanner
    from usb_unshortcut.lnk import build_lnk

    root = tmp_path / "usb"
    root.mkdir()
    for i in range(5):
        (root / f"정상{i}.lnk").write_bytes(build_lnk(rf"D:\문서\보고서{i}.hwp"))
    (root / "evil.lnk").write_bytes(build_lnk(r"C:\Windows\System32\cmd.exe", arguments="/c start x.vbs"))
    parsed = []
    real = scanner.parse_bytes
    monkeypatch.setattr(scanner, "parse_bytes", lambda d: parsed.append(1) or real(d))
    r = scan(root, backend)
    assert names(r.malicious_lnks) == ["evil.lnk"]
    assert len(parsed) == 1


def test_scan_uses_directory_entry_attributes(infected_usb, backend, monkeypatch):
    """숨김 속성은 폴더를 읽을 때 받은 정보로 판단한다(파일마다 다시 묻지 않는다)."""
    calls = []
    monkeypatch.setattr(backend, "get", lambda p: calls.append(p) or 0)
    r = scan(infected_usb, backend)
    assert not calls
    assert sorted(p.name for p in r.hidden_items) == ["photo.jpg", "문서"]


def test_clean_reports_progress(infected_usb, backend):
    r = scan(infected_usb, backend)
    seen = []
    clean(r, backend, dry_run=True, now=NOW, progress=lambda ph, d, t, p: seen.append((ph, d, t)))
    total = len(r.to_quarantine) + len(r.hidden_items) + len(r.containers)
    assert seen[-1] == ("clean", total, total)
    assert all(ph == "clean" for ph, _, _ in seen)


def test_normally_hidden_items_are_excluded_by_default(tmp_path, backend):
    root = tmp_path / "usb"
    root.mkdir()
    for name in ("desktop.ini", "Thumbs.db", "~$보고서.docx", "._photo.jpg"):
        (root / name).write_text("x")
        backend.hide(root / name)
    git = root / "project" / ".git"
    (git / "objects").mkdir(parents=True)
    backend.hide(git)
    backend.hide(git / "objects")
    docs = root / "문서"
    docs.mkdir()
    backend.hide(docs)  # 바이러스가 숨긴 사용자 폴더

    r = scan(root, backend)
    assert [p.name for p in r.hidden_items] == ["문서"]
    assert len(r.excluded_hidden) == 6

    r2 = scan(root, backend, include_normal_hidden=True)
    assert len(r2.hidden_items) == 7 and not r2.excluded_hidden


def test_hidden_payload_with_office_lock_prefix_still_flagged(tmp_path, backend):
    # Gamarue 계열은 ~$로 시작하는 숨김 실행 파일을 쓴다: 제외 목록에 걸리면 안 된다
    root = tmp_path / "usb"
    root.mkdir()
    (root / "~$WQKD.FAT32").write_bytes(b"MZ")
    backend.hide(root / "~$WQKD.FAT32")
    r = scan(root, backend)
    assert names(r.payloads) == ["~$WQKD.FAT32"]


def test_cli_save_and_quarantine_roundtrip(infected_usb, backend, tmp_path, capsys, monkeypatch):
    out = tmp_path / "result.csv"
    assert main(["scan", str(infected_usb), "--force", "--save", str(out)], backend=backend) == 0
    assert out.read_text(encoding="utf-8-sig").startswith("구분,경로,내용")
    assert main(["clean", str(infected_usb), "--yes", "--force"], backend=backend) == 0
    capsys.readouterr()
    assert main(["quarantine", "list", str(infected_usb)], backend=backend) == 0
    listing = capsys.readouterr().out
    assert "문서.lnk" in listing and "  1." in listing
    assert main(["quarantine", "restore", str(infected_usb), "-i", "99", "-y"], backend=backend) == 2
    assert main(["quarantine", "restore", str(infected_usb), "--all", "-y"], backend=backend) == 0
    assert (infected_usb / "문서.lnk").exists()
