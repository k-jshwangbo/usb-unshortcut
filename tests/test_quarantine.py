import json
from datetime import datetime

from usb_unshortcut.cleaner import QUARANTINE_DIR, clean
from usb_unshortcut.quarantine import has_items, list_items, restore
from usb_unshortcut.scanner import scan

NOW = datetime(2026, 12, 3, 10, 15, 0)


def test_manifest_and_list(infected_usb, backend):
    clean(scan(infected_usb, backend), backend, now=NOW)
    qdir = infected_usb / QUARANTINE_DIR / "20261203-101500"
    data = json.loads((qdir / "manifest.json").read_text(encoding="utf-8"))
    assert {e["original"] for e in data["items"]} == {"문서.lnk", "photo.jpg.lnk", "autorun.inf", "a1b2c3.vbs"}

    items = list_items(infected_usb)
    assert len(items) == 4 and has_items(infected_usb)
    by_name = {i.original_rel: i for i in items}
    assert by_name["문서.lnk"].kind_label == "악성 바로가기"
    assert by_name["autorun.inf"].kind == "autorun"
    assert by_name["a1b2c3.vbs"].when == "2026-12-03 10:15"
    assert "cmd.exe" in by_name["문서.lnk"].reason


def test_restore_one_and_all(infected_usb, backend):
    clean(scan(infected_usb, backend), backend, now=NOW)
    items = {i.original_rel: i for i in list_items(infected_usb)}

    res = restore([items["a1b2c3.vbs"]])
    assert not res.errors
    assert (infected_usb / "a1b2c3.vbs").read_text() == "WScript.Echo 1"
    assert len(list_items(infected_usb)) == 3
    data = json.loads(next((infected_usb / QUARANTINE_DIR).glob("*/manifest.json")).read_text(encoding="utf-8"))
    assert len(data["items"]) == 3

    # 같은 이름이 이미 있으면 덮어쓰지 않고 '(복원됨)'을 붙인다
    (infected_usb / "autorun.inf").write_text("new")
    res = restore(list_items(infected_usb))
    assert not res.errors
    assert (infected_usb / "autorun.inf").read_text() == "new"
    assert (infected_usb / "autorun (복원됨).inf").exists()
    assert (infected_usb / "문서.lnk").exists()
    # 모두 복원하면 격리 폴더도 정리된다
    assert not (infected_usb / QUARANTINE_DIR).exists()
    assert not has_items(infected_usb)


def test_legacy_session_without_manifest(tmp_path):
    root = tmp_path / "usb"
    q = root / QUARANTINE_DIR / "20261201-090000" / "sub"
    q.mkdir(parents=True)
    (q / "evil.vbs.quarantined").write_text("x")
    items = list_items(root)
    assert [i.original_rel for i in items] == ["sub/evil.vbs"]
    restore(items)
    assert (root / "sub" / "evil.vbs").exists()


def test_list_items_empty(tmp_path):
    assert list_items(tmp_path) == []
    assert not has_items(tmp_path)
