import csv
from datetime import datetime

from usb_unshortcut import report as rp
from usb_unshortcut.scanner import scan

WHEN = datetime(2026, 12, 3, 10, 0, 0)


def test_counts_and_rows(infected_usb, backend):
    r = scan(infected_usb, backend)
    assert rp.card_counts(r) == {rp.KIND_LNK: 2, rp.KIND_PAYLOAD: 2, rp.KIND_CONTAINER: 0, rp.KIND_HIDDEN: 2}
    assert len(rp.report_rows(r)) == 6


def test_format_text(infected_usb, backend):
    text = rp.format_text(scan(infected_usb, backend), WHEN)
    assert "판정      : 바로가기 바이러스 흔적 발견" in text
    assert "2026-12-03 10:00:00" in text
    assert "문서.lnk" in text and "악성 바로가기: 2개" in text


def test_save_csv_and_txt(infected_usb, backend, tmp_path):
    r = scan(infected_usb, backend)
    rp.save(r, tmp_path / "a.csv")
    raw = (tmp_path / "a.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")  # 엑셀용 BOM
    rows = list(csv.reader(raw.decode("utf-8-sig").splitlines()))
    assert rows[0] == ["구분", "경로", "내용"] and len(rows) == 7
    rp.save(r, tmp_path / "a.txt", WHEN)
    assert "검사 결과" in (tmp_path / "a.txt").read_text(encoding="utf-8-sig")
