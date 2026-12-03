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
    assert rows[0] == ["구분", "경로", "내용", "크기", "크기(바이트)", "파일 수"] and len(rows) == 7
    rp.save(r, tmp_path / "a.txt", WHEN)
    assert "검사 결과" in (tmp_path / "a.txt").read_text(encoding="utf-8-sig")


def test_format_size():
    assert rp.format_size(0) == "0 B"
    assert rp.format_size(1023) == "1,023 B"
    assert rp.format_size(1536) == "1.5 KB"
    assert rp.format_size(532 * 1024) == "532 KB"
    assert rp.format_size(int(1.2 * 1024 ** 2)) == "1.2 MB"
    assert rp.format_size(3 * 1024 ** 3) == "3.0 GB"
    assert rp.format_size(None) == "—"


def test_sizes_for_files_and_folders(tmp_path, backend):
    root = tmp_path / "usb"
    docs = root / "문서"
    (docs / "sub").mkdir(parents=True)
    (docs / "a.hwp").write_bytes(b"x" * 1000)
    (docs / "sub" / "b.pdf").write_bytes(b"y" * 3000)
    empty = root / "빈폴더"
    empty.mkdir()
    photo = root / "photo.jpg"
    photo.write_bytes(b"z" * 2048)
    for p in (docs, empty, photo):
        backend.hide(p)
    box = root / " "
    box.mkdir()
    backend.hide(box)
    (box / "c.txt").write_bytes(b"c" * 10)

    r = scan(root, backend)
    assert r.sizes[photo] == rp.ItemSize(2048)
    assert r.sizes[docs] == rp.ItemSize(4000, 2, is_dir=True)
    assert r.sizes[empty] == rp.ItemSize(0, 0, is_dir=True)
    assert r.sizes[box] == rp.ItemSize(10, 1, is_dir=True)

    texts = {e.path: e.size_text for e in rp.report_entries(r)}
    assert texts["photo.jpg"] == "2.0 KB"
    assert texts["문서"] == "2개 · 3.9 KB"
    assert texts["빈폴더"] == "빈 폴더"
    assert texts["(이름 없는 폴더)"] == "1개 · 10 B"
    assert "전체 크기" in rp.format_text(r)
