import os
import sys
import time

import pytest

tk = pytest.importorskip("tkinter")

from usb_unshortcut import gui  # noqa: E402
from usb_unshortcut.scanner import scan  # noqa: E402


def test_report_rows(infected_usb, backend):
    rows = gui.report_rows(scan(infected_usb, backend))
    kinds = [r[0] for r in rows]
    assert kinds.count(gui.KIND_LNK) == 2
    assert kinds.count(gui.KIND_AUTORUN) == 1
    assert kinds.count(gui.KIND_PAYLOAD) == 1
    assert kinds.count(gui.KIND_HIDDEN) == 2


def test_report_rows_invisible_container(tmp_path, backend):
    root = tmp_path / "usb"
    root.mkdir()
    box = root / "\u00a0"
    box.mkdir()
    backend.hide(box)
    rows = gui.report_rows(scan(root, backend))
    assert rows == [(gui.KIND_CONTAINER, "(이름 없는 폴더)", rows[0][2])]
    assert gui.card_counts(scan(root, backend))[gui.KIND_HIDDEN] == 0


def _make_root():
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
        pytest.skip("디스플레이 없음")
    try:
        root = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"Tk를 띄울 수 없음: {e}")
    root.withdraw()
    return root


def _pump(root, cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("시간 초과")


def test_gui_scan_and_clean(infected_usb, backend, monkeypatch):
    monkeypatch.setattr(gui, "_is_system_drive", lambda p: False)
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: True)
    shown = []
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **k: shown.append(a))
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a, **k: shown.append(a))

    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        app.drive_var.set(str(infected_usb))
        app.start_scan()
        _pump(root, lambda: app.report is not None and not app.busy)

        assert len(app.tree.get_children()) == 6
        assert app.cards[gui.KIND_LNK].value == 2
        assert str(app.clean_btn.cget("state")) == "normal"

        app.start_clean()
        _pump(root, lambda: app.result is not None and not app.busy)
        assert not app.result.errors
        assert app.report.clean
        assert len(app.tree.get_children()) == 0
        assert not shown  # 성공 시에는 대화상자 대신 안내 띠로 알림
        assert app.banner.kind == "success"
        assert str(app.open_btn.winfo_manager()) == "pack"
        assert not (infected_usb / "autorun.inf").exists()
    finally:
        root.destroy()


def test_gui_refuses_system_drive(tmp_path, backend, monkeypatch):
    monkeypatch.setattr(gui, "_is_system_drive", lambda p: True)
    warned = []
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a, **k: warned.append(a))
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        app.drive_var.set(str(tmp_path))
        app.start_scan()
        assert warned and app.report is None and not app.busy
    finally:
        root.destroy()


def test_gui_theme_switch(backend, monkeypatch):
    saved = {}
    monkeypatch.setattr(gui.th, "save_settings", lambda d: saved.update(d))
    monkeypatch.setattr(gui.th, "load_settings", lambda: {})
    monkeypatch.setattr(gui.update, "check", lambda timeout=5: None)  # 테스트에서 인터넷 접속 금지
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=True)
        assert app.mode == "light"
        app.theme_choice.set("dark")
        app.on_theme_choice()
        root.update()
        assert app.mode == "dark" and app.pal is gui.th.PALETTES["dark"]
        assert saved["theme"] == "dark"
        assert app.banner.cget("bg") == gui.th.PALETTES["dark"]["bg"]
        assert app.theme_choice.get() == "dark"
    finally:
        root.destroy()


def test_theme_resolve(monkeypatch):
    monkeypatch.setattr(gui.th, "system_theme", lambda: "dark")
    assert gui.th.resolve("system") == "dark"
    assert gui.th.resolve("light") == "light"


def test_settings_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(gui.th, "settings_path", lambda: tmp_path / "x" / "settings.json")
    gui.th.save_settings({"theme": "dark"})
    assert gui.th.load_settings() == {"theme": "dark"}


def test_gui_cursor_and_header_alignment(infected_usb, backend, monkeypatch):
    monkeypatch.setattr(gui, "_is_system_drive", lambda p: False)
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        for b in (app.scan_btn, app.folder_btn, app.settings_btn, app.open_btn):
            assert str(b.cget("cursor")) == "hand2"
        # 비활성 버튼은 일반 커서
        assert str(app.clean_btn.cget("state")) == "disabled"
        assert str(app.clean_btn.cget("cursor")) == ""
        for c in ("kind", "path", "reason"):
            assert str(app.tree.heading(c, "anchor")) == "center"

        app.drive_var.set(str(infected_usb))
        app.start_scan()
        assert str(app.scan_btn.cget("cursor")) == ""  # 검사 중에는 비활성
        _pump(root, lambda: app.report is not None and not app.busy)
        assert str(app.clean_btn.cget("cursor")) == "hand2"
        assert str(app.scan_btn.cget("cursor")) == "hand2"
    finally:
        root.destroy()


def test_gui_busy_view_and_cancel(infected_usb, backend, monkeypatch):
    import time as _t

    monkeypatch.setattr(gui, "_is_system_drive", lambda p: False)
    orig = backend.from_entry

    def slow(entry):
        _t.sleep(0.05)
        return orig(entry)

    monkeypatch.setattr(backend, "from_entry", slow)
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        app.drive_var.set(str(infected_usb))
        app.start_scan()
        _pump(root, lambda: app.progress_state[0] == "walk" and app.progress_state[1] >= 2)
        # 검사 중에는 가운데에 작업 화면이 보이고 취소 버튼이 있다
        assert app.busy_view.winfo_manager() == "pack"
        assert app.empty.winfo_manager() == ""
        assert app.busy_view.running and app.busy_view.show_cancel
        app.cancel_scan()
        _pump(root, lambda: not app.busy)
        assert app.report is None
        assert app.banner.title == "검사를 취소했습니다"
        assert app.empty.winfo_manager() == "pack"
        assert not app.busy_view.running
    finally:
        root.destroy()


def test_ellipsize_middle():
    root = _make_root()
    try:
        f = gui.tkfont.Font(root=root, size=10)
        long = "01_todo\\2026.09\\" * 10 + "끝.txt"
        out = gui.ellipsize_middle(f, long, 200)
        assert "…" in out and out.endswith(".txt") and f.measure(out) <= 200
        assert gui.ellipsize_middle(f, "short", 200) == "short"
    finally:
        root.destroy()


def test_antialiased_circle_blends_edges():
    root = _make_root()
    try:
        img = gui.antialiased_circle(root, 24, "#005fb8", "#ffffff")
        assert (img.width(), img.height()) == (24, 24)
        assert tuple(img.get(12, 12)) == (0x00, 0x5F, 0xB8)  # 가운데는 원 색
        assert tuple(img.get(0, 0)) == (0xFF, 0xFF, 0xFF)  # 모서리는 배경색
        # 가장자리에는 섞인 중간색이 많아야 매끄럽다
        colors = {tuple(img.get(x, y)) for x in range(24) for y in range(24)}
        assert len(colors) >= 5
    finally:
        root.destroy()


def test_menus_use_app_font_and_theme(backend):
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="dark", persist=False)
        assert str(app.theme_menu.cget("font")) == str(app.fonts["body"])
        assert str(app.theme_menu.cget("background")) == gui.th.PALETTES["dark"]["surface"]
        app.theme_choice.set("light")
        app.on_theme_choice()
        assert str(app.theme_menu.cget("background")) == gui.th.PALETTES["light"]["surface"]
    finally:
        root.destroy()


# ---------------------------------------------------------------------------
# 카드 필터
# ---------------------------------------------------------------------------


def _scanned_app(root, backend, path, monkeypatch):
    monkeypatch.setattr(gui, "_is_system_drive", lambda p: False)
    monkeypatch.setattr(gui.App, "MIN_BUSY_S", 0)
    app = gui.App(root, backend, theme_choice="light", persist=False)
    app.drive_var.set(str(path))
    app.start_scan()
    _pump(root, lambda: app.report is not None and not app.busy)
    return app


def test_card_filter_toggle_and_states(infected_usb, backend, monkeypatch):
    root = _make_root()
    try:
        app = _scanned_app(root, backend, infected_usb, monkeypatch)
        assert len(app.tree.get_children()) == 6
        assert "전체 6개" in app.filter_label.cget("text")
        assert app.clear_filter_btn.winfo_manager() == ""

        # 카드를 누르면 그 종류만 남는다
        app.cards[gui.KIND_LNK]._click()
        assert app.filter_kind == gui.KIND_LNK
        kinds = {app.tree.item(i, "values")[0] for i in app.tree.get_children()}
        assert kinds == {"●  " + gui.KIND_LNK}
        assert len(app.tree.get_children()) == 2
        assert app.cards[gui.KIND_LNK].selected and not app.cards[gui.KIND_LNK].dimmed
        assert app.cards[gui.KIND_HIDDEN].dimmed and not app.cards[gui.KIND_HIDDEN].selected
        assert "악성 바로가기 2개만 보는 중" in app.filter_label.cget("text")
        assert app.clear_filter_btn.winfo_manager() == "pack"

        # '의심 파일' 카드는 자동 실행(autorun.inf)까지 함께 보여준다
        app.cards[gui.KIND_PAYLOAD]._click()
        kinds = {app.tree.item(i, "values")[0] for i in app.tree.get_children()}
        assert kinds == {"●  " + gui.KIND_AUTORUN, "●  " + gui.KIND_PAYLOAD}

        # 같은 카드를 다시 누르면 전체로
        app.cards[gui.KIND_PAYLOAD]._click()
        assert app.filter_kind is None and len(app.tree.get_children()) == 6
        assert not any(c.dimmed or c.selected for c in app.cards.values())

        # 0개 카드는 눌러도 반응하지 않고 손 모양도 아니다
        assert app.cards[gui.KIND_CONTAINER].value == 0
        assert str(app.cards[gui.KIND_CONTAINER].cget("cursor")) == ""
        app.cards[gui.KIND_CONTAINER]._click()
        assert app.filter_kind is None
        assert str(app.cards[gui.KIND_LNK].cget("cursor")) == "hand2"
    finally:
        root.destroy()


def test_card_filter_keyboard_and_reset(infected_usb, backend, monkeypatch):
    root = _make_root()
    try:
        app = _scanned_app(root, backend, infected_usb, monkeypatch)
        app.toggle_filter(gui.KIND_HIDDEN)  # 단축키 4와 같은 동작
        root.event_generate("<Escape>")
        root.update()
        app.clear_filter()
        assert app.filter_kind is None
        app.toggle_filter(gui.KIND_HIDDEN)
        assert len(app.tree.get_children()) == 2
        # 새로 검사하면 필터가 풀린다
        app.start_scan()
        _pump(root, lambda: app.report is not None and not app.busy)
        assert app.filter_kind is None and len(app.tree.get_children()) == 6
        # 검사 전에는 카드가 눌리지 않는다
        app._reset_results()
        app.toggle_filter(gui.KIND_LNK)
        assert app.filter_kind is None
    finally:
        root.destroy()


def test_card_tooltip_text(infected_usb, backend, monkeypatch):
    root = _make_root()
    try:
        app = _scanned_app(root, backend, infected_usb, monkeypatch)
        card = app.cards[gui.KIND_LNK]
        assert "단축키 1" in card.tooltip_text()
        card._click()
        assert "Esc" in card.tooltip_text()
        assert app.cards[gui.KIND_CONTAINER].tooltip_text() == ""
    finally:
        root.destroy()


# ---------------------------------------------------------------------------
# 내보내기 / 격리 목록 / 자동 검사 / 안전하게 제거 / 업데이트
# ---------------------------------------------------------------------------


def test_export_copy_and_save(infected_usb, backend, monkeypatch, tmp_path):
    root = _make_root()
    try:
        app = _scanned_app(root, backend, infected_usb, monkeypatch)
        app.export_copy()
        assert "문서.lnk" in root.clipboard_get()
        assert "클립보드" in app.filter_label.cget("text")
        target = tmp_path / "out.csv"
        monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **k: str(target))
        app.export_save("csv")
        assert target.read_text(encoding="utf-8-sig").startswith("구분,경로,내용")
    finally:
        root.destroy()


def test_quarantine_button_and_dialog_restore(infected_usb, backend, monkeypatch):
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: True)
    from usb_unshortcut import dialogs

    monkeypatch.setattr(dialogs.messagebox, "askyesno", lambda *a, **k: True)
    root = _make_root()
    try:
        app = _scanned_app(root, backend, infected_usb, monkeypatch)
        assert app.quarantine_btn.winfo_manager() == ""  # 아직 격리된 게 없음
        app.start_clean()
        _pump(root, lambda: app.result is not None and not app.busy)
        assert app.quarantine_btn.winfo_manager() == "pack"

        app.show_quarantine()
        dlg = app.dialog
        assert dlg is not None and len(dlg.items) == 4
        assert str(dlg.restore_btn.cget("state")) == "disabled"
        target = next(i for i, it in enumerate(dlg.items) if it.original_rel == "a1b2c3.vbs")
        dlg.tree.selection_set(str(target))
        root.update()
        assert "(1)" in dlg.restore_btn.cget("text")
        dlg.restore_selected()
        assert (infected_usb / "a1b2c3.vbs").exists()
        assert len(dlg.items) == 3
        assert "되돌렸습니다" in app.banner.title
        dlg.close()
        assert app.dialog is None
    finally:
        root.destroy()


def test_new_usb_is_selected_and_auto_scanned(tmp_path, backend, monkeypatch):
    usb = tmp_path / "usb"
    usb.mkdir()
    drives = []
    monkeypatch.setattr(gui, "removable_drives", lambda: list(drives))
    monkeypatch.setattr(gui, "_is_system_drive", lambda p: False)
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        assert app.drive_var.get() == ""
        # 자동 검사 꺼짐: 선택만 하고 안내
        drives.append(str(usb))
        app.refresh_drives()
        assert app.selected_path() == usb and not app.busy
        assert "새 USB" in app.banner.title
        # 자동 검사 켜짐: 새 USB를 꽂으면 바로 검사
        drives.clear()
        app.refresh_drives()
        app.auto_scan_var.set(True)
        drives.append(str(usb))
        app.refresh_drives()
        assert app.busy
        _pump(root, lambda: app.report is not None and not app.busy)
    finally:
        root.destroy()


def test_eject_flow(infected_usb, backend, monkeypatch):
    present = {"v": True}
    monkeypatch.setattr(gui.winutil, "is_removable", lambda p: True)
    monkeypatch.setattr(gui.winutil, "drive_root", lambda p: str(infected_usb))
    monkeypatch.setattr(gui.winutil, "eject", lambda p: True)
    monkeypatch.setattr(gui.winutil, "drive_present", lambda p: present["v"])
    root = _make_root()
    try:
        app = _scanned_app(root, backend, infected_usb, monkeypatch)
        assert app.eject_btn.winfo_manager() == "pack"
        app.start_eject()
        assert app.eject_btn.winfo_manager() == ""
        assert "제거하는 중" in app.banner.title
        present["v"] = False
        _pump(root, lambda: app._eject_target is None)
        assert app.banner.title == "이제 USB를 뽑아도 됩니다"
        assert app.report is None
    finally:
        root.destroy()


def test_update_badge(backend, monkeypatch):
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        assert app.update_btn.winfo_manager() == ""
        app._on_update_checked(gui.update.ReleaseInfo("9.9.9", "https://example.invalid"))
        assert app.update_btn.winfo_manager() == "pack"
        assert "9.9.9" in app.update_btn.cget("text")
        opened = []
        monkeypatch.setattr(gui.winutil, "open_url", opened.append)
        app.open_update_page()
        assert opened == ["https://example.invalid"]
    finally:
        root.destroy()


# ---------------------------------------------------------------------------
# 아이콘 / 경로 줄임
# ---------------------------------------------------------------------------


def test_icon_ico_entries_are_bmp():
    """Tk(Windows)는 PNG로 압축된 .ico 항목을 읽지 못해 기본 앱 아이콘이 뜬다."""
    import struct

    data = (gui.ASSETS / "icon.ico").read_bytes()
    count = struct.unpack_from("<H", data, 4)[0]
    sizes = set()
    for i in range(count):
        w, h, _, _, _, _, _, off = struct.unpack_from("<BBBBHHII", data, 6 + 16 * i)
        assert data[off:off + 8] != b"\x89PNG\r\n\x1a\n", f"{w}x{h} 항목이 PNG입니다"
        sizes.add(w or 256)
    assert {16, 32, 48, 256} <= sizes


@pytest.mark.skipif(sys.platform != "win32", reason="Windows 전용")
def test_window_has_icon_on_windows(backend):
    import ctypes

    root = _make_root()
    try:
        root.iconbitmap(str(gui.ASSETS / "icon.ico"))  # Tk가 .ico를 읽을 수 있어야 한다
        gui.App(root, backend, theme_choice="light", persist=False)
        root.deiconify()
        root.update()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        send = ctypes.windll.user32.SendMessageW
        send.restype = ctypes.c_void_p
        WM_GETICON = 0x7F
        assert send(hwnd, WM_GETICON, 0, 0)  # ICON_SMALL (제목줄)
        assert send(hwnd, WM_GETICON, 1, 0)  # ICON_BIG (Alt+Tab, 작업 표시줄)
    finally:
        root.destroy()


def test_path_column_ellipsis_and_full_text(tmp_path, backend, monkeypatch):
    deep = tmp_path / "usb"
    leaf = deep / "02_Work" / "03_Kyungun" / "00_Backup" / "[TODO]2026.04" / "아주아주긴폴더이름_사양지시_체결인터락"
    leaf.mkdir(parents=True)
    f = leaf / "최종보고서.hwp"
    f.write_bytes(b"x")
    backend.hide(f)
    root = _make_root()
    try:
        app = _scanned_app(root, backend, deep, monkeypatch)
        app.tree.column("path", width=app.px(220))
        app.path_col.refresh()
        iid = app.tree.get_children()[0]
        shown = app.tree.set(iid, "path")
        full = app.path_col.full[iid]
        assert "..." in shown and shown != full
        assert shown.endswith("최종보고서.hwp")  # 파일 이름은 남긴다
        assert app.fonts["body"].measure(shown) <= app.path_col.width()
        assert app.path_col.is_truncated(iid)
        # 열을 넓히면 전체 경로가 다시 보인다
        app.tree.column("path", width=app.px(2000))
        app.path_col.refresh()
        assert app.tree.set(iid, "path") == full
        assert not app.path_col.is_truncated(iid)
        # 내보내기는 줄이지 않은 원래 경로를 쓴다
        assert full in gui.format_text(app.report)
    finally:
        root.destroy()


def test_size_column_and_sorting(tmp_path, backend, monkeypatch):
    root_dir = tmp_path / "usb"
    root_dir.mkdir()
    for name, size in (("b_mid.dat", 2000), ("a_small.dat", 10), ("c_big.dat", 90000)):
        (root_dir / name).write_bytes(b"x" * size)
        backend.hide(root_dir / name)
    root = _make_root()
    try:
        app = _scanned_app(root, backend, root_dir, monkeypatch)

        def col(name):
            return [app.tree.set(i, name) for i in app.tree.get_children()]

        assert app.tree.heading("size", "text") == "크기"
        assert set(col("size")) == {"10 B", "2.0 KB", "87.9 KB"}
        # 크기: 처음 누르면 큰 것부터 → 다시 누르면 작은 것부터 → 다시 누르면 원래 순서
        app.toggle_sort("size")
        assert col("path") == ["c_big.dat", "b_mid.dat", "a_small.dat"]
        assert app.tree.heading("size", "text").endswith("▼")
        app.toggle_sort("size")
        assert col("path") == ["a_small.dat", "b_mid.dat", "c_big.dat"]
        assert app.tree.heading("size", "text").endswith("▲")
        app.toggle_sort("size")
        assert app.sort is None and app.tree.heading("size", "text") == "크기"
        # 경로: 처음에는 가나다(ABC)순
        app.toggle_sort("path")
        assert col("path") == ["a_small.dat", "b_mid.dat", "c_big.dat"]
        # 정렬은 카드 필터와 함께 적용된다
        app.toggle_filter(gui.KIND_HIDDEN)
        assert col("path") == ["a_small.dat", "b_mid.dat", "c_big.dat"]
    finally:
        root.destroy()


def test_antialiased_spinner_frame():
    root = _make_root()
    try:
        fg, track, bg = "#60cdff", "#3d3d3d", "#2b2b2b"
        img = gui.antialiased_spinner(root, 44, 4, 0, 100, fg, track, bg)
        px = lambda x, y: "#%02x%02x%02x" % tuple(img.get(x, y))  # noqa: E731
        assert (img.width(), img.height()) == (44, 44)
        assert px(22, 22) == bg            # 가운데는 비어 있다
        assert px(0, 0) == bg              # 모서리도 배경
        assert px(34, 7) == fg or px(35, 8) == fg   # 12시→시계 방향 약 45°는 호(강조색)
        assert px(8, 34) == track or px(7, 35) == track  # 반대편은 옅은 고리
        colors = {px(x, y) for x in range(44) for y in range(44)}
        assert len(colors) > 20            # 가장자리가 부드럽게 섞였다
        # 다른 장면은 호의 위치가 다르다
        other = gui.antialiased_spinner(root, 44, 4, 180, 100, fg, track, bg)
        assert tuple(other.get(35, 8)) != tuple(img.get(35, 8)) or tuple(other.get(34, 7)) != tuple(img.get(34, 7))
    finally:
        root.destroy()


def test_busy_view_updates_only_changed_items(tmp_path, backend):
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        app._show_view("busy")
        app.busy_root = tmp_path
        app.progress_state = ("lnk", 3, 10, str(tmp_path / "a" / "b.lnk"))
        bv = app.busy_view
        root.deiconify()
        root.geometry("900x700")
        root.update()
        bv.start("검사 중", cancellable=True)
        root.update()
        ids = dict(bv._ids)
        assert bv.itemcget(ids["count"], "text").startswith("3 / 10")
        assert bv.itemcget(ids["path"], "text") in ("a/b.lnk", "a\\b.lnk")
        assert "2 / 2단계" in bv.itemcget(ids["sub"], "text")
        # 다음 장면: 요소를 새로 만들지 않고 내용만 바뀐다
        app.progress_state = ("lnk", 7, 10, str(tmp_path / "c.lnk"))
        bv._update(force_text=True)
        assert bv._ids == ids
        assert bv.itemcget(ids["count"], "text").startswith("7 / 10")
        bv.stop()
    finally:
        root.destroy()
