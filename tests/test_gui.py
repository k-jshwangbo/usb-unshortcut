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
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=True)
        assert app.mode == "light"
        app.theme_choice.set("dark")
        app.on_theme_choice()
        root.update()
        assert app.mode == "dark" and app.pal is gui.th.PALETTES["dark"]
        assert saved == {"theme": "dark"}
        assert app.banner.cget("bg") == gui.th.PALETTES["dark"]["bg"]
        assert "다크" in app.theme_btn.cget("text")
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
        for b in (app.scan_btn, app.folder_btn, app.theme_btn, app.open_btn):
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
    orig_get = backend.get

    def slow_get(path):
        _t.sleep(0.05)
        return orig_get(path)

    monkeypatch.setattr(backend, "get", slow_get)
    root = _make_root()
    try:
        app = gui.App(root, backend, theme_choice="light", persist=False)
        app.drive_var.set(str(infected_usb))
        app.start_scan()
        _pump(root, lambda: app.progress_state[0] == "attrs")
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
