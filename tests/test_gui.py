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
        app = gui.App(root, backend)
        app.drive_var.set(str(infected_usb))
        app.start_scan()
        _pump(root, lambda: app.report is not None and not app.busy)

        assert len(app.tree.get_children()) == 6
        assert app.card_vars[gui.KIND_LNK].get() == "2"
        assert str(app.clean_btn.cget("state")) == "normal"

        app.start_clean()
        _pump(root, lambda: app.result is not None and not app.busy)
        assert not app.result.errors
        assert app.report.clean
        assert len(app.tree.get_children()) == 0
        assert shown and "복구를 마쳤습니다" in shown[-1][1]
        assert not (infected_usb / "autorun.inf").exists()
    finally:
        root.destroy()


def test_gui_refuses_system_drive(tmp_path, backend, monkeypatch):
    monkeypatch.setattr(gui, "_is_system_drive", lambda p: True)
    warned = []
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a, **k: warned.append(a))
    root = _make_root()
    try:
        app = gui.App(root, backend)
        app.drive_var.set(str(tmp_path))
        app.start_scan()
        assert warned and app.report is None and not app.busy
    finally:
        root.destroy()
