"""tkinter 기반 GUI.

검사/복구 로직은 scanner, cleaner를 그대로 쓰고, 오래 걸리는 작업은
백그라운드 스레드에서 돌린 뒤 결과만 UI 스레드로 넘긴다.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, List, Optional, Tuple

from . import __version__
from .attrs import AttributeBackend, default_backend
from .cleaner import CleanResult, clean
from .cli import _is_system_drive, removable_drives
from .scanner import ScanReport, scan

APP_TITLE = "USB Unshortcut"
DRIVE_POLL_MS = 3000
ALERT_COLOR = "#c42b1c"

KIND_LNK = "악성 바로가기"
KIND_AUTORUN = "자동 실행"
KIND_PAYLOAD = "의심 파일"
KIND_CONTAINER = "원본 숨김 폴더"
KIND_HIDDEN = "숨김 항목"


def volume_label(root: str) -> str:
    if sys.platform != "win32":
        return ""
    try:
        import ctypes

        buf = ctypes.create_unicode_buffer(261)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), buf, 261, None, None, None, None, 0
        )
        return buf.value if ok else ""
    except Exception:
        return ""


def report_rows(report: ScanReport) -> List[Tuple[str, str, str]]:
    """검사 결과를 (구분, 경로, 설명) 행 목록으로 바꾼다."""
    root = report.root

    def rel(p: Path) -> str:
        try:
            r = str(p.relative_to(root))
        except ValueError:
            r = str(p)
        return r if r.strip() else repr(p.name)

    rows: List[Tuple[str, str, str]] = []
    rows += [(KIND_LNK, rel(f.path), f.reason) for f in report.malicious_lnks]
    rows += [(KIND_AUTORUN, rel(f.path), f.reason) for f in report.autoruns]
    rows += [(KIND_PAYLOAD, rel(f.path), f.reason) for f in report.payloads]
    rows += [
        (KIND_CONTAINER, rel(p), "보이지 않는 이름의 폴더. 안의 원본을 꺼냅니다")
        for p in report.containers
    ]
    rows += [(KIND_HIDDEN, rel(p), "숨김/시스템 속성을 해제합니다") for p in report.hidden_items]
    return rows


def open_in_explorer(path: Path) -> None:
    try:
        if sys.platform == "win32":
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except OSError:
        pass


class App:
    def __init__(self, root: tk.Tk, backend: Optional[AttributeBackend] = None) -> None:
        self.root = root
        self.backend = backend or default_backend()
        self.report: Optional[ScanReport] = None
        self.result: Optional[CleanResult] = None
        self.busy = False
        self._queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._drive_map: dict = {}

        root.title(f"{APP_TITLE} {__version__}")
        root.minsize(760, 540)
        self._apply_theme()
        self._build()
        self.refresh_drives()
        root.after(50, self._drain_queue)
        root.after(DRIVE_POLL_MS, self._poll_drives)

    # ------------------------------------------------------------------ UI
    def _apply_theme(self) -> None:
        try:
            import sv_ttk

            sv_ttk.set_theme("light")
            self.themed = True
        except Exception:
            style = ttk.Style(self.root)
            if "vista" in style.theme_names():
                style.theme_use("vista")
            elif "clam" in style.theme_names():
                style.theme_use("clam")
            self.themed = False
        style = ttk.Style(self.root)
        style.configure("Title.TLabel", font=("", 18, "bold"))
        style.configure("Sub.TLabel", foreground="#666666")
        style.configure("CardNum.TLabel", font=("", 22, "bold"))
        style.configure("CardCap.TLabel", foreground="#666666")
        style.configure("Treeview", rowheight=26)

    def _build(self) -> None:
        outer = ttk.Frame(self.root, padding=(20, 16, 20, 12))
        outer.pack(fill="both", expand=True)

        # 헤더
        ttk.Label(outer, text="USB 바로가기 바이러스 복구", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            outer,
            text="숨겨진 원본 파일을 되찾고, 가짜 바로가기와 악성 스크립트를 격리합니다.",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(2, 14))

        # 드라이브 선택 + 버튼
        bar = ttk.Frame(outer)
        bar.pack(fill="x")
        ttk.Label(bar, text="검사할 드라이브").pack(side="left", padx=(0, 8))
        self.drive_var = tk.StringVar()
        self.drive_box = ttk.Combobox(bar, textvariable=self.drive_var, width=30, state="readonly")
        self.drive_box.pack(side="left")
        self.drive_box.bind("<<ComboboxSelected>>", lambda e: self._reset_results())
        ttk.Button(bar, text="폴더 선택…", command=self.choose_folder).pack(side="left", padx=6)

        self.clean_btn = ttk.Button(bar, text="복구하기", command=self.start_clean, state="disabled")
        self.clean_btn.pack(side="right")
        self.scan_btn = ttk.Button(bar, text="검사하기", command=self.start_scan)
        if self.themed:
            self.scan_btn.configure(style="Accent.TButton")
        self.scan_btn.pack(side="right", padx=6)

        # 요약 카드
        cards = ttk.Frame(outer)
        cards.pack(fill="x", pady=(16, 10))
        self.card_vars = {}
        self.card_labels = {}
        for i, key in enumerate((KIND_LNK, KIND_PAYLOAD, KIND_CONTAINER, KIND_HIDDEN)):
            if self.themed:
                card = ttk.Frame(cards, style="Card.TFrame", padding=(16, 10))
            else:
                card = ttk.Frame(cards, padding=(14, 10), relief="solid", borderwidth=1)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            cards.columnconfigure(i, weight=1, uniform="card")
            var = tk.StringVar(value="–")
            lbl = ttk.Label(card, textvariable=var, style="CardNum.TLabel")
            lbl.pack(anchor="w")
            ttk.Label(card, text=key, style="CardCap.TLabel").pack(anchor="w")
            self.card_vars[key] = var
            self.card_labels[key] = lbl

        # 결과 목록
        table = ttk.Frame(outer)
        table.pack(fill="both", expand=True)
        cols = ("kind", "path", "reason")
        self.tree = ttk.Treeview(table, columns=cols, show="headings", selectmode="browse")
        for c, title, w, stretch in (
            ("kind", "구분", 120, False),
            ("path", "경로", 260, True),
            ("reason", "내용", 300, True),
        ):
            self.tree.heading(c, text=title, anchor="w")
            self.tree.column(c, width=w, stretch=stretch, anchor="w")
        self.tree.tag_configure("bad", foreground=ALERT_COLOR)
        self.tree.tag_configure("info", foreground="#333333")
        sb = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        # 상태 표시줄
        status = ttk.Frame(outer)
        status.pack(fill="x", pady=(10, 0))
        self.status_var = tk.StringVar(value="USB를 꽂고 드라이브를 고른 뒤 [검사하기]를 누르세요.")
        ttk.Label(status, textvariable=self.status_var).pack(side="left")
        self.open_btn = ttk.Button(status, text="격리 폴더 열기", command=self.open_quarantine)
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=140)

    # ------------------------------------------------------------ drives
    def refresh_drives(self) -> None:
        drives = removable_drives()
        self._drive_map = {}
        values = []
        for d in drives:
            label = volume_label(d)
            text = f"{d}  {label}" if label else f"{d}  이동식 디스크"
            self._drive_map[text] = d
            values.append(text)
        current = self.drive_var.get()
        custom = [v for v in self.drive_box.cget("values") or () if v not in self._drive_map and v == current]
        self.drive_box.configure(values=values + custom)
        if current not in values and current not in custom:
            self.drive_var.set(values[0] if values else "")
            if not values:
                self.status_var.set("이동식 드라이브가 없습니다. USB를 꽂거나 [폴더 선택…]을 누르세요.")

    def _poll_drives(self) -> None:
        if not self.busy:
            before = tuple(self.drive_box.cget("values") or ())
            self.refresh_drives()
            if tuple(self.drive_box.cget("values") or ()) != before and self.report is None:
                if self.drive_var.get():
                    self.status_var.set(f"{self.selected_path()} 드라이브를 찾았습니다. [검사하기]를 누르세요.")
        self.root.after(DRIVE_POLL_MS, self._poll_drives)

    def choose_folder(self) -> None:
        path = filedialog.askdirectory(title="검사할 USB 드라이브(또는 폴더)를 고르세요")
        if not path:
            return
        path = os.path.normpath(path)
        values = list(self.drive_box.cget("values") or ())
        if path not in values:
            values.append(path)
            self.drive_box.configure(values=values)
        self.drive_var.set(path)
        self._reset_results()

    def selected_path(self) -> Optional[Path]:
        v = self.drive_var.get()
        if not v:
            return None
        return Path(self._drive_map.get(v, v))

    # ------------------------------------------------------------ actions
    def _set_busy(self, busy: bool, text: str = "") -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.scan_btn.configure(state=state)
        self.drive_box.configure(state="disabled" if busy else "readonly")
        if busy:
            self.clean_btn.configure(state="disabled")
            self.open_btn.pack_forget()
            self.progress.pack(side="right")
            self.progress.start(12)
            self.status_var.set(text)
        else:
            self.progress.stop()
            self.progress.pack_forget()

    def _run_bg(self, work: Callable[[], object], done: Callable[[object], None]) -> None:
        def runner() -> None:
            try:
                res = work()
                self._queue.put(lambda: done(res))
            except Exception as e:  # pragma: no cover - 예기치 못한 오류 표시
                err = e
                self._queue.put(lambda: self._on_error(err))

        threading.Thread(target=runner, daemon=True).start()

    def _drain_queue(self) -> None:
        try:
            while True:
                self._queue.get_nowait()()
        except queue.Empty:
            pass
        self.root.after(50, self._drain_queue)

    def _on_error(self, e: Exception) -> None:
        self._set_busy(False)
        self.status_var.set("오류가 발생했습니다.")
        messagebox.showerror(APP_TITLE, f"작업 중 오류가 발생했습니다.\n\n{e}")

    def _validate(self) -> Optional[Path]:
        path = self.selected_path()
        if path is None:
            messagebox.showinfo(APP_TITLE, "검사할 드라이브를 먼저 고르세요.")
            return None
        if not path.is_dir():
            messagebox.showerror(APP_TITLE, f"경로를 찾을 수 없습니다.\n{path}")
            return None
        if _is_system_drive(path):
            messagebox.showwarning(
                APP_TITLE, "시스템 드라이브(C:)나 사용자 폴더는 검사하지 않습니다.\nUSB 드라이브를 골라 주세요."
            )
            return None
        return path

    def start_scan(self) -> None:
        path = self._validate()
        if path is None:
            return
        self._reset_results()
        self._set_busy(True, f"{path} 검사 중…")
        self._run_bg(lambda: scan(path, self.backend), self._on_scanned)

    def _on_scanned(self, report: object) -> None:
        assert isinstance(report, ScanReport)
        self.report = report
        self._set_busy(False)
        self._show_report(report)

    def _show_report(self, report: ScanReport) -> None:
        counts = {
            KIND_LNK: len(report.malicious_lnks),
            KIND_PAYLOAD: len(report.payloads) + len(report.autoruns),
            KIND_CONTAINER: len(report.containers),
            KIND_HIDDEN: len(report.hidden_items),
        }
        for k, n in counts.items():
            self.card_vars[k].set(str(n))
            alert = n > 0 and k != KIND_HIDDEN
            # 테마가 스타일 색을 덮어쓰므로 위젯 옵션으로 직접 지정
            self.card_labels[k].configure(foreground=ALERT_COLOR if alert else "")
        self.tree.delete(*self.tree.get_children())
        for kind, path, reason in report_rows(report):
            tag = "info" if kind == KIND_HIDDEN else "bad"
            self.tree.insert("", "end", values=(kind, path, reason), tags=(tag,))

        if report.clean:
            self.status_var.set("✔ 문제가 없습니다. 이 USB는 깨끗합니다.")
            self._emphasize(self.scan_btn)
        else:
            if report.infected:
                self.status_var.set("⚠ 감염 흔적이 있습니다. [복구하기]를 누르세요.")
            else:
                self.status_var.set("숨겨진 항목이 있습니다. [복구하기]를 누르면 다시 보이게 합니다.")
            self.clean_btn.configure(state="normal")
            self._emphasize(self.clean_btn)
        if report.errors:
            self.status_var.set(self.status_var.get() + f"  (경고 {len(report.errors)}건)")

    def start_clean(self) -> None:
        report = self.report
        if report is None or self.busy:
            return
        n_q = len(report.to_quarantine)
        msg = (
            f"{report.root} 을(를) 복구합니다.\n\n"
            f"• 격리: {n_q}개 (삭제하지 않고 격리 폴더로 옮김)\n"
            f"• 숨김 해제: {len(report.hidden_items)}개\n"
            f"• 숨김 폴더에서 원본 꺼내기: {len(report.containers)}개 폴더\n\n"
            "계속할까요?"
        )
        if not messagebox.askyesno(APP_TITLE, msg):
            return
        self._set_busy(True, "복구 중…")
        self._run_bg(lambda: clean(report, self.backend), self._on_cleaned)

    def _on_cleaned(self, result: object) -> None:
        assert isinstance(result, CleanResult)
        self.result = result
        self._set_busy(False)
        root = self.report.root if self.report else None
        # 복구 후 다시 검사해서 화면을 최신 상태로
        if root is not None:
            self.report = scan(root, self.backend)
            self._show_report(self.report)
        self.clean_btn.configure(state="disabled")
        summary = (
            f"격리 {len(result.quarantined)}개 · 숨김 해제 {len(result.unhidden)}개 · "
            f"원본 복원 {len(result.restored)}개"
        )
        if result.quarantined and result.quarantine_dir and result.quarantine_dir.exists():
            self.open_btn.pack(side="right")
        if result.errors:
            self.status_var.set(f"복구를 마쳤지만 오류 {len(result.errors)}건이 있습니다. {summary}")
            messagebox.showwarning(
                APP_TITLE, "일부 항목을 처리하지 못했습니다.\n\n" + "\n".join(result.errors[:10])
            )
        else:
            self.status_var.set(f"✔ 복구 완료: {summary}")
            messagebox.showinfo(
                APP_TITLE,
                f"복구를 마쳤습니다.\n\n{summary}\n\n"
                "이 USB를 꽂았던 PC도 백신으로 검사하세요.\n"
                "PC가 감염된 상태라면 USB를 다시 꽂는 순간 재감염됩니다.",
            )

    def _emphasize(self, btn: ttk.Button) -> None:
        """주요 동작 버튼 하나만 강조색으로."""
        if not self.themed:
            return
        for b in (self.scan_btn, self.clean_btn):
            b.configure(style="Accent.TButton" if b is btn else "TButton")

    def open_quarantine(self) -> None:
        if self.result and self.result.quarantine_dir:
            open_in_explorer(self.result.quarantine_dir)

    def _reset_results(self) -> None:
        self.report = None
        self.result = None
        for k, v in self.card_vars.items():
            v.set("–")
            self.card_labels[k].configure(foreground="")
        self.tree.delete(*self.tree.get_children())
        self.clean_btn.configure(state="disabled")
        self._emphasize(self.scan_btn)
        self.open_btn.pack_forget()
        if self.drive_var.get():
            self.status_var.set(f"{self.selected_path()} — [검사하기]를 누르세요.")


def _enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()  # type: ignore[name-defined]
        except Exception:
            pass


def main(backend: Optional[AttributeBackend] = None) -> int:
    _enable_dpi_awareness()
    root = tk.Tk()
    App(root, backend)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
