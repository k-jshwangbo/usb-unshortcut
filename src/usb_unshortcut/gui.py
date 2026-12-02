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
import tkinter.font as tkfont
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Dict, List, Optional, Tuple

from . import __version__
from . import theme as th
from .attrs import AttributeBackend, default_backend
from .cleaner import CleanResult, clean
from .cli import _is_system_drive, removable_drives
from .scanner import ScanReport, is_invisible_name, scan

APP_TITLE = "USB Unshortcut"
APP_ID = "k-jshwangbo.usb-unshortcut"
POLL_MS = 3000
ASSETS = Path(__file__).resolve().parent / "assets"

KIND_LNK = "악성 바로가기"
KIND_AUTORUN = "자동 실행"
KIND_PAYLOAD = "의심 파일"
KIND_CONTAINER = "원본 숨김 폴더"
KIND_HIDDEN = "숨김 항목"

# (카드 키, 설명, 강조색 키)
CARDS = (
    (KIND_LNK, "가짜 바로가기", "danger"),
    (KIND_PAYLOAD, "스크립트 · 자동 실행", "danger"),
    (KIND_CONTAINER, "원본을 감춘 폴더", "warn"),
    (KIND_HIDDEN, "다시 보이게 할 항목", "info"),
)


# ---------------------------------------------------------------------------
# 순수 함수 (테스트 대상)
# ---------------------------------------------------------------------------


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
            parts = list(p.relative_to(root).parts)
        except ValueError:
            return str(p)
        # 보이지 않는 이름은 읽을 수 있게 바꿔서 표시
        parts = ["(이름 없는 폴더)" if is_invisible_name(x) else x for x in parts]
        return "\\".join(parts) if parts else str(p)

    containers = set(report.containers)

    rows: List[Tuple[str, str, str]] = []
    rows += [(KIND_LNK, rel(f.path), f.reason) for f in report.malicious_lnks]
    rows += [(KIND_AUTORUN, rel(f.path), f.reason) for f in report.autoruns]
    rows += [(KIND_PAYLOAD, rel(f.path), f.reason) for f in report.payloads]
    rows += [
        (KIND_CONTAINER, rel(p), "보이지 않는 이름의 폴더. 안의 원본을 꺼냅니다")
        for p in report.containers
    ]
    rows += [
        (KIND_HIDDEN, rel(p), "숨김/시스템 속성을 해제합니다")
        for p in report.hidden_items
        if p not in containers  # 원본 숨김 폴더는 비운 뒤 지우므로 중복 표시하지 않음
    ]
    return rows


def card_counts(report: ScanReport) -> Dict[str, int]:
    return {
        KIND_LNK: len(report.malicious_lnks),
        KIND_PAYLOAD: len(report.payloads) + len(report.autoruns),
        KIND_CONTAINER: len(report.containers),
        KIND_HIDDEN: len(set(report.hidden_items) - set(report.containers)),
    }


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


# ---------------------------------------------------------------------------
# 둥근 모서리 위젯 (Canvas)
# ---------------------------------------------------------------------------


def _round_rect(c: tk.Canvas, x1, y1, x2, y2, r, **kw):
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = [
        x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
        x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
        x1, y2, x1, y2 - r, x1, y1 + r, x1, y1,
    ]
    return c.create_polygon(pts, smooth=True, **kw)


class Panel(tk.Canvas):
    """배경과 어울리는 둥근 사각형 패널. 크기가 바뀌면 다시 그린다."""

    def __init__(self, master, app: "App", height: int) -> None:
        super().__init__(master, height=height, highlightthickness=0, bd=0)
        self.app = app
        self.bind("<Configure>", lambda e: self.redraw())

    @property
    def pal(self) -> Dict[str, str]:
        return self.app.pal

    def s(self, v: float) -> int:
        return int(round(v * self.app.scale))

    def redraw(self) -> None:
        self.delete("all")
        self.configure(bg=self.pal["bg"])
        w, h = self.winfo_width(), self.winfo_height()
        if w > 2 and h > 2:
            self.draw(w, h)

    def draw(self, w: int, h: int) -> None:  # pragma: no cover - 하위 클래스에서 구현
        pass


class Card(Panel):
    def __init__(self, master, app: "App", title: str, caption: str, color: str) -> None:
        super().__init__(master, app, height=app.px(96))
        self.title, self.caption, self.color = title, caption, color
        self.value: Optional[int] = None

    def set(self, value: Optional[int]) -> None:
        self.value = value
        self.redraw()

    def draw(self, w: int, h: int) -> None:
        p, f = self.pal, self.app.fonts
        active = bool(self.value)
        accent = p[self.color]
        fill = p[self.color + "_bg"] if active else p["surface"]
        outline = accent if active else p["border"]
        _round_rect(self, 1, 1, w - 2, h - 2, self.s(8), fill=fill, outline=outline)
        x = self.s(16)
        dot = self.s(4)
        cy = self.s(22)
        self.create_oval(x, cy - dot, x + dot * 2, cy + dot, fill=accent if active else p["faint"], outline="")
        self.create_text(x + dot * 2 + self.s(8), cy, text=self.title, anchor="w",
                         font=f["card_title"], fill=p["text"])
        num = "–" if self.value is None else str(self.value)
        self.create_text(x, h - self.s(12), text=num, anchor="sw", font=f["card_num"],
                         fill=accent if active else (p["faint"] if self.value is None else p["text"]))
        self.create_text(w - self.s(14), h - self.s(18), text=self.caption, anchor="se",
                         font=f["small"], fill=p["muted"])


class Banner(Panel):
    """상태 안내 띠: info / success / warn / danger."""

    GLYPH = {"info": "i", "success": "✓", "warn": "!", "danger": "!"}

    def __init__(self, master, app: "App") -> None:
        super().__init__(master, app, height=app.px(64))
        self.kind, self.title, self.message = "info", "", ""

    def show(self, kind: str, title: str, message: str = "") -> None:
        self.kind, self.title, self.message = kind, title, message
        self.redraw()

    def draw(self, w: int, h: int) -> None:
        p, f = self.pal, self.app.fonts
        color = p[self.kind]
        _round_rect(self, 1, 1, w - 2, h - 2, self.s(8), fill=p[self.kind + "_bg"], outline=p["border"])
        r = self.s(12)
        cx, cy = self.s(18) + r, h // 2
        self.create_oval(cx - r, cy - r, cx + r, cy + r, fill=color, outline="")
        self.create_text(cx, cy, text=self.GLYPH[self.kind], font=f["glyph"], fill=p["bg"])
        tx = cx + r + self.s(14)
        if self.message:
            self.create_text(tx, cy - self.s(1), text=self.title, anchor="sw", font=f["strong"], fill=p["text"])
            self.create_text(tx, cy + self.s(3), text=self.message, anchor="nw", font=f["body"], fill=p["muted"],
                             width=max(100, w - tx - self.s(16)))
        else:
            self.create_text(tx, cy, text=self.title, anchor="w", font=f["strong"], fill=p["text"])


class EmptyState(Panel):
    def __init__(self, master, app: "App") -> None:
        super().__init__(master, app, height=app.px(200))
        self.title = "아직 검사하지 않았습니다"
        self.message = "USB를 고른 뒤 [검사하기]를 누르면 결과가 여기에 표시됩니다."

    def set_text(self, title: str, message: str) -> None:
        self.title, self.message = title, message
        self.redraw()

    def draw(self, w: int, h: int) -> None:
        p, f = self.pal, self.app.fonts
        _round_rect(self, 1, 1, w - 2, h - 2, self.s(8), fill=p["surface"], outline=p["border"])
        cy = h // 2
        img = self.app.icon_image("large")
        if img is not None:
            self.create_image(w // 2, cy - self.s(28), image=img)
            ty = cy + self.s(24)
        else:
            ty = cy - self.s(10)
        self.create_text(w // 2, ty, text=self.title, font=f["strong"], fill=p["text"])
        self.create_text(w // 2, ty + self.s(24), text=self.message, font=f["body"], fill=p["muted"])


# ---------------------------------------------------------------------------
# 메인 창
# ---------------------------------------------------------------------------


class App:
    def __init__(self, root: tk.Tk, backend: Optional[AttributeBackend] = None,
                 theme_choice: Optional[str] = None, persist: bool = True) -> None:
        self.root = root
        self.backend = backend or default_backend()
        self.report: Optional[ScanReport] = None
        self.result: Optional[CleanResult] = None
        self.busy = False
        self.persist = persist
        self._queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._drive_map: Dict[str, str] = {}
        self._images: Dict[str, object] = {}
        self.scale = max(1.0, root.winfo_fpixels("1i") / 96.0)

        settings = th.load_settings() if persist else {}
        choice = theme_choice or settings.get("theme", "system")
        self.theme_choice = tk.StringVar(value=choice if choice in th.THEME_CHOICES else "system")
        self.mode = th.resolve(self.theme_choice.get())
        self.pal = th.PALETTES[self.mode]

        root.title(f"{APP_TITLE} {__version__}")
        root.minsize(self.px(780), self.px(600))
        self._set_window_icon()
        self._init_fonts()
        self._apply_ttk_theme()
        self._build()
        self.apply_theme()
        self.refresh_drives()
        self._reset_results()
        root.bind("<F5>", lambda e: self.start_scan())
        root.after(50, self._drain_queue)
        root.after(POLL_MS, self._poll)

    # ----------------------------------------------------------- helpers
    def px(self, v: float) -> int:
        return int(round(v * self.scale))

    def icon_image(self, size: str) -> Optional[tk.PhotoImage]:
        want = {"header": 40, "large": 64}[size] * self.scale
        sizes = [16, 32, 40, 48, 64, 80, 256]
        pick = min((s for s in sizes if s >= want), default=256)
        key = f"{size}-{pick}"
        if key not in self._images:
            try:
                self._images[key] = tk.PhotoImage(master=self.root, file=str(ASSETS / f"icon_{pick}.png"))
            except (tk.TclError, OSError):
                return None
        return self._images[key]  # type: ignore[return-value]

    def _set_window_icon(self) -> None:
        try:
            imgs = [tk.PhotoImage(master=self.root, file=str(ASSETS / f"icon_{s}.png")) for s in (16, 32, 48, 256)]
            self._images["window"] = imgs
            self.root.iconphoto(True, *imgs)
        except (tk.TclError, OSError):
            pass
        if sys.platform == "win32":
            try:
                self.root.iconbitmap(default=str(ASSETS / "icon.ico"))
            except tk.TclError:
                pass

    def _init_fonts(self) -> None:
        families = set(tkfont.families(self.root))
        prefs = ["Malgun Gothic", "맑은 고딕", "Apple SD Gothic Neo", "Noto Sans CJK KR",
                 "Noto Sans KR", "NanumGothic"]
        family = next((f for f in prefs if f in families),
                      tkfont.nametofont("TkDefaultFont").actual("family"))
        self.family = family

        def F(size, weight="normal"):
            return tkfont.Font(root=self.root, family=family, size=size, weight=weight)

        self.fonts = {
            "title": F(17, "bold"),
            "subtitle": F(10),
            "body": F(10),
            "strong": F(10, "bold"),
            "small": F(9),
            "card_title": F(10, "bold"),
            "card_num": F(24, "bold"),
            "glyph": F(11, "bold"),
        }

    def _apply_ttk_theme(self) -> None:
        try:
            import sv_ttk

            sv_ttk.set_theme(self.mode)
            self.themed = True
        except Exception:
            self.themed = False
            style = ttk.Style(self.root)
            for name in ("vista", "clam"):
                if name in style.theme_names():
                    style.theme_use(name)
                    break
        # 테마 기본 글꼴을 한글 글꼴로 통일
        for name in tkfont.names(self.root):
            if name.startswith(("SunValley", "Tk")) and name != "TkFixedFont":
                try:
                    tkfont.nametofont(name).configure(family=self.family)
                except tk.TclError:
                    pass
        style = ttk.Style(self.root)
        style.configure("Treeview", rowheight=self.px(30), font=self.fonts["body"])
        style.configure("Treeview.Heading", font=self.fonts["strong"])

    # ---------------------------------------------------------------- UI
    def _build(self) -> None:
        r = self.root
        pad = self.px(24)
        self.outer = ttk.Frame(r, padding=(pad, self.px(18), pad, self.px(16)))
        self.outer.pack(fill="both", expand=True)

        # 헤더: 아이콘 + 제목 + 테마 메뉴
        header = ttk.Frame(self.outer)
        header.pack(fill="x")
        self.header_icon = ttk.Label(header)
        img = self.icon_image("header")
        if img is not None:
            self.header_icon.configure(image=img)
            self.header_icon.pack(side="left", padx=(0, self.px(12)))
        titles = ttk.Frame(header)
        titles.pack(side="left", fill="x", expand=True)
        ttk.Label(titles, text="USB 바로가기 바이러스 복구", font=self.fonts["title"]).pack(anchor="w")
        self.subtitle = ttk.Label(
            titles, text="숨겨진 원본을 되찾고, 가짜 바로가기와 악성 스크립트를 격리합니다.",
            font=self.fonts["subtitle"],
        )
        self.subtitle.pack(anchor="w", pady=(self.px(2), 0))

        self.theme_btn = ttk.Menubutton(header, text="", cursor="hand2")
        menu = tk.Menu(self.theme_btn, tearoff=False)
        for key in th.THEME_CHOICES:
            menu.add_radiobutton(label=th.THEME_LABELS[key], value=key, variable=self.theme_choice,
                                 command=self.on_theme_choice)
        menu.add_separator()
        menu.add_command(label="정보…", command=self.show_about)
        self.theme_btn["menu"] = menu
        self.theme_menu = menu
        self.theme_btn.pack(side="right", anchor="n")

        # 도구 모음
        bar = ttk.Frame(self.outer)
        bar.pack(fill="x", pady=(self.px(20), self.px(12)))
        ttk.Label(bar, text="드라이브", font=self.fonts["strong"]).pack(side="left", padx=(0, self.px(10)))
        self.drive_var = tk.StringVar()
        self.drive_box = ttk.Combobox(bar, textvariable=self.drive_var, width=28, state="readonly",
                                      font=self.fonts["body"])
        self.drive_box.pack(side="left")
        self.drive_box.bind("<<ComboboxSelected>>", lambda e: self._reset_results())
        self.folder_btn = ttk.Button(bar, text="폴더 선택…", command=self.choose_folder, cursor="hand2")
        self.folder_btn.pack(side="left", padx=(self.px(8), 0))

        self.clean_btn = ttk.Button(bar, text="복구하기", command=self.start_clean, width=10)
        self._btn_state(self.clean_btn, "disabled")
        self.clean_btn.pack(side="right")
        self.scan_btn = ttk.Button(bar, text="검사하기", command=self.start_scan, width=10, cursor="hand2")
        self.scan_btn.pack(side="right", padx=(0, self.px(8)))

        # 상태 안내
        self.banner = Banner(self.outer, self)
        self.banner.pack(fill="x")

        # 요약 카드
        cards = ttk.Frame(self.outer)
        cards.pack(fill="x", pady=(self.px(12), self.px(12)))
        self.cards: Dict[str, Card] = {}
        for i, (key, caption, color) in enumerate(CARDS):
            card = Card(cards, self, key, caption, color)
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else self.px(10), 0))
            cards.columnconfigure(i, weight=1, uniform="card")
            self.cards[key] = card

        # 하단 (결과 영역보다 먼저 bottom에 고정해야 표가 늘어나도 가려지지 않음)
        footer = ttk.Frame(self.outer)
        footer.pack(side="bottom", fill="x", pady=(self.px(12), 0))
        self.footer_note = ttk.Label(
            footer, text="복구 후에는 이 USB를 꽂았던 PC도 백신으로 검사하세요.", font=self.fonts["small"]
        )
        self.footer_note.pack(side="left")
        self.open_btn = ttk.Button(footer, text="격리 폴더 열기", command=self.open_quarantine, cursor="hand2")
        self.progress = ttk.Progressbar(footer, mode="indeterminate", length=self.px(160))

        # 결과 영역: 빈 상태 ↔ 표
        self.result_area = ttk.Frame(self.outer)
        self.result_area.pack(fill="both", expand=True)
        self.empty = EmptyState(self.result_area, self)
        self.table = ttk.Frame(self.result_area)
        cols = ("kind", "path", "reason")
        self.tree = ttk.Treeview(self.table, columns=cols, show="headings", selectmode="browse", height=6)
        for c, title, w, stretch in (
            ("kind", "구분", 140, False),
            ("path", "경로", 260, True),
            ("reason", "내용", 320, True),
        ):
            self.tree.heading(c, text=title, anchor="center")
            self.tree.column(c, width=self.px(w), stretch=stretch, anchor="w")
        sb = ttk.Scrollbar(self.table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self._show_empty(True)

    def _show_empty(self, empty: bool) -> None:
        if empty:
            self.table.pack_forget()
            self.empty.pack(fill="both", expand=True)
        else:
            self.empty.pack_forget()
            self.table.pack(fill="both", expand=True)

    # ------------------------------------------------------------- theme
    def on_theme_choice(self) -> None:
        choice = self.theme_choice.get()
        if self.persist:
            data = th.load_settings()
            data["theme"] = choice
            th.save_settings(data)
        self.set_mode(th.resolve(choice))

    def set_mode(self, mode: str) -> None:
        if mode != self.mode:
            self.mode = mode
            self.pal = th.PALETTES[mode]
            self._apply_ttk_theme()
        self.apply_theme()

    def apply_theme(self) -> None:
        p = self.pal
        icons = {"system": "◐", "light": "☀", "dark": "☾"}
        choice = self.theme_choice.get()
        name = "시스템" if choice == "system" else th.THEME_LABELS[choice]
        self.theme_btn.configure(text=f"{icons[choice]}  테마: {name}")
        self.subtitle.configure(foreground=p["muted"])
        self.footer_note.configure(foreground=p["muted"])
        self.tree.tag_configure("bad", foreground=p["danger"])
        self.tree.tag_configure("warn", foreground=p["warn"])
        self.tree.tag_configure("info", foreground=p["text"])
        for w in (self.banner, self.empty, *self.cards.values()):
            w.redraw()
        self._emphasize(self.clean_btn if self._needs_clean() else self.scan_btn)
        th.set_title_bar_dark(self.root, self.mode == "dark")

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
        custom = [v for v in (self.drive_box.cget("values") or ()) if v not in self._drive_map and v == current]
        self.drive_box.configure(values=values + custom)
        if current not in values and current not in custom:
            self.drive_var.set(values[0] if values else "")
            if self.drive_var.get() != current:
                self._reset_results()

    def _poll(self) -> None:
        if not self.busy:
            self.refresh_drives()
            if self.theme_choice.get() == "system":
                mode = th.system_theme()
                if mode != self.mode:
                    self.set_mode(mode)
        self.root.after(POLL_MS, self._poll)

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
    @staticmethod
    def _btn_state(btn: ttk.Widget, state: str) -> None:
        """버튼 상태를 바꾸고, 누를 수 있을 때만 손 모양 커서를 보인다."""
        btn.configure(state=state, cursor="" if state == "disabled" else "hand2")

    def _needs_clean(self) -> bool:
        return self.report is not None and not self.report.clean and self.result is None

    def _emphasize(self, btn: ttk.Button) -> None:
        if not self.themed:
            return
        for b in (self.scan_btn, self.clean_btn):
            b.configure(style="Accent.TButton" if b is btn else "TButton")

    def _set_busy(self, busy: bool, title: str = "") -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        for b in (self.scan_btn, self.folder_btn, self.theme_btn):
            self._btn_state(b, state)
        self.drive_box.configure(state="disabled" if busy else "readonly")
        if busy:
            self._btn_state(self.clean_btn, "disabled")
            self.open_btn.pack_forget()
            self.progress.pack(side="right")
            self.progress.start(12)
            self.banner.show("info", title, "잠시만 기다려 주세요.")
        else:
            self.progress.stop()
            self.progress.pack_forget()

    def _run_bg(self, work: Callable[[], object], done: Callable[[object], None]) -> None:
        def runner() -> None:
            try:
                res = work()
                self._queue.put(lambda: done(res))
            except Exception as e:  # pragma: no cover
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
        self.banner.show("danger", "오류가 발생했습니다", str(e))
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
        if self.busy:
            return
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
        for k, n in card_counts(report).items():
            self.cards[k].set(n)
        self.tree.delete(*self.tree.get_children())
        for kind, path, reason in report_rows(report):
            tag = {KIND_HIDDEN: "info", KIND_CONTAINER: "warn"}.get(kind, "bad")
            self.tree.insert("", "end", values=(f"●  {kind}", path, reason), tags=(tag,))

        warn = f" (읽지 못한 항목 {len(report.errors)}건)" if report.errors else ""
        if report.clean:
            self._show_empty(True)
            self.empty.set_text("깨끗합니다", "바로가기 바이러스의 흔적을 찾지 못했습니다.")
            self.banner.show("success", "문제가 없습니다", f"{report.root} 은(는) 깨끗합니다.{warn}")
            self._btn_state(self.clean_btn, "disabled")
        else:
            self._show_empty(False)
            if report.infected:
                self.banner.show("danger", "바로가기 바이러스 흔적이 발견되었습니다",
                                 f"[복구하기]를 누르면 악성 파일을 격리하고 원본을 되찾습니다.{warn}")
            else:
                self.banner.show("warn", "숨겨진 항목이 있습니다",
                                 f"[복구하기]를 누르면 다시 보이게 합니다.{warn}")
            self._btn_state(self.clean_btn, "normal")
        self._emphasize(self.clean_btn if self._needs_clean() else self.scan_btn)

    def start_clean(self) -> None:
        report = self.report
        if report is None or self.busy:
            return
        msg = (
            f"{report.root} 을(를) 복구합니다.\n\n"
            f"• 격리: {len(report.to_quarantine)}개 (삭제하지 않고 격리 폴더로 옮김)\n"
            f"• 숨김 해제: {len(report.hidden_items)}개\n"
            f"• 숨김 폴더에서 원본 꺼내기: {len(report.containers)}개 폴더\n\n"
            "계속할까요?"
        )
        if not messagebox.askyesno(APP_TITLE, msg):
            return
        self._set_busy(True, "복구 중…")

        def work():
            res = clean(report, self.backend)
            return res, scan(report.root, self.backend)

        self._run_bg(work, self._on_cleaned)

    def _on_cleaned(self, payload: object) -> None:
        result, report = payload  # type: ignore[misc]
        assert isinstance(result, CleanResult) and isinstance(report, ScanReport)
        self._set_busy(False)
        self.report = report
        self._show_report(report)
        self.result = result
        self._btn_state(self.clean_btn, "disabled")
        self._emphasize(self.scan_btn)
        summary = (f"격리 {len(result.quarantined)}개 · 숨김 해제 {len(result.unhidden)}개 · "
                   f"원본 복원 {len(result.restored)}개")
        if result.quarantined and result.quarantine_dir and result.quarantine_dir.exists():
            self.open_btn.pack(side="right")
        if result.errors:
            self.banner.show("warn", f"복구했지만 {len(result.errors)}건을 처리하지 못했습니다", summary)
            messagebox.showwarning(APP_TITLE, "일부 항목을 처리하지 못했습니다.\n\n" + "\n".join(result.errors[:10]))
        else:
            self._show_empty(True)
            self.empty.set_text("복구를 마쳤습니다", "격리된 파일은 [격리 폴더 열기]로 확인할 수 있습니다.")
            self.banner.show("success", "복구 완료", summary)

    def show_about(self) -> None:
        messagebox.showinfo(
            APP_TITLE,
            f"{APP_TITLE} {__version__}\n"
            "USB 바로가기 바이러스 복구 도구\n\n"
            "https://github.com/k-jshwangbo/usb-unshortcut\n\n"
            "아이콘: Pen drive icons created by Magnific - Flaticon\n"
            "https://www.flaticon.com/free-icons/pen-drive",
        )

    def open_quarantine(self) -> None:
        if self.result and self.result.quarantine_dir:
            open_in_explorer(self.result.quarantine_dir)

    def _reset_results(self) -> None:
        self.report = None
        self.result = None
        for c in self.cards.values():
            c.set(None)
        self.tree.delete(*self.tree.get_children())
        self._btn_state(self.clean_btn, "disabled")
        self._emphasize(self.scan_btn)
        self.open_btn.pack_forget()
        self._show_empty(True)
        self.empty.set_text("아직 검사하지 않았습니다",
                            "USB를 고른 뒤 [검사하기]를 누르면 결과가 여기에 표시됩니다.")
        if self.drive_var.get():
            self.banner.show("info", f"{self.selected_path()} 준비됨", "[검사하기]를 누르세요.  (단축키 F5)")
        else:
            self.banner.show("info", "USB를 꽂아 주세요",
                             "이동식 드라이브가 보이면 자동으로 선택됩니다. 다른 위치는 [폴더 선택…]을 누르세요.")


def _windows_setup() -> None:
    if sys.platform != "win32":
        return
    import ctypes

    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main(backend: Optional[AttributeBackend] = None) -> int:
    _windows_setup()
    root = tk.Tk()
    root.withdraw()
    app = App(root, backend)
    w, h = app.px(900), app.px(680)
    x = max(0, (root.winfo_screenwidth() - w) // 2)
    y = max(0, (root.winfo_screenheight() - h) // 3)
    root.geometry(f"{w}x{h}+{x}+{y}")
    root.deiconify()
    th.set_title_bar_dark(root, app.mode == "dark")
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
