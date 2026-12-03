"""tkinter 기반 GUI.

검사/복구 로직은 scanner, cleaner를 그대로 쓰고, 오래 걸리는 작업은
백그라운드 스레드에서 돌린 뒤 결과만 UI 스레드로 넘긴다.
화면 부품은 widgets.py, 격리 목록 창은 dialogs.py에 있다.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Dict, List, Optional, Tuple

from . import __version__
from . import theme as th
from . import update, winutil
from .attrs import AttributeBackend, default_backend
from .cleaner import CleanResult, clean
from .cli import _is_system_drive, removable_drives
from .quarantine import has_items as quarantine_has_items
from .report import (  # noqa: F401  (테스트에서 gui.* 로 사용)
    CARD_KINDS,
    KIND_AUTORUN,
    KIND_CONTAINER,
    KIND_HIDDEN,
    KIND_LNK,
    KIND_PAYLOAD,
    Entry,
    Row,
    card_counts,
    format_text,
    report_entries,
    report_rows,
)
from .report import save as save_report
from .scanner import ScanCancelled, ScanReport, scan
from .widgets import (  # noqa: F401
    Banner,
    BusyPanel,
    Card,
    EmptyState,
    FitColumn,
    Tooltip,
    antialiased_circle,
    antialiased_spinner,
    ellipsize_middle,
)

APP_TITLE = "USB Unshortcut"
APP_ID = "k-jshwangbo.usb-unshortcut"
POLL_MS = 3000
ASSETS = Path(__file__).resolve().parent / "assets"

# (카드 키, 설명, 강조색 키)
CARDS = (
    (KIND_LNK, "가짜 바로가기", "danger"),
    (KIND_PAYLOAD, "스크립트 · 자동 실행", "danger"),
    (KIND_CONTAINER, "원본을 감춘 폴더", "warn"),
    (KIND_HIDDEN, "다시 보이게 할 항목", "info"),
)

DEFAULT_SETTINGS = {
    "theme": "system",
    "auto_scan": False,
    "include_normal_hidden": False,
    "check_updates": True,
}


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


def open_in_explorer(path: Path) -> None:
    """폴더를 탐색기로 연다(파일을 실행하지는 않는다)."""
    try:
        if sys.platform == "win32":
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except OSError:
        pass


def _default_save_dir() -> Path:
    for p in (Path.home() / "Desktop", Path.home() / "바탕 화면", Path.home() / "Documents", Path.home()):
        if p.is_dir():
            return p
    return Path.home()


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
        self.dialog = None
        self.filter_kind: Optional[str] = None
        self._rows: List[Entry] = []
        # 표 정렬: (열 이름, 내림차순 여부). None이면 검사 결과 순서
        self.sort: Optional[Tuple[str, bool]] = None
        self._known_drives: Optional[set] = None
        self._queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._drive_map: Dict[str, str] = {}
        self._images: Dict[str, object] = {}
        self._flash_job: Optional[str] = None
        self._eject_target: Optional[Path] = None
        self._eject_deadline = 0.0
        self.update_info: Optional[update.ReleaseInfo] = None
        self.closed = False
        self._jobs: Dict[str, str] = {}
        # 백그라운드 작업이 갱신하고 UI가 읽는 진행 상태 (튜플 교체는 원자적)
        self.progress_state: Tuple[str, int, Optional[int], Optional[Path]] = ("", 0, None, None)
        self.busy_root: Optional[Path] = None
        self._cancel = threading.Event()
        self._busy_since = 0.0
        self.scale = max(1.0, root.winfo_fpixels("1i") / 96.0)

        self.settings = dict(DEFAULT_SETTINGS)
        if persist:
            self.settings.update({k: v for k, v in th.load_settings().items() if k in DEFAULT_SETTINGS})
        if theme_choice:
            self.settings["theme"] = theme_choice
        choice = self.settings["theme"]
        self.theme_choice = tk.StringVar(value=choice if choice in th.THEME_CHOICES else "system")
        self.auto_scan_var = tk.BooleanVar(value=bool(self.settings["auto_scan"]))
        self.include_hidden_var = tk.BooleanVar(value=bool(self.settings["include_normal_hidden"]))
        self.check_updates_var = tk.BooleanVar(value=bool(self.settings["check_updates"]))
        self.mode = th.resolve(self.theme_choice.get())
        self.pal = th.PALETTES[self.mode]

        root.title(f"{APP_TITLE} {__version__}")
        root.minsize(self.px(820), self.px(640))
        self._set_window_icon()
        self._init_fonts()
        self._apply_ttk_theme()
        self._build()
        self.apply_theme()
        self.refresh_drives()
        self._reset_results()
        self._bind_keys()
        root.bind("<Destroy>", self._on_destroy, add="+")
        self._jobs["drain"] = root.after(50, self._drain_queue)
        self._jobs["poll"] = root.after(POLL_MS, self._poll)
        if persist and self.check_updates_var.get():
            self._run_detached(update.check, self._on_update_checked)

    # ----------------------------------------------------------- helpers
    def circle(self, diameter: int, fg: str, bg: str) -> tk.PhotoImage:
        key = f"circle-{diameter}-{fg}-{bg}"
        if key not in self._images:
            self._images[key] = antialiased_circle(self.root, diameter, fg, bg)
        return self._images[key]  # type: ignore[return-value]

    def spinner(self, diameter: int, thickness: int, frame: int, frames: int, extent: int,
                fg: str, track: str, bg: str) -> tk.PhotoImage:
        """스피너 장면을 처음 쓸 때 만들어 두고 다시 쓴다(테마가 바뀌면 색이 달라 새로 만든다)."""
        key = f"spin-{diameter}-{thickness}-{frame}-{frames}-{extent}-{fg}-{track}-{bg}"
        if key not in self._images:
            self._images[key] = antialiased_spinner(self.root, diameter, thickness, frame * 360 / frames,
                                                    extent, fg, track, bg)
        return self._images[key]  # type: ignore[return-value]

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
            # 제목줄/작업 표시줄 아이콘: Windows는 .ico를 쓰면 크기별로 가장 선명한 그림을 고른다.
            # (icon.ico는 Tk가 읽을 수 있도록 PNG가 아닌 BMP 형식으로 저장되어 있어야 한다)
            ico = str(ASSETS / "icon.ico")
            try:
                self.root.iconbitmap(ico)
                self.root.iconbitmap(default=ico)
            except tk.TclError:
                pass

    def _init_fonts(self) -> None:
        families = set(tkfont.families(self.root))
        prefs = ["Malgun Gothic", "맑은 고딕", "Apple SD Gothic Neo", "Noto Sans CJK KR",
                 "Noto Sans KR", "NanumGothic"]
        family = next((f for f in prefs if f in families),
                      tkfont.nametofont("TkDefaultFont").actual("family"))
        self.family = family

        def F(size, weight="normal", underline=False):
            return tkfont.Font(root=self.root, family=family, size=size, weight=weight, underline=underline)

        self.fonts = {
            "title": F(17, "bold"),
            "title_sm": F(13, "bold"),
            "subtitle": F(10),
            "body": F(10),
            "strong": F(10, "bold"),
            "small": F(9),
            "small_bold": F(9, "bold"),
            "link": F(9, underline=True),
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

    def _save_settings(self) -> None:
        self.settings.update(
            theme=self.theme_choice.get(),
            auto_scan=bool(self.auto_scan_var.get()),
            include_normal_hidden=bool(self.include_hidden_var.get()),
            check_updates=bool(self.check_updates_var.get()),
        )
        if self.persist:
            data = th.load_settings()
            data.update(self.settings)
            th.save_settings(data)

    # ---------------------------------------------------------------- UI
    def _build(self) -> None:
        r = self.root
        pad = self.px(24)
        self.outer = ttk.Frame(r, padding=(pad, self.px(18), pad, self.px(16)))
        self.outer.pack(fill="both", expand=True)
        self._build_header()
        self._build_toolbar()

        self.banner = Banner(self.outer, self)
        self.banner.pack(fill="x")

        cards = ttk.Frame(self.outer)
        cards.pack(fill="x", pady=(self.px(12), self.px(8)))
        self.cards: Dict[str, Card] = {}
        for i, (key, caption, color) in enumerate(CARDS):
            card = Card(cards, self, key, caption, color, index=i + 1)
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else self.px(10), 0))
            cards.columnconfigure(i, weight=1, uniform="card")
            self.cards[key] = card

        self._build_filter_bar()
        self._build_footer()  # 결과 영역보다 먼저 bottom에 고정해야 가려지지 않음

        self.result_area = ttk.Frame(self.outer)
        self.result_area.pack(fill="both", expand=True)
        self.empty = EmptyState(self.result_area, self)
        self.busy_view = BusyPanel(self.result_area, self)
        self.table = ttk.Frame(self.result_area)
        cols = tuple(c for c, *_ in self.COLUMNS)
        self.tree = ttk.Treeview(self.table, columns=cols, show="headings", selectmode="browse", height=6)
        for c, title, w, stretch, anchor in self.COLUMNS:
            self.tree.heading(c, text=title, anchor="center", command=lambda c=c: self.toggle_sort(c))
            self.tree.column(c, width=self.px(w), minwidth=self.px(60), stretch=stretch, anchor=anchor)
        sb = ttk.Scrollbar(self.table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        # 경로가 열 폭보다 길면 가운데를 '...'로 줄이고, 마우스를 올리면 전체 경로를 보여준다
        self.path_col = FitColumn(self.tree, "path", self)
        self._show_view("empty")

    def _build_header(self) -> None:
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

        self.settings_btn = ttk.Menubutton(header, text="⚙  설정", cursor="hand2")
        menu = tk.Menu(self.settings_btn, tearoff=False, font=self.fonts["body"])
        self.theme_menu = tk.Menu(menu, tearoff=False, font=self.fonts["body"])
        for key in th.THEME_CHOICES:
            self.theme_menu.add_radiobutton(label=th.THEME_LABELS[key], value=key, variable=self.theme_choice,
                                            command=self.on_theme_choice)
        menu.add_cascade(label="테마", menu=self.theme_menu)
        menu.add_separator()
        menu.add_checkbutton(label="USB를 꽂으면 자동으로 검사", variable=self.auto_scan_var,
                             command=self.on_setting_changed)
        menu.add_checkbutton(label="원래 숨겨진 항목도 검사 (desktop.ini, .git 등)",
                             variable=self.include_hidden_var, command=self.on_include_hidden_changed)
        menu.add_separator()
        menu.add_checkbutton(label="시작할 때 새 버전 확인", variable=self.check_updates_var,
                             command=self.on_setting_changed)
        menu.add_command(label="지금 새 버전 확인", command=self.check_updates_now)
        menu.add_separator()
        menu.add_command(label="정보…", command=self.show_about)
        self.settings_btn["menu"] = menu
        self.settings_menu = menu
        self.settings_btn.pack(side="right", anchor="n")
        # 새 버전이 있을 때만 나타난다
        self.update_btn = ttk.Button(header, text="", cursor="hand2", command=self.open_update_page)

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self.outer)
        bar.pack(fill="x", pady=(self.px(20), self.px(12)))
        ttk.Label(bar, text="드라이브", font=self.fonts["strong"]).pack(side="left", padx=(0, self.px(10)))
        self.drive_var = tk.StringVar()
        self.drive_box = ttk.Combobox(bar, textvariable=self.drive_var, width=28, state="readonly",
                                      font=self.fonts["body"])
        self.drive_box.pack(side="left")
        self.drive_box.bind("<<ComboboxSelected>>", self._on_drive_selected)
        self.folder_btn = ttk.Button(bar, text="폴더 선택…", command=self.choose_folder, cursor="hand2")
        self.folder_btn.pack(side="left", padx=(self.px(8), 0))

        self.clean_btn = ttk.Button(bar, text="복구하기", command=self.start_clean, width=10)
        self._btn_state(self.clean_btn, "disabled")
        self.clean_btn.pack(side="right")
        self.scan_btn = ttk.Button(bar, text="검사하기", command=self.start_scan, width=10, cursor="hand2")
        self.scan_btn.pack(side="right", padx=(0, self.px(8)))

    def _build_filter_bar(self) -> None:
        """카드 아래, 표 위: 지금 무엇을 보고 있는지 + 필터 해제 + 내보내기."""
        bar = self.filter_bar = ttk.Frame(self.outer)
        bar.pack(fill="x", pady=(0, self.px(8)))
        self.filter_label = ttk.Label(bar, text="", font=self.fonts["body"])
        self.filter_label.pack(side="left")
        self.clear_filter_btn = ttk.Button(bar, text="✕  전체 보기", cursor="hand2", command=self.clear_filter)
        Tooltip(self.clear_filter_btn, self, lambda: "필터를 풀고 모든 항목을 봅니다  (Esc)")

        self.export_btn = ttk.Menubutton(bar, text="내보내기", cursor="hand2")
        menu = tk.Menu(self.export_btn, tearoff=False, font=self.fonts["body"])
        menu.add_command(label="결과를 클립보드에 복사", command=self.export_copy)
        menu.add_command(label="텍스트 파일로 저장…", command=lambda: self.export_save("txt"))
        menu.add_command(label="CSV 파일로 저장 (엑셀)…", command=lambda: self.export_save("csv"))
        self.export_btn["menu"] = menu
        self.export_menu = menu
        self.export_btn.pack(side="right")

    def _build_footer(self) -> None:
        footer = self.footer = ttk.Frame(self.outer)
        footer.pack(side="bottom", fill="x", pady=(self.px(12), 0))
        self.footer_note = ttk.Label(footer, text="복구 후에는 이 USB를 꽂았던 PC도 백신으로 검사하세요.",
                                     font=self.fonts["small"])
        self.footer_note.pack(side="left")
        self.security_link = ttk.Label(footer, text="Windows 보안 열기", font=self.fonts["link"], cursor="hand2")
        self.security_link.pack(side="left", padx=(self.px(8), 0))
        self.security_link.bind("<Button-1>", lambda e: self.open_security())
        Tooltip(self.security_link, self, lambda: "Windows 보안의 '바이러스 및 위협 방지'를 엽니다")

        self.eject_btn = ttk.Button(footer, text="USB 안전하게 제거", cursor="hand2", command=self.start_eject)
        self.open_btn = ttk.Button(footer, text="격리 폴더 열기", command=self.open_quarantine, cursor="hand2")
        self.quarantine_btn = ttk.Button(footer, text="격리 목록", command=self.show_quarantine, cursor="hand2")
        Tooltip(self.quarantine_btn, self, lambda: "격리한 파일을 보고, 잘못 격리된 파일을 되돌립니다")

    def _show_view(self, name: str) -> None:
        """결과 영역에 empty / table / busy 중 하나만 보인다."""
        views = {"empty": self.empty, "table": self.table, "busy": self.busy_view}
        for key, w in views.items():
            if key != name:
                w.pack_forget()
        views[name].pack(fill="both", expand=True)
        if name != "busy":
            self.busy_view.stop()

    def _show_empty(self, empty: bool) -> None:
        self._show_view("empty" if empty else "table")

    def _bind_keys(self) -> None:
        r = self.root
        r.bind("<F5>", lambda e: self.start_scan())
        r.bind("<Escape>", lambda e: self.clear_filter())
        for i, (key, _, _) in enumerate(CARDS, 1):
            r.bind(f"<Key-{i}>", lambda e, k=key: self.toggle_filter(k))
            r.bind(f"<KP_{i}>", lambda e, k=key: self.toggle_filter(k))

    # ------------------------------------------------------------- theme
    def on_theme_choice(self) -> None:
        self._save_settings()
        self.set_mode(th.resolve(self.theme_choice.get()))

    def set_mode(self, mode: str) -> None:
        if mode != self.mode:
            self.mode = mode
            self.pal = th.PALETTES[mode]
            self._apply_ttk_theme()
        self.apply_theme()

    def _on_drive_selected(self, _event=None) -> None:
        # 읽기 전용 콤보박스가 고른 글자를 파랗게 선택해 두는 것을 없앤다
        self.drive_box.selection_clear()
        self.outer.focus_set()
        self._reset_results()

    def _style_menus(self) -> None:
        """드롭다운 메뉴와 콤보박스 목록도 같은 글꼴·테마 색으로."""
        p = self.pal
        opts = dict(
            font=self.fonts["body"], background=p["surface"], foreground=p["text"],
            activebackground=p["info_bg"], activeforeground=p["text"],
            selectcolor=p["accent"], disabledforeground=p["faint"], relief="flat", borderwidth=1,
        )
        for m in (self.settings_menu, self.theme_menu, self.export_menu):
            try:
                m.configure(**opts)
            except tk.TclError:
                pass
        r = self.root
        for k, v in (("font", self.fonts["body"]), ("background", p["surface"]),
                     ("foreground", p["text"]), ("selectBackground", p["accent"]),
                     ("selectForeground", p["bg"])):
            r.option_add(f"*TCombobox*Listbox.{k}", v)
        try:
            lb = r.tk.eval(f"ttk::combobox::PopdownWindow {self.drive_box}") + ".f.l"
            r.tk.call(lb, "configure", "-font", self.fonts["body"], "-background", p["surface"],
                      "-foreground", p["text"], "-selectbackground", p["accent"],
                      "-selectforeground", p["bg"])
        except tk.TclError:
            pass

    def apply_theme(self) -> None:
        self._style_menus()
        p = self.pal
        self.subtitle.configure(foreground=p["muted"])
        self.footer_note.configure(foreground=p["muted"])
        self.filter_label.configure(foreground=p["muted"])
        self.security_link.configure(foreground=p["accent"])
        self.tree.tag_configure("bad", foreground=p["danger"])
        self.tree.tag_configure("warn", foreground=p["warn"])
        self.tree.tag_configure("info", foreground=p["text"])
        for w in (self.banner, self.empty, self.busy_view, *self.cards.values()):
            w.redraw()
        self._emphasize(self.clean_btn if self._needs_clean() else self.scan_btn)
        if self.update_info and self.themed:
            self.update_btn.configure(style="Accent.TButton")
        th.set_title_bar_dark(self.root, self.mode == "dark")
        # 테마 색으로 스피너 장면을 쉬는 동안 미리 만들어 둔다
        self.root.after(300, self.busy_view.prewarm)

    # ---------------------------------------------------------- settings
    def on_setting_changed(self) -> None:
        self._save_settings()

    def on_include_hidden_changed(self) -> None:
        self._save_settings()
        if self.report is not None and not self.busy:
            self._flash("설정을 바꿨습니다. [검사하기]를 다시 누르면 적용됩니다.")

    def show_about(self) -> None:
        messagebox.showinfo(
            APP_TITLE,
            f"{APP_TITLE} {__version__}\n"
            "USB 바로가기 바이러스 복구 도구\n\n"
            f"https://github.com/{update.REPO}\n\n"
            "아이콘: Pen drive icons created by Magnific - Flaticon\n"
            "https://www.flaticon.com/free-icons/pen-drive",
        )

    # ------------------------------------------------------------ update
    def _on_update_checked(self, info: object) -> None:
        if isinstance(info, update.ReleaseInfo):
            self.update_info = info
            self.update_btn.configure(text=f"새 버전 {info.version} 받기")
            if self.themed:
                self.update_btn.configure(style="Accent.TButton")
            self.update_btn.pack(side="right", anchor="n", padx=(0, self.px(8)))

    def check_updates_now(self) -> None:
        def done(info: object) -> None:
            if info is None:
                messagebox.showwarning(APP_TITLE, "새 버전 정보를 가져오지 못했습니다.\n인터넷 연결을 확인해 주세요.")
            elif update.is_newer(info.version):  # type: ignore[union-attr]
                self._on_update_checked(info)
                if messagebox.askyesno(APP_TITLE, f"새 버전 {info.version}이(가) 있습니다.\n"  # type: ignore[union-attr]
                                                  f"(지금 버전: {__version__})\n\n다운로드 페이지를 열까요?"):
                    self.open_update_page()
            else:
                messagebox.showinfo(APP_TITLE, f"최신 버전을 쓰고 있습니다. ({__version__})")

        self._run_detached(update.fetch_latest, done)

    def open_update_page(self) -> None:
        winutil.open_url(self.update_info.url if self.update_info else update.RELEASES_URL)

    # ------------------------------------------------------------ drives
    def refresh_drives(self) -> None:
        drives = removable_drives()
        self._drive_map = {}
        values = []
        label_of = {}
        for d in drives:
            label = volume_label(d)
            text = f"{d}  {label}" if label else f"{d}  이동식 디스크"
            self._drive_map[text] = d
            label_of[d] = text
            values.append(text)
        current = self.drive_var.get()
        custom = [v for v in (self.drive_box.cget("values") or ()) if v not in self._drive_map and v == current]
        self.drive_box.configure(values=values + custom)

        first_time = self._known_drives is None
        new = [] if first_time else sorted(set(drives) - self._known_drives)
        self._known_drives = set(drives)

        if new and not self.busy and self.dialog is None:
            # 새로 꽂은 USB를 바로 선택한다
            self.drive_var.set(label_of[new[0]])
            self._reset_results()
            if self.auto_scan_var.get():
                self.start_scan()
            else:
                self.banner.show("info", f"새 USB를 찾았습니다: {new[0]}",
                                 "[검사하기]를 누르세요.  (꽂자마자 검사하려면 설정에서 '자동으로 검사'를 켜세요)")
            return
        if current not in values and current not in custom:
            self.drive_var.set(values[0] if values else "")
            if self.drive_var.get() != current:
                self._reset_results()

    def _on_destroy(self, event) -> None:
        """창을 닫을 때 예약된 작업을 모두 멈춘다(닫힌 창을 건드리는 오류 방지)."""
        if event.widget is not self.root or self.closed:
            return
        self.closed = True
        self._cancel.set()
        self.busy_view.stop()
        for job in list(self._jobs.values()) + ([self._flash_job] if self._flash_job else []):
            try:
                self.root.after_cancel(job)
            except tk.TclError:
                pass
        self._jobs.clear()

    def _after(self, name: str, ms: int, fn: Callable[[], None]) -> None:
        if not self.closed:
            self._jobs[name] = self.root.after(ms, fn)

    def _poll(self) -> None:
        if self.closed:
            return
        if not self.busy and self._eject_target is None:
            self.refresh_drives()
            if self.theme_choice.get() == "system":
                mode = th.system_theme()
                if mode != self.mode:
                    self.set_mode(mode)
        self._after("poll", POLL_MS, self._poll)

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

    # ------------------------------------------------------------ filter
    def toggle_filter(self, key: str) -> None:
        """카드를 누르면 그 종류만 표에 보이고, 같은 카드를 다시 누르면 전체로 돌아간다."""
        if self.busy or self.report is None or not self._rows:
            return
        if self.filter_kind == key:
            self.filter_kind = None
        elif self.cards[key].value:
            self.filter_kind = key
        else:
            return
        self._apply_filter()

    def clear_filter(self) -> None:
        if self.filter_kind is not None:
            self.filter_kind = None
            self._apply_filter()

    def visible_rows(self) -> List[Entry]:
        rows = list(self._rows)
        if self.filter_kind is not None:
            kinds = CARD_KINDS[self.filter_kind]
            rows = [r for r in rows if r.kind in kinds]
        if self.sort is not None:
            col, desc = self.sort
            rows.sort(key=self.SORT_KEYS[col], reverse=desc)
        return rows

    # (열, 제목, 폭, 늘어남, 정렬)
    COLUMNS = (
        ("kind", "구분", 140, False, "w"),
        ("path", "경로", 260, True, "w"),
        ("reason", "내용", 280, True, "w"),
        ("size", "크기", 130, False, "e"),
    )
    KIND_ORDER = {k: i for i, k in enumerate((KIND_LNK, KIND_AUTORUN, KIND_PAYLOAD, KIND_CONTAINER, KIND_HIDDEN))}
    SORT_KEYS = {
        "kind": lambda e: (App.KIND_ORDER.get(e.kind, 99), e.path.lower()),
        "path": lambda e: e.path.lower(),
        "reason": lambda e: (e.reason, e.path.lower()),
        "size": lambda e: (e.size_bytes, e.path.lower()),
    }

    def toggle_sort(self, col: str) -> None:
        """열 제목을 누를 때마다 오름차순 → 내림차순 → 원래 순서. 크기는 큰 것부터 시작한다."""
        if self.busy:
            return
        first_desc = col == "size"
        if self.sort is None or self.sort[0] != col:
            self.sort = (col, first_desc)
        elif self.sort[1] == first_desc:
            self.sort = (col, not first_desc)
        else:
            self.sort = None
        self._update_headings()
        if self._rows:
            self._apply_filter()

    def _update_headings(self) -> None:
        for c, title, *_ in self.COLUMNS:
            mark = ""
            if self.sort is not None and self.sort[0] == c:
                mark = "  ▼" if self.sort[1] else "  ▲"
            self.tree.heading(c, text=title + mark)

    def _apply_filter(self) -> None:
        rows = self.visible_rows()
        self.tree.delete(*self.tree.get_children())
        self.path_col.clear()
        for e in rows:
            tag = {KIND_HIDDEN: "info", KIND_CONTAINER: "warn"}.get(e.kind, "bad")
            iid = self.tree.insert("", "end", values=(f"●  {e.kind}", e.path, e.reason, e.size_text), tags=(tag,))
            self.path_col.set(iid, e.path)
        if rows:
            self.tree.yview_moveto(0)
        for key, card in self.cards.items():
            card.set_state(selected=key == self.filter_kind, dimmed=self.filter_kind not in (None, key))
            card.update_cursor()
        self._update_filter_bar()

    def _update_filter_bar(self) -> None:
        if self._flash_job is not None:
            return  # 잠깐 띄운 안내가 끝나면 다시 그린다
        total = len(self._rows)
        report = self.report
        if report is None:
            text = ""
        elif self.filter_kind is not None:
            shown = len(self.visible_rows())
            text = f"{self.filter_kind} {shown:,}개만 보는 중  ·  전체 {total:,}개"
        elif total:
            text = f"전체 {total:,}개 항목  ·  카드를 누르면 종류별로 볼 수 있습니다"
        else:
            text = "발견된 항목이 없습니다"
        if report is not None and report.excluded_hidden and self.filter_kind is None:
            text += f"  ·  원래 숨겨진 항목 {len(report.excluded_hidden):,}개 제외"
        self.filter_label.configure(text=text, foreground=self.pal["accent" if self.filter_kind else "muted"])
        if self.filter_kind is not None:
            self.clear_filter_btn.pack(side="left", padx=(self.px(10), 0))
        else:
            self.clear_filter_btn.pack_forget()
        self._btn_state(self.export_btn, "normal" if report is not None and not self.busy else "disabled")

    def _flash(self, message: str, ms: int = 3000) -> None:
        """필터 줄 자리에 잠깐 안내를 띄운다(복사 완료 등)."""
        if self._flash_job is not None:
            self.root.after_cancel(self._flash_job)
        self.filter_label.configure(text="✓  " + message, foreground=self.pal["success"])
        self.clear_filter_btn.pack_forget()

        def restore() -> None:
            self._flash_job = None
            self._update_filter_bar()

        self._flash_job = self.root.after(ms, restore)

    # ------------------------------------------------------------ export
    def export_copy(self) -> None:
        if self.report is None:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(format_text(self.report))
        self._flash("검사 결과를 클립보드에 복사했습니다. 메일이나 메신저에 붙여넣으세요.")

    def export_save(self, kind: str) -> None:
        if self.report is None:
            return
        drive = winutil.drive_root(self.report.root).rstrip(":\\") or self.report.root.name or "usb"
        name = f"usb-unshortcut_{drive}_{datetime.now():%Y%m%d-%H%M}.{kind}"
        types = [("CSV (엑셀)", "*.csv")] if kind == "csv" else [("텍스트", "*.txt")]
        path = filedialog.asksaveasfilename(
            title="검사 결과 저장", initialdir=str(_default_save_dir()), initialfile=name,
            defaultextension=f".{kind}", filetypes=types + [("모든 파일", "*.*")],
        )
        if not path:
            return
        try:
            save_report(self.report, Path(path))
        except OSError as e:
            messagebox.showerror(APP_TITLE, f"저장하지 못했습니다.\n\n{e}")
            return
        self._flash(f"저장했습니다: {Path(path).name}")

    # ------------------------------------------------------------ footer
    def _can_eject(self, path: Optional[Path]) -> bool:
        return path is not None and winutil.is_removable(path)

    def _update_footer(self) -> None:
        for b in (self.eject_btn, self.open_btn, self.quarantine_btn):
            b.pack_forget()
        if self.busy:
            return
        path = self.selected_path()
        # 오른쪽부터: 안전하게 제거 → 격리 폴더 열기 → 격리 목록
        if self.report is not None and self._can_eject(path) and self._eject_target is None:
            self.eject_btn.pack(side="right")
        if self.result and self.result.quarantined and self.result.quarantine_dir \
                and self.result.quarantine_dir.exists():
            self.open_btn.pack(side="right", padx=(0, self.px(8)))
        if path is not None and quarantine_has_items(path):
            self.quarantine_btn.pack(side="right", padx=(0, self.px(8)))

    def open_security(self) -> None:
        if not winutil.open_windows_security():
            messagebox.showinfo(APP_TITLE, "Windows 보안 → 바이러스 및 위협 방지 → [빠른 검사]를 실행하세요.")

    def show_quarantine(self) -> None:
        path = self.selected_path()
        if path is None or self.busy or self.dialog is not None:
            return
        from .dialogs import QuarantineDialog

        self.dialog = QuarantineDialog(self, path)

    def on_quarantine_changed(self, restored: int) -> None:
        if restored:
            self._reset_results()
            self.banner.show("success", f"격리된 파일 {restored}개를 원래 위치로 되돌렸습니다",
                             "상태를 확인하려면 [검사하기]를 다시 누르세요.")
        self._update_footer()

    def start_eject(self) -> None:
        path = self.selected_path()
        if path is None or self.busy:
            return
        root = Path(winutil.drive_root(path))
        if not winutil.eject(root):
            self.banner.show("warn", "USB를 제거하지 못했습니다", "작업 표시줄의 'USB 안전하게 제거' 아이콘을 이용해 주세요.")
            return
        self._eject_target = root
        self._eject_deadline = time.monotonic() + 10
        self._update_footer()
        self.banner.show("info", f"{root} 를 안전하게 제거하는 중…", "잠시만 기다려 주세요.")
        self._after("eject", 500, self._check_eject)

    def _check_eject(self) -> None:
        root = self._eject_target
        if root is None or self.closed:
            return
        if not winutil.drive_present(root):
            self._eject_target = None
            self.refresh_drives()
            self._reset_results()
            self.banner.show("success", "이제 USB를 뽑아도 됩니다", f"{root} 를 안전하게 제거했습니다.")
        elif time.monotonic() > self._eject_deadline:
            self._eject_target = None
            self._update_footer()
            self.banner.show("warn", "USB를 제거하지 못했습니다",
                             "USB 안의 파일이나 폴더를 연 창(탐색기, 문서 등)을 모두 닫고 다시 시도하세요.")
        else:
            self._after("eject", 500, self._check_eject)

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

    def _set_busy(self, busy: bool, title: str = "", root: Optional[Path] = None,
                  cancellable: bool = False, banner: str = "작업 중입니다") -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        for b in (self.scan_btn, self.folder_btn, self.settings_btn):
            self._btn_state(b, state)
        self.drive_box.configure(state="disabled" if busy else "readonly")
        for c in self.cards.values():
            c.update_cursor()
        if busy:
            self._busy_since = time.monotonic()
            self._cancel.clear()
            self.busy_root = root
            self.progress_state = ("", 0, None, None)
            self._btn_state(self.clean_btn, "disabled")
            self._update_footer()
            self._update_filter_bar()
            self.banner.show("info", banner, "끝날 때까지 USB를 뽑지 마세요.")
            self._show_view("busy")
            self.busy_view.start(title, cancellable)
        else:
            self.busy_view.stop()

    YIELD_EVERY = 128  # 검사 스레드가 이만큼 처리할 때마다 화면 쪽에 차례를 넘긴다

    def _on_progress(self, phase: str, done: int, total: Optional[int], path: Optional[object]) -> None:
        """작업 스레드에서 호출된다. 상태만 바꾸고 그리기는 UI 스레드가 한다."""
        if self._cancel.is_set():
            raise ScanCancelled()
        self.progress_state = (phase, done, total, path)  # type: ignore[assignment]
        if done % self.YIELD_EVERY == 0:
            # Python은 한 번에 한 스레드만 계산하므로, 검사가 계속 붙잡고 있으면
            # 창 이동·그리기가 밀린다. 아주 잠깐 쉬어 화면 스레드가 먼저 돌게 한다.
            time.sleep(0.0005)

    def cancel_scan(self) -> None:
        if self.busy:
            self._cancel.set()
            self.busy_view.cancel_btn.configure(state="disabled", text="취소 중…")

    MIN_BUSY_S = 0.6  # 너무 빨리 끝나도 화면이 번쩍이지 않게 최소한 보여줌

    def _finish_later(self, fn: Callable[[], None]) -> None:
        wait = self.MIN_BUSY_S - (time.monotonic() - self._busy_since)
        if wait > 0:
            self._after("finish", int(wait * 1000), fn)
        else:
            fn()

    def _run_bg(self, work: Callable[[], object], done: Callable[[object], None]) -> None:
        def runner() -> None:
            try:
                res = work()
                self._queue.put(lambda: self._finish_later(lambda: done(res)))
            except ScanCancelled:
                self._queue.put(lambda: self._finish_later(self._on_cancelled))
            except Exception as e:  # pragma: no cover
                err = e
                self._queue.put(lambda: self._on_error(err))

        threading.Thread(target=runner, daemon=True).start()

    def _run_detached(self, work: Callable[[], object], done: Callable[[object], None]) -> None:
        """화면을 막지 않는 가벼운 백그라운드 작업(업데이트 확인 등)."""
        def runner() -> None:
            try:
                res = work()
            except Exception:
                res = None
            self._queue.put(lambda: done(res))

        threading.Thread(target=runner, daemon=True).start()

    def _drain_queue(self) -> None:
        if self.closed:
            return
        try:
            while True:
                self._queue.get_nowait()()
        except queue.Empty:
            pass
        self._after("drain", 50, self._drain_queue)

    def _on_cancelled(self) -> None:
        self._set_busy(False)
        self._reset_results()
        self.banner.show("info", "검사를 취소했습니다", "다시 하려면 [검사하기]를 누르세요.")

    def _on_error(self, e: Exception) -> None:
        self._set_busy(False)
        self._show_view("empty")
        self._update_footer()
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
        if self.busy or self._eject_target is not None:
            return
        path = self._validate()
        if path is None:
            return
        self._reset_results()
        include = bool(self.include_hidden_var.get())
        self._set_busy(True, f"{path} 검사 중", root=path, cancellable=True, banner="검사 중입니다")
        self._run_bg(lambda: scan(path, self.backend, progress=self._on_progress,
                                  include_normal_hidden=include), self._on_scanned)

    def _on_scanned(self, report: object) -> None:
        assert isinstance(report, ScanReport)
        self.report = report
        self._set_busy(False)
        self._show_report(report)

    def _show_report(self, report: ScanReport) -> None:
        self._rows = report_entries(report)
        for k, n in card_counts(report).items():
            self.cards[k].set(n)
        self.filter_kind = None
        self._apply_filter()

        warn = f" (읽지 못한 항목 {len(report.errors)}건)" if report.errors else ""
        if report.clean:
            self._show_view("empty")
            extra = ""
            if report.excluded_hidden:
                extra = f"\n원래 숨겨진 항목 {len(report.excluded_hidden):,}개(desktop.ini 등)는 그대로 둡니다."
            self.empty.set_text("깨끗합니다", "바로가기 바이러스의 흔적을 찾지 못했습니다." + extra)
            self.banner.show("success", "문제가 없습니다", f"{report.root} 은(는) 깨끗합니다.{warn}")
            self._btn_state(self.clean_btn, "disabled")
        else:
            self._show_view("table")
            if report.infected:
                self.banner.show("danger", "바로가기 바이러스 흔적이 발견되었습니다",
                                 f"[복구하기]를 누르면 악성 파일을 격리하고 원본을 되찾습니다.{warn}")
            else:
                self.banner.show("warn", "숨겨진 항목이 있습니다",
                                 f"[복구하기]를 누르면 다시 보이게 합니다.{warn}")
            self._btn_state(self.clean_btn, "normal")
        self._emphasize(self.clean_btn if self._needs_clean() else self.scan_btn)
        self._update_footer()

    def start_clean(self) -> None:
        report = self.report
        if report is None or self.busy:
            return
        msg = (
            f"{report.root} 을(를) 복구합니다.\n\n"
            f"• 격리: {len(report.to_quarantine)}개 (삭제하지 않고 격리 폴더로 옮김)\n"
            f"• 숨김 해제: {len(report.hidden_items)}개\n"
            f"• 숨김 폴더에서 원본 꺼내기: {len(report.containers)}개 폴더\n\n"
            "잘못 격리된 파일은 나중에 [격리 목록]에서 되돌릴 수 있습니다.\n계속할까요?"
        )
        if not messagebox.askyesno(APP_TITLE, msg):
            return
        include = bool(self.include_hidden_var.get())
        self._set_busy(True, f"{report.root} 복구 중", root=report.root, cancellable=False,
                       banner="복구 중입니다")

        def work():
            # 복구는 중간에 멈추면 반쯤 바뀐 상태가 되므로 취소를 받지 않는다
            res = clean(report, self.backend, progress=lambda *a: setattr(self, "progress_state", a))
            return res, scan(report.root, self.backend, include_normal_hidden=include)

        self._run_bg(work, self._on_cleaned)

    def _on_cleaned(self, payload: object) -> None:
        result, report = payload  # type: ignore[misc]
        assert isinstance(result, CleanResult) and isinstance(report, ScanReport)
        self._set_busy(False)
        self.report = report
        self.result = result
        self._show_report(report)
        self._btn_state(self.clean_btn, "disabled")
        self._emphasize(self.scan_btn)
        summary = (f"격리 {len(result.quarantined)}개 · 숨김 해제 {len(result.unhidden)}개 · "
                   f"원본 복원 {len(result.restored)}개")
        if result.errors:
            self.banner.show("warn", f"복구했지만 {len(result.errors)}건을 처리하지 못했습니다", summary)
            messagebox.showwarning(APP_TITLE, "일부 항목을 처리하지 못했습니다.\n\n" + "\n".join(result.errors[:10]))
        else:
            self._show_view("empty")
            tip = "USB를 빼기 전에 [USB 안전하게 제거]를 누르세요." if self._can_eject(self.selected_path()) else \
                "잘못 격리된 파일은 [격리 목록]에서 되돌릴 수 있습니다."
            self.empty.set_text("복구를 마쳤습니다", tip)
            self.banner.show("success", "복구 완료", summary)
        self._update_footer()

    def open_quarantine(self) -> None:
        if self.result and self.result.quarantine_dir:
            open_in_explorer(self.result.quarantine_dir)

    def _reset_results(self) -> None:
        self.report = None
        self.result = None
        self._rows = []
        self.filter_kind = None
        for c in self.cards.values():
            c.set(None)
            c.set_state(False, False)
        self.tree.delete(*self.tree.get_children())
        self.path_col.clear()
        self._btn_state(self.clean_btn, "disabled")
        self._emphasize(self.scan_btn)
        self._show_view("empty")
        self.empty.set_text("아직 검사하지 않았습니다",
                            "USB를 고른 뒤 [검사하기]를 누르면 결과가 여기에 표시됩니다.")
        if self.drive_var.get():
            self.banner.show("info", f"{self.selected_path()} 준비됨", "[검사하기]를 누르세요.  (단축키 F5)")
        else:
            self.banner.show("info", "USB를 꽂아 주세요",
                             "이동식 드라이브가 보이면 자동으로 선택됩니다. 다른 위치는 [폴더 선택…]을 누르세요.")
        self._update_filter_bar()
        self._update_footer()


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
    w, h = app.px(920), app.px(720)
    x = max(0, (root.winfo_screenwidth() - w) // 2)
    y = max(0, (root.winfo_screenheight() - h) // 3)
    root.geometry(f"{w}x{h}+{x}+{y}")
    root.deiconify()
    th.set_title_bar_dark(root, app.mode == "dark")
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
