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
import time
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
from .scanner import ScanCancelled, ScanReport, is_invisible_name, scan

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


def _hex(c: str) -> Tuple[int, int, int]:
    c = c.lstrip("#")
    return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)


def antialiased_circle(master, diameter: int, fg: str, bg: str, ss: int = 4) -> tk.PhotoImage:
    """가장자리를 부드럽게 섞은 원 이미지.

    Tk 캔버스의 create_oval은 안티에일리어싱이 없어 작은 원이 울퉁불퉁해 보인다.
    배경색을 알고 있으므로, 픽셀마다 원이 덮는 비율(ss×ss 샘플)만큼 두 색을 섞어 그린다.
    """
    d = max(2, int(diameter))
    (fr, fg_, fb), (br, bgg, bb) = _hex(fg), _hex(bg)
    r = d / 2.0
    r2 = r * r
    step = 1.0 / ss
    offs = [(i + 0.5) * step for i in range(ss)]
    n = ss * ss
    rows = []
    for y in range(d):
        row = []
        for x in range(d):
            inside = 0
            for oy in offs:
                dy = y + oy - r
                dy2 = dy * dy
                for ox in offs:
                    dx = x + ox - r
                    if dx * dx + dy2 <= r2:
                        inside += 1
            a = inside / n
            row.append("#%02x%02x%02x" % (
                round(br + (fr - br) * a), round(bgg + (fg_ - bgg) * a), round(bb + (fb - bb) * a)))
        rows.append("{" + " ".join(row) + "}")
    img = tk.PhotoImage(master=master, width=d, height=d)
    img.put(" ".join(rows))
    return img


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
        self.create_image(x + dot, cy, image=self.app.circle(dot * 2, accent if active else p["faint"], fill))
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
        self.create_image(cx, cy, image=self.app.circle(r * 2, color, p[self.kind + "_bg"]))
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


def ellipsize_middle(font: tkfont.Font, text: str, width: int) -> str:
    """주어진 픽셀 폭에 맞게 가운데를 …로 줄인다(경로의 앞뒤가 보이도록)."""
    if width <= 0 or font.measure(text) <= width:
        return text
    lo, hi = 0, len(text)
    best = "…"
    while lo <= hi:
        keep = (lo + hi) // 2
        head = text[: (keep + 1) // 2]
        tail = text[len(text) - keep // 2:] if keep // 2 else ""
        cand = head + "…" + tail
        if font.measure(cand) <= width:
            best, lo = cand, keep + 1
        else:
            hi = keep - 1
    return best


PHASE_TEXT = {
    "walk": ("1 / 3단계", "파일 목록을 읽는 중"),
    "attrs": ("2 / 3단계", "숨김 속성을 확인하는 중"),
    "lnk": ("3 / 3단계", "바로가기를 분석하는 중"),
    "clean": ("", "격리하고 원래대로 되돌리는 중"),
}


class BusyPanel(Panel):
    """작업 중 화면: 회전 스피너 + 단계 + 진행 막대 + 현재 경로 + 취소."""

    FRAME_MS = 33

    def __init__(self, master, app: "App") -> None:
        super().__init__(master, app, height=app.px(200))
        self.title = ""
        self.angle = 0
        self.slide = 0.0
        self.running = False
        self.cancel_btn = ttk.Button(self, text="취소", width=8, cursor="hand2", command=app.cancel_scan)
        self.show_cancel = False

    def start(self, title: str, cancellable: bool) -> None:
        self.title = title
        self.show_cancel = cancellable
        self.cancel_btn.configure(state="normal", text="취소")
        if not self.running:
            self.running = True
            self._tick()

    def stop(self) -> None:
        self.running = False

    def _tick(self) -> None:
        if not self.running:
            return
        self.angle = (self.angle - 10) % 360
        self.slide = (self.slide + 0.012) % 1.0
        self.redraw()
        self.after(self.FRAME_MS, self._tick)

    def draw(self, w: int, h: int) -> None:
        p, f, s = self.pal, self.app.fonts, self.s
        _round_rect(self, 1, 1, w - 2, h - 2, s(8), fill=p["surface"], outline=p["border"])
        phase, done, total, path = self.app.progress_state

        # 세로 배치 높이 계산 후 가운데 정렬
        block = s(48) + s(18) + s(22) + s(20) + s(14) + s(16) + s(14) + s(20) + (s(40) if self.show_cancel else 0)
        y = max(s(16), (h - block) // 2)
        cx = w // 2

        # 스피너
        r = s(22)
        cy = y + r
        self.create_oval(cx - r, cy - r, cx + r, cy + r, outline=p["border"], width=s(4))
        self.create_arc(cx - r, cy - r, cx + r, cy + r, start=self.angle, extent=100,
                        style="arc", outline=p["accent"], width=s(4))
        y = cy + r + s(18)

        # 제목 / 단계
        self.create_text(cx, y, text=self.title, font=f["title_sm"], fill=p["text"], anchor="n")
        y += s(30)
        step, label = PHASE_TEXT.get(phase, ("", "준비 중"))
        sub = f"{step} · {label}" if step else label
        self.create_text(cx, y, text=sub, font=f["body"], fill=p["muted"], anchor="n")
        y += s(30)

        # 진행 막대
        bw = min(s(420), w - s(80))
        bx = cx - bw // 2
        bh = s(6)
        _round_rect(self, bx, y, bx + bw, y + bh, bh // 2, fill=p["border"], outline="")
        if total:
            frac = max(0.0, min(1.0, done / total))
            if frac > 0:
                _round_rect(self, bx, y, bx + max(bh, int(bw * frac)), y + bh, bh // 2, fill=p["accent"], outline="")
            count = f"{done:,} / {total:,}  ({frac * 100:.0f}%)"
        else:
            seg = int(bw * 0.28)
            x0 = bx - seg + int((bw + seg) * self.slide)
            a, b = max(bx, x0), min(bx + bw, x0 + seg)
            if b - a > bh:
                _round_rect(self, a, y, b, y + bh, bh // 2, fill=p["accent"], outline="")
            count = f"{done:,}개 찾음" if phase == "walk" else ""
        y += bh + s(12)
        self.create_text(cx, y, text=count, font=f["small"], fill=p["muted"], anchor="n")
        y += s(22)

        # 현재 경로
        if path is not None:
            try:
                shown = str(path.relative_to(self.app.busy_root)) if self.app.busy_root else str(path)
            except ValueError:
                shown = str(path)
            shown = ellipsize_middle(f["small"], shown, w - s(80))
            self.create_text(cx, y, text=shown, font=f["small"], fill=p["faint"], anchor="n")
        y += s(28)

        if self.show_cancel:
            self.create_window(cx, y, window=self.cancel_btn, anchor="n")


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
        # 백그라운드 작업이 갱신하고 UI가 읽는 진행 상태 (튜플 교체는 원자적)
        self.progress_state: Tuple[str, int, Optional[int], Optional[Path]] = ("", 0, None, None)
        self.busy_root: Optional[Path] = None
        self._cancel = threading.Event()
        self._busy_since = 0.0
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
    def circle(self, diameter: int, fg: str, bg: str) -> tk.PhotoImage:
        key = f"circle-{diameter}-{fg}-{bg}"
        if key not in self._images:
            self._images[key] = antialiased_circle(self.root, diameter, fg, bg)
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
            "title_sm": F(13, "bold"),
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
        menu = tk.Menu(self.theme_btn, tearoff=False, font=self.fonts["body"])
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
        self.drive_box.bind("<<ComboboxSelected>>", self._on_drive_selected)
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

        # 결과 영역: 빈 상태 ↔ 표
        self.result_area = ttk.Frame(self.outer)
        self.result_area.pack(fill="both", expand=True)
        self.empty = EmptyState(self.result_area, self)
        self.busy_view = BusyPanel(self.result_area, self)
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
        try:
            self.theme_menu.configure(**opts)
        except tk.TclError:
            pass
        r = self.root
        for k, v in (("font", self.fonts["body"]), ("background", p["surface"]),
                     ("foreground", p["text"]), ("selectBackground", p["accent"]),
                     ("selectForeground", p["bg"])):
            r.option_add(f"*TCombobox*Listbox.{k}", v)
        # 이미 만들어진 목록(popdown)에도 적용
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
        icons = {"system": "◐", "light": "☀", "dark": "☾"}
        choice = self.theme_choice.get()
        name = "시스템" if choice == "system" else th.THEME_LABELS[choice]
        self.theme_btn.configure(text=f"{icons[choice]}  테마: {name}")
        self.subtitle.configure(foreground=p["muted"])
        self.footer_note.configure(foreground=p["muted"])
        self.tree.tag_configure("bad", foreground=p["danger"])
        self.tree.tag_configure("warn", foreground=p["warn"])
        self.tree.tag_configure("info", foreground=p["text"])
        for w in (self.banner, self.empty, self.busy_view, *self.cards.values()):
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

    def _set_busy(self, busy: bool, title: str = "", root: Optional[Path] = None,
                  cancellable: bool = False, banner: str = "작업 중입니다") -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        for b in (self.scan_btn, self.folder_btn, self.theme_btn):
            self._btn_state(b, state)
        self.drive_box.configure(state="disabled" if busy else "readonly")
        if busy:
            self._busy_since = time.monotonic()
            self._cancel.clear()
            self.busy_root = root
            self.progress_state = ("", 0, None, None)
            self._btn_state(self.clean_btn, "disabled")
            self.open_btn.pack_forget()
            self.banner.show("info", banner, "끝날 때까지 USB를 뽑지 마세요.")
            self._show_view("busy")
            self.busy_view.start(title, cancellable)
        else:
            self.busy_view.stop()

    def _on_progress(self, phase: str, done: int, total: Optional[int], path: Optional[Path]) -> None:
        """작업 스레드에서 호출된다. 상태만 바꾸고 그리기는 UI 스레드가 한다."""
        if self._cancel.is_set():
            raise ScanCancelled()
        self.progress_state = (phase, done, total, path)

    def cancel_scan(self) -> None:
        if self.busy:
            self._cancel.set()
            self.busy_view.cancel_btn.configure(state="disabled", text="취소 중…")

    MIN_BUSY_S = 0.6  # 너무 빨리 끝나도 화면이 번쩍이지 않게 최소한 보여줌

    def _finish_later(self, fn: Callable[[], None]) -> None:
        wait = self.MIN_BUSY_S - (time.monotonic() - self._busy_since)
        if wait > 0:
            self.root.after(int(wait * 1000), fn)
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

    def _drain_queue(self) -> None:
        try:
            while True:
                self._queue.get_nowait()()
        except queue.Empty:
            pass
        self.root.after(50, self._drain_queue)

    def _on_cancelled(self) -> None:
        self._set_busy(False)
        self._reset_results()
        self.banner.show("info", "검사를 취소했습니다", "다시 하려면 [검사하기]를 누르세요.")

    def _on_error(self, e: Exception) -> None:
        self._set_busy(False)
        self._show_view("empty")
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
        self._set_busy(True, f"{path} 검사 중", root=path, cancellable=True, banner="검사 중입니다")
        self._run_bg(lambda: scan(path, self.backend, progress=self._on_progress), self._on_scanned)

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
        self._set_busy(True, f"{report.root} 복구 중", root=report.root, cancellable=False,
                       banner="복구 중입니다")

        def work():
            # 복구는 중간에 멈추면 반쯤 바뀐 상태가 되므로 취소를 받지 않는다
            res = clean(report, self.backend, progress=lambda *a: setattr(self, "progress_state", a))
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
