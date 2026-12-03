"""GUI 화면 부품: 둥근 패널, 요약 카드, 안내 띠, 빈 화면, 작업 중 화면, 툴팁."""

from __future__ import annotations

import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk
from typing import TYPE_CHECKING, Callable, Dict, Optional, Tuple

if TYPE_CHECKING:  # pragma: no cover
    from .gui import App


# ---------------------------------------------------------------------------
# 그리기 도우미
# ---------------------------------------------------------------------------


def round_rect(c: tk.Canvas, x1, y1, x2, y2, r, **kw):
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


def _blend(a: Tuple[int, int, int], b: Tuple[int, int, int], t: float) -> Tuple[float, float, float]:
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)


def antialiased_spinner(master, diameter: int, thickness: float, start_deg: float, extent_deg: float,
                        fg: str, track: str, bg: str) -> tk.PhotoImage:
    """부드러운 원형 스피너 한 장면: 옅은 고리 위에 끝이 둥근 호(arc).

    Tk 캔버스의 create_arc/create_oval은 안티에일리어싱이 없어 울퉁불퉁하다.
    픽셀마다 고리·호·둥근 끝이 덮는 비율을 거리로 계산해 배경색과 섞는다.
    각도는 12시 방향에서 시계 방향으로 잰다.
    """
    import math

    d = max(4, int(diameter))
    c = d / 2.0
    half = thickness / 2.0
    radius = c - half - 0.5
    fg_c, tr_c, bg_c = _hex(fg), _hex(track), _hex(bg)
    a0 = math.radians(start_deg)
    a1 = math.radians(start_deg + extent_deg)
    caps = [(c + radius * math.sin(a), c - radius * math.cos(a)) for a in (a0, a1)]
    rows = []
    for y in range(d):
        py = y + 0.5 - c
        row = []
        for x in range(d):
            px = x + 0.5 - c
            r = math.hypot(px, py)
            ring = min(1.0, max(0.0, half + 0.5 - abs(r - radius)))
            col = _blend(bg_c, tr_c, ring) if ring > 0 else bg_c
            arc = 0.0
            if ring > 0:
                theta = math.degrees(math.atan2(px, -py)) % 360.0
                rel = (theta - start_deg) % 360.0
                if rel <= extent_deg:
                    edge_px = min(rel, extent_deg - rel) * math.pi / 180.0 * max(r, 1.0)
                    arc = ring * min(1.0, edge_px + 0.5)
            for cx_, cy_ in caps:  # 호의 양 끝을 둥글게
                cap = min(1.0, max(0.0, half + 0.5 - math.hypot(x + 0.5 - cx_, y + 0.5 - cy_)))
                if cap > arc:
                    arc = cap
            if arc > 0:
                col = _blend(col, fg_c, arc)
            row.append("#%02x%02x%02x" % (round(col[0]), round(col[1]), round(col[2])))
        rows.append("{" + " ".join(row) + "}")
    img = tk.PhotoImage(master=master, width=d, height=d)
    img.put(" ".join(rows))
    return img


def ellipsize_middle(font: tkfont.Font, text: str, width: int, mark: str = "…") -> str:
    """주어진 픽셀 폭에 맞게 가운데를 줄임표로 줄인다(경로의 앞부분과 파일 이름이 함께 보이도록)."""
    if width <= 0 or font.measure(text) <= width:
        return text
    lo, hi = 0, len(text)
    best = mark
    while lo <= hi:
        keep = (lo + hi) // 2
        head = text[: (keep + 1) // 2]
        tail = text[len(text) - keep // 2:] if keep // 2 else ""
        cand = head + mark + tail
        if font.measure(cand) <= width:
            best, lo = cand, keep + 1
        else:
            hi = keep - 1
    return best


class FitColumn:
    """Treeview의 한 열을 열 폭에 맞춰 '...'로 줄여 보여주고, 줄어든 칸에 마우스를 올리면 전체 내용을 띄운다.

    Treeview는 넘치는 글자를 그냥 잘라 버리므로, 원래 글자를 따로 들고 있다가
    열 폭이 바뀔 때마다(창 크기 변경, 열 경계 끌기) 다시 줄여서 넣는다.
    """

    MARK = "..."
    PAD = 14  # 칸 안쪽 여백(px, 96dpi 기준)

    def __init__(self, tree: ttk.Treeview, column: str, app: "App") -> None:
        self.tree, self.column, self.app = tree, column, app
        self.full: Dict[str, str] = {}
        self._job: Optional[str] = None
        self._tip: Optional[tk.Toplevel] = None
        self._tip_job: Optional[str] = None
        self._tip_row: Optional[str] = None
        tree.bind("<Configure>", lambda e: self.schedule(), add="+")
        tree.bind("<B1-Motion>", self._on_drag, add="+")
        tree.bind("<ButtonRelease-1>", lambda e: self.schedule(), add="+")
        tree.bind("<Motion>", self._on_motion, add="+")
        tree.bind("<Leave>", lambda e: self._hide_tip(), add="+")
        tree.bind("<MouseWheel>", lambda e: self._hide_tip(), add="+")

    @property
    def font(self) -> tkfont.Font:
        return self.app.fonts["body"]

    def width(self) -> int:
        return int(self.tree.column(self.column, "width")) - self.app.px(self.PAD)

    def fit(self, text: str) -> str:
        return ellipsize_middle(self.font, text, self.width(), mark=self.MARK)

    def set(self, iid: str, text: str) -> None:
        """행을 넣은 뒤 호출: 원래 글자를 기억하고 줄인 글자를 표시한다."""
        self.full[iid] = text
        self.tree.set(iid, self.column, self.fit(text))

    def clear(self) -> None:
        self.full.clear()
        self._hide_tip()

    def schedule(self) -> None:
        if self._job is None:
            self._job = self.tree.after_idle(self.refresh)

    def refresh(self) -> None:
        self._job = None
        if not self.full:
            return
        for iid, text in self.full.items():
            if self.tree.exists(iid):
                self.tree.set(iid, self.column, self.fit(text))

    def is_truncated(self, iid: str) -> bool:
        return iid in self.full and self.tree.set(iid, self.column) != self.full[iid]

    def _on_drag(self, event) -> None:
        if self.tree.identify_region(event.x, event.y) == "separator" or self.tree.instate(["pressed"]):
            self.refresh()

    def _column_at(self, x: int) -> str:
        col = self.tree.identify_column(x)  # "#1", "#2", ...
        try:
            return self.tree["columns"][int(col.lstrip("#")) - 1]
        except (ValueError, IndexError):
            return ""

    def _on_motion(self, event) -> None:
        row = self.tree.identify_row(event.y)
        target = row if row and self._column_at(event.x) == self.column and self.is_truncated(row) else None
        if target == self._tip_row:
            return
        self._hide_tip()
        if target:
            self._tip_row = target
            x, y = event.x_root + self.app.px(12), event.y_root + self.app.px(18)
            self._tip_job = self.tree.after(400, lambda: self._show_tip(target, x, y))

    def _show_tip(self, iid: str, x: int, y: int) -> None:
        self._tip_job = None
        if iid != self._tip_row or not self.tree.exists(iid):
            return
        p = self.app.pal
        tip = tk.Toplevel(self.tree)
        tip.wm_overrideredirect(True)
        try:
            tip.wm_attributes("-topmost", True)
        except tk.TclError:
            pass
        tk.Label(tip, text=self.full[iid], font=self.app.fonts["small"], bg=p["surface"], fg=p["text"],
                 bd=1, relief="solid", padx=self.app.px(8), pady=self.app.px(4), justify="left",
                 wraplength=self.app.px(640)).pack()
        tip.wm_geometry(f"+{x}+{y}")
        self._tip = tip

    def _hide_tip(self) -> None:
        if self._tip_job is not None:
            try:
                self.tree.after_cancel(self._tip_job)
            except tk.TclError:
                pass
            self._tip_job = None
        if self._tip is not None:
            try:
                self._tip.destroy()
            except tk.TclError:
                pass
            self._tip = None
        self._tip_row = None


# ---------------------------------------------------------------------------
# 툴팁
# ---------------------------------------------------------------------------


class Tooltip:
    """마우스를 잠시 올려두면 뜨는 작은 설명. text_fn이 빈 문자열을 주면 띄우지 않는다."""

    DELAY_MS = 450

    def __init__(self, widget: tk.Widget, app: "App", text_fn: Callable[[], str]) -> None:
        self.widget, self.app, self.text_fn = widget, app, text_fn
        self.tip: Optional[tk.Toplevel] = None
        self._job: Optional[str] = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")

    def _schedule(self, _e=None) -> None:
        self._cancel()
        self._job = self.widget.after(self.DELAY_MS, self.show)

    def _cancel(self) -> None:
        if self._job is not None:
            try:
                self.widget.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None

    def show(self) -> None:
        self._job = None
        text = self.text_fn()
        if not text or self.tip is not None:
            return
        p = self.app.pal
        x = self.widget.winfo_rootx() + self.app.px(12)
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + self.app.px(6)
        tip = tk.Toplevel(self.widget)
        tip.wm_overrideredirect(True)
        try:
            tip.wm_attributes("-topmost", True)
        except tk.TclError:
            pass
        tk.Label(
            tip, text=text, font=self.app.fonts["small"], bg=p["surface"], fg=p["text"],
            bd=1, relief="solid", padx=self.app.px(8), pady=self.app.px(4),
            highlightthickness=0,
        ).pack()
        tip.wm_geometry(f"+{x}+{y}")
        self.tip = tip

    def hide(self, _e=None) -> None:
        self._cancel()
        if self.tip is not None:
            try:
                self.tip.destroy()
            except tk.TclError:
                pass
            self.tip = None


# ---------------------------------------------------------------------------
# 둥근 패널들
# ---------------------------------------------------------------------------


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
    """요약 카드. 개수가 있으면 눌러서 표를 그 종류만 보이게 걸러낼 수 있다.

    상태: 기본 / 마우스 올림(hover) / 선택됨(필터 적용) / 흐림(다른 카드가 선택됨).
    """

    def __init__(self, master, app: "App", title: str, caption: str, color: str, index: int) -> None:
        super().__init__(master, app, height=app.px(96))
        self.title, self.caption, self.color, self.index = title, caption, color, index
        self.value: Optional[int] = None
        self.selected = False
        self.dimmed = False
        self.hover = False
        self.bind("<Enter>", self._enter, add="+")
        self.bind("<Leave>", self._leave, add="+")
        self.bind("<Button-1>", self._click, add="+")
        self.tooltip = Tooltip(self, app, self.tooltip_text)

    @property
    def clickable(self) -> bool:
        return bool(self.value) and not self.app.busy

    def tooltip_text(self) -> str:
        if not self.clickable:
            return ""
        if self.selected:
            return "다시 누르면 전체 목록을 봅니다  (Esc)"
        return f"{self.title}만 표에 표시합니다  (단축키 {self.index})"

    def set(self, value: Optional[int]) -> None:
        self.value = value
        self.update_cursor()
        self.redraw()

    def set_state(self, selected: bool, dimmed: bool) -> None:
        if (selected, dimmed) != (self.selected, self.dimmed):
            self.selected, self.dimmed = selected, dimmed
            self.redraw()

    def update_cursor(self) -> None:
        self.configure(cursor="hand2" if self.clickable else "")

    def _enter(self, _e=None) -> None:
        self.hover = True
        self.update_cursor()
        self.redraw()

    def _leave(self, _e=None) -> None:
        self.hover = False
        self.redraw()

    def _click(self, _e=None) -> None:
        if self.clickable:
            self.app.toggle_filter(self.title)

    def draw(self, w: int, h: int) -> None:
        p, f, s = self.pal, self.app.fonts, self.s
        active = bool(self.value)
        accent = p[self.color]
        hot = self.hover and self.clickable
        lit = active and (self.selected or not self.dimmed or hot)

        fill = p[self.color + "_bg"] if lit else p["surface"]
        if self.selected:
            outline, width = accent, s(2)
        elif hot:
            outline, width = accent, 1
        elif lit:
            outline, width = accent, 1
        else:
            outline, width = p["border"], 1
        inset = 1 + width // 2
        round_rect(self, inset, inset, w - 1 - inset, h - 1 - inset, s(8), fill=fill, outline=outline, width=width)

        x = s(16)
        dot = s(4)
        cy = s(22)
        dot_color = accent if lit else p["faint"]
        self.create_image(x + dot, cy, image=self.app.circle(dot * 2, dot_color, fill))
        self.create_text(x + dot * 2 + s(8), cy, text=self.title, anchor="w",
                         font=f["card_title"], fill=p["text"] if lit or not active else p["muted"])
        if self.selected:
            self.create_text(w - s(14), cy, text="✓ 보는 중", anchor="e", font=f["small_bold"], fill=accent)
        elif hot:
            self.create_text(w - s(14), cy, text="눌러서 보기", anchor="e", font=f["small"], fill=accent)

        if self.value is None:
            num, num_color = "–", p["faint"]
        elif not active:
            num, num_color = "0", p["text"]
        else:
            num, num_color = f"{self.value:,}", accent if lit else p["muted"]
        self.create_text(x, h - s(12), text=num, anchor="sw", font=f["card_num"], fill=num_color)
        self.create_text(w - s(14), h - s(18), text=self.caption, anchor="se", font=f["small"], fill=p["muted"])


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
        round_rect(self, 1, 1, w - 2, h - 2, self.s(8), fill=p[self.kind + "_bg"], outline=p["border"])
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
        round_rect(self, 1, 1, w - 2, h - 2, self.s(8), fill=p["surface"], outline=p["border"])
        cy = h // 2
        img = self.app.icon_image("large")
        if img is not None:
            self.create_image(w // 2, cy - self.s(28), image=img)
            ty = cy + self.s(24)
        else:
            ty = cy - self.s(10)
        self.create_text(w // 2, ty, text=self.title, font=f["strong"], fill=p["text"])
        self.create_text(w // 2, ty + self.s(24), text=self.message, font=f["body"], fill=p["muted"],
                         justify="center")


PHASE_TEXT = {
    "walk": ("1 / 2단계", "파일 목록과 숨김 속성을 읽는 중"),
    "lnk": ("2 / 2단계", "바로가기를 분석하는 중"),
    "clean": ("", "격리하고 원래대로 되돌리는 중"),
}


class BusyPanel(Panel):
    """작업 중 화면: 회전 스피너 + 단계 + 진행 막대 + 현재 경로 + 취소.

    성능: 화면 요소는 크기·테마가 바뀔 때만 새로 만들고, 애니메이션 중에는
    스피너 그림과 바뀐 글자·막대만 고친다(매 장면 전체를 다시 그리지 않음).
    """

    FRAME_MS = 33         # 약 30fps
    TEXT_EVERY = 3        # 글자는 3장면마다(약 10fps)만 갱신
    SPIN_FRAMES = 36      # 10도씩 한 바퀴
    SPIN_EXTENT = 100     # 호의 길이(도)

    def __init__(self, master, app: "App") -> None:
        super().__init__(master, app, height=app.px(200))
        self.title = ""
        self.frame = 0
        self.slide = 0.0
        self.running = False
        self.cancel_btn = ttk.Button(self, text="취소", width=8, cursor="hand2", command=app.cancel_scan)
        self.show_cancel = False
        self._ids: Dict[str, int] = {}
        self._layout: Dict[str, int] = {}
        self._last: Dict[str, object] = {}

    # ---- 스피너 그림 -------------------------------------------------------
    def spinner_image(self, frame: int) -> tk.PhotoImage:
        p, s = self.pal, self.s
        return self.app.spinner(s(22) * 2, s(4), frame, self.SPIN_FRAMES, self.SPIN_EXTENT,
                                p["accent"], p["border"], p["surface"])

    def prewarm(self, frame: int = 0) -> None:
        """쉬는 동안 스피너 장면을 한 장씩 미리 만들어 둔다(검사 중에 만들지 않도록)."""
        if self.app.closed or self.running or frame >= self.SPIN_FRAMES:
            return
        self.spinner_image(frame)
        self.after(15, lambda: self.prewarm(frame + 1))

    # ---- 시작/정지 ---------------------------------------------------------
    def start(self, title: str, cancellable: bool) -> None:
        self.title = title
        self.show_cancel = cancellable
        self.cancel_btn.configure(state="normal", text="취소")
        self._last.clear()
        self.redraw()
        if not self.running:
            self.running = True
            self._tick()

    def stop(self) -> None:
        self.running = False

    def _tick(self) -> None:
        if not self.running or self.app.closed:
            self.running = False
            return
        self.frame = (self.frame + 1) % self.SPIN_FRAMES
        self.slide = (self.slide + 0.012) % 1.0
        self._update(force_text=self.frame % self.TEXT_EVERY == 0)
        self.after(self.FRAME_MS, self._tick)

    # ---- 그리기 ------------------------------------------------------------
    def redraw(self) -> None:
        # 캔버스를 비우면 기억해 둔 요소 번호도 무효가 된다(크기가 없으면 draw가 불리지 않음)
        self._ids.clear()
        self._layout.clear()
        super().redraw()

    def draw(self, w: int, h: int) -> None:
        """크기·테마가 바뀌었을 때만: 배경과 고정 요소를 만들고 위치를 기억한다."""
        p, f, s = self.pal, self.app.fonts, self.s
        round_rect(self, 1, 1, w - 2, h - 2, s(8), fill=p["surface"], outline=p["border"])
        block = s(48) + s(18) + s(22) + s(20) + s(14) + s(16) + s(14) + s(20) + (s(40) if self.show_cancel else 0)
        y = max(s(16), (h - block) // 2)
        cx = w // 2
        r = s(22)
        L = self._layout
        L.update(w=w, cx=cx, spin_y=y + r)
        y = y + 2 * r + s(18)
        L["title_y"] = y
        y += s(30)
        L["sub_y"] = y
        y += s(30)
        L["bw"] = min(s(420), w - s(80))
        L["bx"] = cx - L["bw"] // 2
        L["by"] = y
        L["bh"] = s(6) + s(6) % 2
        y += L["bh"] + s(12)
        L["count_y"] = y
        y += s(22)
        L["path_y"] = y
        y += s(28)

        ids = self._ids
        ids["spin"] = self.create_image(cx, L["spin_y"], image=self.spinner_image(self.frame))
        ids["title"] = self.create_text(cx, L["title_y"], text=self.title, font=f["title_sm"], fill=p["text"],
                                        anchor="n")
        ids["sub"] = self.create_text(cx, L["sub_y"], text="", font=f["body"], fill=p["muted"], anchor="n")
        ids["count"] = self.create_text(cx, L["count_y"], text="", font=f["small"], fill=p["muted"], anchor="n")
        ids["path"] = self.create_text(cx, L["path_y"], text="", font=f["small"], fill=p["faint"], anchor="n")
        if self.show_cancel:
            self.create_window(cx, y, window=self.cancel_btn, anchor="n")
        self._last.clear()
        self._update(force_text=True)

    def _update(self, force_text: bool) -> None:
        """애니메이션 한 장면: 스피너는 매번, 막대·글자는 바뀌었을 때만."""
        if not self._ids or not self._layout:
            return
        p, f, s = self.pal, self.app.fonts, self.s
        L, ids, last = self._layout, self._ids, self._last
        phase, done, total, path = self.app.progress_state
        self.itemconfigure(ids["spin"], image=self.spinner_image(self.frame))

        # 진행 막대: 개수가 정해지지 않은 단계는 흐르는 막대라 매 장면, 아니면 값이 바뀔 때만
        bar_key = ("slide", round(self.slide, 3)) if not total else ("frac", done, total)
        if bar_key != last.get("bar"):
            last["bar"] = bar_key
            self.delete("bar")
            bx, bw, by, bh = L["bx"], L["bw"], L["by"], L["bh"]
            self.pill(bx, bx + bw, by, bh, p["border"], bx, bx + bw)
            if total:
                frac = max(0.0, min(1.0, done / total))
                if frac > 0:
                    self.pill(bx, bx + max(bh, int(bw * frac)), by, bh, p["accent"], bx, bx + bw)
            else:
                seg = int(bw * 0.28)
                x0 = bx - seg + int((bw + seg) * self.slide)
                a, b = max(bx, x0), min(bx + bw, x0 + seg)
                if b - a > bh:
                    self.pill(a, b, by, bh, p["accent"], bx, bx + bw)

        if not force_text:
            return
        step, label = PHASE_TEXT.get(phase, ("", "준비 중"))
        sub = f"{step} · {label}" if step else label
        if total:
            count = f"{done:,} / {total:,}  ({max(0.0, min(1.0, done / total)) * 100:.0f}%)"
        else:
            count = f"{done:,}개 찾음" if phase == "walk" else ""
        shown = ""
        if path is not None:
            shown = str(path)
            root = str(self.app.busy_root) if self.app.busy_root else ""
            if root and shown.startswith(root):
                shown = shown[len(root):].lstrip("\\/") or shown
        for key, text in (("sub", sub), ("count", count)):
            if last.get(key) != text:
                last[key] = text
                self.itemconfigure(ids[key], text=text)
        if last.get("path_raw") != shown:
            last["path_raw"] = shown
            self.itemconfigure(ids["path"], text=ellipsize_middle(f["small"], shown, L["w"] - s(80)))

    def pill(self, x1: int, x2: int, y: int, h: int, color: str, track_x1: int, track_x2: int) -> None:
        """끝이 매끄럽게 둥근 막대. 끝부분은 부드러운 원 이미지로 그린다(태그 'bar').

        원 이미지의 모서리 색은 그 아래 보이는 색(막대 바깥이면 패널, 안쪽이면 옅은 막대)으로 맞춘다.
        """
        p = self.pal
        r = h // 2
        # 원을 먼저 그리고 막대를 위에 덮는다(원 이미지의 모서리가 막대를 가리지 않도록)
        for cx in (x1 + r, x2 - r):
            inside = track_x1 + r < cx < track_x2 - r
            under = p["border"] if inside and color != p["border"] else p["surface"]
            self.create_image(cx, y + r, image=self.app.circle(h, color, under), tags="bar")
        if x2 - x1 > h:
            self.create_rectangle(x1 + r, y, x2 - r, y + h, fill=color, outline="", tags="bar")
