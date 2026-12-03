"""보조 창: 격리 목록(복원)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import TYPE_CHECKING, List

from .quarantine import QuarantineItem, list_items, restore
from .report import format_size
from .cleaner import QUARANTINE_DIR

if TYPE_CHECKING:  # pragma: no cover
    from .gui import App


class QuarantineDialog:
    """격리된 파일 목록을 보고, 잘못 격리된 파일을 원래 위치로 되돌린다."""

    def __init__(self, app: "App", root_path: Path) -> None:
        self.app = app
        self.root_path = Path(root_path)
        self.items: List[QuarantineItem] = []
        p, f, px = app.pal, app.fonts, app.px

        self.win = win = tk.Toplevel(app.root)
        win.title(f"격리 목록 — {self.root_path}")
        win.configure(bg=p["bg"])
        win.transient(app.root)
        win.minsize(px(640), px(380))
        win.bind("<Escape>", lambda e: self.close())
        win.protocol("WM_DELETE_WINDOW", self.close)

        outer = ttk.Frame(win, padding=(px(20), px(16), px(20), px(16)))
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="격리 목록", font=f["title_sm"]).pack(anchor="w")
        ttk.Label(
            outer,
            text="검사에서 격리한 파일입니다. 정상 파일이 잘못 격리됐을 때만 골라서 원래 위치로 되돌리세요.",
            font=f["body"], foreground=p["muted"],
        ).pack(anchor="w", pady=(px(2), px(10)))

        table = ttk.Frame(outer)
        table.pack(fill="both", expand=True)
        cols = ("when", "original", "kind", "reason", "size")
        self.tree = ttk.Treeview(table, columns=cols, show="headings", selectmode="extended", height=10)
        for c, title, w, stretch in (
            ("when", "격리 시각", 140, False),
            ("original", "원래 위치", 220, True),
            ("kind", "구분", 110, False),
            ("reason", "이유", 220, True),
            ("size", "크기", 90, False),
        ):
            self.tree.heading(c, text=title, anchor="center")
            self.tree.column(c, width=px(w), stretch=stretch, anchor="e" if c == "size" else "w")
        sb = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._update_buttons())
        from .widgets import FitColumn

        self.path_col = FitColumn(self.tree, "original", app)
        self.tree.bind("<Control-a>", self._select_all)

        bar = ttk.Frame(outer)
        bar.pack(fill="x", pady=(px(12), 0))
        self.count_var = tk.StringVar()
        ttk.Label(bar, textvariable=self.count_var, font=f["small"], foreground=p["muted"]).pack(side="left")
        ttk.Button(bar, text="닫기", command=self.close, cursor="hand2").pack(side="right")
        self.restore_btn = ttk.Button(bar, text="선택 항목 복원", command=self.restore_selected)
        if app.themed:
            self.restore_btn.configure(style="Accent.TButton")
        self.restore_btn.pack(side="right", padx=(0, px(8)))
        self.open_btn = ttk.Button(bar, text="격리 폴더 열기", command=self.open_folder, cursor="hand2")
        self.open_btn.pack(side="right", padx=(0, px(8)))

        self.refresh()
        self._center()
        win.grab_set()
        win.focus_set()

    def _center(self) -> None:
        w = self.win
        w.update_idletasks()
        parent = self.app.root
        x = parent.winfo_rootx() + (parent.winfo_width() - w.winfo_reqwidth()) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - w.winfo_reqheight()) // 3
        w.geometry(f"+{max(0, x)}+{max(0, y)}")

    def refresh(self) -> None:
        self.items = list_items(self.root_path)
        self.tree.delete(*self.tree.get_children())
        self.path_col.clear()
        for i, it in enumerate(self.items):
            path = it.original_rel.replace("/", "\\")
            try:
                size = format_size(it.stored.stat().st_size)
            except OSError:
                size = "—"
            self.tree.insert("", "end", iid=str(i), values=(it.when, path, it.kind_label, it.reason or "—", size))
            self.path_col.set(str(i), path)
        n = len(self.items)
        self.count_var.set(f"격리된 파일 {n}개 · Ctrl+A로 모두 선택" if n else "격리된 파일이 없습니다")
        self._update_buttons()

    def _select_all(self, _e=None):
        self.tree.selection_set(self.tree.get_children())
        return "break"

    def _update_buttons(self) -> None:
        n = len(self.tree.selection())
        self.app._btn_state(self.restore_btn, "normal" if n else "disabled")
        self.restore_btn.configure(text=f"선택 항목 복원 ({n})" if n else "선택 항목 복원")
        self.app._btn_state(self.open_btn, "normal" if self.items else "disabled")

    def selected(self) -> List[QuarantineItem]:
        return [self.items[int(i)] for i in self.tree.selection()]

    def restore_selected(self) -> None:
        chosen = self.selected()
        if not chosen:
            return
        names = "\n".join(f"• {it.original_rel.replace('/', chr(92))}" for it in chosen[:8])
        more = f"\n…외 {len(chosen) - 8}개" if len(chosen) > 8 else ""
        ok = messagebox.askyesno(
            "격리 파일 복원",
            f"다음 파일을 원래 위치로 되돌립니다.\n\n{names}{more}\n\n"
            "주의: 실제 악성코드라면 다시 감염될 수 있습니다. 정상 파일이 확실할 때만 복원하세요.\n\n"
            "복원할까요?",
            icon="warning", parent=self.win,
        )
        if not ok:
            return
        res = restore(chosen)
        self.refresh()
        self.app.on_quarantine_changed(len(res.restored))
        if res.errors:
            messagebox.showwarning("격리 파일 복원", "일부 파일을 복원하지 못했습니다.\n\n" + "\n".join(res.errors[:10]),
                                   parent=self.win)
        if not self.items:
            self.close()

    def open_folder(self) -> None:
        from .gui import open_in_explorer

        open_in_explorer(self.root_path / QUARANTINE_DIR)

    def close(self) -> None:
        try:
            self.win.grab_release()
        except tk.TclError:
            pass
        self.win.destroy()
        self.app.dialog = None
