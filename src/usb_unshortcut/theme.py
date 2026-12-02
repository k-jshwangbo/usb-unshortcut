"""GUI 테마: 색상 팔레트, 시스템 테마 감지, 설정 저장, 창 제목줄 색."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Dict

THEME_CHOICES = ("system", "light", "dark")
THEME_LABELS = {"system": "시스템 설정 따르기", "light": "라이트", "dark": "다크"}

# Windows 11 Fluent 색상을 기준으로 한 팔레트
PALETTES: Dict[str, Dict[str, str]] = {
    "light": {
        "bg": "#fafafa",
        "surface": "#ffffff",
        "border": "#e5e5e5",
        "text": "#1a1a1a",
        "muted": "#616161",
        "faint": "#a0a0a0",
        "accent": "#005fb8",
        "danger": "#c42b1c",
        "danger_bg": "#fde7e9",
        "warn": "#9d5d00",
        "warn_bg": "#fff4ce",
        "success": "#0f7b0f",
        "success_bg": "#dff6dd",
        "info": "#005fb8",
        "info_bg": "#eef5fc",
    },
    "dark": {
        "bg": "#1c1c1c",
        "surface": "#2b2b2b",
        "border": "#3d3d3d",
        "text": "#ffffff",
        "muted": "#c5c5c5",
        "faint": "#8a8a8a",
        "accent": "#60cdff",
        "danger": "#ff99a4",
        "danger_bg": "#442726",
        "warn": "#fce100",
        "warn_bg": "#433519",
        "success": "#6ccb5f",
        "success_bg": "#2a3a26",
        "info": "#60cdff",
        "info_bg": "#1f2f3b",
    },
}


def system_theme() -> str:
    """OS의 앱 테마(light/dark). 알 수 없으면 light."""
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            )
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            winreg.CloseKey(key)
            return "light" if value else "dark"
        except OSError:
            return "light"
    if sys.platform == "darwin":
        try:
            import subprocess

            out = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                capture_output=True, text=True, timeout=2,
            )
            return "dark" if "dark" in out.stdout.lower() else "light"
        except Exception:
            return "light"
    return "light"


def resolve(choice: str) -> str:
    return system_theme() if choice == "system" else choice


def settings_path() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home())
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "usb-unshortcut" / "settings.json"


def load_settings() -> dict:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    try:
        p = settings_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def set_title_bar_dark(window, dark: bool) -> None:
    """Windows 10(1809+)/11에서 창 제목줄을 다크/라이트로 맞춘다."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        value = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (신/구 빌드)
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)
            ) == 0:
                break
        # 제목줄을 즉시 다시 그리도록 살짝 갱신
        w, h = window.winfo_width(), window.winfo_height()
        window.geometry(f"{w + 1}x{h}")
        window.geometry(f"{w}x{h}")
    except Exception:
        pass
