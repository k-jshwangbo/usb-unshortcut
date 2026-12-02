"""GitHub 릴리스에서 새 버전이 있는지 확인한다(인터넷 접속은 이 기능뿐)."""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass
from typing import Optional, Tuple

from . import __version__

REPO = "k-jshwangbo/usb-unshortcut"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_URL = f"https://github.com/{REPO}/releases"


@dataclass
class ReleaseInfo:
    version: str
    url: str


def parse_version(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", v.split("-")[0])
    return tuple(int(n) for n in nums[:3]) or (0,)


def is_newer(latest: str, current: str = __version__) -> bool:
    return parse_version(latest) > parse_version(current)


def fetch_latest(timeout: float = 5.0) -> Optional[ReleaseInfo]:
    req = urllib.request.Request(
        API_URL,
        headers={"Accept": "application/vnd.github+json", "User-Agent": f"usb-unshortcut/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    tag = str(data.get("tag_name") or "")
    if not tag:
        return None
    return ReleaseInfo(version=tag.lstrip("vV"), url=str(data.get("html_url") or RELEASES_URL))


def check(timeout: float = 5.0) -> Optional[ReleaseInfo]:
    """새 버전이 있으면 그 정보를, 없거나 확인 실패면 None."""
    info = fetch_latest(timeout)
    if info and is_newer(info.version):
        return info
    return None
