"""USB 드라이브를 검사해 바로가기 바이러스의 흔적을 찾는다(읽기 전용)."""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Set

from .attrs import AttributeBackend
from .lnk import LnkInfo, LnkParseError, parse_file

# 드라이브 루트의 시스템 폴더: 손대지 않는다
PROTECTED_NAMES = {
    "system volume information",
    "$recycle.bin",
    "recycler",
    "recycled",
    "_usb_unshortcut_quarantine",
}

INTERPRETERS = (
    "cmd.exe",
    "cmd /c",
    "cmd /k",
    "wscript",
    "cscript",
    "powershell",
    "pwsh",
    "mshta",
    "rundll32",
    "regsvr32",
    "conhost",
)

# 원래부터 숨겨져 있는 게 정상인 항목: 기본적으로 '숨김 해제' 대상에서 뺀다
NORMALLY_HIDDEN_NAMES = {
    "desktop.ini", "thumbs.db", "ehthumbs.db", "ehthumbs_vista.db", "folder.jpg",
    "albumartsmall.jpg", "indexervolumeguid", "wpsettings.dat",
    ".git", ".svn", ".hg", ".bzr",
    ".ds_store", ".spotlight-v100", ".trashes", ".fseventsd", ".temporaryitems",
    ".apdisk", ".documentrevisions-v100", ".localized",
}
OFFICE_LOCK_EXT = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".hwp", ".hwpx", ".rtf"}


def is_normally_hidden(path: Path, root: Path) -> bool:
    """원래 숨겨진 게 정상인 항목인지(또는 그런 폴더 안에 있는지)."""
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = (path.name,)
    for part in parts:
        low = part.lower()
        if low in NORMALLY_HIDDEN_NAMES or low.startswith("._"):
            return True
    low = path.name.lower()
    # 오피스/한글 문서를 열 때 생기는 잠금 파일(~$문서.docx)
    if low.startswith("~$") and Path(low).suffix in OFFICE_LOCK_EXT:
        return True
    return False


# 루트에 있으면 무조건 의심
ALWAYS_SUSPICIOUS_EXT = {".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".scr", ".pif"}
# 루트에서 숨김 상태이거나 악성 바로가기가 가리킬 때만 의심
HIDDEN_SUSPICIOUS_EXT = {".js", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".com", ".fat32"}

PAYLOAD_RE = re.compile(
    r"""([^\s"'&|<>,;=()]+?\.(?:vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|ps1|scr|pif|com|exe|dll|fat32))\b""",
    re.IGNORECASE,
)


def describe_oserror(e: OSError) -> str:
    """백신 차단 등 흔한 OS 오류를 사람이 이해하기 쉬운 문장으로."""
    winerror = getattr(e, "winerror", None)
    if winerror == 225:  # ERROR_VIRUS_INFECTED
        return "백신이 이 파일을 바이러스로 차단했습니다(Windows 보안 > 보호 기록 확인)"
    if winerror == 226:  # ERROR_VIRUS_DELETED
        return "백신이 이 파일을 바이러스로 판단해 삭제했습니다"
    if isinstance(e, PermissionError):
        return "접근이 거부되었습니다(백신이 차단했거나 다른 프로그램이 사용 중)"
    return str(e)


# 진행 상황 콜백: (단계, 처리한 수, 전체 수 또는 None, 현재 경로)
# 단계: "walk"(파일 목록) → "attrs"(숨김 속성) → "lnk"(바로가기 분석)
ProgressFn = Callable[[str, int, Optional[int], Optional[Path]], None]
SCAN_PHASES = ("walk", "attrs", "lnk")


class ScanCancelled(Exception):
    """진행 콜백에서 던지면 검사를 중단한다."""


@dataclass(frozen=True)
class ItemSize:
    """파일이면 그 크기, 폴더면 안에 든 모든 파일의 합계와 개수."""

    bytes: int
    files: int = 1
    is_dir: bool = False


@dataclass
class Finding:
    path: Path
    reason: str


@dataclass
class ScanReport:
    root: Path
    malicious_lnks: List[Finding] = field(default_factory=list)
    autoruns: List[Finding] = field(default_factory=list)
    payloads: List[Finding] = field(default_factory=list)
    hidden_items: List[Path] = field(default_factory=list)
    containers: List[Path] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    # 원래 숨겨진 게 정상이라 숨김 해제 대상에서 뺀 항목
    excluded_hidden: List[Path] = field(default_factory=list)
    # 결과에 나오는 항목의 크기(검사하면서 함께 모은다)
    sizes: Dict[Path, ItemSize] = field(default_factory=dict)

    @property
    def to_quarantine(self) -> List[Finding]:
        return [*self.malicious_lnks, *self.autoruns, *self.payloads]

    @property
    def infected(self) -> bool:
        return bool(self.to_quarantine or self.containers)

    @property
    def clean(self) -> bool:
        return not (self.infected or self.hidden_items)


def is_invisible_name(name: str) -> bool:
    """공백/보이지 않는 문자로만 된 이름인지(바이러스가 원본을 숨기는 폴더)."""
    if not name:
        return False
    for ch in name:
        cat = unicodedata.category(ch)
        if cat in ("Zs", "Cf", "Co", "Cc", "Zl", "Zp"):
            continue
        if ch in "\u3164\u115f\u1160\u2800":  # 한글 채움 문자, 점자 공백
            continue
        return False
    return True


def _is_protected(path: Path, root: Path) -> bool:
    try:
        rel = path.relative_to(root)
    except ValueError:
        return True
    return bool(rel.parts) and rel.parts[0].lower() in PROTECTED_NAMES


def _walk(root: Path, errors: List[str], file_sizes: Optional[Dict[Path, int]] = None,
          dirs: Optional[Set[Path]] = None) -> Iterator[Path]:
    """보호 폴더를 건너뛰며 모든 항목을 돌려준다. 심볼릭 링크는 따라가지 않는다.

    file_sizes/dirs를 주면 파일 크기와 폴더 목록도 함께 모은다
    (Windows에서는 scandir가 크기를 이미 알고 있어 추가 비용이 거의 없다).
    """
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            errors.append(f"폴더를 읽을 수 없음: {d} ({e})")
            continue
        for e in entries:
            p = Path(e.path)
            if d == root and e.name.lower() in PROTECTED_NAMES:
                continue
            yield p
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append(p)
                    if dirs is not None:
                        dirs.add(p)
                elif file_sizes is not None and e.is_file(follow_symlinks=False):
                    file_sizes[p] = e.stat(follow_symlinks=False).st_size
            except OSError:
                pass


def classify_lnk(info: LnkInfo, hidden_sibling: bool) -> Optional[str]:
    """악성 바로가기면 이유 문자열, 아니면 None."""
    text = info.all_text()
    hits = [i for i in INTERPRETERS if i in text]
    if hits:
        return f"명령 해석기 실행 ({', '.join(sorted(set(hits)))})"
    if hidden_sibling:
        return "숨겨진 원본과 같은 이름의 가짜 바로가기"
    target = (info.target or "").lower()
    for ext in ALWAYS_SUSPICIOUS_EXT | {".js", ".bat", ".cmd", ".ps1"}:
        if target.endswith(ext):
            return f"스크립트 파일을 실행 ({ext})"
    return None


def _referenced_payloads(info: LnkInfo, lnk_path: Path, root: Path) -> Set[Path]:
    """바로가기 인자/대상에서 드라이브 안의 실행 파일을 찾는다."""
    text_parts = [info.arguments or "", info.relative_path or "", info.target or ""]
    found: Set[Path] = set()
    for part in text_parts:
        for m in PAYLOAD_RE.finditer(part):
            token = m.group(1).replace("/", "\\")
            # %cd%\x.vbs, .\x.vbs, E:\x.vbs 등에서 드라이브 내 상대 경로를 추출
            token = re.sub(r"^%[^%]+%\\?", "", token)
            token = re.sub(r"^[a-zA-Z]:\\", "", token)
            token = token.lstrip(".\\")
            if not token:
                continue
            rel = Path(*token.split("\\"))
            for base in (lnk_path.parent, root):
                cand = base / rel
                if cand.is_file() and not _is_protected(cand, root):
                    try:
                        cand.resolve().relative_to(root.resolve())
                    except ValueError:
                        continue
                    found.add(cand)
                    break
    return found


def scan(
    root: Path,
    backend: AttributeBackend,
    progress: Optional[ProgressFn] = None,
    include_normal_hidden: bool = False,
) -> ScanReport:
    """include_normal_hidden=True 이면 desktop.ini, .git 같은 항목도 숨김 해제 대상에 넣는다."""
    root = Path(root)
    report = ScanReport(root=root)

    def tick(phase: str, done: int, total: Optional[int], path: Optional[Path]) -> None:
        if progress is not None:
            progress(phase, done, total, path)

    items: List[Path] = []
    file_sizes: Dict[Path, int] = {}
    dirs: Set[Path] = set()
    for p in _walk(root, report.errors, file_sizes, dirs):
        items.append(p)
        tick("walk", len(items), None, p)
    total = len(items)

    hidden: Set[Path] = set()
    for i, p in enumerate(items, 1):
        tick("attrs", i, total, p)
        try:
            if backend.is_hidden(p):
                hidden.add(p)
        except OSError as e:
            report.errors.append(f"속성 확인 실패: {p} ({e})")

    hidden_names: Dict[Path, Set[str]] = {}
    for h in hidden:
        hidden_names.setdefault(h.parent, set()).add(h.name.lower())

    flagged: Dict[Path, str] = {}

    # 1) 바로가기
    lnks = [p for p in items if p.suffix.lower() == ".lnk"]
    tick("lnk", 0, len(lnks), None)
    for i, p in enumerate(lnks, 1):
        tick("lnk", i, len(lnks), p)
        if not p.is_file():
            continue
        try:
            info = parse_file(p)
        except LnkParseError as e:
            report.errors.append(f"바로가기 분석 실패: {p} ({e})")
            continue
        except OSError as e:
            report.errors.append(f"바로가기를 읽을 수 없음: {p} ({describe_oserror(e)})")
            continue
        sibling = p.stem.lower() in hidden_names.get(p.parent, set())
        reason = classify_lnk(info, sibling)
        if reason:
            report.malicious_lnks.append(Finding(p, reason))
            flagged[p] = reason
            for payload in _referenced_payloads(info, p, root):
                if payload not in flagged:
                    flagged[payload] = f"악성 바로가기가 실행하는 파일 ({p.name})"
                    report.payloads.append(Finding(payload, flagged[payload]))

    # 2) autorun.inf (폴더로 된 'autorun.inf'는 백신이 만든 예방용이므로 제외)
    for p in items:
        if p.parent == root and p.name.lower() == "autorun.inf" and p.is_file():
            report.autoruns.append(Finding(p, "자동 실행 설정 파일"))
            flagged[p] = "autorun"

    # 3) 루트(및 숨김 컨테이너 폴더)의 의심 실행 파일
    containers = [
        p for p in items if p.parent == root and p.is_dir() and is_invisible_name(p.name)
    ]
    report.containers = containers
    scan_dirs = {root, *containers}
    for p in items:
        if p in flagged or p.parent not in scan_dirs or not p.is_file():
            continue
        ext = p.suffix.lower()
        if ext in ALWAYS_SUSPICIOUS_EXT:
            reason = f"루트의 스크립트 파일 ({ext})"
        elif ext in HIDDEN_SUSPICIOUS_EXT and p in hidden:
            reason = f"숨겨진 실행 파일 ({ext})"
        elif p.parent in containers and p.name.lower() == "desktop.ini":
            reason = "숨김 폴더 위장용 desktop.ini"
        else:
            continue
        report.payloads.append(Finding(p, reason))
        flagged[p] = reason

    # 4) 숨김 해제 대상(격리 대상 제외)
    for p in sorted(hidden):
        if p in flagged:
            continue
        if not include_normal_hidden and p not in containers and is_normally_hidden(p, root):
            report.excluded_hidden.append(p)
        else:
            report.hidden_items.append(p)

    report.sizes = _collect_sizes(
        [*(f.path for f in report.to_quarantine), *report.containers, *report.hidden_items],
        file_sizes, dirs, root,
    )
    return report


def _collect_sizes(targets: List[Path], file_sizes: Dict[Path, int], dirs: Set[Path],
                   root: Path) -> Dict[Path, ItemSize]:
    sizes: Dict[Path, ItemSize] = {}
    dir_targets = {t for t in targets if t in dirs}
    for t in targets:
        if t in file_sizes:
            sizes[t] = ItemSize(file_sizes[t])
    if dir_targets:
        totals = {d: [0, 0] for d in dir_targets}
        for f, size in file_sizes.items():
            parent = f.parent
            while parent != root and parent != parent.parent:
                acc = totals.get(parent)
                if acc is not None:
                    acc[0] += size
                    acc[1] += 1
                parent = parent.parent
        for d, (b, n) in totals.items():
            sizes[d] = ItemSize(b, n, is_dir=True)
    return sizes
