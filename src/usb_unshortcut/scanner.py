"""USB 드라이브를 검사해 바로가기 바이러스의 흔적을 찾는다(읽기 전용)."""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from .attrs import FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, AttributeBackend
from .lnk import MAX_LNK_SIZE, LnkInfo, LnkParseError, parse_bytes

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
# 단계: "walk"(파일 목록 + 크기 + 숨김 속성) → "lnk"(바로가기 분석). 경로는 문자열로 넘긴다.
ProgressFn = Callable[[str, int, Optional[int], Optional[str]], None]
SCAN_PHASES = ("walk", "lnk")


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


def _quick_patterns() -> tuple:
    words = list(INTERPRETERS) + sorted(ALWAYS_SUSPICIOUS_EXT | HIDDEN_SUSPICIOUS_EXT)
    pats = []
    for w in words:
        pats.append(w.encode("ascii"))
        pats.append(w.encode("utf-16-le"))
    return tuple(pats)


QUICK_PATTERNS = _quick_patterns()


def looks_suspicious(data: bytes) -> bool:
    """바로가기 바이트에 명령 해석기나 스크립트 확장자 흔적이 있는지 빠르게 확인한다.

    정상 바로가기 대부분은 여기서 걸러져 정밀 분석(parse_bytes)을 건너뛴다.
    classify_lnk가 찾는 단어를 모두 포함하므로, 여기서 아니라고 하면 정밀 분석도 악성으로 보지 않는다.
    """
    low = data.lower()
    return any(p in low for p in QUICK_PATTERNS)


def scan(
    root: Path,
    backend: AttributeBackend,
    progress: Optional[ProgressFn] = None,
    include_normal_hidden: bool = False,
) -> ScanReport:
    """USB를 검사한다(읽기만 하고 아무것도 바꾸지 않는다).

    include_normal_hidden=True 이면 desktop.ini, .git 같은 항목도 숨김 해제 대상에 넣는다.
    단계: "walk"(폴더를 읽으며 크기·숨김 속성까지 한 번에) → "lnk"(바로가기 분석).
    속도를 위해 내부에서는 경로를 문자열로 다루고, 결과에 넣을 때만 Path로 바꾼다.
    """
    root = Path(root)
    root_s = str(root)
    report = ScanReport(root=root)
    tick = progress if progress is not None else (lambda *a: None)
    dirname, basename = os.path.dirname, os.path.basename
    hide_mask = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM

    # 1단계: 폴더를 한 번만 훑으며 목록·크기·숨김 속성을 모두 모은다
    items: List[str] = []
    dirs: Set[str] = set()
    file_sizes: Dict[str, int] = {}
    hidden: Set[str] = set()
    stack = [root_s]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            report.errors.append(f"폴더를 읽을 수 없음: {d} ({describe_oserror(e)})")
            continue
        at_root = d == root_s
        for e in entries:
            if at_root and e.name.lower() in PROTECTED_NAMES:
                continue
            p = e.path
            items.append(p)
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append(p)
                    dirs.add(p)
                elif e.is_file(follow_symlinks=False):
                    file_sizes[p] = e.stat(follow_symlinks=False).st_size
                a = backend.from_entry(e)
                if a is not None and a & hide_mask:
                    hidden.add(p)
            except OSError as ex:
                report.errors.append(f"속성 확인 실패: {p} ({describe_oserror(ex)})")
            tick("walk", len(items), None, p)

    hidden_names: Dict[str, Set[str]] = {}
    for h in hidden:
        hidden_names.setdefault(dirname(h), set()).add(basename(h).lower())

    flagged: Dict[str, str] = {}

    # 2단계: 바로가기 — 빠르게 선별한 뒤 의심스러운 것만 정밀 분석
    lnks = [p for p in items if p[-4:].lower() == ".lnk" and p in file_sizes]
    tick("lnk", 0, len(lnks), None)
    for i, p in enumerate(lnks, 1):
        tick("lnk", i, len(lnks), p)
        name = basename(p)
        sibling = name[:-4].lower() in hidden_names.get(dirname(p), ())
        try:
            if file_sizes[p] > MAX_LNK_SIZE:
                raise LnkParseError("바로가기 파일 치고는 너무 큽니다")
            with open(p, "rb") as fh:
                data = fh.read()
            if not sibling and not looks_suspicious(data):
                continue
            info = parse_bytes(data)
        except LnkParseError as e:
            report.errors.append(f"바로가기 분석 실패: {p} ({e})")
            continue
        except OSError as e:
            report.errors.append(f"바로가기를 읽을 수 없음: {p} ({describe_oserror(e)})")
            continue
        reason = classify_lnk(info, sibling)
        if reason:
            lp = Path(p)
            report.malicious_lnks.append(Finding(lp, reason))
            flagged[p] = reason
            for payload in _referenced_payloads(info, lp, root):
                key = str(payload)
                if key not in flagged:
                    flagged[key] = f"악성 바로가기가 실행하는 파일 ({name})"
                    report.payloads.append(Finding(payload, flagged[key]))

    top = [p for p in items if dirname(p) == root_s]

    # autorun.inf (폴더로 된 'autorun.inf'는 백신이 만든 예방용이므로 제외)
    for p in top:
        if basename(p).lower() == "autorun.inf" and p in file_sizes:
            report.autoruns.append(Finding(Path(p), "자동 실행 설정 파일"))
            flagged[p] = "autorun"

    # 루트(및 숨김 컨테이너 폴더)의 의심 실행 파일
    containers = [p for p in top if p in dirs and is_invisible_name(basename(p))]
    report.containers = [Path(p) for p in containers]
    container_set = set(containers)
    candidates = top + [p for p in items if dirname(p) in container_set]
    for p in candidates:
        if p in flagged or p not in file_sizes:
            continue
        name = basename(p)
        ext = os.path.splitext(name)[1].lower()
        if ext in ALWAYS_SUSPICIOUS_EXT:
            reason = f"루트의 스크립트 파일 ({ext})"
        elif ext in HIDDEN_SUSPICIOUS_EXT and p in hidden:
            reason = f"숨겨진 실행 파일 ({ext})"
        elif dirname(p) in container_set and name.lower() == "desktop.ini":
            reason = "숨김 폴더 위장용 desktop.ini"
        else:
            continue
        report.payloads.append(Finding(Path(p), reason))
        flagged[p] = reason

    # 숨김 해제 대상(격리 대상 제외)
    for p in sorted(hidden):
        if p in flagged:
            continue
        hp = Path(p)
        if not include_normal_hidden and p not in container_set and is_normally_hidden(hp, root):
            report.excluded_hidden.append(hp)
        else:
            report.hidden_items.append(hp)

    report.sizes = _collect_sizes(
        [*(f.path for f in report.to_quarantine), *report.containers, *report.hidden_items],
        file_sizes, dirs, root_s,
    )
    return report


def _collect_sizes(targets: List[Path], file_sizes: Dict[str, int], dirs: Set[str],
                   root_s: str) -> Dict[Path, ItemSize]:
    sizes: Dict[Path, ItemSize] = {}
    totals: Dict[str, List[int]] = {}
    for t in targets:
        k = str(t)
        if k in file_sizes:
            sizes[t] = ItemSize(file_sizes[k])
        elif k in dirs:
            totals[k] = [0, 0]
    if totals:
        dirname = os.path.dirname
        stop = len(root_s)
        for f, size in file_sizes.items():
            parent = dirname(f)
            while len(parent) > stop:
                acc = totals.get(parent)
                if acc is not None:
                    acc[0] += size
                    acc[1] += 1
                nxt = dirname(parent)
                if nxt == parent:
                    break
                parent = nxt
        for k, (b, n) in totals.items():
            sizes[Path(k)] = ItemSize(b, n, is_dir=True)
    return sizes
