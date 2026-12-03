"""검사 결과를 표 행/텍스트/CSV로 바꾼다(화면 표시와 내보내기에서 함께 쓴다)."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import __version__
from .scanner import ItemSize, ScanReport, is_invisible_name

KIND_LNK = "악성 바로가기"
KIND_AUTORUN = "자동 실행"
KIND_PAYLOAD = "의심 파일"
KIND_CONTAINER = "원본 숨김 폴더"
KIND_HIDDEN = "숨김 항목"

# 요약 카드 → 그 카드에 속하는 행 종류
CARD_KINDS: Dict[str, Tuple[str, ...]] = {
    KIND_LNK: (KIND_LNK,),
    KIND_PAYLOAD: (KIND_PAYLOAD, KIND_AUTORUN),
    KIND_CONTAINER: (KIND_CONTAINER,),
    KIND_HIDDEN: (KIND_HIDDEN,),
}

Row = Tuple[str, str, str]


def format_size(n: Optional[int]) -> str:
    """바이트 수를 탐색기처럼 읽기 쉬운 단위로(1024 기준)."""
    if n is None:
        return "—"
    if n < 1024:
        return f"{n:,} B"
    value = float(n)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if value < 100 else f"{value:,.0f} {unit}"
    return f"{n:,} B"  # pragma: no cover


def size_text(size: Optional[ItemSize]) -> str:
    if size is None:
        return "—"
    if size.is_dir:
        return "빈 폴더" if size.files == 0 else f"{size.files:,}개 · {format_size(size.bytes)}"
    return format_size(size.bytes)


@dataclass
class Entry:
    """결과 표의 한 줄."""

    kind: str
    path: str               # 화면에 보이는 경로(루트 기준)
    reason: str
    size: Optional[ItemSize]
    target: Path            # 실제 경로

    @property
    def size_text(self) -> str:
        return size_text(self.size)

    @property
    def size_bytes(self) -> int:
        return self.size.bytes if self.size is not None else -1


def display_path(p: Path, root: Path) -> str:
    try:
        parts = list(p.relative_to(root).parts)
    except ValueError:
        return str(p)
    parts = ["(이름 없는 폴더)" if is_invisible_name(x) else x for x in parts]
    return "\\".join(parts) if parts else str(p)


def report_entries(report: ScanReport) -> List[Entry]:
    """결과 표에 들어갈 줄(크기 포함)."""
    root = report.root
    containers = set(report.containers)
    items: List[Tuple[str, Path, str]] = []
    items += [(KIND_LNK, f.path, f.reason) for f in report.malicious_lnks]
    items += [(KIND_AUTORUN, f.path, f.reason) for f in report.autoruns]
    items += [(KIND_PAYLOAD, f.path, f.reason) for f in report.payloads]
    items += [(KIND_CONTAINER, p, "보이지 않는 이름의 폴더. 안의 원본을 꺼냅니다") for p in report.containers]
    items += [(KIND_HIDDEN, p, "숨김/시스템 속성을 해제합니다") for p in report.hidden_items if p not in containers]
    return [Entry(k, display_path(p, root), why, report.sizes.get(p), p) for k, p, why in items]


def report_rows(report: ScanReport) -> List[Row]:
    """(구분, 경로, 설명) 행 목록."""
    return [(e.kind, e.path, e.reason) for e in report_entries(report)]


def card_counts(report: ScanReport) -> Dict[str, int]:
    counts = {k: 0 for k in CARD_KINDS}
    for kind, _, _ in report_rows(report):
        for card, kinds in CARD_KINDS.items():
            if kind in kinds:
                counts[card] += 1
    return counts


def verdict(report: ScanReport) -> str:
    if report.clean:
        return "문제 없음"
    if report.infected:
        return "바로가기 바이러스 흔적 발견"
    return "숨겨진 항목 있음"


def format_text(report: ScanReport, when: Optional[datetime] = None) -> str:
    when = when or datetime.now()
    counts = card_counts(report)
    lines = [
        "USB 바로가기 바이러스 검사 결과",
        "=" * 40,
        f"검사 대상 : {report.root}",
        f"검사 시각 : {when:%Y-%m-%d %H:%M:%S}",
        f"프로그램  : usb-unshortcut {__version__}",
        f"판정      : {verdict(report)}",
        "",
        "[요약]",
    ]
    lines += [f"  {k}: {v}개" for k, v in counts.items()]
    if report.excluded_hidden:
        lines.append(f"  (원래 숨겨진 항목 {len(report.excluded_hidden)}개는 제외)")
    entries = report_entries(report)
    if entries:
        total = sum(e.size.bytes for e in entries if e.size is not None)
        lines.append(f"  전체 크기: {format_size(total)}")
        lines += ["", "[상세]"]
        width = max(len(e.kind) for e in entries)
        lines += [f"  {e.kind.ljust(width)}  {e.path}  ({e.size_text})  -  {e.reason}" for e in entries]
    if report.errors:
        lines += ["", "[읽지 못한 항목]"]
        lines += [f"  {e}" for e in report.errors]
    return "\n".join(lines) + "\n"


def format_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["구분", "경로", "내용", "크기", "크기(바이트)", "파일 수"])
    for e in report_entries(report):
        w.writerow([e.kind, e.path, e.reason, e.size_text,
                    "" if e.size is None else e.size.bytes,
                    "" if e.size is None else e.size.files])
    return buf.getvalue()


def save(report: ScanReport, path: Path, when: Optional[datetime] = None) -> None:
    """확장자가 .csv면 CSV(엑셀에서 한글이 깨지지 않게 BOM 포함), 그 외는 텍스트."""
    path = Path(path)
    if path.suffix.lower() == ".csv":
        path.write_text(format_csv(report), encoding="utf-8-sig", newline="")
    else:
        path.write_text(format_text(report, when), encoding="utf-8-sig")
