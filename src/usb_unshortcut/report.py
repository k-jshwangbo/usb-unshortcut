"""검사 결과를 표 행/텍스트/CSV로 바꾼다(화면 표시와 내보내기에서 함께 쓴다)."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import __version__
from .scanner import ScanReport, is_invisible_name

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


def display_path(p: Path, root: Path) -> str:
    try:
        parts = list(p.relative_to(root).parts)
    except ValueError:
        return str(p)
    parts = ["(이름 없는 폴더)" if is_invisible_name(x) else x for x in parts]
    return "\\".join(parts) if parts else str(p)


def report_rows(report: ScanReport) -> List[Row]:
    """(구분, 경로, 설명) 행 목록."""
    root = report.root
    containers = set(report.containers)
    rows: List[Row] = []
    rows += [(KIND_LNK, display_path(f.path, root), f.reason) for f in report.malicious_lnks]
    rows += [(KIND_AUTORUN, display_path(f.path, root), f.reason) for f in report.autoruns]
    rows += [(KIND_PAYLOAD, display_path(f.path, root), f.reason) for f in report.payloads]
    rows += [
        (KIND_CONTAINER, display_path(p, root), "보이지 않는 이름의 폴더. 안의 원본을 꺼냅니다")
        for p in report.containers
    ]
    rows += [
        (KIND_HIDDEN, display_path(p, root), "숨김/시스템 속성을 해제합니다")
        for p in report.hidden_items
        if p not in containers
    ]
    return rows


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
    rows = report_rows(report)
    if rows:
        lines += ["", "[상세]"]
        width = max(len(r[0]) for r in rows)
        lines += [f"  {k.ljust(width)}  {p}  -  {why}" for k, p, why in rows]
    if report.errors:
        lines += ["", "[읽지 못한 항목]"]
        lines += [f"  {e}" for e in report.errors]
    return "\n".join(lines) + "\n"


def format_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["구분", "경로", "내용"])
    w.writerows(report_rows(report))
    return buf.getvalue()


def save(report: ScanReport, path: Path, when: Optional[datetime] = None) -> None:
    """확장자가 .csv면 CSV(엑셀에서 한글이 깨지지 않게 BOM 포함), 그 외는 텍스트."""
    path = Path(path)
    if path.suffix.lower() == ".csv":
        path.write_text(format_csv(report), encoding="utf-8-sig", newline="")
    else:
        path.write_text(format_text(report, when), encoding="utf-8-sig")
