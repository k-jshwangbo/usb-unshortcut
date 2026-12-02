"""검사 결과를 바탕으로 복구한다.

- 악성 파일은 삭제하지 않고 드라이브 안의 격리 폴더로 옮긴다
  (확장자 뒤에 .quarantined 를 붙여 실수로 실행되지 않게 함).
- 숨김/시스템/읽기전용 속성을 해제한다.
- 보이지 않는 이름의 폴더에 갇힌 원본을 드라이브 루트로 꺼낸다.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional

from .attrs import AttributeBackend
from .scanner import ScanReport, describe_oserror

QUARANTINE_DIR = "_usb_unshortcut_quarantine"
QUARANTINE_SUFFIX = ".quarantined"
MANIFEST_NAME = "manifest.json"


@dataclass
class CleanResult:
    quarantined: List[Path] = field(default_factory=list)
    unhidden: List[Path] = field(default_factory=list)
    restored: List[Path] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    quarantine_dir: Optional[Path] = None
    dry_run: bool = False


def _unique(path: Path, tag: str = "복구됨") -> Path:
    if not os.path.lexists(path):
        return path
    stem, suffix = path.stem, path.suffix
    i = 1
    while True:
        cand = path.with_name(f"{stem} ({tag}{'' if i == 1 else ' ' + str(i)}){suffix}")
        if not os.path.lexists(cand):
            return cand
        i += 1


def clean(
    report: ScanReport,
    backend: AttributeBackend,
    dry_run: bool = False,
    now: Optional[datetime] = None,
    progress: Optional[Callable[[str, int, Optional[int], Optional[Path]], None]] = None,
) -> CleanResult:
    """progress(단계, 처리한 수, 전체 수, 경로)는 단계 "clean"으로 호출된다."""
    root = report.root
    result = CleanResult(dry_run=dry_run)
    total = len(report.to_quarantine) + len(report.hidden_items) + len(report.containers)
    done = 0

    def tick(path: Optional[Path]) -> None:
        nonlocal done
        done += 1
        if progress is not None:
            progress("clean", min(done, total), total, path)
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    qdir = root / QUARANTINE_DIR / stamp
    result.quarantine_dir = qdir

    kinds = {id(f): "lnk" for f in report.malicious_lnks}
    kinds.update({id(f): "autorun" for f in report.autoruns})
    kinds.update({id(f): "payload" for f in report.payloads})
    manifest: List[dict] = []

    # 1) 격리
    for f in report.to_quarantine:
        tick(f.path)
        src = f.path
        rel = src.relative_to(root)
        dst = _unique(qdir / rel.parent / (rel.name + QUARANTINE_SUFFIX))
        if dry_run:
            result.quarantined.append(src)
            continue
        try:
            backend.unhide(src)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            result.quarantined.append(src)
            manifest.append({
                "original": rel.as_posix(),
                "stored": dst.relative_to(qdir).as_posix(),
                "reason": f.reason,
                "kind": kinds.get(id(f), "payload"),
            })
        except OSError as e:
            result.errors.append(f"격리 실패: {src} ({describe_oserror(e)})")

    # 2) 숨김 해제 (깊은 경로부터 처리할 필요는 없지만 결과 출력을 위해 정렬)
    for p in report.hidden_items:
        tick(p)
        if dry_run:
            result.unhidden.append(p)
            continue
        try:
            if backend.unhide(p):
                result.unhidden.append(p)
        except OSError as e:
            result.errors.append(f"숨김 해제 실패: {p} ({e})")

    # 3) 보이지 않는 폴더의 원본을 루트로 꺼내기
    for container in report.containers:
        tick(container)
        if not dry_run and not container.exists():
            continue
        try:
            children = sorted(container.iterdir()) if container.exists() else []
        except OSError as e:
            result.errors.append(f"폴더를 읽을 수 없음: {container} ({e})")
            continue
        for child in children:
            dst = _unique(root / child.name)
            if dry_run:
                result.restored.append(dst)
                continue
            try:
                backend.unhide(child)
                shutil.move(str(child), str(dst))
                result.restored.append(dst)
            except OSError as e:
                result.errors.append(f"원본 복원 실패: {child} ({e})")
        if not dry_run:
            try:
                backend.unhide(container)
                container.rmdir()
            except OSError:
                pass  # 비어있지 않으면 그대로 둔다(이미 숨김 해제됨)

    if not dry_run and result.quarantined:
        try:
            write_manifest(qdir, {"root": str(root), "time": stamp, "items": manifest})
            _write_log(qdir / "report.txt", report, result)
        except OSError as e:
            result.errors.append(f"기록 파일 작성 실패: {e}")
    return result


def write_manifest(qdir: Path, data: dict) -> None:
    """격리 기록(복원할 때 원래 위치를 찾는 데 쓴다)."""
    (qdir / MANIFEST_NAME).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _write_log(path: Path, report: ScanReport, result: CleanResult) -> None:
    lines = [f"usb-unshortcut 정리 기록 - {report.root}", ""]
    lines.append("[격리한 파일]")
    for f in report.to_quarantine:
        lines.append(f"  {f.path.relative_to(report.root)}  - {f.reason}")
    lines.append("")
    lines.append(f"[숨김 해제] {len(result.unhidden)}개")
    lines.append(f"[원본 복원] {len(result.restored)}개")
    if result.errors:
        lines.append("")
        lines.append("[오류]")
        lines.extend(f"  {e}" for e in result.errors)
    lines.append("")
    lines.append("격리된 파일은 실행되지 않도록 이름 뒤에 .quarantined 가 붙어 있습니다.")
    lines.append("잘못 격리된 파일은 usb-unshortcut의 [격리 목록]에서 원래 위치로 되돌릴 수 있습니다.")
    lines.append("필요 없으면 이 폴더째 삭제하면 됩니다.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")
