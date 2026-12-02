"""격리 목록 보기와 원래 위치로 되돌리기."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .cleaner import MANIFEST_NAME, QUARANTINE_DIR, QUARANTINE_SUFFIX, _unique, write_manifest
from .scanner import describe_oserror

KIND_LABELS = {"lnk": "악성 바로가기", "autorun": "자동 실행", "payload": "의심 파일"}


@dataclass
class QuarantineItem:
    root: Path            # 드라이브(검사 대상) 루트
    session: str          # 격리한 시각 폴더 이름 (예: 20261203-101500)
    stored: Path          # 격리 폴더 안의 실제 파일
    original_rel: str     # 원래 위치(루트 기준, / 구분)
    reason: str = ""
    kind: str = ""

    @property
    def session_dir(self) -> Path:
        return self.root / QUARANTINE_DIR / self.session

    @property
    def original(self) -> Path:
        return self.root.joinpath(*self.original_rel.split("/"))

    @property
    def when(self) -> str:
        try:
            return datetime.strptime(self.session, "%Y%m%d-%H%M%S").strftime("%Y-%m-%d %H:%M")
        except ValueError:
            return self.session

    @property
    def kind_label(self) -> str:
        return KIND_LABELS.get(self.kind, "격리된 파일")


@dataclass
class RestoreResult:
    restored: List[Tuple[QuarantineItem, Path]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def _load_manifest(session_dir: Path) -> dict:
    try:
        data = json.loads((session_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def list_items(root: Path) -> List[QuarantineItem]:
    """격리 폴더 안의 파일 목록(최근 격리 먼저). 기록 파일이 없던 예전 격리도 이름으로 복원 위치를 추정한다."""
    root = Path(root)
    base = root / QUARANTINE_DIR
    items: List[QuarantineItem] = []
    if not base.is_dir():
        return items
    for session_dir in sorted((d for d in base.iterdir() if d.is_dir()), key=lambda d: d.name, reverse=True):
        manifest = _load_manifest(session_dir)
        by_stored: Dict[str, dict] = {
            e.get("stored", ""): e for e in manifest.get("items", []) if isinstance(e, dict)
        }
        for f in sorted(session_dir.rglob("*" + QUARANTINE_SUFFIX)):
            if not f.is_file():
                continue
            rel = f.relative_to(session_dir).as_posix()
            entry = by_stored.get(rel, {})
            original = entry.get("original") or rel[: -len(QUARANTINE_SUFFIX)]
            items.append(QuarantineItem(
                root=root, session=session_dir.name, stored=f, original_rel=original,
                reason=entry.get("reason", ""), kind=entry.get("kind", ""),
            ))
    return items


def has_items(root: Path) -> bool:
    base = Path(root) / QUARANTINE_DIR
    try:
        return base.is_dir() and any(base.rglob("*" + QUARANTINE_SUFFIX))
    except OSError:
        return False


def restore(items: List[QuarantineItem]) -> RestoreResult:
    """격리된 파일을 원래 위치로 옮긴다. 같은 이름이 있으면 '(복원됨)'을 붙인다."""
    result = RestoreResult()
    touched: Dict[Path, List[str]] = {}
    for it in items:
        dest = _unique(it.original, tag="복원됨")
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(it.stored), str(dest))
            result.restored.append((it, dest))
            touched.setdefault(it.session_dir, []).append(it.stored.relative_to(it.session_dir).as_posix())
        except OSError as e:
            result.errors.append(f"복원 실패: {it.original_rel} ({describe_oserror(e)})")
    for session_dir, stored_rels in touched.items():
        _tidy_session(session_dir, set(stored_rels))
    return result


def _tidy_session(session_dir: Path, removed: set) -> None:
    """복원한 항목을 기록에서 빼고, 다 비었으면 격리 폴더를 정리한다."""
    manifest = _load_manifest(session_dir)
    if manifest.get("items"):
        manifest["items"] = [e for e in manifest["items"] if e.get("stored") not in removed]
        try:
            write_manifest(session_dir, manifest)
        except OSError:
            pass
    # 빈 하위 폴더 정리
    for d in sorted((p for p in session_dir.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    if not any(session_dir.rglob("*" + QUARANTINE_SUFFIX)):
        shutil.rmtree(session_dir, ignore_errors=True)
        base = session_dir.parent
        try:
            if base.name == QUARANTINE_DIR and not any(base.iterdir()):
                base.rmdir()
        except OSError:
            pass
