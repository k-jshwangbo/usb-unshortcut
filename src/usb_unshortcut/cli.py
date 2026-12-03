"""명령행 인터페이스."""

from __future__ import annotations

import argparse
import os
import string
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .attrs import AttributeBackend, default_backend
from .cleaner import clean
from .scanner import ScanReport, scan


def _setup_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass


def removable_drives() -> List[str]:
    """Windows 이동식 드라이브 목록(예: ['E:\\'])."""
    if sys.platform != "win32":
        return []
    import ctypes

    drives = []
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i):
            root = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == 2:  # DRIVE_REMOVABLE
                drives.append(root)
    return drives


def _is_system_drive(path: Path) -> bool:
    if sys.platform == "win32":
        sysdrive = os.environ.get("SystemDrive", "C:").upper()
        return os.path.abspath(str(path)).upper().startswith(sysdrive)
    return os.path.abspath(str(path)) in ("/", os.path.expanduser("~"))


def _rel(p: Path, root: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def print_report(report: ScanReport) -> None:
    root = report.root
    print(f"\n검사 대상: {root}")
    print("-" * 60)
    from .report import size_text

    def sz(p: Path) -> str:
        return f"  ({size_text(report.sizes.get(p))})" if p in report.sizes else ""

    if report.malicious_lnks:
        print(f"[!] 악성 바로가기 {len(report.malicious_lnks)}개")
        for f in report.malicious_lnks:
            print(f"    {_rel(f.path, root)}{sz(f.path)}  ← {f.reason}")
    if report.autoruns:
        print(f"[!] autorun.inf {len(report.autoruns)}개")
    if report.payloads:
        print(f"[!] 의심 실행 파일 {len(report.payloads)}개")
        for f in report.payloads:
            print(f"    {_rel(f.path, root)}{sz(f.path)}  ← {f.reason}")
    if report.containers:
        print(f"[!] 원본을 숨겨둔 이름 없는 폴더 {len(report.containers)}개")
    if report.hidden_items:
        print(f"[i] 숨겨진 파일/폴더 {len(report.hidden_items)}개 (숨김 해제 예정)")
        for p in report.hidden_items[:20]:
            print(f"    {_rel(p, root)}{sz(p)}")
        if len(report.hidden_items) > 20:
            print(f"    ... 외 {len(report.hidden_items) - 20}개")
    if report.excluded_hidden:
        print(f"[i] 원래 숨겨진 항목 {len(report.excluded_hidden)}개(desktop.ini, .git 등)는 그대로 둡니다"
              " (포함하려면 --include-system-hidden)")
    for e in report.errors:
        print(f"[경고] {e}")
    if report.clean:
        print("발견된 문제가 없습니다.")
    elif report.infected:
        print("\n바로가기 바이러스 감염 흔적이 있습니다.")
        print("이 USB를 꽂았던 PC도 백신으로 검사하세요(PC가 감염원일 수 있습니다).")


def run_clean(report: ScanReport, backend: AttributeBackend, dry_run: bool) -> int:
    result = clean(report, backend, dry_run=dry_run)
    prefix = "(시험 실행) " if dry_run else ""
    print("-" * 60)
    print(f"{prefix}격리: {len(result.quarantined)}개")
    print(f"{prefix}숨김 해제: {len(result.unhidden)}개")
    print(f"{prefix}원본 복원: {len(result.restored)}개")
    if result.quarantined and not dry_run:
        print(f"격리 폴더: {result.quarantine_dir}")
    for e in result.errors:
        print(f"[오류] {e}")
    return 1 if result.errors else 0


def _confirm(msg: str) -> bool:
    try:
        return input(f"{msg} [y/N] ").strip().lower() in ("y", "yes", "ㅛ", "예")
    except EOFError:
        return False


def interactive(backend: AttributeBackend) -> int:
    print(f"usb-unshortcut {__version__} - USB 바로가기 바이러스 복구 도구\n")
    drives = removable_drives()
    if drives:
        print("이동식 드라이브:")
        for i, d in enumerate(drives, 1):
            print(f"  {i}. {d}")
        choice = input("\n번호 또는 경로를 입력하세요: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(drives):
            target = drives[int(choice) - 1]
        else:
            target = choice
    else:
        target = input("검사할 USB 경로를 입력하세요 (예: E:\\): ").strip()
    if not target:
        return 2
    if len(target) == 1 and target.isalpha():
        target += ":\\"
    elif len(target) == 2 and target.endswith(":"):
        target += "\\"
    root = Path(target)
    if not root.is_dir():
        print(f"경로를 찾을 수 없습니다: {root}")
        return 2
    if _is_system_drive(root):
        print("시스템 드라이브는 검사하지 않습니다. USB 드라이브를 지정하세요.")
        return 2
    report = scan(root, backend)
    print_report(report)
    if report.clean:
        return 0
    if not _confirm("\n복구를 진행할까요?"):
        print("취소했습니다.")
        return 0
    return run_clean(report, backend, dry_run=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="usb-unshortcut",
        description="USB 바로가기 바이러스로 숨겨진 파일을 복구하고 악성 바로가기를 격리합니다.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="검사만 합니다(아무것도 바꾸지 않음)")
    s.add_argument("path", help="USB 드라이브 경로 (예: E:\\)")

    c = sub.add_parser("clean", help="검사 후 복구합니다")
    c.add_argument("path", help="USB 드라이브 경로 (예: E:\\)")
    c.add_argument("-y", "--yes", action="store_true", help="확인 없이 진행")
    c.add_argument("-n", "--dry-run", action="store_true", help="무엇을 할지 보여주기만 함")
    for sp in (s, c):
        sp.add_argument(
            "--force", action="store_true", help="시스템 드라이브/홈 폴더도 허용(권장하지 않음)"
        )
        sp.add_argument(
            "--include-system-hidden", action="store_true",
            help="desktop.ini, .git 처럼 원래 숨겨진 항목도 숨김 해제 대상에 포함",
        )
        sp.add_argument("--save", metavar="FILE", help="검사 결과를 파일로 저장(.txt 또는 .csv)")

    q = sub.add_parser("quarantine", help="격리된 파일 보기/복원")
    qsub = q.add_subparsers(dest="qcommand")
    ql = qsub.add_parser("list", help="격리된 파일 목록")
    ql.add_argument("path", help="USB 드라이브 경로 (예: E:\\)")
    qr = qsub.add_parser("restore", help="격리된 파일을 원래 위치로 되돌리기")
    qr.add_argument("path", help="USB 드라이브 경로 (예: E:\\)")
    g = qr.add_mutually_exclusive_group(required=True)
    g.add_argument("--all", action="store_true", help="모두 복원")
    g.add_argument("-i", "--index", type=int, nargs="+", metavar="N", help="list에 나온 번호")
    qr.add_argument("-y", "--yes", action="store_true", help="확인 없이 진행")
    return p


def run_quarantine(args) -> int:
    from .quarantine import list_items, restore

    root = Path(args.path)
    items = list_items(root)
    if args.qcommand == "list" or args.qcommand is None:
        if not items:
            print("격리된 파일이 없습니다.")
            return 0
        print(f"\n격리된 파일 ({root})")
        print("-" * 60)
        for i, it in enumerate(items, 1):
            print(f"{i:3}. [{it.when}] {it.original_rel}  - {it.kind_label}"
                  + (f" ({it.reason})" if it.reason else ""))
        return 0
    if args.all:
        chosen = items
    else:
        bad = [n for n in args.index if not 1 <= n <= len(items)]
        if bad:
            print(f"없는 번호입니다: {bad} (1~{len(items)})", file=sys.stderr)
            return 2
        chosen = [items[n - 1] for n in args.index]
    if not chosen:
        print("격리된 파일이 없습니다.")
        return 0
    print("복원할 파일:")
    for it in chosen:
        print(f"  {it.original_rel}")
    print("주의: 복원하는 파일이 실제 악성코드일 수 있습니다. 확실할 때만 복원하세요.")
    if not args.yes and not _confirm("복원할까요?"):
        print("취소했습니다.")
        return 0
    res = restore(chosen)
    for it, dest in res.restored:
        print(f"복원: {dest}")
    for e in res.errors:
        print(f"[오류] {e}")
    return 1 if res.errors else 0


def main(argv: Optional[List[str]] = None, backend: Optional[AttributeBackend] = None) -> int:
    _setup_console()
    backend = backend or default_backend()
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        # 인자 없이 실행하면 GUI. tkinter가 없는 환경이면 콘솔 대화형 모드.
        try:
            from .gui import main as gui_main
        except ImportError:
            gui_main = None
        if gui_main is not None:
            return gui_main(backend)
        try:
            return interactive(backend)
        finally:
            if getattr(sys, "frozen", False):
                input("\nEnter 키를 누르면 종료합니다...")
    if argv == ["--console"]:
        return interactive(backend)

    args = build_parser().parse_args(argv)
    if not args.command:
        build_parser().print_help()
        return 2
    root = Path(args.path)
    if not root.is_dir():
        print(f"경로를 찾을 수 없습니다: {root}", file=sys.stderr)
        return 2
    if args.command == "quarantine":
        return run_quarantine(args)
    if _is_system_drive(root) and not args.force:
        print("시스템 드라이브/홈 폴더는 기본적으로 거부합니다. --force 로 강제할 수 있습니다.",
              file=sys.stderr)
        return 2

    report = scan(root, backend, include_normal_hidden=args.include_system_hidden)
    print_report(report)
    if args.save:
        from .report import save

        try:
            save(report, Path(args.save))
            print(f"결과를 저장했습니다: {args.save}")
        except OSError as e:
            print(f"결과 저장 실패: {e}", file=sys.stderr)
    if args.command == "scan" or report.clean:
        return 0
    if not (args.yes or args.dry_run) and not _confirm("\n복구를 진행할까요?"):
        print("취소했습니다.")
        return 0
    return run_clean(report, backend, dry_run=args.dry_run)
