## usb-unshortcut v0.2.0

### 새 기능
- **GUI**: 드라이브를 고르고 [검사하기], [복구하기]만 누르면 됩니다
  - USB를 꽂으면 자동으로 선택하고, 설정에서 켜면 바로 검사합니다
  - 검사 중에는 단계, 진행률, 현재 파일을 보여주고 취소할 수 있습니다
- **카드로 걸러 보기**: 요약 카드를 누르면 그 종류만 표에 보입니다(`1`~`4`, `Esc`)
- **격리 목록 · 복원**: 잘못 격리된 파일을 골라서 원래 위치로 되돌립니다
- **결과 내보내기**: 클립보드 복사, 텍스트 / CSV(엑셀) 저장
- **원래 숨겨진 항목 제외**: `desktop.ini`, `.git`, 오피스 잠금 파일 등은 그대로 둡니다
- **USB 안전하게 제거**, **Windows 보안 열기** 버튼
- **새 버전 알림** (설정에서 끌 수 있음)
- **라이트/다크 테마**, 새 프로그램 아이콘
- 백신이 먼저 차단한 파일은 알아보기 쉬운 문장으로 알려줍니다
- CLI: `--save`, `--include-system-hidden`, `quarantine list/restore`

### 다운로드
- `usb-unshortcut.exe`: Windows용 GUI 프로그램입니다(Python 필요 없음)
- `usb-unshortcut-cli.exe`: 명령줄 버전입니다
- `*.whl`, `*.tar.gz`: Python 패키지입니다
- `SHA256SUMS.txt`: 파일 무결성 확인용 체크섬입니다

> PyInstaller로 만든 exe는 일부 백신에서 오탐될 수 있습니다.
> USB를 꽂았던 PC도 반드시 백신으로 검사하세요.

아이콘: Pen drive icons created by Magnific - Flaticon
