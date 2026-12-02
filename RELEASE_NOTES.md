## usb-unshortcut v0.2.0

### 새 기능
- **GUI 추가**: 드라이브를 고르고 [검사하기], [복구하기] 버튼만 누르면 됩니다
  - USB를 꽂으면 드라이브 목록에 자동으로 나타납니다
  - 악성 바로가기, 의심 파일, 숨김 폴더, 숨김 항목 개수를 카드로 한눈에 보여줍니다
  - 복구 전에 확인 창을 띄우고, 복구 후에는 [격리 폴더 열기]로 격리된 파일을 확인할 수 있습니다
- `usb-unshortcut`을 인자 없이 실행하면 GUI가 열립니다

### 다운로드
- `usb-unshortcut.exe`: Windows용 GUI 프로그램입니다(Python 필요 없음)
- `usb-unshortcut-cli.exe`: 명령줄 버전입니다(`scan`, `clean`, `--dry-run`)
- `*.whl`, `*.tar.gz`: Python 패키지입니다
- `SHA256SUMS.txt`: 파일 무결성 확인용 체크섬입니다

> PyInstaller로 만든 exe는 일부 백신에서 오탐될 수 있습니다.
> USB를 꽂았던 PC도 반드시 백신으로 검사하세요.
