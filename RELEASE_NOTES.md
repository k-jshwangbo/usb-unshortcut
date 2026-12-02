## usb-unshortcut 첫 릴리스 🎉

USB 바로가기 바이러스로 숨겨진 파일을 복구하는 도구입니다.

### 기능
- 가짜 바로가기(.lnk) 탐지: 실행하지 않고 바이트 단위로 분석합니다. cmd, wscript, rundll32, powershell 등을 실행하는 바로가기를 찾아냅니다
- `autorun.inf`와 바로가기가 실행하는 스크립트, DLL을 **격리**합니다(삭제하지 않음)
- 숨김, 시스템, 읽기전용 속성을 해제합니다
- 이름이 보이지 않는 폴더에 갇힌 원본을 드라이브 루트로 꺼냅니다
- 더블클릭으로 쓰는 대화형 모드와 `scan`, `clean`, `--dry-run` CLI를 지원합니다

### 다운로드
- `usb-unshortcut.exe`: Windows용 단일 실행파일입니다(Python 필요 없음). 감염된 USB가 아닌 곳에 저장해서 실행하세요.
- `*.whl`, `*.tar.gz`: Python 패키지입니다(`pip install <파일>`)
- `SHA256SUMS.txt`: 파일 무결성 확인용 체크섬입니다

> PyInstaller로 만든 exe는 일부 백신에서 오탐될 수 있습니다.
> USB를 꽂았던 PC도 반드시 백신으로 검사하세요.
