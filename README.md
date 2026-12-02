<img src="docs/icon.png" width="80" align="right" alt="">

# usb-unshortcut

USB를 꽂았더니 폴더와 파일이 전부 **바로가기(.lnk)** 로 바뀌고 원본은 보이지 않을 때, 숨겨진 원본을 되찾고 악성 파일을 격리하는 도구입니다.

흔히 **"바로가기 바이러스(Shortcut virus)"** 라고 부르는 USB 웜(Jenxcus/Dunihi, Gamarue/Bundpil 등)이 남긴 흔적을 정리합니다.

> ⚠️ 이 도구는 **USB 안의 흔적을 정리**합니다. 이 USB를 꽂았던 **PC가 감염원**일 수 있으므로, PC는 반드시 백신(Windows 보안 등)으로 따로 검사하세요.

## 바로가기 바이러스의 동작

1. `autorun.inf` 또는 가짜 바로가기를 통해 악성 스크립트(`.vbs`, `.js`, `.dll` 등)가 실행됩니다.
2. 원본 파일과 폴더에 **숨김 + 시스템** 속성을 붙여서 탐색기에 보이지 않게 합니다. 이름 없는 폴더 하나에 원본을 몰아넣기도 합니다.
3. 원본과 같은 이름과 아이콘을 가진 **바로가기**를 만듭니다. 사용자가 클릭하면 악성코드가 실행되면서 원래 폴더도 함께 열립니다.

## usb-unshortcut이 하는 일

| 단계 | 내용 |
|---|---|
| 🔍 검사 | `.lnk`를 **실행하지 않고** 바이트 단위로 분석해서 `cmd`, `wscript`, `rundll32`, `powershell` 등을 실행하는 가짜 바로가기를 찾습니다 |
| 🧺 격리 | 악성 바로가기, `autorun.inf`, 바로가기가 실행하는 스크립트를 **삭제하지 않고** `_usb_unshortcut_quarantine/` 폴더로 옮깁니다. 실수로 실행되지 않도록 이름 뒤에 `.quarantined`가 붙습니다 |
| 👁 숨김 해제 | 숨김, 시스템, 읽기전용 속성을 해제합니다(`attrib -h -s -r /s /d`와 같은 효과) |
| 📦 원본 복원 | 이름이 보이지 않는 폴더(공백, `U+00A0` 등)에 갇힌 원본을 드라이브 루트로 꺼냅니다 |

`System Volume Information`, `$RECYCLE.BIN` 같은 시스템 폴더와, 백신이 예방용으로 만든 **폴더 형태의 `autorun.inf`** 는 건드리지 않습니다. 시스템 드라이브(C:)는 기본적으로 거부합니다.

## 사용법

| 라이트 | 다크 |
|---|---|
| ![라이트 테마](docs/screenshot.png) | ![다크 테마](docs/screenshot-dark.png) |

### 프로그램으로 쓰기 (Python 필요 없음)

1. [Releases](../../releases) 페이지에서 `usb-unshortcut.exe`를 받습니다.
2. **감염된 USB가 아닌 곳**(예: 바탕화면)에 저장한 뒤 더블클릭합니다.
3. **검사할 드라이브**에서 USB를 고르고 **[검사하기]** 를 누릅니다. USB를 나중에 꽂아도 목록에 자동으로 나타납니다.
4. 결과를 확인한 뒤 **[복구하기]** 를 누릅니다. 악성 파일은 삭제되지 않고 격리 폴더로 옮겨지며, 복구가 끝나면 **[격리 폴더 열기]** 로 확인할 수 있습니다.

오른쪽 위 **테마** 메뉴에서 라이트, 다크, 시스템 설정 따르기 중에 고를 수 있습니다. 고른 테마는 저장되어 다음 실행 때도 유지됩니다(`%APPDATA%\usb-unshortcut\settings.json`). `F5`를 누르면 바로 검사합니다.

명령줄이 필요하면 `usb-unshortcut-cli.exe`를 쓰세요(아래 Python 사용법과 같은 옵션).

> PyInstaller로 만든 exe는 일부 백신에서 오탐될 수 있습니다. 걱정되면 아래 Python 방식으로 실행하거나, 릴리스에 있는 `SHA256SUMS.txt`로 파일이 변조되지 않았는지 확인하세요.

### Python으로 쓰기

```bash
pip install git+https://github.com/k-jshwangbo/usb-unshortcut   # 또는 릴리스의 .whl 파일
usb-unshortcut                  # 인자 없이 실행하면 GUI
usb-unshortcut scan E:\         # 검사만 (아무것도 바꾸지 않음)
usb-unshortcut clean E:\ -n     # 무엇을 할지 미리 보기 (dry run)
usb-unshortcut clean E:\        # 확인 후 복구
usb-unshortcut clean E:\ -y     # 확인 없이 복구
```

설치하지 않고 실행하려면 `python -m usb_unshortcut scan E:\`처럼 쓸 수 있습니다(`src` 폴더에서 실행).

### 출력 예시

```
검사 대상: E:\
------------------------------------------------------------
[!] 악성 바로가기 2개
    문서.lnk  ← 명령 해석기 실행 (cmd.exe)
    photo.jpg.lnk  ← 명령 해석기 실행 (cmd.exe)
[!] autorun.inf 1개
[!] 의심 실행 파일 1개
    a1b2c3.vbs  ← 악성 바로가기가 실행하는 파일 (문서.lnk)
[i] 숨겨진 파일/폴더 2개 (숨김 해제 예정)
    photo.jpg
    문서

바로가기 바이러스 감염 흔적이 있습니다.
```

## 복구 후

- 원본 파일이 잘 보이는지 확인합니다.
- 격리 폴더 `_usb_unshortcut_quarantine/`에는 무엇을 옮겼는지 정리한 `report.txt`가 들어 있습니다. 확인했다면 폴더째 삭제해도 됩니다.
- **USB를 꽂았던 PC를 백신으로 검사**하세요. PC가 감염된 상태라면 USB를 다시 꽂는 순간 재감염됩니다.

## 직접 빌드하기

Python 3.10 이상이 설치된 Windows에서 저장소 폴더의 `scripts\build.bat`를 더블클릭하세요. 끝나면 `dist\` 폴더에 두 파일이 생깁니다.

- `usb-unshortcut.exe`: GUI
- `usb-unshortcut-cli.exe`: 명령줄

빌드하지 않고 받으려면, GitHub의 **Actions → CI**에서 최신 실행을 열고 아래쪽 **Artifacts**의 `usb-unshortcut-windows`를 받으면 됩니다. `main`에 푸시할 때마다 새로 빌드됩니다.

## 개발

```bash
git clone https://github.com/k-jshwangbo/usb-unshortcut
cd usb-unshortcut
pip install -e ".[dev]"
pytest
```

- `src/usb_unshortcut/lnk.py`: MS-SHLLINK 형식 파서(외부 의존성 없음)
- `src/usb_unshortcut/scanner.py`: 감염 흔적 탐지(읽기 전용)
- `src/usb_unshortcut/cleaner.py`: 격리, 숨김 해제, 원본 복원
- `src/usb_unshortcut/attrs.py`: Windows 파일 속성 처리(ctypes)
- `src/usb_unshortcut/gui.py`: tkinter GUI([Sun Valley](https://github.com/rdbende/Sun-Valley-ttk-theme) 테마)

### 릴리스

`src/usb_unshortcut/__init__.py`의 `__version__`과 `RELEASE_NOTES.md`를 고친 뒤, 둘 중 한 가지 방법으로 릴리스합니다.

- GitHub **Actions → Release → Run workflow**를 누르면 `v{__version__}` 태그와 릴리스가 만들어집니다.
- 또는 `git tag vX.Y.Z && git push origin vX.Y.Z`로 태그를 푸시합니다.

두 방법 모두 테스트를 통과한 뒤 `usb-unshortcut.exe`(GUI), `usb-unshortcut-cli.exe`, wheel, sdist, `SHA256SUMS.txt`를 릴리스에 첨부합니다.

main에 푸시할 때마다 CI가 exe도 빌드하므로, 릴리스 전에 Actions 실행 결과의 **Artifacts**에서 받아 시험해 볼 수 있습니다.

> 로컬에서 `pytest`를 돌리면 Windows Defender가 테스트용 가짜 바로가기를 진짜 바이러스로 보고 차단할 수 있습니다. 이때 해당 테스트는 실패하지 않고 이유를 밝히며 건너뜁니다(`pytest -rs`로 확인).

## 면책

이 도구는 있는 그대로(AS IS) 제공됩니다. 중요한 데이터는 복구 전에 다른 곳에 백업해 두세요. 이 도구는 백신을 대신하지 않습니다.

## 라이선스

MIT

아이콘: [Pen drive icons created by Magnific - Flaticon](https://www.flaticon.com/free-icons/pen-drive) ([원본](https://www.flaticon.com/free-icon/pen-drive_15190634), Flaticon License, 출처 표기 필요)
