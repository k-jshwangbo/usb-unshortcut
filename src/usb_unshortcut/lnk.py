"""Windows 바로가기(.lnk, MS-SHLLINK) 파일의 최소 파서/작성기.

외부 의존성 없이 바로가기의 대상 경로, 인자, 아이콘 위치 등을 읽는다.
절대 바로가기를 '실행'하지 않으며, 바이트만 읽어서 분석한다.
"""

from __future__ import annotations

import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

LNK_HEADER_SIZE = 0x4C
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")

# LinkFlags
HAS_LINK_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080

ENVIRONMENT_VARIABLE_BLOCK = 0xA0000001

MAX_LNK_SIZE = 1024 * 1024  # 정상 바로가기는 수 KB 이내


class LnkParseError(ValueError):
    """올바른 .lnk 파일이 아닐 때 발생."""


@dataclass
class LnkInfo:
    local_base_path: Optional[str] = None
    name: Optional[str] = None
    relative_path: Optional[str] = None
    working_dir: Optional[str] = None
    arguments: Optional[str] = None
    icon_location: Optional[str] = None
    env_target: Optional[str] = None
    raw_strings: List[str] = field(default_factory=list)

    @property
    def target(self) -> Optional[str]:
        """가장 그럴듯한 대상 경로."""
        return self.local_base_path or self.env_target or self.relative_path

    def all_text(self) -> str:
        """판별용으로 모든 문자열 필드를 합친 소문자 텍스트."""
        parts = [
            self.local_base_path,
            self.name,
            self.relative_path,
            self.working_dir,
            self.arguments,
            self.icon_location,
            self.env_target,
            *self.raw_strings,
        ]
        return "\n".join(p for p in parts if p).lower()


def _read_cstring(data: bytes, offset: int, encoding: str) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode(encoding, errors="replace")


def _read_cwstring(data: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    end = offset
    while end + 1 < len(data) and data[end : end + 2] != b"\x00\x00":
        end += 2
    return data[offset:end].decode("utf-16-le", errors="replace")


def _extract_raw_strings(data: bytes, min_len: int = 4) -> List[str]:
    """IDList 등 구조화하지 않은 영역에서 ASCII/UTF-16 문자열을 뽑는다."""
    found = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        found.append(m.group().decode("ascii"))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        found.append(m.group().decode("utf-16-le"))
    return found


def _default_ansi_encoding() -> str:
    # Windows에서는 시스템 ANSI 코드페이지, 그 외에는 한국어 환경 기준 cp949
    return "mbcs" if sys.platform == "win32" else "cp949"


def parse_bytes(data: bytes, ansi_encoding: Optional[str] = None) -> LnkInfo:
    if ansi_encoding is None:
        ansi_encoding = _default_ansi_encoding()
    if len(data) < LNK_HEADER_SIZE:
        raise LnkParseError("파일이 너무 작습니다")
    header_size = struct.unpack_from("<I", data, 0)[0]
    if header_size != LNK_HEADER_SIZE or data[4:20] != LNK_CLSID:
        raise LnkParseError("LNK 헤더가 아닙니다")

    flags = struct.unpack_from("<I", data, 0x14)[0]
    info = LnkInfo(raw_strings=_extract_raw_strings(data))
    pos = LNK_HEADER_SIZE

    try:
        if flags & HAS_LINK_TARGET_ID_LIST:
            (idlist_size,) = struct.unpack_from("<H", data, pos)
            pos += 2 + idlist_size

        if flags & HAS_LINK_INFO:
            (li_size,) = struct.unpack_from("<I", data, pos)
            li = data[pos : pos + li_size]
            if len(li) >= 0x1C:
                (_, li_hdr, li_flags, _vol, lbp_off, _cnr, cps_off) = struct.unpack_from(
                    "<7I", li, 0
                )
                if li_flags & 0x1:
                    base = ""
                    suffix = ""
                    if li_hdr >= 0x24 and len(li) >= 0x24:
                        lbp_u, cps_u = struct.unpack_from("<2I", li, 0x1C)
                        base = _read_cwstring(li, lbp_u)
                        suffix = _read_cwstring(li, cps_u)
                    if not base:
                        base = _read_cstring(li, lbp_off, ansi_encoding)
                        suffix = _read_cstring(li, cps_off, ansi_encoding)
                    info.local_base_path = (base + suffix) or None
            pos += li_size

        unicode = bool(flags & IS_UNICODE)

        def read_string_data() -> str:
            nonlocal pos
            (count,) = struct.unpack_from("<H", data, pos)
            pos += 2
            if unicode:
                raw = data[pos : pos + count * 2]
                pos += count * 2
                return raw.decode("utf-16-le", errors="replace")
            raw = data[pos : pos + count]
            pos += count
            return raw.decode(ansi_encoding, errors="replace")

        if flags & HAS_NAME:
            info.name = read_string_data()
        if flags & HAS_RELATIVE_PATH:
            info.relative_path = read_string_data()
        if flags & HAS_WORKING_DIR:
            info.working_dir = read_string_data()
        if flags & HAS_ARGUMENTS:
            info.arguments = read_string_data()
        if flags & HAS_ICON_LOCATION:
            info.icon_location = read_string_data()

        # ExtraData 블록
        while pos + 4 <= len(data):
            (block_size,) = struct.unpack_from("<I", data, pos)
            if block_size < 4:
                break
            if block_size >= 8:
                (sig,) = struct.unpack_from("<I", data, pos + 4)
                if sig == ENVIRONMENT_VARIABLE_BLOCK and block_size >= 0x314:
                    target_u = data[pos + 8 + 260 : pos + 8 + 260 + 520]
                    text = target_u.decode("utf-16-le", errors="replace").split("\x00")[0]
                    if not text:
                        text = _read_cstring(data[pos + 8 : pos + 8 + 260], 0, ansi_encoding)
                    info.env_target = text or None
            pos += block_size
    except struct.error:
        # 손상/변조된 파일: 그때까지 읽은 정보와 raw_strings로 판별
        pass

    return info


def parse_file(path: Path) -> LnkInfo:
    path = Path(path)
    size = path.stat().st_size
    if size > MAX_LNK_SIZE:
        raise LnkParseError("바로가기 파일 치고는 너무 큽니다")
    return parse_bytes(path.read_bytes())


# ---------------------------------------------------------------------------
# 테스트/재현용 작성기
# ---------------------------------------------------------------------------


def build_lnk(
    target: str,
    arguments: Optional[str] = None,
    icon_location: Optional[str] = None,
    relative_path: Optional[str] = None,
    working_dir: Optional[str] = None,
) -> bytes:
    """대상 경로와 인자를 가진 최소한의 .lnk 바이트를 만든다(테스트용)."""
    flags = HAS_LINK_INFO | IS_UNICODE
    if relative_path is not None:
        flags |= HAS_RELATIVE_PATH
    if working_dir is not None:
        flags |= HAS_WORKING_DIR
    if arguments is not None:
        flags |= HAS_ARGUMENTS
    if icon_location is not None:
        flags |= HAS_ICON_LOCATION

    header = bytearray(LNK_HEADER_SIZE)
    struct.pack_into("<I", header, 0, LNK_HEADER_SIZE)
    header[4:20] = LNK_CLSID
    struct.pack_into("<I", header, 0x14, flags)
    struct.pack_into("<I", header, 0x3C, 1)  # ShowCommand = SW_SHOWNORMAL

    # LinkInfo (헤더 0x24, 유니코드 경로 포함)
    volume_id = struct.pack("<IIII", 0x10, 3, 0, 0x10)  # 크기, 고정드라이브, 시리얼, 라벨오프셋
    volume_id += b"\x00"
    ansi_path = target.encode("cp949", errors="replace") + b"\x00"
    suffix = b"\x00"
    uni_path = target.encode("utf-16-le") + b"\x00\x00"
    uni_suffix = b"\x00\x00"
    hdr_size = 0x24
    vol_off = hdr_size
    lbp_off = vol_off + len(volume_id)
    cps_off = lbp_off + len(ansi_path)
    lbp_u_off = cps_off + len(suffix)
    cps_u_off = lbp_u_off + len(uni_path)
    total = cps_u_off + len(uni_suffix)
    link_info = struct.pack(
        "<9I", total, hdr_size, 0x1, vol_off, lbp_off, 0, cps_off, lbp_u_off, cps_u_off
    )
    link_info += volume_id + ansi_path + suffix + uni_path + uni_suffix

    def sd(s: str) -> bytes:
        return struct.pack("<H", len(s.encode("utf-16-le")) // 2) + s.encode("utf-16-le")

    body = bytes(header) + link_info
    if relative_path is not None:
        body += sd(relative_path)
    if working_dir is not None:
        body += sd(working_dir)
    if arguments is not None:
        body += sd(arguments)
    if icon_location is not None:
        body += sd(icon_location)
    body += b"\x00\x00\x00\x00"  # TerminalBlock
    return body
