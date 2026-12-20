#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClipSync LAN — 两台 Windows 之间的局域网双向剪贴板同步。

设计目标：
- 不依赖互联网、云端账号或固定 IP（UDP 广播自动发现）
- 文本 / HTML / RTF / PNG / DIB 图片 / 文件与文件夹双向同步
- 配对密钥派生加密与完整性校验（HMAC-SHA256 计数器流 + Encrypt-then-MAC）
- 尊重 Windows 的“排除剪贴板监控”标记，避免同步密码管理器内容

只使用 Python 标准库。Windows 10/11 + Python 3.10+ 即可运行。
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import queue
import secrets
import socket
import struct
import sys
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

APP_NAME = "ClipSync LAN"
APP_ID = "clipsync-lan"
VERSION = "1.2.0"
TCP_PORT = 47831
UDP_PORT = 47832
MAX_FRAME_BYTES = 160 * 1024 * 1024
MAX_CLIPBOARD_BYTES = 128 * 1024 * 1024
MAX_FILE_TOTAL_BYTES = 0  # 0 = 不限（流式传输）
FILE_CHUNK_BYTES = 8 * 1024 * 1024
MAX_FILE_COUNT = 100000
DISCOVERY_INTERVAL = 2.0
HEARTBEAT_INTERVAL = 10.0
SOCKET_TIMEOUT = 35.0


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------

def appdata_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home() / ".config")
    return Path(base) / "ClipSyncLAN"


def localappdata_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "ClipSyncLAN"


def generate_pairing_key() -> str:
    raw = base64.b32encode(secrets.token_bytes(15)).decode("ascii").rstrip("=")
    return "-".join(raw[i:i + 6] for i in range(0, len(raw), 6))


@dataclass
class Config:
    device_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    device_name: str = field(default_factory=socket.gethostname)
    pairing_key: str = field(default_factory=generate_pairing_key)
    manual_peer_ip: str = ""
    sync_files: bool = True
    sync_images: bool = True
    paused: bool = False

    @classmethod
    def load(cls) -> "Config":
        path = appdata_dir() / "config.json"
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
                return cls(**{k: v for k, v in data.items() if k in allowed})
            except Exception:
                pass
        cfg = cls()
        cfg.save()
        return cfg

    def save(self) -> None:
        path = appdata_dir() / "config.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.__dict__, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


# ---------------------------------------------------------------------------
# 加密帧：长度前缀 + nonce + 密文 + HMAC 标签
# 密钥流由 HMAC-SHA256(enc_key, nonce || counter) 生成；先加密后 MAC。
# ---------------------------------------------------------------------------

class CryptoBox:
    def __init__(self, pairing_key: str):
        normalized = "".join(pairing_key.split()).replace("-", "").upper().encode()
        material = hashlib.pbkdf2_hmac(
            "sha256", normalized, b"ClipSyncLAN v1", 200_000, dklen=64
        )
        self.enc_key = material[:32]
        self.mac_key = material[32:]

    def _keystream_xor(self, nonce: bytes, data: bytes) -> bytes:
        out = bytearray(len(data))
        offset = 0
        counter = 0
        while offset < len(data):
            block = hmac.new(
                self.enc_key, nonce + struct.pack(">Q", counter), hashlib.sha256
            ).digest()
            chunk = data[offset:offset + len(block)]
            # 用大整数异或，避免逐字节 Python 循环拖慢大图片/文件。
            mixed = int.from_bytes(chunk, "little") ^ int.from_bytes(
                block[:len(chunk)], "little"
            )
            out[offset:offset + len(chunk)] = mixed.to_bytes(len(chunk), "little")
            offset += len(chunk)
            counter += 1
        return bytes(out)

    def seal(self, plaintext: bytes) -> bytes:
        if len(plaintext) > MAX_FRAME_BYTES:
            raise ValueError("载荷超过大小上限")
        nonce = secrets.token_bytes(16)
        ciphertext = self._keystream_xor(nonce, plaintext)
        length = struct.pack(">I", len(ciphertext))
        tag = hmac.new(
            self.mac_key, length + nonce + ciphertext, hashlib.sha256
        ).digest()
        return length + nonce + ciphertext + tag

    def open(self, frame_body: bytes) -> bytes:
        """frame_body = nonce + ciphertext + tag（不含 4 字节长度）。"""
        if len(frame_body) < 16 + 32:
            raise ValueError("帧太短")
        nonce = frame_body[:16]
        tag = frame_body[-32:]
        ciphertext = frame_body[16:-32]
        length = struct.pack(">I", len(ciphertext))
        expected = hmac.new(
            self.mac_key, length + nonce + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("配对密钥不匹配或数据被篡改")
        return self._keystream_xor(nonce, ciphertext)

    def discovery_tag(self, canonical: bytes) -> str:
        return hmac.new(self.mac_key, b"discovery:" + canonical, hashlib.sha256).hexdigest()


def encode_message(header: dict[str, Any], payload: bytes = b"") -> bytes:
    header_bytes = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode()
    return struct.pack(">I", len(header_bytes)) + header_bytes + payload


def decode_message(data: bytes) -> tuple[dict[str, Any], bytes]:
    if len(data) < 4:
        raise ValueError("消息太短")
    (header_len,) = struct.unpack(">I", data[:4])
    if header_len > 1024 * 1024 or 4 + header_len > len(data):
        raise ValueError("消息头损坏")
    header = json.loads(data[4:4 + header_len].decode("utf-8"))
    return header, data[4 + header_len:]


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(min(remaining, 1024 * 1024))
        if not chunk:
            raise ConnectionError("连接已关闭")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, box: CryptoBox, header: dict, payload: bytes = b"") -> None:
    sock.sendall(box.seal(encode_message(header, payload)))


def recv_frame(sock: socket.socket, box: CryptoBox) -> tuple[dict, bytes]:
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_FRAME_BYTES:
        raise ValueError("帧超过大小上限")
    body = recv_exact(sock, 16 + length + 32)
    return decode_message(box.open(body))


# ---------------------------------------------------------------------------
# 剪贴板载荷
# ---------------------------------------------------------------------------

@dataclass
class ClipboardEntry:
    kind: str              # text/html/rtf/png/dib/file/dir
    name: str = ""         # file/dir 的相对路径
    data: bytes = b""
    path: Optional[Path] = None   # file 的本地路径（流式发送/已接收文件）
    size: int = 0                 # file 大小（data 为空时用）

    @property
    def byte_len(self) -> int:
        return len(self.data) if self.data else self.size


@dataclass
class ClipboardPayload:
    entries: list[ClipboardEntry]
    created_at: float = field(default_factory=time.time)
    origin: str = ""

    @property
    def total_bytes(self) -> int:
        return sum(e.byte_len for e in self.entries)

    @property
    def digest(self) -> str:
        h = hashlib.sha256()
        for e in self.entries:
            h.update(e.kind.encode())
            h.update(b"\0")
            h.update(e.name.encode("utf-8"))
            h.update(b"\0")
            h.update(struct.pack(">Q", e.byte_len))
            if e.data:
                h.update(e.data)
            elif e.path is not None:
                try:
                    h.update(struct.pack(">Q", e.path.stat().st_mtime_ns))
                except OSError:
                    pass
        return h.hexdigest()

    def describe(self) -> str:
        kinds = [e.kind for e in self.entries]
        if "file" in kinds or "dir" in kinds:
            files = sum(1 for e in self.entries if e.kind == "file")
            return f"{files} 个文件（{self.total_bytes / 1024 / 1024:.1f} MB）"
        if "png" in kinds or "dib" in kinds:
            return f"图片（{self.total_bytes / 1024:.0f} KB）"
        if "text" in kinds:
            text = next(e.data.decode("utf-8", "replace") for e in self.entries if e.kind == "text")
            preview = " ".join(text.split())[:40]
            return f"文本：{preview}"
        return "、".join(kinds)

    def to_wire(self) -> tuple[dict, bytes]:
        meta = []
        payload = bytearray()
        for e in self.entries:
            meta.append({
                "kind": e.kind,
                "name": e.name,
                "offset": len(payload),
                "size": len(e.data),
            })
            payload.extend(e.data)
        header = {
            "type": "clipboard",
            "id": uuid.uuid4().hex,
            "origin": self.origin,
            "created_at": self.created_at,
            "digest": self.digest,
            "entries": meta,
        }
        return header, bytes(payload)

    @classmethod
    def from_wire(cls, header: dict, payload: bytes) -> "ClipboardPayload":
        entries = []
        for item in header.get("entries", []):
            offset, size = int(item["offset"]), int(item["size"])
            if offset < 0 or size < 0 or offset + size > len(payload):
                raise ValueError("剪贴板载荷损坏")
            entries.append(ClipboardEntry(
                kind=str(item["kind"]),
                name=str(item.get("name", "")),
                data=payload[offset:offset + size],
            ))
        result = cls(
            entries=entries,
            created_at=float(header.get("created_at", time.time())),
            origin=str(header.get("origin", "")),
        )
        if header.get("digest") and header["digest"] != result.digest:
            raise ValueError("剪贴板载荷校验失败")
        return result


def safe_relative_path(name: str) -> Path:
    """把对方传来的相对路径清洗到接收目录之内，防目录穿越。"""
    parts = []
    for part in name.replace("\\", "/").split("/"):
        if part in ("", ".", ".."):
            continue
        part = part.replace(":", "_").strip()
        if part:
            parts.append(part)
    if not parts:
        parts = ["未命名文件"]
    return Path(*parts)


# ---------------------------------------------------------------------------
# Windows 剪贴板（ctypes 直调 Win32，无第三方依赖）
# ---------------------------------------------------------------------------

CF_UNICODETEXT = 13
CF_DIB = 8
CF_HDROP = 15
GMEM_MOVEABLE = 0x0002


class WindowsClipboard:
    def __init__(self, hwnd: int = 0):
        if os.name != "nt":
            raise RuntimeError("剪贴板模块只能在 Windows 上运行")
        # 写入时必须给 OpenClipboard 一个真实窗口句柄：传 NULL 时
        # EmptyClipboard 会把剪贴板所有者设为 NULL，SetClipboardData 必失败
        # （Microsoft OpenClipboard 文档明示）。hwnd 由 Tk 主窗口提供。
        self.hwnd = hwnd
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.user32.OpenClipboard.argtypes = [ctypes.c_void_p]
        self.user32.OpenClipboard.restype = ctypes.c_int
        self.user32.EmptyClipboard.restype = ctypes.c_int
        self.user32.CloseClipboard.restype = ctypes.c_int
        self.user32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
        self.user32.IsClipboardFormatAvailable.restype = ctypes.c_int
        self.user32.GetClipboardSequenceNumber.restype = ctypes.c_uint
        self.user32.RegisterClipboardFormatW.argtypes = [ctypes.c_wchar_p]
        self.user32.RegisterClipboardFormatW.restype = ctypes.c_uint
        self.user32.EnumClipboardFormats.argtypes = [ctypes.c_uint]
        self.user32.EnumClipboardFormats.restype = ctypes.c_uint
        self.user32.GetClipboardFormatNameW.argtypes = [ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_int]
        self.user32.GetClipboardFormatNameW.restype = ctypes.c_int
        self.user32.GetClipboardData.argtypes = [ctypes.c_uint]
        self.user32.GetClipboardData.restype = ctypes.c_void_p
        self.user32.SetClipboardData.restype = ctypes.c_void_p
        self.user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        self.kernel32.GlobalAlloc.restype = ctypes.c_void_p
        self.kernel32.GlobalLock.restype = ctypes.c_void_p
        self.kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalSize.restype = ctypes.c_size_t
        self.kernel32.GlobalSize.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
        self.fmt_html = self._register("HTML Format")
        self.fmt_rtf = self._register("Rich Text Format")
        self.fmt_png = self._register("PNG")
        self.fmt_exclude = self._register("ExcludeClipboardContentFromMonitorProcessing")
        self.fmt_can_history = self._register("CanIncludeInClipboardHistory")

    def _register(self, name: str) -> int:
        return int(self.user32.RegisterClipboardFormatW(name))

    def sequence_number(self) -> int:
        return int(self.user32.GetClipboardSequenceNumber())

    def _open(self) -> bool:
        # 别的程序可能正占用剪贴板，短暂重试。
        for _ in range(20):
            if self.user32.OpenClipboard(self.hwnd or None):
                return True
            time.sleep(0.02)
        return False

    def _read_format(self, fmt: int) -> Optional[bytes]:
        if not fmt or not self.user32.IsClipboardFormatAvailable(fmt):
            return None
        handle = self.user32.GetClipboardData(fmt)
        if not handle:
            return None
        ptr = self.kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            size = int(self.kernel32.GlobalSize(handle))
            return ctypes.string_at(ptr, size)
        finally:
            self.kernel32.GlobalUnlock(handle)

    def _is_excluded(self) -> bool:
        """只尊重明确的 Exclude 标记（密码管理器）。CanIncludeInClipboardHistory=0
        只是不进 Windows 历史记录，Electron 应用复制时常带，不能据此拦截同步。"""
        return bool(self.user32.IsClipboardFormatAvailable(self.fmt_exclude))

    def debug_formats(self) -> list:
        """枚举当前剪贴板格式名，写调试日志用。"""
        names = []
        if not self._open():
            return ["<open failed>"]
        try:
            fmt = 0
            buf = ctypes.create_unicode_buffer(256)
            while True:
                fmt = self.user32.EnumClipboardFormats(fmt)
                if not fmt:
                    break
                if self.user32.GetClipboardFormatNameW(fmt, buf, 256):
                    names.append(buf.value)
                else:
                    names.append(f"CF_{fmt}")
        finally:
            self.user32.CloseClipboard()
        return names

    def read(self, sync_files: bool, sync_images: bool) -> Optional[ClipboardPayload]:
        if not self._open():
            return None
        try:
            if self._is_excluded():
                return None

            # 文件优先：复制文件时剪贴板里常同时有路径文本，只同步文件本体。
            if sync_files:
                raw_hdrop = self._read_format(CF_HDROP)
                if raw_hdrop:
                    paths = parse_hdrop(raw_hdrop)
                    if paths:
                        return payload_from_paths(paths)

            entries: list[ClipboardEntry] = []
            if sync_images:
                png = self._read_format(self.fmt_png)
                if png:
                    entries.append(ClipboardEntry("png", data=png))
                else:
                    dib = self._read_format(CF_DIB)
                    if dib:
                        entries.append(ClipboardEntry("dib", data=dib))
            html = self._read_format(self.fmt_html)
            if html:
                entries.append(ClipboardEntry("html", data=html.rstrip(b"\0")))
            rtf = self._read_format(self.fmt_rtf)
            if rtf:
                entries.append(ClipboardEntry("rtf", data=rtf.rstrip(b"\0")))
            raw_text = self._read_format(CF_UNICODETEXT)
            if raw_text:
                text = raw_text.decode("utf-16-le", "replace").rstrip("\0")
                if text:
                    entries.append(ClipboardEntry("text", data=text.encode("utf-8")))

            if not entries:
                return None
            payload = ClipboardPayload(entries)
            if payload.total_bytes > MAX_CLIPBOARD_BYTES:
                return None
            return payload
        finally:
            self.user32.CloseClipboard()

    def _write_format(self, fmt: int, data: bytes) -> bool:
        handle = self.kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not handle:
            return False
        ptr = self.kernel32.GlobalLock(handle)
        if not ptr:
            self.kernel32.GlobalFree(handle)
            return False
        ctypes.memmove(ptr, data, len(data))
        self.kernel32.GlobalUnlock(handle)
        if not self.user32.SetClipboardData(fmt, handle):
            self.kernel32.GlobalFree(handle)
            return False
        return True  # 成功后内存归系统所有，不能再释放

    def write(self, payload: ClipboardPayload) -> Optional[str]:
        """写入剪贴板；若是文件，返回接收目录路径。"""
        file_entries = [e for e in payload.entries if e.kind in ("file", "dir")]
        received_dir: Optional[Path] = None
        drop_paths: list[Path] = []

        if file_entries:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            received_dir = localappdata_dir() / "incoming" / f"{stamp}-{uuid.uuid4().hex[:6]}"
            received_dir.mkdir(parents=True, exist_ok=True)
            top_level: dict[str, Path] = {}
            for entry in file_entries:
                rel = safe_relative_path(entry.name)
                if entry.path is not None and entry.path.exists():
                    # 流式接收的文件已落在 incoming 目录，直接引用
                    top_level[rel.parts[0]] = entry.path if len(rel.parts) == 1 else entry.path.parents[len(rel.parts) - 2]
                    received_dir = top_level[rel.parts[0]].parent
                    continue
                target = received_dir / rel
                top_level[rel.parts[0]] = received_dir / rel.parts[0]
                if entry.kind == "dir":
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(entry.data)
            drop_paths = list(top_level.values())

        if not self.hwnd:
            raise RuntimeError("缺少窗口句柄，无法取得剪贴板所有权")
        if not self._open():
            raise RuntimeError("剪贴板被其他程序占用")
        try:
            if not self.user32.EmptyClipboard():
                raise RuntimeError(
                    f"清空剪贴板失败（错误码 {ctypes.get_last_error()}）")
            written = 0
            if drop_paths:
                written += self._write_format(CF_HDROP, build_hdrop(drop_paths))
            for entry in payload.entries:
                if entry.kind == "png":
                    written += self._write_format(self.fmt_png, entry.data)
                elif entry.kind == "dib":
                    written += self._write_format(CF_DIB, entry.data)
                elif entry.kind == "html":
                    written += self._write_format(self.fmt_html, entry.data + b"\0")
                elif entry.kind == "rtf":
                    written += self._write_format(self.fmt_rtf, entry.data + b"\0")
                elif entry.kind == "text":
                    text = entry.data.decode("utf-8", "replace")
                    written += self._write_format(
                        CF_UNICODETEXT, text.encode("utf-16-le") + b"\0\0")
            if not written:
                raise RuntimeError(
                    f"写入剪贴板失败（错误码 {ctypes.get_last_error()}）")
        finally:
            self.user32.CloseClipboard()
        return str(received_dir) if received_dir else None


def parse_hdrop(raw: bytes) -> list[Path]:
    """解析 CF_HDROP：DROPFILES 头 + 双零结尾的路径列表。"""
    if len(raw) < 20:
        return []
    offset, _x, _y, _non_client, wide = struct.unpack("<IiiII", raw[:20])
    blob = raw[offset:]
    if wide:
        text = blob.decode("utf-16-le", "replace")
    else:
        text = blob.decode("mbcs", "replace")
    return [Path(p) for p in text.split("\0") if p.strip()]


def build_hdrop(paths: list[Path]) -> bytes:
    joined = "\0".join(str(p) for p in paths) + "\0\0"
    header = struct.pack("<IiiII", 20, 0, 0, 0, 1)  # fWide=1
    return header + joined.encode("utf-16-le")


def payload_from_paths(paths: list[Path]) -> Optional[ClipboardPayload]:
    entries: list[ClipboardEntry] = []
    count = 0
    for path in paths:
        if path.is_dir():
            entries.append(ClipboardEntry("dir", name=path.name))
            for child in sorted(path.rglob("*")):
                rel = f"{path.name}/{child.relative_to(path).as_posix()}"
                if child.is_dir():
                    entries.append(ClipboardEntry("dir", name=rel))
                    continue
                count += 1
                if count > MAX_FILE_COUNT:
                    return None
                entries.append(ClipboardEntry(
                    "file", name=rel, path=child, size=child.stat().st_size))
        elif path.is_file():
            count += 1
            if count > MAX_FILE_COUNT:
                return None
            entries.append(ClipboardEntry(
                "file", name=path.name, path=path, size=path.stat().st_size))
    if not entries:
        return None
    return ClipboardPayload(entries)


# ---------------------------------------------------------------------------
# 局域网发现 + TCP 长连接
# 两台机器都广播 hello；device_id 较小的一方主动连接，较大的一方监听，
# 这样不会出现双连接，也不需要固定 IP。
# ---------------------------------------------------------------------------

class PeerLink:
    def __init__(
        self,
        config: Config,
        on_clipboard: Callable[[ClipboardPayload], None],
        on_status: Callable[[str], None],
    ):
        self.config = config
        self.on_clipboard = on_clipboard
        self.on_status = on_status
        self.box = CryptoBox(config.pairing_key)
        self._stop = threading.Event()
        self._conn: Optional[socket.socket] = None
        self._conn_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._peer_id = ""
        self._peer_name = ""
        self._peer_ip = ""
        self._last_connect_attempt = 0.0
        self._threads: list[threading.Thread] = []

    # -- 生命周期 ---------------------------------------------------------
    def start(self) -> None:
        for target in (self._discovery_loop, self._listen_loop, self._heartbeat_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        self.on_status("正在局域网内寻找另一台电脑…")

    def stop(self) -> None:
        self._stop.set()
        self._close_conn()

    @property
    def connected(self) -> bool:
        with self._conn_lock:
            return self._conn is not None

    @property
    def peer_label(self) -> str:
        return f"{self._peer_name}（{self._peer_ip}）" if self._peer_name else ""

    # -- 发现 -------------------------------------------------------------
    def _discovery_packet(self) -> bytes:
        body = {
            "app": APP_ID,
            "version": VERSION,
            "device_id": self.config.device_id,
            "name": self.config.device_name,
            "tcp_port": TCP_PORT,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        body["tag"] = self.box.discovery_tag(canonical)
        return json.dumps(body).encode()

    def _verify_discovery(self, raw: bytes) -> Optional[dict]:
        try:
            body = json.loads(raw.decode())
            tag = body.pop("tag", "")
            if body.get("app") != APP_ID:
                return None
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            if not hmac.compare_digest(tag, self.box.discovery_tag(canonical)):
                return None
            return body
        except Exception:
            return None

    def _discovery_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("", UDP_PORT))
        except OSError:
            self.on_status("发现端口被占用：程序可能已经在运行")
            return
        sock.settimeout(0.5)
        packet = self._discovery_packet()
        last_broadcast = 0.0
        while not self._stop.is_set():
            now = time.time()
            if now - last_broadcast >= DISCOVERY_INTERVAL:
                last_broadcast = now
                try:
                    sock.sendto(packet, ("255.255.255.255", UDP_PORT))
                    if self.config.manual_peer_ip.strip():
                        sock.sendto(packet, (self.config.manual_peer_ip.strip(), UDP_PORT))
                except OSError:
                    pass
            try:
                raw, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                continue
            peer = self._verify_discovery(raw)
            if not peer or peer.get("device_id") == self.config.device_id:
                continue
            self._peer_id = str(peer["device_id"])
            self._peer_name = str(peer.get("name", "另一台电脑"))
            self._peer_ip = addr[0]
            # id 较小的一方负责拨号，避免两边同时互连。
            if self.config.device_id < self._peer_id and not self.connected:
                if now - self._last_connect_attempt >= 3.0:
                    self._last_connect_attempt = now
                    threading.Thread(
                        target=self._connect_to_peer,
                        args=(addr[0], int(peer.get("tcp_port", TCP_PORT))),
                        daemon=True,
                    ).start()
        sock.close()

    # -- 连接 -------------------------------------------------------------
    def _connect_to_peer(self, ip: str, port: int) -> None:
        try:
            sock = socket.create_connection((ip, port), timeout=5)
            sock.settimeout(SOCKET_TIMEOUT)
            send_frame(sock, self.box, {
                "type": "hello",
                "device_id": self.config.device_id,
                "name": self.config.device_name,
            })
            header, _ = recv_frame(sock, self.box)
            if header.get("type") != "hello":
                raise ConnectionError("对方握手失败")
            self._peer_id = str(header.get("device_id", self._peer_id))
            self._peer_name = str(header.get("name", self._peer_name))
            self._peer_ip = ip
            self._adopt_connection(sock)
        except Exception:
            try:
                sock.close()  # type: ignore[possibly-undefined]
            except Exception:
                pass

    def _listen_loop(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind(("", TCP_PORT))
            server.listen(2)
        except OSError:
            self.on_status("同步端口被占用：程序可能已经在运行")
            return
        server.settimeout(0.5)
        while not self._stop.is_set():
            try:
                sock, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                continue
            threading.Thread(
                target=self._handle_incoming, args=(sock, addr), daemon=True
            ).start()
        server.close()

    def _handle_incoming(self, sock: socket.socket, addr) -> None:
        try:
            sock.settimeout(SOCKET_TIMEOUT)
            header, _ = recv_frame(sock, self.box)  # 解不开 = 密钥不对，直接断开
            if header.get("type") != "hello":
                raise ConnectionError("握手失败")
            peer_id = str(header.get("device_id", ""))
            # 只接受 id 比自己小的一方拨入，与发现阶段的规则一致。
            if not peer_id or peer_id > self.config.device_id:
                raise ConnectionError("连接方向冲突")
            send_frame(sock, self.box, {
                "type": "hello",
                "device_id": self.config.device_id,
                "name": self.config.device_name,
            })
            self._peer_id = peer_id
            self._peer_name = str(header.get("name", "另一台电脑"))
            self._peer_ip = addr[0]
            self._adopt_connection(sock)
        except Exception:
            try:
                sock.close()
            except Exception:
                pass

    def _adopt_connection(self, sock: socket.socket) -> None:
        with self._conn_lock:
            old = self._conn
            self._conn = sock
        if old is not None and old is not sock:
            try:
                old.close()
            except OSError:
                pass
        self.on_status(f"已连接：{self.peer_label}")
        threading.Thread(target=self._recv_loop, args=(sock,), daemon=True).start()
        if hasattr(self, "on_connected"):
            self.on_connected()  # type: ignore[attr-defined]

    def _close_conn(self) -> None:
        with self._conn_lock:
            conn, self._conn = self._conn, None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def _recv_loop(self, sock: socket.socket) -> None:
        try:
            while not self._stop.is_set():
                header, payload = recv_frame(sock, self.box)
                kind = header.get("type")
                if kind == "clipboard":
                    self.on_clipboard(ClipboardPayload.from_wire(header, payload))
                elif kind == "clipboard_files":
                    self._recv_files(sock, header)
                elif kind == "ping":
                    self._send({"type": "pong"})
        except Exception:
            pass
        finally:
            with self._conn_lock:
                if self._conn is sock:
                    self._conn = None
            try:
                sock.close()
            except OSError:
                pass
            if not self._stop.is_set():
                self.on_status("连接断开，正在自动重连…")

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(HEARTBEAT_INTERVAL):
            if self.connected:
                try:
                    self._send({"type": "ping"})
                except Exception:
                    self._close_conn()

    # -- 发送 -------------------------------------------------------------
    def _send(self, header: dict, payload: bytes = b"") -> None:
        with self._conn_lock:
            conn = self._conn
        if conn is None:
            raise ConnectionError("尚未连接")
        with self._send_lock:
            send_frame(conn, self.box, header, payload)

    def send_clipboard(self, payload: ClipboardPayload,
                       on_progress=None) -> bool:
        if not self.connected:
            return False
        try:
            if any(e.kind in ("file", "dir") for e in payload.entries):
                self._send_files(payload, on_progress)
            else:
                header, body = payload.to_wire()
                self._send(header, body)
            return True
        except Exception:
            self._close_conn()
            return False

    def _send_files(self, payload: ClipboardPayload, on_progress=None) -> None:
        meta = [{"kind": e.kind, "name": e.name, "size": e.byte_len}
                for e in payload.entries]
        total = payload.total_bytes
        sent = 0
        with self._conn_lock:
            conn = self._conn
        if conn is None:
            raise ConnectionError("尚未连接")
        with self._send_lock:
            send_frame(conn, self.box, {
                "type": "clipboard_files", "origin": payload.origin,
                "created_at": payload.created_at, "digest": payload.digest,
                "entries": meta, "total": total})
            for idx, entry in enumerate(payload.entries):
                if entry.kind != "file":
                    continue
                if entry.path is not None:
                    fh = open(entry.path, "rb")
                    chunks = iter(lambda: fh.read(FILE_CHUNK_BYTES), b"")
                else:
                    fh = None
                    chunks = iter([entry.data])
                try:
                    for chunk in chunks:
                        if not chunk:
                            continue
                        send_frame(conn, self.box,
                                   {"type": "file_chunk", "index": idx}, chunk)
                        sent += len(chunk)
                        if on_progress and total:
                            on_progress(sent, total)
                finally:
                    if fh:
                        fh.close()
            send_frame(conn, self.box, {"type": "file_end"})

    def _recv_files(self, sock: socket.socket, header: dict) -> None:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = localappdata_dir() / "incoming" / f"{stamp}-{uuid.uuid4().hex[:6]}"
        base.mkdir(parents=True, exist_ok=True)
        entries: list[ClipboardEntry] = []
        handles: dict[int, Any] = {}
        total = int(header.get("total", 0))
        received = 0
        for item in header.get("entries", []):
            rel = safe_relative_path(str(item.get("name", "")))
            target = base / rel
            if item.get("kind") == "dir":
                target.mkdir(parents=True, exist_ok=True)
                entries.append(ClipboardEntry("dir", name=str(item["name"]), path=target))
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                entries.append(ClipboardEntry(
                    "file", name=str(item["name"]), path=target,
                    size=int(item.get("size", 0))))
        try:
            while True:
                h, body = recv_frame(sock, self.box)
                kind = h.get("type")
                if kind == "file_end":
                    break
                if kind == "ping":
                    self._send({"type": "pong"})
                    continue
                if kind != "file_chunk":
                    continue
                idx = int(h["index"])
                if idx not in handles:
                    handles[idx] = open(entries[idx].path, "wb")
                handles[idx].write(body)
                received += len(body)
                if total:
                    self.on_status(
                        f"正在接收文件… {received / total * 100:.0f}%"
                        f"（{received / 1024 / 1024:.0f}/{total / 1024 / 1024:.0f} MB）")
        finally:
            for fh in handles.values():
                fh.close()
        # 补齐空文件
        for e in entries:
            if e.kind == "file" and e.path is not None and not e.path.exists():
                e.path.parent.mkdir(parents=True, exist_ok=True)
                e.path.touch()
        payload = ClipboardPayload(
            entries=entries,
            created_at=float(header.get("created_at", time.time())),
            origin=str(header.get("origin", "")))
        self.on_clipboard(payload)


# ---------------------------------------------------------------------------
# 开机自启（注册表 Run 键）
# ---------------------------------------------------------------------------

def autostart_enabled() -> bool:
    if os.name != "nt":
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ) as key:
            winreg.QueryValueEx(key, "ClipSyncLAN")
            return True
    except OSError:
        return False


def set_autostart(enabled: bool) -> None:
    if os.name != "nt":
        return
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            pythonw = Path(sys.executable).with_name("pythonw.exe")
            exe = str(pythonw if pythonw.exists() else Path(sys.executable))
            script = str(Path(__file__).resolve())
            winreg.SetValueEx(key, "ClipSyncLAN", 0, winreg.REG_SZ,
                              f'"{exe}" "{script}" --minimized')
        else:
            try:
                winreg.DeleteValue(key, "ClipSyncLAN")
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 主程序
# ---------------------------------------------------------------------------

class ClipSyncApp:
    def __init__(self, minimized: bool = False):
        import tkinter as tk
        from tkinter import messagebox, ttk

        self.tk = tk
        self.ttk = ttk
        self.messagebox = messagebox
        self.config = Config.load()
        self.root = tk.Tk()
        self.root.title(f"{APP_NAME} {VERSION}")
        self.root.geometry("480x560")
        self.root.minsize(440, 520)
        self.clipboard = WindowsClipboard(hwnd=self.root.winfo_id())
        self.events: queue.Queue = queue.Queue()
        self.last_sequence = self.clipboard.sequence_number()
        self.last_digest = ""
        self.last_local_change = 0.0
        self.pending: Optional[ClipboardPayload] = None
        self.link: Optional[PeerLink] = None

        # 启动时记录现有剪贴板，避免一开机就把旧内容推给对方。
        try:
            existing = self.clipboard.read(self.config.sync_files, self.config.sync_images)
            if existing:
                self.last_digest = existing.digest
        except Exception:
            pass

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        if minimized:
            self.root.withdraw()
            self._setup_tray()

        self._start_link()
        self.root.after(200, self._poll)

    # -- UI ---------------------------------------------------------------
    def _build_ui(self) -> None:
        tk, ttk = self.tk, self.ttk
        BG, CARD, FG, MUTED, ACCENT = "#17191d", "#22262e", "#f2f3f5", "#9aa3af", "#ff7a1a"
        self.root.configure(bg=BG)
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground=FG,
                        font=("Microsoft YaHei UI", 10))
        style.configure("Card.TLabel", background=CARD, foreground=FG,
                        font=("Microsoft YaHei UI", 10))
        style.configure("Muted.TLabel", background=BG, foreground=MUTED,
                        font=("Microsoft YaHei UI", 9))
        style.configure("Title.TLabel", background=BG, foreground=FG,
                        font=("Microsoft YaHei UI", 16, "bold"))
        style.configure("Status.TLabel", background=CARD, foreground=ACCENT,
                        font=("Microsoft YaHei UI", 11, "bold"))
        style.configure("TCheckbutton", background=CARD, foreground=FG,
                        font=("Microsoft YaHei UI", 10), focuscolor=CARD)
        style.map("TCheckbutton", background=[("active", CARD)])
        style.configure("TEntry", fieldbackground="#2c313a", foreground=FG,
                        insertcolor=FG, bordercolor="#3a404c", padding=6)
        style.configure("TButton", background="#2c313a", foreground=FG,
                        bordercolor="#3a404c", padding=(10, 6),
                        font=("Microsoft YaHei UI", 10))
        style.map("TButton", background=[("active", "#363d49")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#ffffff",
                        bordercolor=ACCENT, padding=(14, 7),
                        font=("Microsoft YaHei UI", 10, "bold"))
        style.map("Accent.TButton", background=[("active", "#ff8c3d")])

        frame = ttk.Frame(self.root, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="ClipSyncLAN", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="局域网剪贴板同步 · 文本 / 图片 / 文件不限大小",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 12))

        card = ttk.Frame(frame, style="Card.TFrame", padding=14)
        card.pack(fill="x")
        self.status_var = tk.StringVar(value="启动中…")
        ttk.Label(card, textvariable=self.status_var, style="Status.TLabel").pack(anchor="w")
        self.last_var = tk.StringVar(value="还没有同步记录")
        ttk.Label(card, textvariable=self.last_var, style="Card.TLabel",
                  foreground=MUTED).pack(anchor="w", pady=(3, 0))

        ttk.Label(frame, text="配对密钥（两台电脑填一样）").pack(anchor="w", pady=(14, 4))
        key_row = ttk.Frame(frame)
        key_row.pack(fill="x")
        self.key_var = tk.StringVar(value=self.config.pairing_key)
        ttk.Entry(key_row, textvariable=self.key_var).pack(side="left", fill="x", expand=True)
        ttk.Button(key_row, text="复制", width=6,
                   command=lambda: self._copy_text(self.key_var.get())).pack(side="left", padx=(6, 0))
        ttk.Button(key_row, text="重新生成", width=9,
                   command=lambda: self.key_var.set(generate_pairing_key())).pack(side="left", padx=(6, 0))

        ttk.Label(frame, text="对方 IP（留空自动发现）").pack(anchor="w", pady=(12, 4))
        self.ip_var = tk.StringVar(value=self.config.manual_peer_ip)
        ttk.Entry(frame, textvariable=self.ip_var).pack(fill="x")

        opt = ttk.Frame(frame, style="Card.TFrame", padding=12)
        opt.pack(fill="x", pady=(14, 0))
        self.files_var = tk.BooleanVar(value=self.config.sync_files)
        self.images_var = tk.BooleanVar(value=self.config.sync_images)
        self.paused_var = tk.BooleanVar(value=self.config.paused)
        self.autostart_var = tk.BooleanVar(value=autostart_enabled())
        for text, var in (("同步文件和文件夹（流式传输，不限大小）", self.files_var),
                          ("同步图片", self.images_var),
                          ("暂停同步", self.paused_var),
                          ("开机自启（收起到托盘）", self.autostart_var)):
            ttk.Checkbutton(opt, text=text, variable=var).pack(anchor="w", pady=1)

        button_row = ttk.Frame(frame)
        button_row.pack(fill="x", pady=(16, 0))
        ttk.Button(button_row, text="保存并重新连接", style="Accent.TButton",
                   command=self._save_settings).pack(side="left")
        ttk.Button(button_row, text="接收文件夹",
                   command=self._open_incoming).pack(side="left", padx=(8, 0))
        ttk.Button(button_row, text="退出", command=self._quit).pack(side="right")
        ttk.Button(button_row, text="收起到托盘",
                   command=self._on_close).pack(side="right", padx=(0, 8))
        ttk.Label(frame, text="点窗口右上角 × 也是收起到系统托盘，不占任务栏；托盘图标双击恢复，右键退出。",
                  style="Muted.TLabel").pack(anchor="w", pady=(12, 0))

    def _copy_text(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update()
        # 配对密钥只在本机复制，不同步给对方覆盖其剪贴板。
        self.last_digest = ClipboardPayload(
            [ClipboardEntry("text", data=text.encode("utf-8"))]).digest
        self.last_sequence = self.clipboard.sequence_number()

    def _open_incoming(self) -> None:
        path = localappdata_dir() / "incoming"
        path.mkdir(parents=True, exist_ok=True)
        os.startfile(path)  # type: ignore[attr-defined]

    def _save_settings(self) -> None:
        key = self.key_var.get().strip()
        if len("".join(key.split()).replace("-", "")) < 12:
            self.messagebox.showwarning(APP_NAME, "配对密钥太短，至少 12 个字符。")
            return
        self.config.pairing_key = key
        self.config.manual_peer_ip = self.ip_var.get().strip()
        self.config.sync_files = bool(self.files_var.get())
        self.config.sync_images = bool(self.images_var.get())
        self.config.paused = bool(self.paused_var.get())
        self.config.save()
        try:
            set_autostart(bool(self.autostart_var.get()))
        except OSError as exc:
            self.messagebox.showwarning(APP_NAME, f"设置开机自启失败：{exc}")
        self._start_link()

    def _on_close(self) -> None:
        # 点 × 收起到系统托盘，不占任务栏；托盘右键“退出”才真正结束。
        self.root.withdraw()
        self._setup_tray()

    def _show_window(self) -> None:
        self.root.after(0, lambda: (self.root.deiconify(), self.root.lift(),
                                    self.root.focus_force()))

    def _setup_tray(self) -> None:
        if getattr(self, "_tray", None) is not None:
            return
        try:
            import pystray
            from PIL import Image, ImageDraw
        except Exception:
            self.root.iconify()  # 无托盘库时退回最小化
            return
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle([4, 4, 60, 60], radius=14, fill=(255, 122, 26, 255))
        d.rounded_rectangle([20, 14, 44, 52], radius=4, fill=(255, 255, 255, 255))
        d.rectangle([26, 10, 38, 20], fill=(23, 25, 29, 255))
        for y in (28, 36, 44):
            d.line([26, y, 38, y], fill=(255, 122, 26, 255), width=3)
        menu = pystray.Menu(
            pystray.MenuItem("打开窗口", lambda: self._show_window(), default=True),
            pystray.MenuItem("退出", lambda: self.root.after(0, self._quit)),
        )
        self._tray = pystray.Icon(APP_NAME, img, f"{APP_NAME} 剪贴板同步", menu)
        threading.Thread(target=self._tray.run, daemon=True).start()

    def _quit(self) -> None:
        tray = getattr(self, "_tray", None)
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass
        if self.link is not None:
            self.link.stop()
        self.root.destroy()

    # -- 网络 -------------------------------------------------------------
    def _start_link(self) -> None:
        if self.link is not None:
            self.link.stop()
            time.sleep(0.3)
        self.link = PeerLink(
            self.config,
            on_clipboard=lambda p: self.events.put(("clipboard", p)),
            on_status=lambda s: self.events.put(("status", s)),
        )
        self.link.on_connected = lambda: self.events.put(("connected", None))  # type: ignore[attr-defined]
        self.link.start()

    # -- 主循环 -----------------------------------------------------------
    def _poll(self) -> None:
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "status":
                    self.status_var.set(data)
                elif kind == "connected":
                    if self.pending and time.time() - self.pending.created_at < 600:
                        if self.link and self.link.send_clipboard(self.pending):
                            self.last_var.set(f"已补发：{self.pending.describe()}")
                        self.pending = None
                elif kind == "clipboard":
                    self._apply_remote(data)
                elif kind == "sent_result":
                    ok, sent_payload = data
                    if ok:
                        self.last_var.set(f"已发送：{sent_payload.describe()}")
                    else:
                        self.pending = sent_payload
                        self.last_var.set(f"发送失败，待补发：{sent_payload.describe()}")
        except queue.Empty:
            pass

        self._check_local_clipboard()
        self.root.after(200, self._poll)

    def _check_local_clipboard(self) -> None:
        seq = self.clipboard.sequence_number()
        if seq == self.last_sequence:
            return
        self.last_sequence = seq
        if self.config.paused:
            return
        # 给复制方一点时间把所有格式写完。Electron 等应用用延迟渲染，
        # 剪贴板可能被占用更久，读不到时重试几次。
        seq = self.last_sequence
        self.root.after(60, lambda: self._read_and_send(seq, 0))

    def _read_and_send(self, seq: int, attempt: int) -> None:
        if self.clipboard.sequence_number() != seq:
            return  # 已经有更新的复制，交给下一次检测
        try:
            payload = self.clipboard.read(self.config.sync_files, self.config.sync_images)
        except Exception:
            payload = None
        if payload is None:
            if attempt < 4:
                self.root.after(250, lambda: self._read_and_send(seq, attempt + 1))
            else:
                try:
                    log_dir = Path(os.environ.get("APPDATA", ".")) / APP_NAME
                    log_dir.mkdir(parents=True, exist_ok=True)
                    with open(log_dir / "debug.log", "a", encoding="utf-8") as fh:
                        fh.write(f"{time.strftime('%H:%M:%S')} read failed formats={self.clipboard.debug_formats()}\n")
                except Exception:
                    pass
                self.last_var.set("复制未同步（已记 debug.log）")
            return
        if payload.digest == self.last_digest:
            return  # 自己刚写入的远程内容，避免回声循环
        self.last_digest = payload.digest
        self.last_local_change = payload.created_at
        payload.origin = self.config.device_id
        if not (self.link and self.link.connected):
            self.pending = payload
            self.last_var.set(f"对方未连接，待补发：{payload.describe()}")
            return
        self.last_var.set(f"正在发送：{payload.describe()}")
        def _job():
            def prog(sent, total):
                self.events.put(("status",
                    f"正在发送文件… {sent / total * 100:.0f}%"
                    f"（{sent / 1024 / 1024:.0f}/{total / 1024 / 1024:.0f} MB）"))
            ok = self.link.send_clipboard(payload, on_progress=prog)
            self.events.put(("status", "已连接"))
            self.events.put(("sent_result", (ok, payload)))
        threading.Thread(target=_job, daemon=True).start()

    def _apply_remote(self, payload: ClipboardPayload) -> None:
        if self.config.paused:
            return
        if payload.origin == self.config.device_id:
            return
        if payload.digest == self.last_digest:
            return
        # 本地刚刚复制了更新的内容时，不让迟到的旧载荷覆盖它。
        if payload.created_at < self.last_local_change - 1.0:
            return
        try:
            received_dir = self.clipboard.write(payload)
        except Exception as exc:
            self.last_var.set(f"写入剪贴板失败：{exc}")
            return
        self.last_digest = payload.digest
        self.last_sequence = self.clipboard.sequence_number()
        note = f"已接收：{payload.describe()}"
        if received_dir:
            note += "（文件已存入接收文件夹，可直接粘贴）"
        self.last_var.set(note)

    def run(self) -> None:
        self.root.mainloop()


def main() -> int:
    if os.name != "nt":
        print("ClipSync LAN 只能在 Windows 上运行。")
        return 1
    minimized = "--minimized" in sys.argv
    try:
        ClipSyncApp(minimized=minimized).run()
    except Exception:
        log = localappdata_dir() / "error.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(traceback.format_exc(), encoding="utf-8")
        try:
            import tkinter.messagebox as mb
            mb.showerror(APP_NAME, f"启动失败，日志在：\n{log}")
        except Exception:
            pass
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
