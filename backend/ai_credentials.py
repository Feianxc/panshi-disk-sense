"""Windows DPAPI-backed storage for a single local AI API key."""

from __future__ import annotations

import ctypes
import os
import threading
from pathlib import Path
from typing import Any


MAGIC = b"PANSHI_AI_DPAPI_V1\0"
CRYPTPROTECT_UI_FORBIDDEN = 0x1


class AICredentialError(RuntimeError):
    pass


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _input_blob(payload: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_char]]:
    buffer = ctypes.create_string_buffer(payload)
    pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    return _DataBlob(len(payload), pointer), buffer


def _windows_crypto() -> tuple[Any, Any]:
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    blob_pointer = ctypes.POINTER(_DataBlob)
    crypt32.CryptProtectData.argtypes = [
        blob_pointer,
        ctypes.c_wchar_p,
        blob_pointer,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        blob_pointer,
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    crypt32.CryptUnprotectData.argtypes = [
        blob_pointer,
        ctypes.POINTER(ctypes.c_wchar_p),
        blob_pointer,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        blob_pointer,
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def _protect(payload: bytes) -> bytes:
    if os.name != "nt":
        raise AICredentialError("API 密钥安全保存仅支持 Windows DPAPI。")
    source, keepalive = _input_blob(payload)
    destination = _DataBlob()
    crypt32, kernel32 = _windows_crypto()
    success = crypt32.CryptProtectData(
        ctypes.byref(source),
        "盘识 AI API Key",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(destination),
    )
    _ = keepalive
    if not success:
        raise AICredentialError(f"Windows 无法保护 API 密钥，错误码 {ctypes.get_last_error()}。")
    try:
        return ctypes.string_at(destination.pbData, destination.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(destination.pbData, ctypes.c_void_p))


def _unprotect(payload: bytes) -> bytes:
    if os.name != "nt":
        raise AICredentialError("API 密钥安全读取仅支持 Windows DPAPI。")
    source, keepalive = _input_blob(payload)
    destination = _DataBlob()
    crypt32, kernel32 = _windows_crypto()
    success = crypt32.CryptUnprotectData(
        ctypes.byref(source),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(destination),
    )
    _ = keepalive
    if not success:
        raise AICredentialError(f"Windows 无法读取已保存的 API 密钥，错误码 {ctypes.get_last_error()}。")
    try:
        return ctypes.string_at(destination.pbData, destination.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(destination.pbData, ctypes.c_void_p))


class WindowsCredentialStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def has_key(self) -> bool:
        return self.path.is_file()

    def save(self, api_key: str) -> None:
        value = str(api_key).strip()
        if not 8 <= len(value) <= 8192 or any(character in value for character in "\r\n\0"):
            raise AICredentialError("API Key 长度或格式无效。")
        encrypted = _protect(value.encode("utf-8"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(
            self.path.suffix + f".{os.getpid()}-{threading.get_ident()}.tmp"
        )
        temporary.write_bytes(MAGIC + encrypted)
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, self.path)

    def load(self) -> str | None:
        if not self.path.is_file():
            return None
        payload = self.path.read_bytes()
        if not payload.startswith(MAGIC) or len(payload) <= len(MAGIC) or len(payload) > 64 * 1024:
            raise AICredentialError("本地 API 密钥文件格式无效。")
        try:
            return _unprotect(payload[len(MAGIC) :]).decode("utf-8")
        except UnicodeError as exc:
            raise AICredentialError("本地 API 密钥无法解码。") from exc

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)
