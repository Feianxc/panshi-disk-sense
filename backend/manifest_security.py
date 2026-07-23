"""Authenticated persistence for quarantine and rollback manifests.

Execution manifests are authorization-bearing recovery records, not ordinary
history JSON.  They are signed with a persistent random HMAC key.  On Windows
that key is protected with DPAPI before it is written to disk.
"""

from __future__ import annotations

import copy
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Any


KEY_BYTES = 32
KEY_FILE_LIMIT = 64 * 1024
MANIFEST_FILE_LIMIT = 64 * 1024 * 1024
KEY_MAGIC_DPAPI = b"PANSHI_MANIFEST_DPAPI_V1\0"
KEY_MAGIC_POSIX = b"PANSHI_MANIFEST_LOCAL_V1\0"
INTEGRITY_ALGORITHM = "HMAC-SHA256"
CRYPTPROTECT_UI_FORBIDDEN = 0x1


class ManifestSecurityError(RuntimeError):
    """Base error for protected manifest persistence."""


class ManifestKeyError(ManifestSecurityError):
    """The local signing key could not be created or opened."""


class ManifestIntegrityError(ManifestSecurityError):
    """A manifest is unsigned, malformed, or has been changed."""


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


def _dpapi_protect(payload: bytes) -> bytes:
    source, keepalive = _input_blob(payload)
    destination = _DataBlob()
    crypt32, kernel32 = _windows_crypto()
    success = crypt32.CryptProtectData(
        ctypes.byref(source),
        "盘识隔离清单完整性密钥",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(destination),
    )
    _ = keepalive
    if not success:
        raise ManifestKeyError(f"Windows 无法保护清单密钥，错误码 {ctypes.get_last_error()}。")
    try:
        return ctypes.string_at(destination.pbData, destination.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(destination.pbData, ctypes.c_void_p))


def _dpapi_unprotect(payload: bytes) -> bytes:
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
        raise ManifestKeyError(f"Windows 无法读取清单密钥，错误码 {ctypes.get_last_error()}。")
    try:
        return ctypes.string_at(destination.pbData, destination.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(destination.pbData, ctypes.c_void_p))


def _atomic_write_bytes(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(
        path.suffix + f".{os.getpid()}-{threading.get_ident()}-{secrets.token_hex(4)}.tmp"
    )
    try:
        with temporary.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _canonical_payload(payload: dict[str, Any]) -> bytes:
    unsigned = copy.deepcopy(payload)
    unsigned.pop("integrity", None)
    try:
        encoded = json.dumps(
            unsigned,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ManifestIntegrityError("清单包含无法安全签名的数据。") from exc
    if len(encoded) > MANIFEST_FILE_LIMIT:
        raise ManifestIntegrityError("清单超过安全大小上限。")
    return encoded


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestIntegrityError("清单包含重复 JSON 字段，拒绝读取。")
        result[key] = value
    return result


def _read_json_bounded(path: Path, limit: int) -> dict[str, Any]:
    try:
        size = path.stat().st_size
        if size <= 0 or size > limit:
            raise ManifestIntegrityError("清单文件大小无效。")
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
        if len(raw) > limit:
            raise ManifestIntegrityError("清单文件大小无效。")
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object_without_duplicate_keys,
        )
    except ManifestIntegrityError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ManifestIntegrityError("清单文件无法安全读取。") from exc
    if not isinstance(payload, dict):
        raise ManifestIntegrityError("清单根节点必须是对象。")
    return payload


class ManifestSecurity:
    """Create, sign, verify, and atomically persist execution manifests.

    ``testing_key`` exists solely for deterministic isolated tests.  Production
    callers omit it so a persistent local key is generated and protected.
    """

    def __init__(self, data_root: Path, *, testing_key: bytes | None = None) -> None:
        self.data_root = Path(data_root)
        self.key_path = self.data_root / "security" / "manifest-hmac-key.bin"
        if testing_key is not None and len(testing_key) != KEY_BYTES:
            raise ValueError(f"testing_key 必须正好为 {KEY_BYTES} 字节。")
        self._testing_key = bytes(testing_key) if testing_key is not None else None
        self._key: bytes | None = None
        self._lock = threading.RLock()

    def _encode_key(self, key: bytes) -> bytes:
        if os.name == "nt":
            return KEY_MAGIC_DPAPI + _dpapi_protect(key)
        # The application is Windows-only.  A permission-restricted fallback
        # keeps non-Windows development tests usable without pretending to
        # provide a platform keyring.
        return KEY_MAGIC_POSIX + key

    @staticmethod
    def _decode_key(payload: bytes) -> bytes:
        if payload.startswith(KEY_MAGIC_DPAPI):
            if os.name != "nt":
                raise ManifestKeyError("此清单密钥只能在创建它的 Windows 用户环境中读取。")
            key = _dpapi_unprotect(payload[len(KEY_MAGIC_DPAPI) :])
        elif payload.startswith(KEY_MAGIC_POSIX) and os.name != "nt":
            key = payload[len(KEY_MAGIC_POSIX) :]
        else:
            raise ManifestKeyError("本地清单密钥文件格式无效。")
        if len(key) != KEY_BYTES:
            raise ManifestKeyError("本地清单密钥长度无效。")
        return key

    def _load_or_create_key(self) -> bytes:
        if self._testing_key is not None:
            return self._testing_key
        with self._lock:
            if self._key is not None:
                return self._key
            if self.key_path.is_file():
                payload = self.key_path.read_bytes()
                if not payload or len(payload) > KEY_FILE_LIMIT:
                    raise ManifestKeyError("本地清单密钥文件大小无效。")
                self._key = self._decode_key(payload)
                return self._key
            # Never silently replace a lost key while signed recovery records
            # still exist.  A new key would make those records unverifiable
            # while giving later writes a misleading appearance of continuity.
            manifest_root = self.data_root / "manifests"
            if manifest_root.is_dir():
                for manifest_path in manifest_root.glob("exec-*.json"):
                    try:
                        existing = _read_json_bounded(manifest_path, MANIFEST_FILE_LIMIT)
                    except ManifestIntegrityError as exc:
                        raise ManifestKeyError(
                            "检测到无法核验的既有隔离记录；未生成新的清单密钥。"
                        ) from exc
                    if isinstance(existing.get("integrity"), dict):
                        raise ManifestKeyError(
                            "既有隔离记录需要原清单密钥；密钥缺失时禁止生成新密钥。"
                        )
            key = secrets.token_bytes(KEY_BYTES)
            _atomic_write_bytes(self.key_path, self._encode_key(key))
            # Always read back the installed key.  This also detects a race in
            # which another process installed its key first.
            payload = self.key_path.read_bytes()
            if not payload or len(payload) > KEY_FILE_LIMIT:
                raise ManifestKeyError("本地清单密钥写入后无法验证。")
            self._key = self._decode_key(payload)
            return self._key

    def key_id(self) -> str:
        return hashlib.sha256(self._load_or_create_key()).hexdigest()[:16]

    def sign(self, payload: dict[str, Any]) -> dict[str, Any]:
        signed = copy.deepcopy(payload)
        signed.pop("integrity", None)
        canonical = _canonical_payload(signed)
        digest = hmac.new(self._load_or_create_key(), canonical, hashlib.sha256).hexdigest()
        signed["integrity"] = {
            "algorithm": INTEGRITY_ALGORITHM,
            "key_id": self.key_id(),
            "digest": digest,
        }
        return signed

    def verify(self, payload: dict[str, Any], *, require_signed: bool = True) -> bool:
        integrity = payload.get("integrity")
        if integrity is None:
            if require_signed:
                raise ManifestIntegrityError("旧版无签名清单只能查看，不能用于恢复。")
            return False
        if not isinstance(integrity, dict):
            raise ManifestIntegrityError("清单完整性字段格式无效。")
        if (
            integrity.get("algorithm") != INTEGRITY_ALGORITHM
            or integrity.get("key_id") != self.key_id()
            or not isinstance(integrity.get("digest"), str)
            or len(str(integrity.get("digest"))) != 64
        ):
            raise ManifestIntegrityError("清单签名算法、密钥编号或摘要格式无效。")
        expected = hmac.new(
            self._load_or_create_key(),
            _canonical_payload(payload),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, str(integrity["digest"])):
            raise ManifestIntegrityError("清单完整性校验失败，可能已被修改。")
        return True

    def write_signed(self, path: Path, payload: dict[str, Any]) -> dict[str, Any]:
        signed = self.sign(payload)
        encoded = (
            json.dumps(signed, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        ).encode("utf-8")
        if len(encoded) > MANIFEST_FILE_LIMIT:
            raise ManifestIntegrityError("清单超过安全大小上限。")
        _atomic_write_bytes(Path(path), encoded)
        return signed

    def read(self, path: Path, *, require_signed: bool = True) -> dict[str, Any]:
        manifest_path = Path(path)
        payload = _read_json_bounded(manifest_path, MANIFEST_FILE_LIMIT)
        self.verify(payload, require_signed=require_signed)
        return payload
