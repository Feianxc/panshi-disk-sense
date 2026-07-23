"""Localhost-only HTTP server for Disk Sense Studio."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .app import DiskSenseApplication
from .runtime_paths import bundled_root, prepare_runtime_project
from .version import VERSION


MAX_BODY_BYTES = 256 * 1024


def build_handler(application: DiskSenseApplication, port: int, frontend_root: Path | None = None):
    frontend_root = (frontend_root or (application.project_root / "frontend")).resolve()
    allowed_hosts = {"127.0.0.1", "localhost", "[::1]"}

    class DiskSenseHandler(BaseHTTPRequestHandler):
        server_version = f"DiskSenseStudio/{VERSION}"

        def log_message(self, format: str, *args: Any) -> None:
            # Do not log request bodies, tokens or filesystem payloads.
            print(f"[{self.log_date_time_string()}] {self.client_address[0]} {format % args}")

        def _host_ok(self) -> bool:
            raw = self.headers.get("Host", "")
            host = raw.rsplit(":", 1)[0].casefold() if raw.count(":") <= 1 else raw.casefold()
            return host in allowed_hosts

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            parsed = urlsplit(origin)
            return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"} and parsed.port == port

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )

        def _json(self, status: int, payload: Any) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            self.end_headers()
            self.wfile.write(data)

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"ok": False, "error": message})

        def _read_body(self) -> dict[str, Any]:
            raw_length = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise ValueError("Content-Length 无效。") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("请求内容过大。")
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8") or "{}")
            if not isinstance(payload, dict):
                raise ValueError("JSON 顶层必须是对象。")
            return payload

        def _authorize_mutation(self) -> bool:
            if not self._origin_ok():
                self._error(HTTPStatus.FORBIDDEN, "Origin 校验失败。")
                return False
            if self.headers.get("X-DiskSense-CSRF", "") != application.csrf_token:
                self._error(HTTPStatus.FORBIDDEN, "CSRF 校验失败，请刷新页面。")
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._host_ok():
                self._error(HTTPStatus.BAD_REQUEST, "Host 不在本地白名单中。")
                return
            path = urlsplit(self.path).path
            try:
                if path == "/api/health":
                    self._json(HTTPStatus.OK, application.health())
                elif path == "/api/config":
                    self._json(HTTPStatus.OK, application.public_config())
                elif path == "/api/drives":
                    self._json(HTTPStatus.OK, {"drives": application.drives()})
                elif path.startswith("/api/jobs/"):
                    self._json(HTTPStatus.OK, application.job(unquote(path.removeprefix("/api/jobs/"))))
                elif path == "/api/reports/latest":
                    self._json(HTTPStatus.OK, {"report": application.latest_report()})
                elif path == "/api/history":
                    self._json(HTTPStatus.OK, {"items": application.history()})
                elif path.startswith("/api/"):
                    self._error(HTTPStatus.NOT_FOUND, "API 不存在。")
                else:
                    self._serve_static(path)
            except FileNotFoundError as exc:
                self._error(HTTPStatus.NOT_FOUND, str(exc))
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
            except Exception as exc:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, f"服务错误：{type(exc).__name__}")

        def do_POST(self) -> None:  # noqa: N802
            if not self._host_ok():
                self._error(HTTPStatus.BAD_REQUEST, "Host 不在本地白名单中。")
                return
            path = urlsplit(self.path).path
            try:
                # Consume the bounded request body before returning an auth error.
                # Closing a Windows socket with unread body bytes can emit a TCP RST,
                # causing the browser/client to miss the already-written 403 response.
                payload = self._read_body()
                if not self._authorize_mutation():
                    return
                if path == "/api/scan":
                    result = application.start_scan(payload.get("drives", []))
                elif path == "/api/ai/settings":
                    result = application.ai_update_settings(payload)
                elif path == "/api/ai/models":
                    if payload:
                        raise ValueError("读取可用模型只使用已保存设置，不接收请求参数。")
                    result = application.ai_list_models()
                elif path == "/api/ai/explain":
                    result = application.ai_explain(str(payload.get("directory_id", "")), payload.get("consent") is True)
                elif path == "/api/ai/test":
                    result = application.ai_test(payload.get("consent") is True)
                elif path == "/api/cleanup/preview":
                    result = application.cleanup_preview(payload.get("selected_ids", []))
                elif path == "/api/cleanup/execute":
                    result = application.cleanup_execute(
                        str(payload.get("preview_id", "")), str(payload.get("confirmation_phrase", ""))
                    )
                elif path == "/api/cleanup/rollback":
                    result = application.cleanup_rollback(str(payload.get("execution_id", "")))
                else:
                    self._error(HTTPStatus.NOT_FOUND, "API 不存在。")
                    return
                self._json(HTTPStatus.OK, result)
            except PermissionError as exc:
                self._error(HTTPStatus.FORBIDDEN, str(exc))
            except FileNotFoundError as exc:
                self._error(HTTPStatus.NOT_FOUND, str(exc))
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
            except Exception as exc:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, f"操作失败：{type(exc).__name__}: {str(exc)[:300]}")

        def _serve_static(self, request_path: str) -> None:
            relative = "index.html" if request_path in {"", "/"} else unquote(request_path.lstrip("/"))
            candidate = (frontend_root / relative).resolve()
            try:
                candidate.relative_to(frontend_root)
            except ValueError:
                self._error(HTTPStatus.FORBIDDEN, "静态文件路径越界。")
                return
            if not candidate.is_file():
                self._error(HTTPStatus.NOT_FOUND, "页面资源不存在。")
                return
            data = candidate.read_bytes()
            mime = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
            if mime.startswith("text/") or mime in {"application/javascript", "application/json"}:
                mime += "; charset=utf-8"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self._security_headers()
            self.end_headers()
            self.wfile.write(data)

    return DiskSenseHandler


def create_server(
    application: DiskSenseApplication,
    host: str = "127.0.0.1",
    port: int = 8765,
    frontend_root: Path | None = None,
) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), build_handler(application, port, frontend_root))
    server.daemon_threads = True
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="盘识 Disk Sense 本地服务")
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1"], help="仅允许本机回环地址")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("端口必须在 1024–65535 之间。")

    asset_root = bundled_root()
    project_root = prepare_runtime_project(asset_root)
    application = DiskSenseApplication(project_root)
    server = create_server(application, args.host, args.port, asset_root / "frontend")
    url = f"http://{args.host}:{args.port}/"
    print("盘识 Disk Sense 已启动")
    print(f"本地地址：{url}")
    if bool(getattr(sys, "frozen", False)):
        print(f"本地数据：{project_root}")
    print("按 Ctrl+C 停止。服务仅监听 127.0.0.1，不会打印 API Key。")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n正在停止盘识……")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
