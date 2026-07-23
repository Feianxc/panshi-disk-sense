from __future__ import annotations

import io
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from backend.ai_client import (
    AI_CACHE_MAX_BYTES,
    AI_CACHE_MAX_ITEMS,
    AI_RESPONSE_MAX_BYTES,
    ERROR_RESPONSE_MAX_BYTES,
    MODEL_RESPONSE_MAX_BYTES,
    AIConfigError,
    AIModelClient,
    _NoRedirectHandler,
    _PinnedHTTPSConnection,
    _urlopen_no_redirect,
    load_legacy_credentials,
)
from backend.ai_providers import ResolvedNetworkAddress, ResolvedNetworkTarget


class FakeCredentialStore:
    def __init__(self, value: str | None = None) -> None:
        self.value = value

    def has_key(self) -> bool:
        return self.value is not None

    def load(self) -> str | None:
        return self.value


class FakeHTTPResponse:
    def __init__(
        self,
        payload: bytes,
        content_length: int | str | None = None,
        status: int = 200,
        reason: str = "OK",
    ) -> None:
        self.stream = io.BytesIO(payload)
        self.headers = {}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)
        self.read_calls = 0
        self.status = status
        self.reason = reason
        self.closed = False

    def read(self, amount: int = -1) -> bytes:
        self.read_calls += 1
        return self.stream.read(amount)

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True
        self.stream.close()


def safe_test_resolver(host: str, port: int, *_args: object) -> list[tuple[object, ...]]:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = ipaddress.ip_address("93.184.216.34")
    if address.version == 6:
        return [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (str(address), port, 0, 0),
            )
        ]
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            (str(address), port),
        )
    ]


def resolver_for(*addresses: str):
    def resolve(_host: str, port: int, *_args: object) -> list[tuple[object, ...]]:
        results: list[tuple[object, ...]] = []
        for raw in addresses:
            address = ipaddress.ip_address(raw)
            if address.version == 6:
                results.append(
                    (
                        socket.AF_INET6,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        (str(address), port, 0, 0),
                    )
                )
            else:
                results.append(
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        (str(address), port),
                    )
                )
        return results

    return resolve


class FakePinnedConnection:
    instances: list["FakePinnedConnection"] = []
    response_payload = b'{"data":[{"id":"model-1"}]}'

    def __init__(self, host, port, target, *, timeout, **_kwargs) -> None:
        self.host = host
        self.port = port
        self.target = target
        self.timeout = timeout
        self.connected = False
        self.closed = False
        self.request_args = None
        type(self).instances.append(self)

    def connect(self) -> None:
        self.connected = True

    def request(self, method, selector, body=None, headers=None) -> None:
        self.request_args = (method, selector, body, dict(headers or {}))

    def getresponse(self) -> FakeHTTPResponse:
        return FakeHTTPResponse(self.response_payload, len(self.response_payload))

    def close(self) -> None:
        self.closed = True


def make_client(
    temp: str,
    provider: str,
    base_url: str,
    model: str,
    key: str | None = "test-key-123456",
    timeout_seconds: int = 30,
    network_resolver=safe_test_resolver,
) -> AIModelClient:
    return AIModelClient(
        {
            "enabled": False,
            "provider": provider,
            "base_url": base_url,
            "model": model,
            "timeout_seconds": timeout_seconds,
        },
        Path(temp) / f"{provider}-cache.json",
        FakeCredentialStore(key),
        network_resolver,
    )


class AIModelClientTests(unittest.TestCase):
    def test_public_status_never_contains_key_or_full_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            key = "sk-test-secret-1234567890"
            credential = Path(temp) / "deepseek.txt"
            credential.write_text(
                f"https://api.deepseek.com\nmodel deepseek-v4-flash\n{key}\n", encoding="utf-8"
            )
            client = AIModelClient(
                {
                    "enabled": False,
                    "provider": "deepseek",
                    "credential_file": str(credential),
                    "base_url": "https://api.deepseek.com",
                    "model": "deepseek-chat",
                },
                Path(temp) / "cache.json",
            )
            status = client.public_status()
            raw = json.dumps(status, ensure_ascii=False)
        self.assertNotIn(key, raw)
        self.assertNotIn(temp, raw)
        self.assertIn("deepseek.txt", raw)
        self.assertIsInstance(status["providers"], list)
        self.assertIs(status["request_ready"], True)
        self.assertEqual(status["connection_ready"], status["request_ready"])
        self.assertNotIn("connectivity", status)

    def test_sanitize_removes_parent_path_and_filenames(self) -> None:
        payload = AIModelClient.sanitize(
            r"C:\Users\Alice\SecretClient\legacy_media_cache_blob",
            {
                "size_bucket": "1-10GB",
                "file_count_bucket": "1k-10k",
                "top_extensions": [{"extension": ".tmp", "percent": 80}],
                "child_markers": ["thumbs"],
            },
        )
        raw = json.dumps(payload, ensure_ascii=False)
        self.assertEqual("legacy_media_cache_blob", payload["directory_name"])
        self.assertNotIn("Alice", raw)
        self.assertNotIn("SecretClient", raw)

    def test_response_is_high_risk_and_never_an_execution_authority(self) -> None:
        result = AIModelClient._validate_response(
            {
                "label": "疑似缓存",
                "category": "缓存",
                "owner": "未知",
                "description": "说明",
                "risk": "Low",
                "advice": "可删除",
                "confidence": 0.99,
                "reason": "猜测",
            }
        )
        self.assertEqual(0.85, result["confidence"])
        self.assertEqual("High", result["risk"])
        self.assertIs(result["ai_eligible"], False)
        self.assertIs(result["execution_eligible"], False)
        self.assertEqual("AI 大模型辅助", result["method"])

    def test_openai_compatible_request_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(temp, "deepseek", "https://api.deepseek.com", "deepseek-chat")
            request = client._build_request({"directory_name": "cache"}, "test-key-123456")
            body = json.loads(request.data.decode("utf-8"))
            headers = {key.casefold(): value for key, value in request.header_items()}
        self.assertEqual("https://api.deepseek.com/chat/completions", request.full_url)
        self.assertEqual("deepseek-chat", body["model"])
        self.assertIsInstance(body["messages"], list)
        self.assertEqual("Bearer test-key-123456", headers["authorization"])

    def test_openai_responses_request_and_response_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(temp, "openai", "https://api.openai.com/v1", "gpt-4.1-mini")
            request = client._build_request({"directory_name": "cache"}, "test-key-123456")
            body = json.loads(request.data.decode("utf-8"))
        self.assertEqual("https://api.openai.com/v1/responses", request.full_url)
        self.assertIn("instructions", body)
        self.assertIn("input", body)
        text = AIModelClient._response_text(
            {"output": [{"type": "message", "content": [{"type": "output_text", "text": '{"label":"缓存"}'}]}]},
            "openai_responses",
        )
        self.assertEqual('{"label":"缓存"}', text)

    def test_azure_openai_v1_uses_api_key_header_and_deployment_name(self) -> None:
        key = "azure-resource-key-123456"
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "azure_openai",
                "https://contoso.openai.azure.com/openai/v1",
                "disk-sense-prod",
                key,
            )
            request = client._build_request({"directory_name": "cache"}, key)
            body = json.loads(request.data.decode("utf-8"))
            headers = {name.casefold(): value for name, value in request.header_items()}

            with mock.patch("backend.ai_client._urlopen_no_redirect") as open_url:
                models = client.list_models()

        self.assertEqual(
            "https://contoso.openai.azure.com/openai/v1/responses",
            request.full_url,
        )
        self.assertEqual("disk-sense-prod", body["model"])
        self.assertEqual(key, headers["api-key"])
        self.assertNotIn("authorization", headers)
        self.assertNotIn("api-version", request.full_url.casefold())
        self.assertNotIn("api-version", json.dumps(body).casefold())
        open_url.assert_not_called()
        self.assertEqual([], models["models"])
        self.assertEqual("unsupported", models["state"])
        self.assertEqual("preset", models["source"])
        self.assertIsNone(models["fetched_at"])

    def test_anthropic_request_and_response_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(temp, "anthropic", "https://api.anthropic.com/v1", "claude-sonnet-4-5")
            request = client._build_request({"directory_name": "cache"}, "test-key-123456")
            body = json.loads(request.data.decode("utf-8"))
            headers = {key.casefold(): value for key, value in request.header_items()}
        self.assertEqual("https://api.anthropic.com/v1/messages", request.full_url)
        self.assertIn("system", body)
        self.assertEqual("test-key-123456", headers["x-api-key"])
        self.assertEqual("2023-06-01", headers["anthropic-version"])
        text = AIModelClient._response_text(
            {"content": [{"type": "text", "text": '{"label":"缓存"}'}]},
            "anthropic_messages",
        )
        self.assertEqual('{"label":"缓存"}', text)

    def test_manual_model_discovery_uses_saved_openai_settings_only(self) -> None:
        key = "saved-key-not-in-body-123456"
        payload = {
            "data": [
                {"id": "z-model"},
                {"id": "a-model"},
                {"id": "a-model"},
                {"id": "bad model"},
                {"id": key},
                {"id": 123},
                "ignored",
            ]
        }
        captured: dict[str, object] = {}

        def open_url(request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            body = json.dumps(payload).encode("utf-8")
            return FakeHTTPResponse(body, len(body))

        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "deepseek",
                "https://api.deepseek.com",
                "deepseek-chat",
                key,
            )
            with mock.patch("backend.ai_client._urlopen_no_redirect", side_effect=open_url):
                result = client.list_models()
            cache_exists = client.cache_path.exists()
            selected_model = client.settings["model"]

        request = captured["request"]
        headers = {name.casefold(): value for name, value in request.header_items()}
        self.assertEqual("https://api.deepseek.com/models", request.full_url)
        self.assertEqual("GET", request.get_method())
        self.assertIsNone(request.data)
        self.assertEqual("Bearer " + key, headers["authorization"])
        self.assertEqual(30, captured["timeout"])
        self.assertEqual(["a-model", "z-model"], result["models"])
        self.assertEqual("remote", result["source"])
        self.assertEqual("ok", result["state"])
        self.assertIsInstance(result["models"], list)
        self.assertIsInstance(result["fetched_at"], str)
        self.assertIs(result["truncated"], False)
        self.assertFalse(cache_exists)
        self.assertEqual("deepseek-chat", selected_model)

    def test_responses_and_anthropic_model_discovery_headers(self) -> None:
        cases = (
            (
                "openai",
                "https://api.openai.com/v1",
                "gpt-4.1-mini",
                "authorization",
                "Bearer test-key-123456",
            ),
            (
                "anthropic",
                "https://api.anthropic.com/v1",
                "claude-sonnet-4-5",
                "x-api-key",
                "test-key-123456",
            ),
        )
        for provider, base_url, model, expected_header, expected_value in cases:
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as temp:
                seen = {}

                def open_url(request, timeout):
                    self.assertGreaterEqual(timeout, 5)
                    seen.update({key.casefold(): value for key, value in request.header_items()})
                    return FakeHTTPResponse(b'{"data":[{"id":"model-1"}]}')

                client = make_client(temp, provider, base_url, model)
                with mock.patch("backend.ai_client._urlopen_no_redirect", side_effect=open_url):
                    result = client.list_models()
                self.assertEqual(expected_value, seen[expected_header])
                self.assertEqual(["model-1"], result["models"])
                if provider == "anthropic":
                    self.assertEqual("2023-06-01", seen["anthropic-version"])
                    self.assertNotIn("authorization", seen)

    def test_model_discovery_disabled_provider_returns_preset_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "alibaba_qwen",
                "https://dashscope.aliyuncs.com/compatible-mode/v1",
                "qwen-plus",
                None,
            )
            with mock.patch("backend.ai_client._urlopen_no_redirect") as open_url:
                result = client.list_models()
        open_url.assert_not_called()
        self.assertEqual("unsupported", result["state"])
        self.assertEqual("preset", result["source"])
        self.assertIsNone(result["fetched_at"])
        self.assertIsInstance(result["models"], list)
        self.assertIn("qwen-plus", result["models"])

    def test_model_ids_keep_array_shape_and_are_capped_at_500(self) -> None:
        for data, expected in (([], []), ([{"id": "only-1"}], ["only-1"])):
            with self.subTest(count=len(data)):
                models, truncated = AIModelClient._validated_model_ids({"data": data})
                self.assertEqual(expected, models)
                self.assertIsInstance(models, list)
                self.assertIs(truncated, False)

        data = [{"id": f"model-{index:04d}"} for index in range(505)]
        models, truncated = AIModelClient._validated_model_ids({"data": data})
        self.assertEqual(500, len(models))
        self.assertEqual(sorted(models), models)
        self.assertIs(truncated, True)

    def test_model_response_checks_declared_and_actual_one_megabyte_limit(self) -> None:
        responses = (
            FakeHTTPResponse(b"{}", MODEL_RESPONSE_MAX_BYTES + 1),
            FakeHTTPResponse(b"x" * (MODEL_RESPONSE_MAX_BYTES + 1)),
        )
        for response in responses:
            with self.subTest(declared=response.headers.get("Content-Length")):
                with tempfile.TemporaryDirectory() as temp:
                    client = make_client(
                        temp,
                        "deepseek",
                        "https://api.deepseek.com",
                        "deepseek-chat",
                    )
                    with mock.patch(
                        "backend.ai_client._urlopen_no_redirect", return_value=response
                    ):
                        with self.assertRaisesRegex(RuntimeError, "安全上限"):
                            client.list_models()
        self.assertEqual(0, responses[0].read_calls)
        self.assertEqual(1, responses[1].read_calls)

    def test_model_http_error_is_bounded_and_redacted(self) -> None:
        key = "generic-model-list-secret-123456"
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "openai",
                "https://api.openai.com/v1",
                "gpt-4.1-mini",
                key,
            )
            error = urllib.error.HTTPError(
                "https://api.openai.com/v1/models",
                401,
                "Unauthorized",
                {"Content-Length": str(ERROR_RESPONSE_MAX_BYTES + 1)},
                io.BytesIO((key * 1000).encode("utf-8")),
            )
            with mock.patch("backend.ai_client._urlopen_no_redirect", side_effect=error):
                with self.assertRaises(RuntimeError) as captured:
                    client.list_models()
        self.assertNotIn(key, str(captured.exception))
        self.assertIn("安全上限", str(captured.exception))

    def test_redirect_handler_refuses_every_redirect(self) -> None:
        handler = _NoRedirectHandler()
        redirected = handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example")
        self.assertIsNone(redirected)

    def test_public_literal_and_dual_stack_dns_are_checked_for_every_request(self) -> None:
        payload = b'{"data":[{"id":"model-1"}]}'
        resolver = mock.Mock(wraps=resolver_for("8.8.8.8", "2606:4700:4700::1111"))
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "custom",
                "https://8.8.8.8/v1",
                "model-1",
                network_resolver=resolver,
            )
            with mock.patch(
                "backend.ai_client._urlopen_no_redirect",
                side_effect=lambda *_args, **_kwargs: FakeHTTPResponse(payload, len(payload)),
            ) as open_url:
                first = client.list_models()
                second = client.list_models()
        self.assertEqual(["model-1"], first["models"])
        self.assertEqual(["model-1"], second["models"])
        self.assertEqual(2, resolver.call_count)
        self.assertEqual(2, open_url.call_count)

    def test_validated_dns_answer_is_pinned_without_second_resolution(self) -> None:
        first_public = resolver_for("8.8.8.8")("models.example.com", 443)
        later_private = resolver_for("10.0.0.7")("models.example.com", 443)
        FakePinnedConnection.instances.clear()
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "custom",
                "https://models.example.com/v1",
                "model-1",
                network_resolver=None,
            )
            with mock.patch(
                "backend.ai_providers.socket.getaddrinfo",
                side_effect=(first_public, later_private),
            ) as getaddrinfo, mock.patch(
                "backend.ai_client._PinnedHTTPSConnection",
                FakePinnedConnection,
            ):
                result = client.list_models()
        self.assertEqual(["model-1"], result["models"])
        self.assertEqual(1, getaddrinfo.call_count)
        self.assertEqual(1, len(FakePinnedConnection.instances))
        self.assertEqual("8.8.8.8", FakePinnedConnection.instances[0].target.address)

    def test_pinned_https_uses_numeric_socket_but_keeps_original_sni(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.timeout = None
                self.connected_to = None
                self.closed = False

            def settimeout(self, value) -> None:
                self.timeout = value

            def connect(self, address) -> None:
                self.connected_to = address

            def close(self) -> None:
                self.closed = True

        class FakeTLSContext:
            def __init__(self) -> None:
                self.server_hostname = None
                self.socket = None

            def wrap_socket(self, sock, *, server_hostname):
                self.socket = sock
                self.server_hostname = server_hostname
                return sock

        raw_socket = FakeSocket()
        context = FakeTLSContext()
        connection = _PinnedHTTPSConnection(
            "models.example.com",
            443,
            ResolvedNetworkAddress(socket.AF_INET, "8.8.8.8"),
            timeout=7,
            context=context,
        )
        with mock.patch("backend.ai_client.socket.socket", return_value=raw_socket), mock.patch(
            "backend.ai_client.socket.getaddrinfo",
            side_effect=AssertionError("pinned transport must not resolve again"),
        ) as getaddrinfo:
            connection.connect()
        getaddrinfo.assert_not_called()
        self.assertEqual(("8.8.8.8", 443), raw_socket.connected_to)
        self.assertEqual(7, raw_socket.timeout)
        self.assertEqual("models.example.com", context.server_hostname)

    def test_pinned_https_default_context_keeps_certificate_validation_enabled(self) -> None:
        connection = _PinnedHTTPSConnection(
            "models.example.com",
            443,
            ResolvedNetworkAddress(socket.AF_INET, "8.8.8.8"),
            timeout=5,
        )
        self.assertIs(connection._context.check_hostname, True)
        self.assertEqual(ssl.CERT_REQUIRED, connection._context.verify_mode)

    def test_pinned_transport_preserves_host_and_ignores_environment_proxies(self) -> None:
        request = urllib.request.Request(
            "https://models.example.com:8443/v1/models",
            method="GET",
            headers={"Accept": "application/json"},
        )
        setattr(
            request,
            "_panshi_resolved_target",
            ResolvedNetworkTarget(
                "https",
                "models.example.com",
                8443,
                (ResolvedNetworkAddress(socket.AF_INET, "8.8.8.8"),),
            ),
        )
        FakePinnedConnection.instances.clear()
        proxy_env = {
            "HTTP_PROXY": "http://127.0.0.1:65530",
            "HTTPS_PROXY": "http://127.0.0.1:65530",
            "ALL_PROXY": "http://127.0.0.1:65530",
        }
        with mock.patch.dict(os.environ, proxy_env, clear=False), mock.patch(
            "backend.ai_client._PinnedHTTPSConnection",
            FakePinnedConnection,
        ), mock.patch("backend.ai_client.urllib.request.build_opener") as build_opener:
            with _urlopen_no_redirect(request, timeout=5) as response:
                response.read()
        build_opener.assert_not_called()
        self.assertEqual(1, len(FakePinnedConnection.instances))
        sent_headers = FakePinnedConnection.instances[0].request_args[3]
        host_header = next(value for name, value in sent_headers.items() if name.casefold() == "host")
        self.assertEqual("models.example.com:8443", host_header)
        self.assertNotIn("proxy-authorization", {name.casefold() for name in sent_headers})

    def test_pinned_transport_returns_redirect_as_error_without_following(self) -> None:
        class RedirectConnection(FakePinnedConnection):
            def getresponse(self) -> FakeHTTPResponse:
                return FakeHTTPResponse(b"redirect", status=302, reason="Found")

        request = urllib.request.Request("https://models.example.com/v1/models", method="GET")
        setattr(
            request,
            "_panshi_resolved_target",
            ResolvedNetworkTarget(
                "https",
                "models.example.com",
                443,
                (ResolvedNetworkAddress(socket.AF_INET, "8.8.8.8"),),
            ),
        )
        RedirectConnection.instances.clear()
        with mock.patch("backend.ai_client._PinnedHTTPSConnection", RedirectConnection):
            with self.assertRaises(urllib.error.HTTPError) as captured:
                _urlopen_no_redirect(request, timeout=5)
        self.assertEqual(302, captured.exception.code)
        captured.exception.close()
        self.assertEqual(1, len(RedirectConnection.instances))

    def test_dns_mixed_or_unsafe_answers_block_before_urlopen(self) -> None:
        cases = (
            ("mixed-public-private", ("8.8.8.8", "10.0.0.7")),
            ("metadata", ("169.254.169.254",)),
            ("ipv6-loopback", ("::1",)),
        )
        for name, addresses in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as temp:
                client = make_client(
                    temp,
                    "custom",
                    "https://models.example.com/v1",
                    "model-1",
                    network_resolver=resolver_for(*addresses),
                )
                with mock.patch("backend.ai_client._urlopen_no_redirect") as open_url:
                    with self.assertRaisesRegex(RuntimeError, "已阻止联网"):
                        client.list_models()
                open_url.assert_not_called()

    def test_local_provider_runtime_resolution_cannot_escape_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "ollama",
                "http://127.0.0.1:11434/v1",
                "qwen3:8b",
                None,
                network_resolver=resolver_for("127.0.0.1", "192.168.1.20"),
            )
            with mock.patch("backend.ai_client._urlopen_no_redirect") as open_url:
                with self.assertRaisesRegex(RuntimeError, "越过回环边界"):
                    client.list_models()
            open_url.assert_not_called()

    def test_dns_resolution_failure_blocks_before_urlopen(self) -> None:
        resolver = mock.Mock(side_effect=socket.gaierror(socket.EAI_NONAME, "not found"))
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "custom",
                "https://models.example.com/v1",
                "model-1",
                network_resolver=resolver,
            )
            with mock.patch("backend.ai_client._urlopen_no_redirect") as open_url:
                with self.assertRaisesRegex(RuntimeError, "主机解析失败"):
                    client.list_models()
            open_url.assert_not_called()
        self.assertEqual(1, resolver.call_count)

    def test_local_provider_does_not_require_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(temp, "ollama", "http://127.0.0.1:11434/v1", "qwen3:8b", None)
            self.assertEqual("", client._load_api_key())
            request = client._build_request({"directory_name": "cache"}, "")
            headers = {key.casefold(): value for key, value in request.header_items()}
        self.assertNotIn("authorization", headers)

    def test_legacy_deepseek_key_is_never_reused_for_another_provider(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            legacy = Path(temp) / "deepseek.txt"
            legacy.write_text("sk-test-legacy-secret-123456\n", encoding="utf-8")
            client = AIModelClient(
                {
                    "provider": "openai",
                    "base_url": "https://api.openai.com/v1",
                    "model": "gpt-4.1-mini",
                    "credential_file": str(legacy),
                },
                Path(temp) / "cache.json",
            )
            self.assertIs(client.public_status()["credential_configured"], False)
            with self.assertRaises(AIConfigError):
                client._load_api_key()

    def test_legacy_deepseek_key_is_not_reused_for_nondefault_url(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            legacy = Path(temp) / "deepseek.txt"
            legacy.write_text("sk-test-legacy-secret-123456\n", encoding="utf-8")
            client = AIModelClient(
                {
                    "provider": "deepseek",
                    "base_url": "https://gateway.example.com/v1",
                    "model": "deepseek-chat",
                    "credential_file": str(legacy),
                },
                Path(temp) / "cache.json",
            )
            self.assertIs(client.public_status()["credential_configured"], False)
            with self.assertRaises(AIConfigError):
                client._load_api_key()

    def test_http_errors_never_echo_generic_api_key(self) -> None:
        key = "not-sk-format-secret-123456"
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(temp, "deepseek", "https://api.deepseek.com", "deepseek-chat", key)
            error = urllib.error.HTTPError(
                "https://api.deepseek.com/chat/completions",
                401,
                "Unauthorized",
                {},
                io.BytesIO(f"credential={key}".encode("utf-8")),
            )
            with mock.patch("backend.ai_client._urlopen_no_redirect", side_effect=error):
                with self.assertRaises(RuntimeError) as captured:
                    client.explain("unknown_cache", force=True)
        self.assertNotIn(key, str(captured.exception))
        self.assertIn("API Key 已隐藏", str(captured.exception))

    def test_generation_response_is_bounded_and_cache_is_safe_projection(self) -> None:
        key = "generic-generation-secret-123456"
        oversized = FakeHTTPResponse(b"{}", AI_RESPONSE_MAX_BYTES + 1)
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "deepseek",
                "https://api.deepseek.com",
                "deepseek-chat",
                key,
            )
            with mock.patch(
                "backend.ai_client._urlopen_no_redirect", return_value=oversized
            ):
                with self.assertRaisesRegex(RuntimeError, "安全上限"):
                    client.explain("unknown_cache", force=True)
            self.assertFalse(client.cache_path.exists())

            response_object = {
                "label": "疑似缓存",
                "category": "缓存",
                "owner": "未知",
                "description": f"服务商回显 {key}",
                "advice": "人工确认",
                "confidence": 0.7,
                "reason": f"header={key}",
                "unexpected": "不应写入缓存",
            }
            provider_payload = {
                "choices": [
                    {"message": {"content": json.dumps(response_object, ensure_ascii=False)}}
                ]
            }
            raw = json.dumps(provider_payload, ensure_ascii=False).encode("utf-8")
            with mock.patch(
                "backend.ai_client._urlopen_no_redirect",
                return_value=FakeHTTPResponse(raw, len(raw)),
            ):
                result = client.explain("unknown_cache", force=True)

            result_raw = json.dumps(result, ensure_ascii=False)
            cache_raw = client.cache_path.read_text(encoding="utf-8")
            cache = json.loads(cache_raw)
            entry = next(iter(cache["items"].values()))
        self.assertNotIn(key, result_raw)
        self.assertNotIn(key, cache_raw)
        self.assertNotIn("unexpected", cache_raw)
        self.assertEqual(
            {"label", "category", "owner", "description", "advice", "confidence", "reason"},
            set(entry),
        )

    def test_cache_has_item_and_byte_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            client = make_client(
                temp,
                "deepseek",
                "https://api.deepseek.com",
                "deepseek-chat",
            )
            items = {
                f"{index:064x}": {
                    "label": f"缓存 {index}",
                    "category": "缓存",
                    "owner": "未知",
                    "description": "说明",
                    "advice": "人工确认",
                    "confidence": 0.5,
                    "reason": "测试",
                }
                for index in range(AI_CACHE_MAX_ITEMS + 25)
            }
            client._write_cache({"schema_version": 1, "items": items})
            cache = json.loads(client.cache_path.read_text(encoding="utf-8"))
            size = client.cache_path.stat().st_size
        self.assertLessEqual(len(cache["items"]), AI_CACHE_MAX_ITEMS)
        self.assertLessEqual(size, AI_CACHE_MAX_BYTES)

    def test_credential_parser_returns_expected_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "deepseek.txt"
            path.write_text(
                "OpenAI: https://api.deepseek.com\nAnthropic: https://api.deepseek.com/anthropic\n"
                "deepseek-v4-flash\nsk-test-abcdefghijk12345\n",
                encoding="utf-8",
            )
            result = load_legacy_credentials(path)
        self.assertEqual("https://api.deepseek.com", result["base_url"])
        self.assertEqual("deepseek-v4-flash", result["model"])
        self.assertTrue(result["api_key"].startswith("sk-"))


if __name__ == "__main__":
    unittest.main()
