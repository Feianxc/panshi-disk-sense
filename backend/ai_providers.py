"""AI provider catalog and validation for user-selectable model connections."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit


MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,179}$")
LOCAL_PROVIDER_IDS = frozenset({"ollama", "lm_studio"})
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "metadata.google.internal",
        "metadata.goog",
    }
)
BLOCKED_METADATA_ADDRESSES = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("fe80::a9fe:a9fe"),
    }
)
Resolver = Callable[..., list[tuple[Any, ...]]]


class AIProviderConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ResolvedNetworkAddress:
    family: int
    address: str

    def socket_address(self, port: int) -> tuple[Any, ...]:
        if self.family == socket.AF_INET6:
            return (self.address, port, 0, 0)
        return (self.address, port)


@dataclass(frozen=True)
class ResolvedNetworkTarget:
    scheme: str
    hostname: str
    port: int
    addresses: tuple[ResolvedNetworkAddress, ...]


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    label: str
    region: str
    api_style: str
    default_base_url: str
    default_model: str
    models: tuple[str, ...]
    requires_api_key: bool
    docs_url: str
    model_placeholder: str = "输入模型 ID"
    model_discovery: str = "disabled"
    auth_style: str = "bearer"
    model_field_label: str = "模型 ID"

    def public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "region": self.region,
            "api_style": self.api_style,
            "default_base_url": self.default_base_url,
            "default_model": self.default_model,
            "models": list(self.models),
            "requires_api_key": self.requires_api_key,
            "docs_url": self.docs_url,
            "model_placeholder": self.model_placeholder,
            "model_discovery": self.model_discovery,
            "auth_style": self.auth_style,
            "model_field_label": self.model_field_label,
        }


PROVIDER_SPECS: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        "deepseek",
        "DeepSeek",
        "国内",
        "openai_chat",
        "https://api.deepseek.com",
        "deepseek-v4-flash",
        ("deepseek-v4-flash", "deepseek-v4-pro", "deepseek-chat", "deepseek-reasoner"),
        True,
        "https://api-docs.deepseek.com/",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "alibaba_qwen",
        "阿里云百炼 · 通义千问",
        "国内",
        "openai_chat",
        "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "qwen-plus",
        ("qwen-plus", "qwen-turbo", "qwen-max"),
        True,
        "https://help.aliyun.com/zh/model-studio/compatibility-of-openai-with-dashscope",
    ),
    ProviderSpec(
        "zhipu_glm",
        "智谱 AI · GLM",
        "国内",
        "openai_chat",
        "https://open.bigmodel.cn/api/paas/v4",
        "glm-4-flash",
        ("glm-4-flash", "glm-4-plus", "glm-4-air"),
        True,
        "https://docs.bigmodel.cn/cn/guide/develop/openai/introduction",
    ),
    ProviderSpec(
        "moonshot_kimi",
        "月之暗面 · Kimi",
        "国内",
        "openai_chat",
        "https://api.moonshot.cn/v1",
        "moonshot-v1-8k",
        ("moonshot-v1-8k", "moonshot-v1-32k", "moonshot-v1-128k"),
        True,
        "https://platform.kimi.com/docs/api/chat",
    ),
    ProviderSpec(
        "volcengine_ark",
        "火山引擎 · 方舟/豆包",
        "国内",
        "openai_chat",
        "https://ark.cn-beijing.volces.com/api/v3",
        "",
        (),
        True,
        "https://www.volcengine.com/docs/82379/1330626",
        "输入方舟推理接入点 ID",
    ),
    ProviderSpec(
        "baidu_qianfan",
        "百度智能云 · 千帆/文心",
        "国内",
        "openai_chat",
        "https://qianfan.baidubce.com/v2",
        "ernie-4.0-turbo-8k",
        ("ernie-4.0-turbo-8k", "ernie-speed-128k"),
        True,
        "https://cloud.baidu.com/doc/qianfan/index.html",
    ),
    ProviderSpec(
        "tencent_hunyuan",
        "腾讯混元",
        "国内",
        "openai_chat",
        "https://api.hunyuan.cloud.tencent.com/v1",
        "hunyuan-turbos-latest",
        ("hunyuan-turbos-latest", "hunyuan-lite"),
        True,
        "https://cloud.tencent.com/document/product/1729/111007",
    ),
    ProviderSpec(
        "minimax",
        "MiniMax",
        "国内",
        "openai_chat",
        "https://api.minimaxi.com/v1",
        "MiniMax-Text-01",
        ("MiniMax-Text-01",),
        True,
        "https://platform.minimaxi.com/document/ChatCompletion%20v2",
    ),
    ProviderSpec(
        "siliconflow",
        "硅基流动 SiliconFlow",
        "国内",
        "openai_chat",
        "https://api.siliconflow.cn/v1",
        "Qwen/Qwen3-8B",
        ("Qwen/Qwen3-8B", "deepseek-ai/DeepSeek-V3"),
        True,
        "https://docs.siliconflow.cn/cn/api-reference/chat-completions/chat-completions",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "openai",
        "OpenAI",
        "国际",
        "openai_responses",
        "https://api.openai.com/v1",
        "gpt-4.1-mini",
        ("gpt-4.1-mini", "gpt-4.1", "gpt-4o-mini"),
        True,
        "https://developers.openai.com/api/docs/api-reference/responses",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "azure_openai",
        "Azure OpenAI v1",
        "国际",
        "openai_responses",
        "https://YOUR-RESOURCE.openai.azure.com/openai/v1",
        "YOUR-DEPLOYMENT",
        (),
        True,
        "https://learn.microsoft.com/en-us/azure/foundry/openai/api-version-lifecycle",
        "输入 Azure OpenAI 部署名称",
        model_discovery="disabled",
        auth_style="azure_api_key",
        model_field_label="部署名称",
    ),
    ProviderSpec(
        "anthropic",
        "Anthropic · Claude",
        "国际",
        "anthropic_messages",
        "https://api.anthropic.com/v1",
        "claude-sonnet-4-5",
        ("claude-sonnet-4-5", "claude-haiku-4-5"),
        True,
        "https://platform.claude.com/docs/en/api/messages",
        model_discovery="anthropic_models",
        auth_style="anthropic_x_api_key",
    ),
    ProviderSpec(
        "google_gemini",
        "Google · Gemini",
        "国际",
        "openai_chat",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gemini-2.5-flash",
        ("gemini-2.5-flash", "gemini-2.5-pro"),
        True,
        "https://ai.google.dev/gemini-api/docs/openai",
    ),
    ProviderSpec(
        "xai",
        "xAI · Grok",
        "国际",
        "openai_chat",
        "https://api.x.ai/v1",
        "grok-3-mini",
        ("grok-3-mini", "grok-3"),
        True,
        "https://docs.x.ai/developers/rest-api-reference/inference/chat",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "mistral",
        "Mistral AI",
        "国际",
        "openai_chat",
        "https://api.mistral.ai/v1",
        "mistral-small-latest",
        ("mistral-small-latest", "mistral-large-latest"),
        True,
        "https://docs.mistral.ai/api/",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "groq",
        "Groq",
        "国际",
        "openai_chat",
        "https://api.groq.com/openai/v1",
        "",
        (),
        True,
        "https://console.groq.com/docs/openai",
        "输入 Groq 当前可用模型 ID",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "openrouter",
        "OpenRouter · 多模型聚合",
        "国际",
        "openai_chat",
        "https://openrouter.ai/api/v1",
        "openai/gpt-4.1-mini",
        ("openai/gpt-4.1-mini", "deepseek/deepseek-chat"),
        True,
        "https://openrouter.ai/docs/api-reference/overview",
        model_discovery="openai_models",
    ),
    ProviderSpec(
        "ollama",
        "Ollama · 本机模型",
        "本地",
        "openai_chat",
        "http://127.0.0.1:11434/v1",
        "qwen3:8b",
        ("qwen3:8b", "llama3.2:3b"),
        False,
        "https://docs.ollama.com/api/openai-compatibility",
        model_discovery="openai_models",
        auth_style="none",
    ),
    ProviderSpec(
        "lm_studio",
        "LM Studio · 本机模型",
        "本地",
        "openai_chat",
        "http://127.0.0.1:1234/v1",
        "local-model",
        ("local-model",),
        False,
        "https://lmstudio.ai/docs/developer/openai-compat",
        model_discovery="openai_models",
        auth_style="none",
    ),
    ProviderSpec(
        "custom",
        "自定义 OpenAI 兼容接口",
        "自定义",
        "openai_chat",
        "",
        "",
        (),
        True,
        "",
        "输入服务商给出的模型 ID",
        model_discovery="openai_models",
    ),
)

PROVIDER_BY_ID = {spec.id: spec for spec in PROVIDER_SPECS}


def provider_spec(provider_id: str) -> ProviderSpec:
    key = str(provider_id or "deepseek").strip().casefold()
    try:
        return PROVIDER_BY_ID[key]
    except KeyError as exc:
        raise AIProviderConfigError("不支持所选模型服务商；可改用自定义 OpenAI 兼容接口。") from exc


def public_provider_catalog() -> list[dict[str, Any]]:
    return [spec.public_dict() for spec in PROVIDER_SPECS]


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if "%" in host:
        raise AIProviderConfigError("API 地址不能使用带网络接口作用域的 IPv6 地址。")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_blocked_public_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    return bool(
        address in BLOCKED_METADATA_ADDRESSES
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
        or address.is_reserved
        or address.is_private
        or address.is_loopback
        or not address.is_global
    )


def _validate_host_policy(host: str, provider_id: str) -> None:
    normalized_host = host.rstrip(".").casefold()
    literal = _parse_ip_literal(normalized_host)
    if provider_id in LOCAL_PROVIDER_IDS:
        if literal is None or not literal.is_loopback:
            raise AIProviderConfigError(
                "Ollama 和 LM Studio 仅允许明确的回环 IP 地址（127.0.0.0/8 或 ::1）。"
            )
        return
    if normalized_host in BLOCKED_HOSTNAMES:
        raise AIProviderConfigError("公网模型接口不能指向本机、私网或云元数据主机。")
    if literal is not None and _is_blocked_public_address(literal):
        raise AIProviderConfigError("公网模型接口不能指向本机、私网、链路本地或保留 IP 地址。")


def _normalized_base_url(value: Any, provider_id: str) -> str:
    raw = str(value or "").strip()
    if not raw or len(raw) > 500:
        raise AIProviderConfigError("API 地址不能为空，且不能超过 500 个字符。")
    try:
        parsed = urlsplit(raw)
        raw_host = parsed.hostname
    except ValueError as exc:
        raise AIProviderConfigError("API 地址格式无效。") from exc
    scheme = parsed.scheme.casefold()
    if scheme not in {"http", "https"} or not raw_host:
        raise AIProviderConfigError("API 地址必须是完整的 http:// 或 https:// 地址。")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise AIProviderConfigError("API 地址不能包含账号、密码、查询参数或片段。")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AIProviderConfigError("API 地址端口无效。") from exc

    host_candidate = raw_host.rstrip(".")
    if not host_candidate:
        raise AIProviderConfigError("API 地址主机名无效。")
    literal = _parse_ip_literal(host_candidate.casefold())
    if literal is not None:
        host = str(literal)
    else:
        try:
            host = host_candidate.encode("idna").decode("ascii").casefold().rstrip(".")
        except (UnicodeError, ValueError) as exc:
            raise AIProviderConfigError("API 地址主机名无法转换为安全 IDNA 形式。") from exc
        if not host or len(host) > 253 or ".." in host:
            raise AIProviderConfigError("API 地址主机名无效。")
    _validate_host_policy(host, provider_id)
    if provider_id not in LOCAL_PROVIDER_IDS and scheme != "https":
        raise AIProviderConfigError("公网模型接口必须使用 HTTPS。")

    default_port = 443 if scheme == "https" else 80
    netloc_host = f"[{host}]" if literal is not None and literal.version == 6 else host
    netloc = netloc_host if port in {None, default_port} else f"{netloc_host}:{port}"
    clean_path = parsed.path.rstrip("/")
    return urlunsplit((scheme, netloc, clean_path, "", ""))


def resolve_and_validate_network_target(
    url: str,
    provider_id: str,
    resolver: Resolver | None = None,
) -> ResolvedNetworkTarget:
    """Resolve every address immediately before a request and fail closed on any unsafe result.

    The returned immutable target is consumed by the pinned transport. It must never be cached
    across requests: every request receives one fresh DNS answer set and may connect only to it.
    """

    spec = provider_spec(provider_id)
    parsed = urlsplit(str(url or ""))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AIProviderConfigError("模型请求地址无效。")
    _validate_host_policy(parsed.hostname.casefold(), spec.id)
    if spec.id not in LOCAL_PROVIDER_IDS and parsed.scheme != "https":
        raise AIProviderConfigError("公网模型接口必须使用 HTTPS。")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise AIProviderConfigError("模型请求端口无效。") from exc

    resolve = resolver or socket.getaddrinfo
    try:
        results = resolve(
            parsed.hostname,
            port,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
        )
    except (OSError, UnicodeError, ValueError) as exc:
        raise AIProviderConfigError("模型接口主机解析失败，已阻止联网。") from exc
    if not isinstance(results, (list, tuple)) or not results:
        raise AIProviderConfigError("模型接口主机没有可用解析结果，已阻止联网。")

    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for result in results:
        try:
            raw_address = result[4][0]
            if not isinstance(raw_address, str) or "%" in raw_address:
                raise ValueError("scoped or non-string address")
            address = ipaddress.ip_address(raw_address)
        except (IndexError, TypeError, ValueError) as exc:
            raise AIProviderConfigError("模型接口主机返回了无效解析结果，已阻止联网。") from exc
        if address not in seen:
            addresses.append(address)
            seen.add(address)
    if not addresses:
        raise AIProviderConfigError("模型接口主机没有可用解析结果，已阻止联网。")

    if spec.id in LOCAL_PROVIDER_IDS:
        if any(not address.is_loopback for address in addresses):
            raise AIProviderConfigError("本地模型接口解析结果越过回环边界，已阻止联网。")
    elif any(_is_blocked_public_address(address) for address in addresses):
        raise AIProviderConfigError(
            "模型接口解析到本机、私网、链路本地、保留或云元数据地址，已阻止联网。"
        )
    return ResolvedNetworkTarget(
        scheme=parsed.scheme,
        hostname=parsed.hostname.casefold(),
        port=port,
        addresses=tuple(
            ResolvedNetworkAddress(
                socket.AF_INET6 if address.version == 6 else socket.AF_INET,
                str(address),
            )
            for address in addresses
        ),
    )


def _normalized_model(value: Any) -> str:
    model = str(value or "").strip()
    if not MODEL_ID_RE.fullmatch(model):
        raise AIProviderConfigError("模型 ID 不能为空，只能包含字母、数字、点、横线、下划线、斜杠、冒号或 @。")
    return model


def normalize_ai_settings(raw: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise AIProviderConfigError("AI 设置必须是对象。")
    current = dict(current or {})
    if "enabled" in raw and not isinstance(raw.get("enabled"), bool):
        raise AIProviderConfigError("enabled 必须是布尔值。")
    if "enabled" not in raw and "enabled" in current and not isinstance(current.get("enabled"), bool):
        raise AIProviderConfigError("enabled 必须是布尔值。")
    requested_provider = str(raw.get("provider", current.get("provider", "deepseek"))).strip().casefold()
    spec = provider_spec(requested_provider)
    provider_changed = requested_provider != str(current.get("provider", requested_provider)).casefold()

    if "base_url" in raw:
        base_candidate = raw.get("base_url")
    elif provider_changed or not current.get("base_url"):
        base_candidate = spec.default_base_url
    else:
        base_candidate = current.get("base_url")

    if "model" in raw:
        model_candidate = raw.get("model")
    elif provider_changed or not current.get("model"):
        model_candidate = spec.default_model
    else:
        model_candidate = current.get("model")

    timeout_raw = raw.get("timeout_seconds", current.get("timeout_seconds", 30))
    try:
        timeout_seconds = max(5, min(int(timeout_raw), 120))
    except (TypeError, ValueError) as exc:
        raise AIProviderConfigError("连接超时时间必须是 5 到 120 秒的整数。") from exc

    result = {
        "enabled": bool(raw.get("enabled", current.get("enabled", False))),
        "provider": spec.id,
        "base_url": _normalized_base_url(base_candidate, spec.id),
        "model": _normalized_model(model_candidate),
        "privacy_mode": "basename-and-aggregate-only",
        "timeout_seconds": timeout_seconds,
    }
    credential_file = str(raw.get("credential_file", current.get("credential_file", ""))).strip()
    if credential_file:
        result["credential_file"] = credential_file
    return result
