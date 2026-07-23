from __future__ import annotations

import unittest

from backend.ai_providers import (
    AIProviderConfigError,
    PROVIDER_SPECS,
    normalize_ai_settings,
    public_provider_catalog,
)


class AIProviderCatalogTests(unittest.TestCase):
    def test_catalog_has_unique_ids_and_array_models(self) -> None:
        catalog = public_provider_catalog()
        ids = [item["id"] for item in catalog]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 18)
        self.assertEqual({"国内", "国际", "本地", "自定义"}, {item["region"] for item in catalog})
        for item in catalog:
            self.assertIsInstance(item["models"], list)
            self.assertIn(item["api_style"], {"openai_chat", "openai_responses", "anthropic_messages"})
            self.assertIn(item["model_discovery"], {"disabled", "openai_models", "anthropic_models"})
            self.assertIn(
                item["auth_style"],
                {"bearer", "anthropic_x_api_key", "azure_api_key", "none"},
            )
            self.assertIsInstance(item["model_field_label"], str)
            self.assertTrue(item["model_field_label"])

    def test_azure_openai_v1_preset_is_native_responses_and_manual_deployment(self) -> None:
        catalog = {item["id"]: item for item in public_provider_catalog()}
        azure = catalog["azure_openai"]
        self.assertEqual("Azure OpenAI v1", azure["label"])
        self.assertEqual("国际", azure["region"])
        self.assertEqual("openai_responses", azure["api_style"])
        self.assertEqual("azure_api_key", azure["auth_style"])
        self.assertEqual("部署名称", azure["model_field_label"])
        self.assertEqual("disabled", azure["model_discovery"])
        self.assertEqual([], azure["models"])
        self.assertEqual(
            "https://YOUR-RESOURCE.openai.azure.com/openai/v1",
            azure["default_base_url"],
        )
        self.assertIn("learn.microsoft.com", azure["docs_url"])
        self.assertNotIn("api-version", azure["default_base_url"])

    def test_remote_model_discovery_is_an_explicit_verified_allowlist(self) -> None:
        enabled = {spec.id for spec in PROVIDER_SPECS if spec.model_discovery != "disabled"}
        self.assertEqual(
            {
                "deepseek",
                "openai",
                "anthropic",
                "xai",
                "mistral",
                "groq",
                "openrouter",
                "siliconflow",
                "ollama",
                "lm_studio",
                "custom",
            },
            enabled,
        )
        by_id = {spec.id: spec for spec in PROVIDER_SPECS}
        self.assertEqual("anthropic_models", by_id["anthropic"].model_discovery)
        self.assertEqual("disabled", by_id["google_gemini"].model_discovery)
        self.assertEqual("disabled", by_id["azure_openai"].model_discovery)

    def test_every_preset_can_be_normalized_with_a_model_and_url(self) -> None:
        for spec in PROVIDER_SPECS:
            raw = {
                "provider": spec.id,
                "base_url": spec.default_base_url or "https://models.example.com/v1",
                "model": spec.default_model or "custom-model-1",
            }
            normalized = normalize_ai_settings(raw)
            self.assertEqual(spec.id, normalized["provider"])
            self.assertIsInstance(normalized["timeout_seconds"], int)

    def test_remote_http_and_custom_loopback_are_rejected(self) -> None:
        with self.assertRaisesRegex(AIProviderConfigError, "公网模型接口必须使用 HTTPS"):
            normalize_ai_settings(
                {"provider": "custom", "base_url": "http://models.example.com/v1", "model": "model-1"}
            )
        with self.assertRaisesRegex(AIProviderConfigError, "不能指向本机"):
            normalize_ai_settings(
                {"provider": "custom", "base_url": "https://localhost:8080/v1", "model": "model-1"}
            )

    def test_only_local_providers_accept_explicit_loopback_literals(self) -> None:
        ollama = normalize_ai_settings(
            {"provider": "ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "qwen3:8b"}
        )
        lm_studio = normalize_ai_settings(
            {"provider": "lm_studio", "base_url": "http://[::1]:1234/v1", "model": "local-model"}
        )
        self.assertEqual("http://127.0.0.1:11434/v1", ollama["base_url"])
        self.assertEqual("http://[::1]:1234/v1", lm_studio["base_url"])

        for unsafe_url in (
            "http://localhost:11434/v1",
            "http://192.168.1.10:11434/v1",
            "https://models.example.com/v1",
        ):
            with self.subTest(url=unsafe_url), self.assertRaisesRegex(
                AIProviderConfigError, "仅允许明确的回环 IP"
            ):
                normalize_ai_settings(
                    {"provider": "ollama", "base_url": unsafe_url, "model": "qwen3:8b"}
                )

    def test_public_providers_reject_unsafe_literal_ip_targets(self) -> None:
        for unsafe_url in (
            "https://127.0.0.1/v1",
            "https://[::1]/v1",
            "https://10.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://0.0.0.0/v1",
            "https://224.0.0.1/v1",
        ):
            with self.subTest(url=unsafe_url), self.assertRaisesRegex(
                AIProviderConfigError, "不能指向"
            ):
                normalize_ai_settings(
                    {"provider": "custom", "base_url": unsafe_url, "model": "model-1"}
                )

        public_literal = normalize_ai_settings(
            {"provider": "custom", "base_url": "https://8.8.8.8/v1", "model": "model-1"}
        )
        self.assertEqual("https://8.8.8.8/v1", public_literal["base_url"])

    def test_base_url_is_canonical_without_collapsing_distinct_endpoints(self) -> None:
        equivalent = (
            "HTTPS://BÜCHER.Example.:443/v1/",
            "https://bücher.example。:443/v1",
            "https://xn--bcher-kva.example/v1",
        )
        normalized = [
            normalize_ai_settings(
                {"provider": "custom", "base_url": url, "model": "model-1"}
            )["base_url"]
            for url in equivalent
        ]
        self.assertEqual(
            ["https://xn--bcher-kva.example/v1"] * 3,
            normalized,
        )

        ipv6 = normalize_ai_settings(
            {
                "provider": "lm_studio",
                "base_url": "HTTP://[0:0:0:0:0:0:0:1]:80/v1/",
                "model": "local-model",
            }
        )
        self.assertEqual("http://[::1]/v1", ipv6["base_url"])

        distinct = {
            normalize_ai_settings(
                {"provider": "custom", "base_url": url, "model": "model-1"}
            )["base_url"]
            for url in (
                "https://models.example.com/v1",
                "https://models.example.com/v2",
                "https://models.example.com:8443/v1",
            )
        }
        self.assertEqual(3, len(distinct))

    def test_query_credentials_and_invalid_model_are_rejected(self) -> None:
        with self.assertRaises(AIProviderConfigError):
            normalize_ai_settings(
                {"provider": "custom", "base_url": "https://models.example.com/v1?key=secret", "model": "model-1"}
            )
        with self.assertRaises(AIProviderConfigError):
            normalize_ai_settings(
                {"provider": "custom", "base_url": "https://models.example.com/v1", "model": "bad model"}
            )


if __name__ == "__main__":
    unittest.main()
