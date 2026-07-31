# AI 模型兼容说明

盘识采用“服务商预设 + 模型 ID 自由输入 + 自定义兼容接口”，而不是把不断变化的模型名称写死。下拉框负责填入正确的接口和鉴权方式；模型 ID 始终可以手动修改。

截至 2026-07-23，19 个非自定义预设的官方文档入口均已重新核对；加上自定义 OpenAI 兼容接口，共提供 20 个连接入口。DeepSeek 的 `deepseek-v4-flash` 模型目录与文本调用于 2026-07-31 完成实测；具体模型权限仍以各账号控制台为准。

## 内置连接预设

| 区域 | 服务商 | 接口方式 | 默认模型或填写方式 | 官方文档 |
|---|---|---|---|---|
| 国内 | DeepSeek | OpenAI Chat | `deepseek-v4-flash` | [文档](https://api-docs.deepseek.com/) |
| 国内 | 阿里云百炼 / 通义千问 | OpenAI Chat | `qwen-plus` | [文档](https://help.aliyun.com/zh/model-studio/compatibility-of-openai-with-dashscope) |
| 国内 | 智谱 AI / GLM | OpenAI Chat | `glm-4-flash` | [文档](https://docs.bigmodel.cn/cn/guide/develop/openai/introduction) |
| 国内 | 月之暗面 / Kimi | OpenAI Chat | `moonshot-v1-8k` | [文档](https://platform.kimi.com/docs/api/chat) |
| 国内 | 火山引擎方舟 / 豆包 | OpenAI Chat | 填写推理接入点 ID | [文档](https://www.volcengine.com/docs/82379/1330626) |
| 国内 | 百度千帆 / 文心 | OpenAI Chat | `ernie-4.0-turbo-8k` | [文档](https://cloud.baidu.com/doc/qianfan/index.html) |
| 国内 | 腾讯混元 | OpenAI Chat | `hunyuan-turbos-latest` | [文档](https://cloud.tencent.com/document/product/1729/111007) |
| 国内 | MiniMax | OpenAI Chat | `MiniMax-Text-01` | [文档](https://platform.minimaxi.com/document/ChatCompletion%20v2) |
| 国内 | SiliconFlow | OpenAI Chat | `Qwen/Qwen3-8B` | [文档](https://docs.siliconflow.cn/cn/api-reference/chat-completions/chat-completions) |
| 国际 | OpenAI | Responses | `gpt-4.1-mini` | [文档](https://developers.openai.com/api/docs/api-reference/responses) |
| 国际 | Azure OpenAI v1 | Responses + `api-key` | 填写 Azure 部署名称 | [文档](https://learn.microsoft.com/en-us/azure/foundry/openai/api-version-lifecycle) |
| 国际 | Anthropic / Claude | Messages | `claude-sonnet-4-5` | [文档](https://platform.claude.com/docs/en/api/messages) |
| 国际 | Google / Gemini | OpenAI Chat 兼容 | `gemini-2.5-flash` | [文档](https://ai.google.dev/gemini-api/docs/openai) |
| 国际 | xAI / Grok | OpenAI Chat | `grok-3-mini` | [文档](https://docs.x.ai/developers/rest-api-reference/inference/chat) |
| 国际 | Mistral AI | OpenAI Chat | `mistral-small-latest` | [文档](https://docs.mistral.ai/api/) |
| 国际 | Groq | OpenAI Chat | 填写账号当前可用模型 ID | [文档](https://console.groq.com/docs/openai) |
| 国际 | OpenRouter | OpenAI Chat | `openai/gpt-4.1-mini` | [文档](https://openrouter.ai/docs/api-reference/overview) |
| 本地 | Ollama | OpenAI Chat 兼容 | `qwen3:8b` | [文档](https://docs.ollama.com/api/openai-compatibility) |
| 本地 | LM Studio | OpenAI Chat 兼容 | 填写本机已加载模型 ID | [文档](https://lmstudio.ai/docs/developer/openai-compat) |
| 自定义 | OpenAI 兼容接口 | OpenAI Chat | 自定义 | 由接口提供方说明 |

模型上下架、账号权限和区域可用性由服务商控制。表中的模型只是可编辑建议，不代表账号一定有权限；服务商更新后直接填写新模型 ID 即可，无需等待盘识发版。

## 手动读取可用模型

- 只有用户点击“刷新可用模型”时才会联网，不会在打开设置页时自动请求；
- 请求只使用已经保存的服务商、API 地址和本机加密密钥，不接受网页临时传入地址、请求头或 API Key；
- 当前已核验远程目录的服务包括 DeepSeek、OpenAI、Anthropic、xAI、Mistral、Groq、OpenRouter、SiliconFlow、Ollama、LM Studio 和自定义 OpenAI 兼容接口；
- 不支持远程目录的服务继续显示内置建议并允许手动填写；Azure OpenAI v1 也保持手填部署名称；
- 模型 ID 会校验、去重、排序，最多显示 500 项；0、1 或多项都保持数组合同；
- 刷新失败不会清空当前模型，也不会自动改用其他服务商或模型；
- 模型目录响应有 1 MiB 上限，所有 30x 重定向均拒绝；每次请求重新核验 DNS 并直连本次通过检查的 IP。

模型出现在目录中，只表示账号当前可见，不代表它一定适合文本生成。只有“保存并测试”使用虚构样本成功后，界面才显示“本次已验证”。密钥已保存和模型列表已读取都不等同于连接成功。

## Azure OpenAI v1

- API 地址填写 `https://{resource}.openai.azure.com/openai/v1`；
- 模型字段填写 Azure 控制台中的**部署名称**；
- 鉴权使用 `api-key` 请求头，推理路径为 `/responses`；
- v1 接口不需要填写日期型 `api-version`；
- 盘识不使用推理 API Key 调用 Azure 管理面，因此不会自动读取部署列表。

## 自定义接口规则

- 填写 API 根地址，例如 `https://models.example.com/v1`；盘识会追加 `/chat/completions`。
- 远程地址必须使用 HTTPS；公网主机的全部 A/AAAA 结果都必须是全局地址，混入任意私网、回环、链路本地、保留或元数据地址即拒绝。
- Ollama / LM Studio 的 HTTP 只允许明确的 `127.0.0.0/8` 或 `::1` 字面 IP；不接受 `localhost`、局域网 IP 或任意域名。
- 地址不能含账号、密码、查询参数或 URL 片段。
- 模型 ID 可包含字母、数字、点、横线、下划线、斜杠、冒号和 `@`。
- Azure OpenAI v1 已提供原生 Responses 适配；旧式日期型 Azure API、AWS Bedrock、Google Vertex AI 等需要额外部署路径、签名或服务账号的企业接口目前没有原生鉴权适配，可通过企业自建的 OpenAI 兼容网关连接。
- 连接固定到已核验 IP，并以原 hostname 完成 SNI、证书和 `Host` 校验；系统 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 不生效。需要企业代理的环境属于当前已知不兼容项。

## 密钥与清理边界

- 每个服务商单独保存 API Key；内置服务商使用非默认地址时也按规范化 API 地址分槽，避免切换接口时误用旧密钥。
- API Key 使用 Windows DPAPI 加密，只能由当前 Windows 用户读取。
- 页面和 API 只返回“已配置 / 未配置”，不会返回密钥正文。
- AI 只在逐项确认后接收最小化的目录末级名称和聚合特征；末级名称仍可能包含公司、客户、项目或姓名。结果固定为高风险，不能生成可执行清理授权。
