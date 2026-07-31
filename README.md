# 盘识 Disk Sense

> 看懂空间，再决定清理。

盘识是一款开源、Windows 本地运行的磁盘空间分析与清理建议工具。它把 `xwechat_files`、`GPUCache`、`SoftwareDistribution` 等技术目录翻译成易懂的中文，并同时展示判断依据、可信度、风险和正确处理方式。

![License](https://img.shields.io/badge/license-MIT-0f766e)
![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-2563eb)
![Python](https://img.shields.io/badge/Python-3.10%2B-f59e0b)

## 特点

- **中文目录解释**：显示“它是什么、属于谁、为什么这样判断”；
- **本地优先**：扫描、规则匹配和报告均保存在本机；
- **默认只读**：清理执行和 AI 均默认关闭；
- **风险分层**：Low / Medium / High 与执行权限相互独立；
- **可恢复设计**：候选先生成清理预览，低风险内容只允许隔离，不直接永久删除；
- **证据与 AI 分轨**：本地判断和 AI 补充分别保存、分别展示，AI 不覆盖本地中文名称、风险或处理结论；
- **一次性安全预览**：可执行项必须带本地策略编号和 7 项安全签条，Preview 正确确认后即失效，不能重复使用；
- **近期文件保护**：最近 7 天有变化、时间未知或扫描不完整的目录只提示，不执行；清理预览与执行前都会重新核验；
- **可恢复事务记录**：第一项移动前写入受保护的执行清单，逐文件记录状态；中断、部分完成和部分恢复不会冒充成功；
- **大盘优化**：`os.scandir`、O(n) 聚合、双盘受控并行、搜索防抖和分批渲染；
- **隐私边界**：不读取文件内容，不把完整路径或文件名列表发送给 AI。

## 直接使用 EXE

在 GitHub 的 [Releases](https://github.com/Feianxc/panshi-disk-sense/releases) 下载：

Release 页面会显示中文标签“盘识 v1.2.2 · Windows x64 单文件版”，对应下载文件：

`Panshi-v1.2.2-windows-x64.exe`

GitHub 会清理发布资产文件名中的非 ASCII 字符，因此公开下载名使用 `Panshi`；本地构建产物和中文项目目录仍使用“盘识”。

双击后会启动仅监听 `127.0.0.1` 的本地服务并打开浏览器。关闭 EXE 的命令窗口即可停止服务。

EXE 首次运行会在以下目录创建可写配置与报告：

```text
%LOCALAPPDATA%\盘识\data
```

可通过环境变量 `DISK_SENSE_HOME` 改用其他数据目录。

## 从源码运行

要求：Windows 10/11、PowerShell 7、Python 3.10 或更高版本。

```powershell
./run-disk-sense.ps1
```

也可以双击 `run-disk-sense.cmd`。CMD 启动器保持纯 ASCII，中文逻辑由 PowerShell 7 处理。

## 构建 EXE

安装构建依赖：

```powershell
python -m pip install -r requirements-build.txt
```

构建：

```powershell
./build-exe.ps1
```

版本号只在 `backend/version.py` 维护；构建脚本会同步 EXE 文件名、Windows 版本资源、API 健康检查和 GitHub Release。

产物：

```text
release\盘识-v1.2.2-windows-x64.exe
release\盘识-v1.2.2-windows-x64.exe.sha256.txt
```

## 它如何判断目录

盘识按以下优先级解释目录：

1. 用户自定义规则；
2. 本地中文知识库；
3. Windows 卸载注册表；
4. 微信等可验证目录结构；
5. 保守路径启发式；
6. 可选 AI 大模型辅助。

AI 结果只能补充解释，不能把目录变成可执行清理项。证据不足时必须显示“用途待确认”并保持 High。

如需标记自己的业务目录，可参考 `data/user_labels.example.json`，把规则写入本地数据目录的 `user_labels.json`。

## AI 大模型可选配置

AI 大模型解释默认关闭。若需使用，在“设置 → AI 大模型解释”中完成：

1. 选择模型服务商；
2. 选择或直接填写模型 ID；
3. 填写 API Key，点击“保存并测试”；
4. 需要时手动点击“刷新可用模型”，或继续使用自定义模型 ID；
5. 测试通过后开启 AI 大模型解释；开关会作为本机偏好保存，模型仍只在你逐项请求解释时调用。

内置 20 个连接入口（含自定义接口），覆盖 DeepSeek、通义千问、GLM、Kimi、豆包、文心、混元、MiniMax、OpenAI、Azure OpenAI v1、Claude、Gemini、Grok、Mistral、OpenRouter、Ollama 等。模型 ID 不是硬编码白名单，可以随服务商更新自行填写；其他 OpenAI 兼容服务可使用“自定义接口”。API 地址和隐私操作收在高级区域，普通使用不需要理解温度、Token 或协议细节。详见 [AI 模型兼容说明](docs/AI_MODEL_PROVIDERS.md)。

API Key 使用 Windows DPAPI 加密，并绑定当前 Windows 用户及实际接口地址；修改接口地址后不会把旧密钥静默发送到新地址。密钥不会写入公开设置、扫描报告、网页状态或日志。旧版 DeepSeek TXT 密钥只保留兼容读取能力，不再是推荐配置方式。

“刷新可用模型”只在用户点击时使用已保存连接请求模型目录，不携带磁盘目录信息，不会自动切换当前模型。Azure OpenAI v1 使用部署名称，不通过推理密钥自动读取部署列表。

每次模型请求都会重新解析并检查全部 IPv4/IPv6 结果；公网接口只允许全局 HTTPS 地址，本机 Ollama / LM Studio 只允许明确的回环 IP。连接会固定到本次已核验的数值 IP，同时保留原主机名用于 TLS SNI、证书校验和 `Host`，并拒绝重定向及环境代理，避免 DNS 二次解析把请求带到私网。必须依赖企业代理的网络目前无法使用外部模型。

## 安全边界

- 不自动处理 Windows、Program Files、ProgramData、Recovery、微信、项目目录、Codex 会话和 Git 数据；
- `cleanup.execution_enabled` 缺失或为 `false` 时拒绝执行；
- 清理预览含阻塞项时整批不可执行；
- 重启后加载的历史报告只能查看，必须重新扫描才能生成清理预览；
- 最近 7 天有变化、时间未知或扫描不完整的候选不能执行；
- 清理预览后来源目录发生变化时，执行会立即拒绝；
- 即使位于低风险缓存，个人文档、工程文件、数据库、密钥、脚本、压缩包和备份也会逐文件跳过；
- Preview 是当前会话的一次性票据；同一盘识进程内的隔离执行和恢复共用文件操作锁；
- Preview 绑定卷/文件身份、大小和纳秒时间；逐文件移动前再次校验身份与 SHA-256；
- 隔离清单使用独立随机 HMAC 密钥，Windows 下由当前用户 DPAPI 保护；旧版无签名记录只能查看；
- 历史页区分准备中、执行中断、部分完成、恢复中断、部分恢复、已恢复和完整性异常；
- 隔离、恢复和暂存文件提升均采用目标已存在即拒绝的无覆盖语义；显式恢复会用 SHA-256 对账已完成但尚未记账的中断状态；
- 检测到管理员权限时，隔离执行和恢复会强制保持只读；
- 同盘隔离不会虚报可释放空间；
- 不绕过 Windows 权限、UAC 或系统保护目录。

当前文件操作锁只覆盖单个盘识进程；跨盘复制只验证主数据流大小与 SHA-256，尚不能承诺完整保留 NTFS ACL、ADS、EFS、稀疏属性或硬链接语义。启动时会只读标记中断记录，安全收口仍需用户显式点击恢复；最终文件变化点也尚未使用 Windows 文件句柄绑定 File ID。详见安全文档中的残余边界。

详见 [PRIVACY.md](PRIVACY.md) 和 [SECURITY.md](SECURITY.md)。

## 测试

```powershell
python -m compileall -q backend tests
node --check frontend/app.js
python -m unittest discover -s tests -v
./packaging/smoke-test-exe.ps1
```

## 项目结构

```text
盘识-磁盘空间分析工具/
├─ backend/                 扫描、语义、建议、清理预览与本地 API
├─ frontend/                原生 HTML/CSS/JavaScript 界面
├─ data/                    默认知识库和安全配置
├─ docs/                    AI 模型兼容说明
├─ tests/                   自动化测试
├─ panshi.py                EXE 入口
├─ build-exe.ps1            Windows 构建脚本
└─ run-disk-sense.cmd       源码双击入口
```

## 贡献

欢迎提交目录知识规则、软件识别、安全测试和界面改进。请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 开源协议

[MIT License](LICENSE)
