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
- **可回滚设计**：候选先生成 Preview，低风险内容只允许隔离，不直接永久删除；
- **近期文件保护**：最近 7 天有变化、时间未知或扫描不完整的目录只提示，不执行；Preview 与执行前都会重新核验；
- **大盘优化**：`os.scandir`、O(n) 聚合、双盘受控并行、搜索防抖和分批渲染；
- **隐私边界**：不读取文件内容，不把完整路径或文件名列表发送给 AI。

## 直接使用 EXE

在 GitHub 的 [Releases](https://github.com/Feianxc/panshi-disk-sense/releases) 下载：

Release 页面会显示中文标签“盘识 v1.0.0 · Windows x64 单文件版”，对应下载文件：

`Panshi-v1.0.0-windows-x64.exe`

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
release\盘识-v1.0.0-windows-x64.exe
release\盘识-v1.0.0-windows-x64.exe.sha256.txt
```

## 它如何判断目录

盘识按以下优先级解释目录：

1. 用户自定义规则；
2. 本地中文知识库；
3. Windows 卸载注册表；
4. 微信等可验证目录结构；
5. 保守路径启发式；
6. 可选 DeepSeek 辅助。

AI 结果只能补充解释，不能把目录变成可执行清理项。证据不足时必须显示“用途待确认”并保持 High。

如需标记自己的业务目录，可参考 `data/user_labels.example.json`，把规则写入本地数据目录的 `user_labels.json`。

## DeepSeek 可选配置

DeepSeek 默认关闭。若需启用，请编辑本地 `settings.json`：

1. 设置 `credential_file` 为本机密钥 TXT 文件；
2. 将 `ai.enabled` 改为 `true`；
3. 重新启动盘识。

密钥不会写入报告、网页或日志。请勿把本地 `settings.json`、扫描报告或密钥文件提交到 GitHub。

## 安全边界

- 不自动处理 Windows、Program Files、ProgramData、Recovery、微信、项目目录、Codex 会话和 Git 数据；
- `cleanup.execution_enabled` 缺失或为 `false` 时拒绝执行；
- Preview 含阻塞项时整张票据不可执行；
- 重启后加载的历史报告只能查看，必须重新扫描才能生成 Preview；
- 最近 7 天有变化、时间未知或扫描不完整的候选不能执行；
- Preview 后来源目录发生变化时，执行会立即拒绝；
- 同盘隔离不会虚报可释放空间；
- 不绕过 Windows 权限、UAC 或系统保护目录。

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
├─ backend/                 扫描、语义、建议、Preview 与本地 API
├─ frontend/                原生 HTML/CSS/JavaScript 界面
├─ data/                    默认知识库和安全配置
├─ tests/                   自动化测试
├─ panshi.py                EXE 入口
├─ build-exe.ps1            Windows 构建脚本
└─ run-disk-sense.cmd       源码双击入口
```

## 贡献

欢迎提交目录知识规则、软件识别、安全测试和界面改进。请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 开源协议

[MIT License](LICENSE)
