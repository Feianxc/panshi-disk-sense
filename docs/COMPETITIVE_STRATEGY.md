# 盘识竞品研究与产品路线

> 基线日期：2026-07-23
> 状态：持续维护
> 目标：吸收同类产品的优秀做法，同时保持盘识“本地证据负责决策，AI 只补充解释”的安全边界。

## 1. 产品定位

盘识不是“把文件树交给 AI，让模型决定删什么”的工具。它面向不熟悉 Windows 技术目录的用户，先回答三个更基础的问题：

1. 这个目录是什么、属于谁；
2. 这个判断来自哪条本地规则或可验证证据；
3. 为什么现在只能保留、建议从软件内处理，或者允许进入可恢复隔离。

盘识的长期定位是：

> **本地证据驱动的磁盘决策与恢复系统。**

其中“识别把握”“处理风险”“执行权限”是三个独立概念。AI 可以补充“它可能是什么”，但无权回答“工具能不能处理”。

## 2. 固定研究基线

本次研究绑定以下公开提交，避免把后续变化误写成当前事实：

| 项目 | 固定提交 | 主要观察范围 |
|---|---|---|
| [DiskRookie](https://github.com/LSTM-Kirigaya/DiskRookie) | [`517c30fb64113355092b0c8cd703d69ebf9ff59e`](https://github.com/LSTM-Kirigaya/DiskRookie/tree/517c30fb64113355092b0c8cd703d69ebf9ff59e) | AI 设置、模型发现、批量处理、删除与云迁移 |
| [ai-disk-cleaner](https://github.com/vudsen/ai-disk-cleaner) | [`b7c684b7c78f734ca8af10604a9e8a931a6edc9c`](https://github.com/vudsen/ai-disk-cleaner/tree/b7c684b7c78f734ca8af10604a9e8a931a6edc9c) | 按需文件树查询、LLM 工具调用、清理和迁移 |
| [Trove AI File Manager](https://github.com/BilGameDev/Trove-AI-File-Manager) | [`f335a12cc13fa530bd05f0d87f90e956d64527c5`](https://github.com/BilGameDev/Trove-AI-File-Manager/tree/f335a12cc13fa530bd05f0d87f90e956d64527c5) | NTFS 扫描、自然语言筛选、删除风险审查、原生 Windows 界面 |
| [惜盘](https://github.com/LinbinGess/xipan-disk-keeper) | [`2e8368c81d8f9057f3d84cda14fb8bee97a74aa6`](https://github.com/LinbinGess/xipan-disk-keeper/tree/2e8368c81d8f9057f3d84cda14fb8bee97a74aa6) | 本地分类、安全规则、一次性计划与执行前复核 |

### 验证边界

本次结论来自固定提交的源码和公开文档静态审阅。没有统一硬件上的性能对比，也没有执行竞品 EXE、真实删除、云迁移或全厂商模型连通性测试。因此：

- “支持”表示固定提交中存在相应公开代码、配置或界面，不等于完整运行态验收；
- “未见”不表示其他分支或未来版本一定不存在；
- 盘识只借鉴公开产品思想和安全方法，不复制竞品源码、提示词、界面素材或品牌资产。

## 3. 关键事实

### 3.1 DiskRookie

值得吸收：

- 多服务商和自定义连接；
- 手动模型、自定义模型与 `/models` 模型发现；
- 高级设置渐进披露；
- 批量筛选、选中数量和总量反馈。

必须拒绝：

- 把完整路径、大小和修改时间直接交给模型；
- 让模型给出 `delete` / `move` 并直接进入执行；
- 永久删除替代可恢复隔离；
- 云端上传成功后默认删除源文件；
- 将 API Key 或 OAuth Token 保存到普通 JSON。

核验入口：

- [服务商与模型发现](https://github.com/LSTM-Kirigaya/DiskRookie/blob/517c30fb64113355092b0c8cd703d69ebf9ff59e/apps/desktop/frontend/src/services/ai.ts)
- [AI 设置](https://github.com/LSTM-Kirigaya/DiskRookie/blob/517c30fb64113355092b0c8cd703d69ebf9ff59e/apps/desktop/frontend/src/components/AISettings.tsx)
- [AI 分析动作](https://github.com/LSTM-Kirigaya/DiskRookie/blob/517c30fb64113355092b0c8cd703d69ebf9ff59e/apps/desktop/frontend/src/services/ai-analysis.ts)
- [删除命令](https://github.com/LSTM-Kirigaya/DiskRookie/blob/517c30fb64113355092b0c8cd703d69ebf9ff59e/apps/desktop/src-tauri/src/commands/delete.rs)

### 3.2 ai-disk-cleaner

值得吸收：

- 本地扫描一次、建立索引，再按需查询直接子项；
- Top-K 优先和渐进式下钻，而不是一次铺开所有节点；
- 严格 JSON Schema 的结构化结果；
- 迁移过程的分阶段进度与失败补偿思路。

必须拒绝：

- 让 LLM 调用工具直接创建垃圾候选；
- 把真实文件或目录名称逐步反馈给远端模型；
- 风险只作为展示标签、执行端不重新校验；
- `os.RemoveAll` 永久删除；
- 复制后未完成完整性校验就删除源并创建软链接；
- 明文保存并回显 API Key。

核验入口：

- [扫描器](https://github.com/vudsen/ai-disk-cleaner/blob/b7c684b7c78f734ca8af10604a9e8a931a6edc9c/backend/service/scanner/scan.go)
- [LLM 工具](https://github.com/vudsen/ai-disk-cleaner/blob/b7c684b7c78f734ca8af10604a9e8a931a6edc9c/backend/service/analyzer/tools.go)
- [清理执行](https://github.com/vudsen/ai-disk-cleaner/blob/b7c684b7c78f734ca8af10604a9e8a931a6edc9c/backend/service/cleaner/cleaner.go)
- [迁移执行](https://github.com/vudsen/ai-disk-cleaner/blob/b7c684b7c78f734ca8af10604a9e8a931a6edc9c/backend/service/migration/migration.go)

### 3.3 Trove AI File Manager

值得吸收：

- 自然语言先编译成受限查询结构，再由本地扫描结果执行；
- 对关键词、扩展名、数量、排序和结果上限做确定性校验；
- 风险、结论、依据、下一步和来源组成的短审查卡；
- AI 只给“打开所在位置”，不直接删除或移动。

必须拒绝：

- 云端审查上传完整路径；
- 让模型返回的 `Low` 直接成为最终风险；
- 仅凭路径含 `cache`、`temp` 或 `logs` 就判断低风险；
- 整个应用长期以管理员权限运行；
- 回显已保存密钥和逐键保存。

核验入口：

- [AI 查询提示结构](https://github.com/BilGameDev/Trove-AI-File-Manager/blob/f335a12cc13fa530bd05f0d87f90e956d64527c5/src/SmartFind.AI/Prompts/AIQueryPromptBuilder.cs)
- [查询校验](https://github.com/BilGameDev/Trove-AI-File-Manager/blob/f335a12cc13fa530bd05f0d87f90e956d64527c5/src/SmartFind.AI/Validation/AISearchQueryValidator.cs)
- [本地筛选执行](https://github.com/BilGameDev/Trove-AI-File-Manager/blob/f335a12cc13fa530bd05f0d87f90e956d64527c5/src/SmartFind.App.WinUI/ViewModels/AskAIViewModel.cs)
- [删除安全审查](https://github.com/BilGameDev/Trove-AI-File-Manager/blob/f335a12cc13fa530bd05f0d87f90e956d64527c5/src/SmartFind.App.WinUI/Services/DeletionSafetyAdvisor.cs)

Trove 固定提交根目录未见明确开源许可证，按未明确授权处理：只能研究行为，不能复制其源码或素材。

### 3.4 惜盘

值得吸收：

- 扫描与执行权限分离；
- 清理前签发一次性计划；
- 执行时逐项复核文件状态；
- 保护个人文档、存档、备份、符号链接和联接；
- 失败和跳过原因本地留痕。

盘识应保留自己的更强能力：

- 本地规则、注册表、结构证据、置信度和中文解释；
- 历史报告与当前会话隔离；
- 最近文件保护；
- AI 不能降低风险或授权清理；
- 自有隔离清单、批次恢复、不覆盖新文件；
- 同盘隔离不虚报释放空间。

核验入口：

- [安全规则](https://github.com/LinbinGess/xipan-disk-keeper/blob/2e8368c81d8f9057f3d84cda14fb8bee97a74aa6/src/main/safety-rules.js)
- [计划执行](https://github.com/LinbinGess/xipan-disk-keeper/blob/2e8368c81d8f9057f3d84cda14fb8bee97a74aa6/src/main/plan-worker.js)
- [本地分类](https://github.com/LinbinGess/xipan-disk-keeper/blob/2e8368c81d8f9057f3d84cda14fb8bee97a74aa6/src/main/classifier.js)

## 4. Adopt / Adapt / Reject

| 能力 | 决策 | 盘识的实现方式 |
|---|---|---|
| 服务商预设、模型选择、连接测试 | Adopt | 继续使用独立协议适配；密钥用 Windows DPAPI，永不回显 |
| 手动刷新模型列表 | Adopt | 仅用户点击触发；有响应和数量上限；失败后继续手填；绝不自动换模型 |
| 批量选择与总量反馈 | Adopt | 批量按钮只生成清理预览，不直接执行 |
| 一次性计划和执行前复核 | Adopt | Preview 是一次性能力票据；执行前重新核验且可恢复隔离 |
| 敏感文件类型保护 | Adopt | 即使位于低风险缓存内，个人资料、工程文件、密钥、数据库和脚本仍跳过 |
| 自然语言筛选 | Adapt | 只生成白名单查询条件并在本地报告上执行，不生成文件动作 |
| 原生 NTFS 高速扫描 | Adapt | 先建立统一基准；普通权限可回退；不得牺牲重解析点保护 |
| 迁移建议 | Adapt | 先只给正确入口、目标空间和检查清单；AI 不决定来源、目标或执行 |
| 本地磁盘迁移 | Adapt | 未来必须“复制 → 校验 → 保留源 → 用户确认 → 再隔离源” |
| Windows 回收站 | Adapt | 可作为未来选项，但不替换盘识批次清单和恢复模型 |
| OAuth 与云盘 | Later | 必须有正式第三方授权、DPAPI、完整性验证、断点恢复和撤销能力 |
| 温度、最大 Token | Later | 保守默认；如开放只进入高级设置，不增加普通用户负担 |
| LLM 自由遍历完整文件树 | Reject | AI 输入保持最小化，只处理本地规则无法解释的项 |
| LLM 直接创建删除/迁移候选 | Reject | AI 只能写补充解释，不能写执行授权 |
| AI 置信度降低风险 | Reject | AI 置信度只表示文本推测，不能证明文件可再生或已备份 |
| 默认管理员运行 | Reject | 权限不足显示扫描不完整；不通过提权扩大处理范围 |
| 默认永久删除 | Reject | 只有本地策略授权的低风险项才可先进入可恢复隔离 |

## 5. 盘识安全不变量

以下规则不是可选设置：

1. **本地证据优先。** 用户规则、本地知识库、注册表和可验证结构先于 AI。
2. **AI 不覆盖本地判断。** `local_semantic` 与 `ai_assist` 分轨保存和展示。
3. **解释权与执行权分离。** 只有本地策略可以签发 `action_authorization`。
4. **AI 永远是高风险补充。** 任意 AI 返回值都必须 `risk=High`、`execution_eligible=false`。
5. **数据最小化。** 不发送完整路径、文件名列表、文件内容、用户名或 API Key；末级目录名仍可能敏感，发送前必须可预览并逐项确认。
6. **不完整即失败关闭。** 权限不足、时间未知、近期变化、重解析点、来源变化或检查缺失均不得执行。
7. **系统和个人资料硬保护。** Windows、程序目录、用户文档、工作区、项目、聊天记录、数据库和备份不能自动处理。
8. **历史报告只读。** 服务重启后必须重新扫描，旧建议不能直接签发新 Preview。
9. **Preview 一次性且有时效。** 正确确认后在移动任何文件前原子消费，不能重放。
10. **默认可恢复。** 只隔离，不默认永久删除；恢复不得覆盖已有同名文件。
11. **不虚报收益。** 同盘隔离预计释放量为零，跨盘隔离只表示占用转移。
12. **密钥绑定端点。** 服务商、协议或 API 地址变化后，旧密钥不能被静默发送到新地址。
13. **模型请求有边界。** 禁止跨来源重定向；成功、错误、模型列表和缓存都有硬上限。
14. **普通权限运行。** 盘识不请求、不推荐、不依赖管理员权限。
15. **网络目标必须可证明。** 每次请求校验全部 DNS 结果并固定 IP 连接；保留 TLS 主机名校验，不跟随重定向、不继承环境代理。
16. **先记账再移动。** 第一项源文件变化前存在受保护写前清单，逐文件状态和内容摘要可用于中断后的人工恢复。
17. **历史状态不伪成功。** `partial`、`rollback_partial` 和完整性异常必须独立展示，旧版无签名记录不能自动恢复。

## 6. 产品路线

### Now：建立可解释决策底座

- 本地判断与 AI 补充双轨展示；
- 执行授权改为机器字段和稳定本地策略编号，不再依赖说明文字；
- 清理预览展示结构化“安全签条”；
- Preview 一次性消费、过期和重启清理；
- 低风险缓存内仍逐文件保护个人资料、工程文件、凭据、数据库、脚本和备份；
- 手动读取账号可用模型，失败回退静态建议和手工输入；
- 连接状态分开显示“密钥已保存”和“本次连接已验证”。
- 自定义模型接口增加 DNS/IP/重定向/代理防护；隔离执行增加写前清单、文件身份摘要、逐文件 SHA-256 和可继续的部分恢复。

### Next：增加只读决策能力

- “记住这个目录”，让用户确认的中文名称在下次扫描复用，但不产生清理权限；
- 上次与本次扫描的增长排行，只解释空间去向，不生成清理候选；
- 自然语言转为受限查询结构，并在本地报告上执行；
- 迁移建议与官方入口，不直接搬动文件；
- 多个具名自定义模型连接，配置可导出但不含密钥。

### Later：在恢复能力成熟后扩展

- 本地磁盘安全迁移执行器；
- 渐进式重复文件检测；
- 可选原生高速扫描器；
- 回收站、云盘和正式 OAuth 连接；
- 规则包签名、导入和更新。

## 7. 认知负载约束

新增能力不能把盘识变成技术说明书：

- 目录列表只显示中文名称、短路径、大小和处理结论；
- 本地判断、AI 补充和完整证据放在详情抽屉；
- AI 补充不得抢占本地结论的视觉层级；
- 安全签条默认只显示短状态，技术快照折叠；
- 内置服务商的 API 地址进入高级设置；
- 普通用户不需要理解 Temperature、Token 或协议名称；
- 模型目录失败时直接告诉用户“仍可手动填写”；
- 迁移功能在完整执行契约建立前，不显示危险的一键搬家按钮。

## 8. 许可与独立实现

| 项目 | 固定提交下的许可观察 | 盘识边界 |
|---|---|---|
| DiskRookie | Apache-2.0 | 当前只研究公开行为；若未来复用代码，必须满足许可证与 NOTICE 要求 |
| ai-disk-cleaner | MIT | 当前不复制实现；直接复用时保留原版权和许可文本 |
| Trove | 固定提交未见明确许可证 | 按未授权处理，不复制源码、界面、提示词或资产 |
| 惜盘 | MIT | 当前独立实现；直接复用时保留原版权和许可文本 |

盘识后续功能必须基于自身数据契约、安全不变量和测试独立实现。许可证可能随项目更新而变化；任何未来代码引入都必须按实际引用提交重新核验。

## 9. 成功标准

盘识不以“AI 找出了多少垃圾”作为主要指标，更合适的指标是：

- 本地解释覆盖率和证据可追溯率；
- AI 请求中完整路径、文件名和密钥泄露次数为零；
- AI 结果获得执行资格的次数为零；
- 安全检查缺失时误执行次数为零；
- Preview 重放成功次数为零；
- 来源变化被执行前复核阻止的比例；
- 隔离恢复成功率；
- 同盘隔离空间估算误导次数为零；
- 用户不阅读长篇技术说明也能理解“为什么能处理或为什么不能处理”。

盘识的产品承诺是：

> **每个中文名称都有来源，每个处理建议都有边界，每个执行动作都有本地证据，每次改变都可以核验和恢复。**
