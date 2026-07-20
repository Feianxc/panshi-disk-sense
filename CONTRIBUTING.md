# 参与贡献

感谢改进盘识。

1. Fork 仓库并创建功能分支；
2. 不要提交真实扫描报告、个人路径、账号 ID、API Key 或本机 `settings.json`；
3. 新增目录规则时同时提供证据、置信度、风险和测试；
4. 不得仅凭目录名把个人/业务数据降为 Low；
5. 运行全部测试后再提交 Pull Request。

```powershell
python -m compileall -q backend tests
node --check frontend/app.js
python -m unittest discover -s tests -v
```
