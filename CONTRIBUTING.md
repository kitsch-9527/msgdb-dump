# 参与开发

在 Windows 上从仓库根目录运行以下命令。Go 根据 go.mod 和 go.sum 下载依赖。注册表采集和部分 DLL 测试需要 Windows；特定系统组件或语言包缺失时，相关测试可能跳过。

```powershell
go build -mod=readonly -o msgdb-dump.exe ./cmd/msgdb-dump
go vet ./...
go test ./...
```

使用 gofmt 格式化修改过的 Go 文件。导出标识符的注释从名称开始，写明用途、返回值或平台限制。涉及二进制偏移、变体匹配以及 SQL 列类型时，说明约束的来源。例如，Windows keywords 是无符号 64 位掩码，SQLite 中用十进制文本存储以保留最高位。

## 选择测试环境

命令的标准入口是 `./cmd/msgdb-dump`。根目录的入口兼容已有的 `go build .` 和安装脚本。命令行实现位于 `internal/cli`，已有库包继续使用原有导入路径。[包职责与数据流](docs/architecture.md)

Linux 可运行 `go test ./pe ./crim ./schema`。完整采集包依赖 Windows API，请在 Windows 上执行上面的全套测试。普通交叉编译可检查 Windows 目标的编译错误。XP 产物由 Windows XP 工作流使用固定工具链构建，通过 PE 头检查后在托管 Windows 上启动；XP 采集行为需要在目标系统上验证。

## 验证数据库兼容性

变更 DDL、语言选择或写库逻辑时，请更新对应测试和[格式说明](docs/schema.md)。在 Linux 或 Windows 上并排检出 msgdb-dump 和 evtx-tools，从本目录执行：

```sh
python ../evtx-tools/ci/test-msgdb.py .
```

测试会创建临时数据库，再用 evtx-tools 验证 EVTX 记录的中英文输出。提交跨仓改动时，两个分支使用相同名称；CI 找不到对端同名分支时会检出 main。

## 报告问题

请提供 Windows 版本与架构、命令、LCID、提供程序名称、事件 ID，以及预期和实际结果。对于消息库兼容性问题，请附 evtx-tools info 输出的 schema 版本。优先使用可复现的最小样本，并移除日志中的主机名和账号信息。
