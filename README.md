# msgdb-dump

从 Windows 注册表、事件消息 DLL 及其 MUI 语言资源中提取消息模板，生成一个 SQLite 消息库。[evtx-tools](https://github.com/kitsch-9527/evtx-tools) 使用这个库把 EVTX 记录渲染为可读消息。一份库可以包含多种语言和同一事件 ID 的多个变体。

## 在 Windows 上导出消息库

安装 Go 1.25 或更高版本，在 PowerShell 中运行：

```powershell
git clone https://github.com/kitsch-9527/msgdb-dump.git
cd msgdb-dump
go build -mod=readonly -o msgdb-dump.exe .
.\msgdb-dump.exe --out-dir .\messages --lang 1033,2052
```

1033 表示英语，2052 表示简体中文。语言覆盖取决于机器上安装的资源。完成时，终端的 `[done]` 行会给出 `hotech-msg-*.db` 的路径。再次导出同一 Windows 版本会重建同名数据库；要比较两次采集，请分别指定输出目录。

若只关心部分事件源，可加 `--providers "Microsoft-Windows-Kernel-*"`。使用 `--import-dll <目录>` 可补充其他机器上的消息资源。运行 `.\msgdb-dump.exe -h` 可查看其他参数。

## 验证结果

安装 evtx-tools 后，用刚生成的数据库检查版本及提供程序数量，再解析日志。以下命令假设输出目录中只有本次生成的一份库。

```powershell
$db = (Get-ChildItem .\messages\hotech-msg-*.db).FullName
evtx-tools info $db
evtx-tools parse System.evtx --msg-db $db --lang en-US -o events.db
```

当前输出格式为 **schema v9**。单文件包含消息变体、参数引用、值映射和来源信息。表及查询示例见[消息库格式](docs/schema.md)。

## 开发

采集流程位于 [dump](dump/)，PE 资源读取位于 [pe](pe/)，Windows 事件清单的二进制解析位于 [crim](crim/)。两个项目的联动测试会使用生产写库函数创建样本数据库，并验证真实日志的中英文渲染结果。开发命令、测试范围和问题报告要求见[贡献指南](CONTRIBUTING.md)。

## 许可

本项目采用 [MIT 许可证](LICENSE)。
