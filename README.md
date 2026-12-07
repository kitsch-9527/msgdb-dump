# msgdb-dump

Windows 事件日志中的记录通常只保存事件 ID 和参数。要在另一台机器上显示完整消息，还需要来源系统安装的模板和语言资源。msgdb-dump 是负责采集这些资源的 Go 工具：它读取提供程序注册信息和 PE 文件，将消息变体、参数映射及本地化文本写入一个 SQLite 文件，供离线分析时复用。[配套解析器 evtx-tools](https://github.com/kitsch-9527/evtx-tools)

## 在 Windows 上导出消息库

安装 Go 1.25 或更高版本，从当前源码根目录在 PowerShell 中运行：

```powershell
go build -mod=readonly -o msgdb-dump.exe ./cmd/msgdb-dump
.\msgdb-dump.exe --out-dir .\messages --lang 1033,2052
```

1033 表示英语，2052 表示简体中文。语言覆盖取决于机器上安装的资源。完成时，终端的 `[done]` 行会给出 `hotech-msg-*.db` 的路径。再次导出同一 Windows 版本会重建同名数据库；要比较两次采集，请分别指定输出目录。

若只关心部分事件源，可加 `--providers "Microsoft-Windows-Kernel-*"`。全部参数及补充目录的适用范围见[命令参考](docs/cli.md)。运行 `.\msgdb-dump.exe -h` 可查看其他参数。

## Windows XP 支持

Windows XP（32 位）使用专用版本 `msgdb-dump-xp.exe`。将可执行文件复制到采集机后，在命令提示符中运行，无需安装 Go：

```cmd
msgdb-dump-xp.exe --out-dir messages --lang 1033,2052
```

下文的标准 Go 构建用于现代 Windows。XP 版需要兼容 NT 5.1 的 Go 运行时和依赖；仅设置 `GOARCH=386` 无法保证兼容。Windows XP 工作流从当前源码使用固定版本的 [goxp 工具链](https://github.com/9072997/goxp/blob/d4d73080f2beb5f3a8b96673771a2fab3a8dda40/README-XP.md) 构建专用版。CI 检查生成文件的 i386、PE32 和子系统版本 5.1，并在托管 Windows 上运行 `-h`。可从对应 Actions 运行下载 `msgdb-dump-xp` 构建产物。实际采集仍需在 XP 上验证。[参考项目的 XP 构建说明](https://github.com/kitsch-9527/winir-toolbox/blob/main/docs/xp-build.md)

## 验证结果

安装 evtx-tools 后，用刚生成的数据库检查版本及提供程序数量，再解析日志。以下命令假设输出目录中只有本次生成的一份库。

```powershell
$db = (Get-ChildItem .\messages\hotech-msg-*.db).FullName
evtx-tools info $db
evtx-tools parse System.evtx --msg-db $db --lang en-US -o events.db
```

当前输出格式为 **schema v9**。单文件包含消息变体、参数引用、值映射和来源信息。表及查询示例见[消息库格式](docs/schema.md)。

## 开发

从注册表发现、PE/MUI 读取到 SQLite 写入的完整路径见[项目原理与代码导航](docs/architecture.md)。采集流程位于 [dump](dump/)，PE 资源读取位于 [pe](pe/)，Windows 事件清单的二进制解析位于 [crim](crim/)。两个项目的联动测试会使用生产写库函数创建样本数据库，并验证真实日志的中英文渲染结果。开发命令、测试范围和问题报告要求见[贡献指南](CONTRIBUTING.md)。

## 许可

本项目采用 [MIT 许可证](LICENSE)。
