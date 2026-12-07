# msgdb-dump

Windows 事件日志中的记录通常只保存事件 ID 和参数。要在另一台机器上显示完整消息，还需要来源系统安装的模板和语言资源。msgdb-dump 是负责采集这些资源的 Go 工具：它读取提供程序注册信息和 PE 文件，将消息变体、参数映射及本地化文本写入一个 SQLite 文件，供离线分析时复用。[配套解析器 evtx-tools](https://github.com/kitsch-9527/evtx-tools)

## Windows XP 支持

Windows XP（32 位）使用专用版本 `msgdb-dump-xp.exe`。将可执行文件复制到采集机后，在命令提示符中运行，无需安装 Go：

```cmd
msgdb-dump-xp.exe --out-dir messages --lang 1033,2052
```

下文的标准 Go 构建用于现代 Windows。XP 版需要兼容 NT 5.1 的 Go 运行时和依赖；仅设置 `GOARCH=386` 无法保证兼容。Windows XP 工作流从当前源码使用固定版本的 [goxp 工具链](https://github.com/9072997/goxp/blob/d4d73080f2beb5f3a8b96673771a2fab3a8dda40/README-XP.md) 构建专用版。CI 检查生成文件的 i386、PE32 和子系统版本 5.1，并在托管 Windows 上运行 `-h`。可从对应 Actions 运行下载 `msgdb-dump-xp` 构建产物。实际采集仍需在 XP 上验证。[参考项目的 XP 构建说明](https://github.com/kitsch-9527/winir-toolbox/blob/main/docs/xp-build.md)

## 从一个消息 ID 看实现

假设同一个 DLL 在英语和中文资源中都定义了消息 42。只按消息 ID 存储会丢失其中一种语言。项目在两个阶段保留这个区别：

1. **读资源时保留语言。** PE 读取器按资源语言 ID 分开收集消息表。测试在内存中构造一份双语 DLL，给同一个 ID 写入 `Network` 和 `网络`，再检查提取结果。[双语资源测试](pe/messages_per_lang_live_test.go)
2. **写库时保留变体。** SQLite 的变体键同时包含提供程序、语言和事件描述符。写入器批量绑定模板与参数，并将无符号 64 位的 keywords 掩码存为十进制文本，保留其最高位。[写入实现](dump/writer_variants.go) · [数据库格式](docs/schema.md)

## 在 Windows 上导出消息库

安装 Go 1.25 或更高版本，从当前源码根目录在 PowerShell 中运行：

```powershell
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
