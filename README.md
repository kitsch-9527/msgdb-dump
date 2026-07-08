# msgdb-dump

Windows ETW 提供程序消息数据库导出工具。从 Windows 消息 DLL 中提取事件消息模板、CRIM 元数据和参数引用，写入便携式 SQLite 数据库（hotech-msg 格式，schema v4）。

Rust `hotech-evtx-dumper` crate 的 Go 移植版本，通过 `GOARCH=386` + `modernc.org/sqlite`（纯 Go，无 CGo）实现 Windows XP 32-bit 兼容。

## 构建

```bash
# 标准 64-bit 构建
go build -o msgdb-dump.exe .

# Windows XP 32-bit（无 CGo，纯 Go SQLite）
GOARCH=386 GOOS=windows CGO_ENABLED=0 go build -ldflags="-s -w" -o msgdb-dump.exe .
```

## 使用

```bash
# 默认：提取英语+中文到可执行文件同级目录
msgdb-dump

# 指定输出目录
msgdb-dump --out-dir ./output

# 单英语
msgdb-dump --lang 1033

# 按提供程序名称 glob 过滤
msgdb-dump --providers "*Security*"

# 导入 WELM 种子数据
msgdb-dump --with-welm ./welm.db

# 生成按 DLL 拆分的数据库
msgdb-dump --split-dlls

# 选项参考
msgdb-dump --help
```

## 输出

```
./  （默认：可执行文件同级目录）
  hotech-msg-Windows_11_Pro-24H2-22631.1.db   # 系统级消息数据库（英语+中文）
  dlldb/                                        # 按 DLL 拆分的数据库（启用 --split-dlls 时）
    adtschema.1033.10.0.22621.1.db
    ...
```

## 依赖

- `modernc.org/sqlite` — 纯 Go SQLite（无 CGo，XP 兼容）
- `golang.org/x/sys` — Windows 注册表访问
- `github.com/kitsch-9527/wcorefx` — PE 解析辅助、注册表封装、WoW64 文件系统重定向
