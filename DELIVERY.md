# msgdb-dump — 交付文档

## 项目概述

`msgdb-dump` 是 Rust `hotech-evtx-dumper` crate 的 Go 实现版本。它从 Windows 注册表中枚举 ETW 提供程序，从其提供程序 DLL（RT_MESSAGETABLE + WEVT_TEMPLATE CRIM 块 + MUI 伴生文件）中提取事件消息模板和元数据，并将结果写入符合 hotech-msg schema v4 格式的 SQLite 数据库。

不指定参数时，默认提取英语+中文 (1033,2052)，输出到可执行文件同级目录。

主要用途是为 `hotech-analyzer-gui` EVTX 查看器填充消息数据库，供其在事件日志显示期间查询 `%%N` 参数引用、LEVL/KEYW 块名称和 VMAP/BMAP 值映射。

次要目标是 Windows XP 32-bit 兼容性：构建目标为 `GOARCH=386` 且 `CGO_ENABLED=0`，使用 `modernc.org/sqlite`（纯 Go，无 MSVC 运行时依赖）。

## 架构

项目遵循与 Rust 参考实现相同的模块化结构，包含四个包和一个 CLI 入口：

```
main.go                    CLI 入口（使用 flag 标准库）
crim/                      CRIM 二进制格式解析器（零外部依赖）
pe/                        PE 资源目录遍历 + 消息表提取
schema/                    SQLite 模式 DDL + 批量写入辅助
dump/                      注册表扫描器、MUI 解析、按 DLL 提取、管道编排
handoffs/plan.md           原始实现计划
```

## CLI 参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--out-dir` | 可执行文件同级目录 | 输出目录 |
| `--lang` | `1033,2052`（英语+中文） | 语言 LCID 列表，逗号分隔 |
| `--providers` | 空（全部） | Glob 模式过滤提供程序 |
| `--split-dlls` | 关闭 | 生成按 DLL 拆分的数据库 |
| `--update` | 关闭 | 更新现有数据库 |
| `--with-welm` | 无 | WELM 种子数据库路径 |

## 管道（run_dump）

```
注册表扫描（EventLog + WINEVT 发布者）
  → 提供程序过滤（glob 模式匹配）
    → 按唯一 DLL 分组
      → 逐 DLL 顺序提取（ExtractSingleDLL）
        → 从 ParameterMessageFile 提取参数消息
        → PE 提取（RT_MESSAGETABLE + 版本 + CRIM 块）
        → 针对其他语言查找 MUI 伴生文件
        → CRIM 丰富化（LEVL/KEYW/TASK/OPCO 元数据）
        → CRIM+MUI 回退（DLL 仅有 WEVT_TEMPLATE 而无 RT_MESSAGETABLE 时）
      → 构建 DllGroup 数组
      → 收集 parameter_refs + value_maps
    → 创建系统数据库（单事务、延迟索引、ANALYZE）
    → 导入 WELM 种子数据
    → 写入 parameter_refs 表
    → 写入 value_maps 表
    → 可选：写入按 DLL 拆分的数据库
```

### 关键设计决策

1. **顺序提取（无并行）** — 保持 KISS 原则。Rust 版本使用 `rayon::par_iter` 跨 DLL 并行提取 PE。Go 版本逐 DLL 顺序处理。如有需要，后续可添加 `errgroup` 或 `sync.WaitGroup`。

2. **构建标签门控** — 所有依赖注册表的代码位于 `run_windows.go` / `scanner.go`，带有 `//go:build windows`。非 Windows 存根位于 `run_default.go`，运行时返回错误。

3. **SQL 转义** — 单引号加倍，用于安全嵌入多行 VALUES 语句（批量插入不使用参数化查询）。已显式测试 SQL 注入防御。

4. **wcorefx 复用** — PE 节头解析委托给 `wcorefx/pe`（已存在）。资源目录遍历、消息表解析和版本提取在 `pe/` 中本地实现。

## 包映射

### `crim/` — CRIM 二进制格式解析器

```
crim.go       CRIM 头部、EVNT、TASK、OPCO、LEVL、KEYW、VMAP、BMAP、TTBL 解析器
              ProviderData 结构体、ParseProviderData（完整 WEVT 元素分发）
              readCRIMString（CRIM 前缀 UTF-16LE 字符串读取器）
guid.go       NormalizeGUID、GUIDBytesToString
```

除标准库（`encoding/binary`、`fmt`）外无其他依赖。

### `pe/` — PE 资源目录和消息表提取

```
pe.go         ExtractAllFromPE：一次性打开 PE，提取消息 + 版本 + CRIM 块
              openPEWithSections、resolveRVA（通过 wcorefx/pe 节头）
resource.go   PE 资源目录树遍历（三级：类型 → 名称 → 语言）
              GetResourceByTypeID、GetResourceByTypeName、enumerateLanguageDir
msgtable.go   ParseMessageTable：MESSAGE_RESOURCE_DATA 二进制格式
version.go    PEVersion：从 RT_VERSION 资源提取 VS_FIXEDFILEINFO
wevt.go       ParseWEVTTemplate：XML 风格 WEVT_TEMPLATE 解析器，UTF-8/UTF-16LE
```

依赖 `wcorefx/pe` 提供节头迭代。资源遍历为独立实现。

### `schema/` — SQLite 模式和写入辅助

```
v4.go         SchemaV4DDL（6 张表）、SchemaV4Indexes（3 个索引）、BulkInsertPragmas
```

依赖 `modernc.org/sqlite`。无 Go 逻辑；纯 DDL 常量。

INSERT 辅助函数和数据库创建函数位于 `dump/writer_sys.go` 和 `dump/writer_dll.go`（不在 `schema/` 中）。

### `dump/` — 提取、注册表扫描、管道编排

```
types.go             PeMessage、ProviderInfo、DllGroup、OsInfo、DLLResult 结构体
                     SystemDBFilename、DLLDBFilename
run.go               DumpArgs、SystemDBFilename、DLLDBFilename
run_windows.go       RunDump（完整管道）、GetOSInfo、importWELMSeed
                     writeParamRefs、writeValueMaps、writeDLLDBs
run_default.go       非 Windows 存根（构建标签门控）
scanner.go           EnumETWProviders、scanEventLog、scanWINEVTPublishers
scanner_test.go      Windows 门控集成测试
mui.go               FindMUICompanion、FindAllMUICompanions、LCIDToLangCode、LangCodeToLCID
mui_test.go          MUI 解析测试
extractor.go         ExtractSingleDLL、extractMUICRIMFromBlobs、enrichFromCRIM
                     buildPeMessages、dedupPeMessages、resolveKeywords、GlobMatch
extractor_test.go    测试辅助、合成数据测试、真实 DLL Windows 测试
writer_sys.go        CreateSystemDB、InsertParameterRef、InsertValueMap
                     insertDLLEntry、insertProvidersBatch、insertDLLMessagesBatch
                     insertSystemMetadata、SQL 转义辅助
writer_sys_test.go   13 个测试函数（系统数据库往返、多语言、SQL 注入等）
writer_dll.go        CreateDLLDB、MergeDLLMessages
writer_dll_test.go   6 个测试函数（DLL 数据库模式、参数、合并、幂等性）
```

依赖：
- `golang.org/x/sys/windows/registry` — Windows 注册表枚举
- `wcorefx/reg` — 带 WoW64 标志的注册表键打开
- `wcorefx/fs` — WoW64 文件系统重定向（NormalizePath）
- `modernc.org/sqlite` — 嵌入式 SQLite

## 各包测试统计

| 包 | 测试函数 | 说明 |
|---------|---------------|-------|
| `crim` | 15 | 全部使用合成数据，跨平台 |
| `pe` | 28 | 25 个合成数据 + 3 个 Windows 门控真实 DLL 测试 |
| `schema` | 5 | 全部字符串/模式匹配，不打开数据库 |
| `dump` | 42 | 26 个跨平台 + 16 个 Windows 门控（`//go:build windows` 构建标签） |
| **总计** | **90** | |

Windows 门控测试涵盖：真实 adtschema.dll 提取、真实 system-events.dll CRIM+MUI、注册表枚举、实际 Windows 上的 MUI 伴生文件解析。

## 使用示例

```bash
# 默认运行：提取英语+中文到当前目录
msgdb-dump

# 指定输出目录
msgdb-dump --out-dir D:\msgdb

# 仅英语，过滤提供程序
msgdb-dump --lang 1033 --providers "*Security*"
```

## XP 32-bit 构建说明

```bash
# 前置条件：Go 1.20+（任意主机操作系统）
# wcorefx 依赖必须位于 ../wcorefx（go.mod 中使用相对路径 replace）

cd E:/Code/go/msgdb-dump

# 交叉编译 Windows XP 32-bit
GOARCH=386 GOOS=windows CGO_ENABLED=0 go build -ldflags="-s -w" -o msgdb-dump.exe .

# 验证二进制文件无 CGo 依赖
go tool nm msgdb-dump.exe 2>&1 | grep -i "cgo\|C\.\_"

# 在 XP SP3+ 上运行（需要 kernel32.dll、advapi32.dll，通过 golang.org/x/sys）
# 无需 MSVC 运行时 — 纯 Go 二进制。
```

XP 兼容性的关键保障：
- `modernc.org/sqlite` — 纯 Go，无 CGo，无 MSVC 运行时依赖
- `CGO_ENABLED=0` — 强制使用纯 Go 网络和系统调用层
- `golang.org/x/sys` — 通过 `golang.org/x/sys/windows` 绑定 Windows API（支持 XP SP3+）
- `wcorefx/reg` 配合 `KEY_WOW64_64KEY` — 处理 64-bit Windows 上 32-bit 进程的 WoW64 注册表访问

## 与 Rust 导出器的差异

| 领域 | Rust（hotech-evtx-dumper） | Go（msgdb-dump） |
|------|--------------------------|-----------------|
| **并行性** | Rayon 并行 DLL 提取 | 顺序提取（串行） |
| **PE 解析** | `pelite` crate | `wcorefx/pe` + 本地资源遍历 |
| **SQLite 驱动** | `rusqlite`（通过 libsqlite3 的 CGo） | `modernc.org/sqlite`（纯 Go） |
| **REG_EXPAND_SZ** | `windows-rs` | `expandWindowsVars` + `golang.org/x/sys` |
| **批量插入** | `rusqlite` 预处理语句 + 分块执行 | 多行 VALUES + `escapeSQL` |
| **错误处理** | `anyhow` / 结构化错误 | `error` 返回 + `fmt.Errorf` 附加上下文 |
| **平台门控** | 按函数条件编译 | `//go:build windows` 按文件 + runtime.GOOS 防护 |
| **WoW64 文件访问** | 原生 Windows API | `wcorefx/fs.NormalizePath` |
| **测试方法** | 合成数据 + `#[cfg(windows)]` 真实 DLL 测试 | `t.Skip` 非 Windows + 构建标签，相同模式 |

### 功能对等

- [x] CRIM 二进制解析（全部 10 种块类型：EVNT、TASK、OPCO、LEVL、KEYW、VMAP、BMAP、TTBL、WEVT、CRIM 头部）
- [x] PE 资源目录遍历（类型 ID + 命名类型）
- [x] RT_MESSAGETABLE 解析（UTF-16LE + ANSI）
- [x] PE 版本提取（VS_FIXEDFILEINFO）
- [x] WEVT_TEMPLATE XML 解析（UTF-8 + UTF-16LE）
- [x] 注册表提供程序枚举（EventLog + WINEVT 发布者）
- [x] MUI 伴生文件解析
- [x] 仅事件清单 DLL 的 CRIM+MUI 回退
- [x] LEVL/KEYW/TASK/OPCO 元数据丰富化
- [x] VMAP/BMAP 值映射提取
- [x] 从 ParameterMessageFile 提取 %%N 参数引用
- [x] 系统数据库 schema v4（6 张表、3 个索引）
- [x] 按 DLL 拆分数据库并支持多语言合并
- [x] WELM 种子数据导入
- [x] Glob 提供程序过滤
- [x] 从注册表获取操作系统信息
- [x] 按（名称、dll_path）去重，按 DLL 路径对 dll_entries 去重

## 已知限制

1. **无并行提取** — Rust 版本使用 rayon 并行处理约 2500 个 DLL。此 Go 版本顺序处理。在典型系统上，这会增加 30-60 秒的总运行时间。后续可通过 `errgroup`（golang.org/x/sync/errgroup）添加并行性，无需更改管道结构。

2. ~~**无 ANSI 代码页转换**~~ ✅ 已修复 — `ParseMessageTable` 中 ANSI 条目自动检测编码：先尝试 UTF-8，失败则用 GBK 解码（`golang.org/x/text/encoding/simplifiedchinese`），兜底回退原始字节。

3. ~~**无 BOM 的 UTF-16LE 检测**~~ ✅ 已修复 — `ParseWEVTTemplate` 通过检测偶数位 NUL 字节识别无 BOM 的 UTF-16LE 数据，避免误判为 UTF-8。

4. **SQL 注入面** — 多行 VALUES 语句使用手动 `escapeSQL`（单引号加倍）而非参数化查询。这是为批量插入性能而做。`escapeSQL` 函数已针对注入尝试进行了显式测试。

5. **语言覆盖有限** — `LangMap` 仅包含 5 种语言（en-US、zh-CN、zh-TW、ja-JP、ko-KR）。添加更多语言需在 `dump/mui.go` 中添加条目。

6. **`--update` 无增量逻辑** — `--update` 标志接受但当前从头重新创建数据库。尚未实现真正的增量更新（跳过已处理的 DLL）。

7. ~~**注册表 WoW64 重定向**~~ ✅ 已修复 — 32-bit 二进制通过 `KEY_WOW64_64KEY` 读取 64-bit 注册表视图，同时使用 `wcorefx/fs.NormalizePath` 修复 WoW64 文件系统重定向（`System32→Sysnative`），确保 DLL 路径正确解析。

## 依赖

| Go 模块 | 版本 | 用途 |
|-----------|---------|---------|
| `modernc.org/sqlite` | v1.31.0 | 纯 Go 嵌入式 SQLite（无 CGo，XP 兼容） |
| `golang.org/x/sys` | v0.44.0 | Windows 注册表 API 绑定 |
| `github.com/kitsch-9527/wcorefx` | （本地） | PE 节头解析、带 WoW64 标志的注册表打开、WoW64 文件系统重定向 |

**传递依赖**（来自 `modernc.org/sqlite`）：`dustin/go-humanize`、`google/uuid`、`hashicorp/golang-lru/v2`、`mattn/go-isatty`、`ncruces/go-strftime`、`remyoudompheng/bigfft` 以及 `modernc.org/*` 子包（gc/v3、libc、mathutil、memory、opt、strutil、token）。全部为纯 Go。

**使用的 wcorefx API：**

| API | 位置 | 用途 |
|-----|----------|---------|
| `pe.OpenReader` | `wcorefx/pe` | 解析 PE 头部，获取节头 |
| `pe.ImageSectionHeader` | `wcorefx/pe` | 用于 RVA 解析的节迭代 |
| `reg.OpenKeyWithFlags` | `wcorefx/reg` | WoW64 感知的注册表键打开 |
| `fs.NormalizePath` | `wcorefx/fs` | WoW64 文件系统重定向（System32 → Sysnative） |
