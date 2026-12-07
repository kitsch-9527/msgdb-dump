# 消息库格式 v9

一次采集写入一个 SQLite 文件。读取方先在 metadata 中检查 schema_version，再按提供程序、语言及事件描述符查找消息变体。新数据库的列、约束和索引由 [schema/schema.go](../schema/schema.go) 定义。

| 表 | 内容 |
| --- | --- |
| dll_entries | 消息资源 DLL 的路径、名称和文件版本 |
| providers | 提供程序名称、GUID、通道及所属 DLL |
| provider_message_variants | 本地化消息模板、事件描述符、消息资源 ID 和参数描述 |
| metadata | schema 版本、系统版本、语言列表及生成时间 |
| parameter_refs | 提供程序和语言对应的 `%%N` 参数文本 |
| value_maps | 按语言保存的枚举值及位掩码显示文本 |
| param_value_maps | 事件参数与映射表之间的关联 |
| eventlog_sources | 采集到的已注册事件源 |
| param_types | 事件参数的输入和输出类型，用于渲染显示值 |

同一 event_id 可对应多个版本、语言或描述符。仅按事件 ID 查询时应保留多条结果。keywords 列以十进制文本保存无符号 64 位掩码。

## 检查一个消息库

```sql
SELECT key, value FROM metadata
WHERE key IN ('schema_version', 'langs', 'created_at');

SELECT provider_name, lang, event_id, version, message_identifier, message
FROM provider_message_variants
WHERE provider_name = 'Service Control Manager' AND event_id = 7036
ORDER BY lang, version, message_identifier;
```

第一条查询的 schema_version 应为 9。第二条查询的结果取决于导出时选择的提供程序和可用的语言资源。升级旧数据库时，应在来源主机上重新导出，然后将新文件传给 evtx-tools。
