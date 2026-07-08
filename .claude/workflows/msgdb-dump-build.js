export const meta = {
  name: 'msgdb-dump-build',
  description: 'Build msgdb-dump Go project with XP 32-bit target',
  phases: [
    { title: 'Plan', detail: 'Generate implementation spec' },
    { title: 'CRIM', detail: 'Complete CRIM package with TDD' },
    { title: 'PE', detail: 'PE resource and message table parser with TDD' },
    { title: 'Writer', detail: 'SQLite v4 schema writer with TDD' },
    { title: 'Dump', detail: 'Registry scan and extraction orchestration' },
    { title: 'CLI', detail: 'CLI entry point' },
    { title: 'Verify', detail: 'Build with nt51 toolchain' },
    { title: 'Review', detail: 'Code review all modules' },
    { title: 'Delivery', detail: 'Delivery documentation' },
  ],
}

var PROJ = 'E:\\Code\\go\\msgdb-dump'
var WC = 'E:\\Code\\go\\wcorefx'
var RUST = 'E:\\Code\\rust\\hotech-analyzer-gui\\crates\\hotech-evtx'

// -- Phase 1: Plan -----------------------------------------------------------
phase('Plan')
log('Analyzing Rust dumper and generating plan...')

await agent('Analyze the Rust dumper at ' + RUST + '/hotech-evtx-dumper/src/. Read extractor.rs, scanner.rs, writer_sys.rs, writer_dll.rs, mui_helper.rs. Also read ' + RUST + '/hotech-evtx/src/cmd_dump.rs. Generate a detailed implementation plan for msgdb-dump (Go rewrite). Save plan to ' + PROJ + '/handoffs/plan.md. Each phase must cover: exact function signatures, test cases, Rust reference functions, dependencies. DO NOT write code. Only the plan.', {
  label: 'Generate plan',
  phase: 'Plan',
})

// -- Phase 2: CRIM completion -------------------------------------------------
phase('CRIM')
log('Completing CRIM package with ProviderData and TTBL...')

await agent('Read the plan at ' + PROJ + '/handoffs/plan.md (CRIM section). Read existing code at ' + PROJ + '/crim/crim.go and ' + PROJ + '/crim/crim_test.go. Read Rust reference ' + RUST + '/hotech-evtx-dumper/src/extractor.rs lines 325-470 for parse_crim_provider_data and lines 927-1068 for parse_template_table. Implement using TDD: 1) ParseTTBLBlock test + implementation. The TTBL block has TEMP entries with item descriptors. Each TEMP has signature(4)+size(4)+item_desc_count(4)+item_name_count(4)+items_offset(4). Each item descriptor is 20 bytes, name offset at bytes 16-19. Names are CRIM-encoded UTF-16LE strings. 2) ProviderData struct matching Rust CrimProviderData. 3) ParseProviderData(data, guid) function that walks CRIM header, finds matching provider GUID, navigates WEVT block, dispatches element descriptors. Run tests after each function: go test ./crim/. jj commit -m "feat(crim): complete ProviderData and TTBL parser"', {
  label: 'Complete CRIM with TDD',
  phase: 'CRIM',
})

// -- Phase 3: PE package ------------------------------------------------------
phase('PE')
log('Implementing PE resource and message table parser...')

await agent('Read plan at ' + PROJ + '/handoffs/plan.md (PE section). Create ' + PROJ + '/pe/ package with TDD. Read Rust reference ' + RUST + '/hotech-evtx-dumper/src/extractor.rs lines 1074-1186 (parse_message_resource_data). PE resource tree: 3 levels (Type/Name/Language). IMAGE_RESOURCE_DIRECTORY: 16 byte header + N*8 byte entries. Data entry: OffsetToData(u32) + Size(u32). MESSAGE_RESOURCE_DATA: number_of_blocks(u32) + blocks with low_id/high_id/entries_offset + entries with length/flags/text. Flags & 1 = UTF-16LE else ANSI. Text: null-terminated, no whitespace strip. Functions: ParseResourceDirectory(peData, typeID) ParseResourceByName(peData, typeName) ParseMessageTable(data) PEVersion(peData) RVAtoOffset(peData, rva). All offline binary parsing, no Windows API. Tests use synthetic data. Run: go test ./pe/ jj commit -m "feat(pe): resource directory and message table parser"', {
  label: 'Implement PE package',
  phase: 'PE',
})

// -- Phase 4: SQLite writer ---------------------------------------------------
phase('Writer')
log('Implementing SQLite v4 writer...')

await agent('Read plan at ' + PROJ + '/handoffs/plan.md (Writer section). Read Rust reference ' + RUST + '/hotech-evtx-dumper/src/writer_sys.rs and writer_dll.rs. Create ' + PROJ + '/schema/v4.go with DDL constants for 6 tables: dll_entries, providers, dll_messages, metadata, parameter_refs, value_maps. Create ' + PROJ + '/dump/types.go with ProviderInfo, OsInfo, PeMessage, DllGroup, DllResult structs. Create ' + PROJ + '/dump/writer_sys.go with CreateSystemDB (single transaction, batch inserts, deferred indexes, PRAGMAs). Create ' + PROJ + '/dump/writer_dll.go with CreateDLLDB and MergeDLLMessages. Use modernc.org/sqlite. Rust v4 schema DDL: dll_entries(dll_id primary key autoincrement, dll_name, dll_path unique, pe_version), providers(provider_name primary key, guid, channel, dll_id), dll_messages(dll_id, lang, event_id, message, level, task, opcode, keywords, parameters, level_name, keywords_name), metadata(key primary key, value), parameter_refs(provider_name, param_id, message, lang), value_maps(provider_name, map_name, entry_value, display_name, is_bitmap). PRAGMAs: synchronous=OFF, journal_mode=MEMORY, page_size=65536, cache_size=-64000. TDD: test schema creation, roundtrip insert, multi-lang. Run: go test ./schema/ ./dump/ jj commit -m "feat(schema): v4 writer and types"', {
  label: 'Implement SQLite writer',
  phase: 'Writer',
})

// -- Phase 5: Dump orchestration ----------------------------------------------
phase('Dump')
log('Implementing registry scanner and extraction...')

await agent('Read plan at ' + PROJ + '/handoffs/plan.md (Dump section). Read Rust ' + RUST + '/hotech-evtx-dumper/src/scanner.rs and mui_helper.rs. Create ' + PROJ + '/dump/scanner.go: EnumETWProviders() scanning HKLM\\SYSTEM\\...\\EventLog and HKLM\\SOFTWARE\\...\\WINEVT using wcorefx/reg. Expand env vars via wcorefx/internal/winapi.ExpandEnvVars. Use KEY_WOW64_64KEY for SOFTWARE on 32-bit. Dedup by (name, dll_path). Create ' + PROJ + '/dump/mui.go: FindMUICompanion, langCode/lcid conversion. Use wcorefx/fs.NormalizePath for WoW64. Create ' + PROJ + '/dump/extractor.go: ExtractSingleDLL reads PE bytes, calls pe.ParseResourceDirectory + pe.ParseMessageTable for messages, pe.ParseResourceByName + crim.ParseProviderData for CRIM data, merges CRIM metadata into messages, tries MUI companions, handles ParameterMessageFile for %%N. Tests use synthetic data. On Windows can add real DLL tests. Run: go build ./dump/ jj commit -m "feat(dump): scanner, MUI, and extraction"', {
  label: 'Implement dump orchestration',
  phase: 'Dump',
})

// -- Phase 6: CLI -------------------------------------------------------------
phase('CLI')
log('Implementing CLI entry point...')

await agent('Read plan at ' + PROJ + '/handoffs/plan.md (CLI section). Read Rust ' + RUST + '/hotech-evtx/src/cmd_dump.rs lines 56-358. Create ' + PROJ + '/main.go with flag.Parse for: --out-dir (required), --lang (default "1033"), --split-dlls (bool), --providers (string), --with-welm (string), --update (bool). Call dump pipeline: EnumETWProviders, group by DLL path, extract per DLL via par_iter or sequential (start sequential, KISS), create system DB, import WELM, write param_refs and value_maps, optionally write per-DLL DBs. Print progress messages like "[info]" prefix. Use Go stdlib flag package. No external CLI deps. Run: go build . jj commit -m "feat(cli): main entry point"', {
  label: 'Implement CLI',
  phase: 'CLI',
})

// -- Phase 7: Verify build ----------------------------------------------------
phase('Verify')
log('Building with nt51 XP 32-bit toolchain...')

await agent('Build the Go project at ' + PROJ + ' with the nt51 XP toolchain: cd ' + PROJ + '; $env:GO111MODULE="on"; $env:GOROOT="$env:USERPROFILE\\sdk\\go1.20-nt51\\go"; & "$env:USERPROFILE\\sdk\\go1.20-nt51\\go\\bin\\go.exe" build -o msgdb-dump-xp.exe . Report success or fix any compilation errors (missing imports, unused vars, Go version compatibility with modernc.org/sqlite). If compilation fails, read the errors, fix them, rebuild. Report final binary path and size.', {
  label: 'Build with nt51',
  phase: 'Verify',
})

// -- Phase 8: Review ----------------------------------------------------------
phase('Review')
log('Code review all modules...')

await agent('Read ALL Go source files in ' + PROJ + '/crim/, ' + PROJ + '/pe/, ' + PROJ + '/schema/, ' + PROJ + '/dump/, and main.go. Also read _test.go files. Review for: 1) Correctness - does each parser match Rust behavior? GUID matching (uppercase, no braces), CRIM string decoding (4-byte prefix UTF-16LE), message text (null-terminated, no strip). 2) XP compat - no wevtapi, WoW64 path handling, ExpandEnvVars available on XP. 3) KISS - no over-engineering. 4) TDD - tests exist for non-trivial functions. 5) jj linear history (check "jj log"). Report findings as a numbered list. DO NOT modify code.', {
  label: 'Review all code',
  phase: 'Review',
})

// -- Phase 9: Delivery docs ---------------------------------------------------
phase('Delivery')
log('Writing delivery documentation...')

await agent('Read all source files in ' + PROJ + '. Write ' + PROJ + '/DELIVERY.md covering: project overview, architecture, package map (crim/pe/schema/dump), test counts per package, XP 32-bit build instructions, differences from Rust dumper, known limits, dependencies (wcorefx, modernc.org/sqlite). Update ' + PROJ + '/README.md with brief description, build steps, examples. jj commit -m "docs: delivery docs and README"', {
  label: 'Write delivery docs',
  phase: 'Delivery',
})

log('msgdb-dump build complete!')
