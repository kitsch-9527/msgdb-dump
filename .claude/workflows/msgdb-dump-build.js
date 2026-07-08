export const meta = {
  name: 'msgdb-dump-build',
  description: 'Build msgdb-dump Go project with XP 32-bit target — multi-phase code generation with TDD and review',
  phases: [
    { title: 'Plan', detail: 'Generate detailed implementation spec' },
    { title: 'CRIM', detail: 'Complete CRIM package — ProviderData + TTBL' },
    { title: 'PE', detail: 'PE resource directory + message table parser' },
    { title: 'Writer', detail: 'SQLite v4 schema writer' },
    { title: 'Dump', detail: 'Registry scan + extraction orchestration' },
    { title: 'CLI', detail: 'CLI entry point + main.go' },
    { title: 'Verify', detail: 'Build with nt51, compare with Rust output' },
    { title: 'Review', detail: 'Code review all modules' },
    { title: 'Delivery', detail: 'Write delivery documentation' },
  ],
}

const PROJECT = 'E:\\Code\\go\\msgdb-dump'
const WCOREFX = 'E:\\Code\\go\\wcorefx'
const RUST_REF = 'E:\\Code\\rust\\hotech-analyzer-gui\\crates\\hotech-evtx'

// ── Phase 1: Plan ──────────────────────────────────────────────
phase('Plan')
log('Analyzing Rust dumper and generating implementation plan...')

const plan = await agent(`
You are a software architect. Analyze the Rust dumper implementation at:
${RUST_REF}/hotech-evtx-dumper/src/
${RUST_REF}/hotech-evtx/src/cmd_dump.rs

And the partially-built Go project at:
${PROJECT}/crim/crim.go

Generate a detailed implementation plan saved to ${PROJECT}/handoffs/plan.md.

The plan must cover:

1. crim/ package: ParseProviderData() function that walks the CRIM→WEVT provider table,
   dispatches to element descriptor blocks (EVNT/TASK/OPCO/LEVL/KEYW/TTBL/VMAP/BMAP),
   and assembles a ProviderData struct. ParseTTBLBlock() for template parameters.
   Already written: EVNT, TASK, OPCO, LEVL, KEYW, VMAP, BMAP.
   Still needed: TTBL, ProviderData dispatch, readCRIMString improvement.

2. pe/ package: ResourceDirectory(RT_MESSAGETABLE), ResourceByName("WEVT_TEMPLATE"),
   ParseMessageTable(MESSAGE_RESOURCE_DATA), PEVersion().
   All offline binary parsing (no Windows API).

3. schema/ + writer: SQLite v4 schema DDL, CreateSystemDB, CreateDLLDB.
   modernc.org/sqlite. Single large transaction. Deferred indexes.
   Six tables: dll_entries, providers, dll_messages, metadata, parameter_refs, value_maps.

4. dump/ orchestration: Registry scanner (wcorefx/reg), OS info, MUI lookup,
   CRIM+MUI join (event_id → message_id → MUI text), %%N param refs.

5. CLI: flag parse, dump pipeline call.

6. XP considerations: WoW64 FS redirection (fs.NormalizePath),
   wevtapi.dll unavailable (use registry + offline PE parse only),
   32-bit registry view (KEY_WOW64_64KEY for SOFTWARE).

Write the plan to the handoff file, one section per phase with:
- Exact function signatures
- Test cases needed
- Reference to Rust code (function name + file)
- Dependencies on previous phases

DO NOT write any code. Only the plan.
`, {
  label: 'Generate implementation plan',
  phase: 'Plan',
})

log('Plan generated. Moving to implementation phases.')

// ── Phase 2: CRIM completion ───────────────────────────────────
phase('CRIM')
log('Completing CRIM package with ParseProviderData + ParseTTBLBlock...')

await agent(`
Read the plan at ${PROJECT}/handoffs/plan.md (Phase: CRIM section).

Read the existing code:
- ${PROJECT}/crim/crim.go (existing parsers)
- ${PROJECT}/crim/guid.go
- ${PROJECT}/crim/crim_test.go
- ${PROJECT}/crim/guid_test.go

Read the Rust reference:
- ${RUST_REF}/hotech-evtx-dumper/src/extractor.rs (lines 325-470 for parse_crim_provider_data)
- ${RUST_REF}/hotech-evtx-dumper/src/extractor.rs (lines 927-1068 for parse_template_table)

Implement using TDD:
1. Add ParseTTBLBlock test + implementation (TTBL → TEMP entries → item names)
2. Add TestParseProviderData test with a WEVT provider descriptor + EVNT/TASK block
3. Implement ParseProviderData(data []byte, guid string) *ProviderData that:
   - Parses CRIM header
   - Walks provider descriptor table to find matching GUID
   - Navigates to WEVT block
   - Iterates element descriptors, dispatches to block parsers
   - Assembles ProviderData struct

ProviderData struct (aligning with Rust CrimProviderData):
type ProviderData struct {
    Events      []EventEntry
    Tasks       map[uint32]string
    TasksByOffset map[uint32]string
    Opcodes     map[uint32]string
    OpcodesByOffset map[uint32]string
    Levels      map[uint32]string
    LevelsByOffset map[uint32]string
    KeywordsMap    map[uint64]string
    KeywordsByOffset map[uint32]string
    TemplateParams map[uint32][]TemplateParam
    ValueMaps      map[string]map[uint32]string
    BitMaps        map[string]map[uint64]string
}

TTBL/TEMP record:
- TTBL: signature(4) + size(4) + temp_count(4) → N TEMP entries
- TEMP: signature(4) + size(4) + item_desc_count(4) + item_name_count(4) + items_offset(4) + ...
- Each item descriptor: 20 bytes, name at bytes 16-19 (u32 offset → CRIM string)
- Collect parameter names at items_offset, indexed by position (index starts at 1 = %1)

Run tests after each step: 'cd ${PROJECT} && go test ./crim/'
jj commit -m "feat(crim): complete ProviderData + TTBL parser"
`, {
  label: 'Complete CRIM package with TDD',
  phase: 'CRIM',
})

// ── Phase 3: PE package ────────────────────────────────────────
phase('PE')
log('Implementing PE resource + message table parsing...')

await agent(`
Read the plan at ${PROJECT}/handoffs/plan.md (Phase: PE section).

The PE package at ${PROJECT}/pe/ needs to be created from scratch.

Read the Rust reference:
- ${RUST_REF}/hotech-evtx-dumper/src/extractor.rs (lines 1074-1186: parse_message_resource_data)
- ${RUST_REF}/hotech-evtx-dumper/src/extractor.rs (lines 220-301: extract_crim_blobs_from_res, extract_wevt_templates_from_resources)

PE resource directory format (3-level tree):
Level 1 (Type): ID or Name → level 2 dir
Level 2 (Name): ID or Name → level 3 dir
Level 3 (Language): Language ID → IMAGE_RESOURCE_DATA_ENTRY

IMAGE_RESOURCE_DIRECTORY: 16 bytes header + N entries (8 bytes each)
IMAGE_RESOURCE_DATA_ENTRY: 16 bytes (offset_to_data + size + code_page + reserved)

Parse the data entry's OffsetToData + Size from the PE file's section table.

MESSAGE_RESOURCE_DATA format:
number_of_blocks(u32) → for each block: low_id(u32) + high_id(u32) + entries_offset(u32)
Each entry: length(u16) + flags(u16) + text
flags & 0x0001 = UTF-16LE, else ANSI
Text: trim at first null, DON'T strip whitespace (match Rust behavior)
Entry padded to 4-byte boundary.

Implement using TDD:
Create ${PROJECT}/pe/pe.go:
- type ResourceType uint32 with RT_MESSAGETABLE=11, RT_VERSION=16 constants
- type ResourceEntry struct{ Name, Lang uint16; Offset, Size uint32 }
- ParseResourceDirectory(peData []byte, typeID uint32) ([]ResourceEntry, error)
- ParseResourceByName(peData []byte, typeName string) ([]ResourceEntry, error)
- RVAtoOffset(peData []byte, rva uint32) (uint32, error)
- ParseMessageTable(data []byte) (map[uint32]string, error)
- PEVersion(peData []byte) (string, error)

${PROJECT}/pe/pe_test.go:
- TestParseMessageTable with synthetic MESSAGE_RESOURCE_DATA
- TestParseMessageTableUTF16, TestParseMessageTableANSI
- TestPEVersion, TestRVAtoOffset

Tests should use synthetic in-memory data, not real DLL files (works cross-platform).

Run: 'cd ${PROJECT} && go test ./pe/'
jj commit -m "feat(pe): resource directory + message table parser"
`, {
  label: 'Implement PE package with TDD',
  phase: 'PE',
})

// ── Phase 4: Writer (SQLite schema) ────────────────────────────
phase('Writer')
log('Implementing SQLite v4 schema + DB writer...')

await agent(`
Read the plan at ${PROJECT}/handoffs/plan.md (Phase: Writer section).

Create the schema package and writer code.

Read the Rust reference:
- ${RUST_REF}/hotech-evtx-dumper/src/writer_sys.rs (v4 schema, create_system_db_v4)
- ${RUST_REF}/hotech-evtx-dumper/src/writer_dll.rs (DLL-level writer)

Create ${PROJECT}/schema/v4.go:
- All 6 table CREATE statements as Go string constants
- INSERT helper functions with multi-row VALUES

Create ${PROJECT}/dump/types.go:
- type ProviderInfo struct (Name, GUID, DLLPath, Channel, ParamFile)
- type OsInfo struct (ProductName, DisplayVersion, BuildNumber, Architecture)
- type PeMessage struct (EventID, Message, Level, Task, Opcode, Keywords, Parameters, LevelName, KeywordsName)
- type DllGroup struct (DLLName, DLLPath, PEVersion, Providers, MessagesByLang)
- type DllResult struct (messages_by_lang map by lang)

Create ${PROJECT}/dump/writer_sys.go:
- CreateSystemDB(dbPath string, groups []DllGroup, osInfo *OsInfo, langCodes []string) error
  - Open modernc.org/sqlite DB
  - Set PRAGMAs (synchronous=OFF, journal_mode=MEMORY, page_size=65536, cache_size=-64000)
  - BEGIN; create tables; insert DLLs/providers/messages in batch; COMMIT
  - Finalize: CREATE INDEX IF NOT EXISTS + ANALYZE
- InsertDLLEntry(db, dllName, dllPath, peVersion) int64
- InsertProvidersBatch(db, dllID, providers)
- InsertMessagesBatch(db, dllID, lang, messages)
- InsertMetadata(db, osInfo, langCodes)
- SystemDBFilename(osInfo) string

Create ${PROJECT}/dump/writer_dll.go:
- CreateDLLDB(dbPath, dllName, lang, peVersion, messages, msgLang) error
- MergeDLLMessages(dbPath, messages, msgLang) error
- DLLDBFilename(dllName, lang, peVersion) string

Write TDD tests:
- TestSchemaV4: create tables in-memory, verify 6 tables exist
- TestInsertDLLEntry: insert and read back
- TestCreateSystemDB: full roundtrip with 2 DLL groups

Use modernc.org/sqlite. Keep it simple — string interpolation for SQL is fine
(matches Rust approach, no ORM overhead).

Run: 'cd ${PROJECT} && go test ./schema/ && go test ./dump/'
jj commit -m "feat(schema): SQLite v4 writer + types"
`, {
  label: 'Implement SQLite writer with TDD',
  phase: 'Writer',
})

// ── Phase 5: Dump orchestration ────────────────────────────────
phase('Dump')
log('Implementing registry scanner + extraction orchestration...')

await agent(`
Read the plan at ${PROJECT}/handoffs/plan.md (Phase: Dump section).

Read the Rust references:
- ${RUST_REF}/hotech-evtx-dumper/src/scanner.rs (registry scan, 2 paths)
- ${RUST_REF}/hotech-evtx-dumper/src/mui_helper.rs (MUI lookup)
- ${RUST_REF}/hotech-evtx-dumper/src/extractor.rs (CRIM+MUI join at lines 507-624)
- ${RUST_REF}/hotech-evtx/src/cmd_dump.rs (full dump pipeline)

Create ${PROJECT}/dump/scanner.go:
- EnumETWProviders() ([]ProviderInfo, error)
  - Scan EventLog path: HKLM\\SYSTEM\\...\\Services\\EventLog\\{channel}\\{provider}
  - Scan WINEVT: HKLM\\SOFTWARE\\...\\WINEVT\\Publishers\\{guid}
  - Use wcorefx/reg.GetValue, wcorefx/reg.EnumSubKeys
  - Expand env vars using wcorefx/internal/winapi.ExpandEnvVars for REG_EXPAND_SZ
  - For 32-bit on 64-bit: use KEY_WOW64_64KEY for SOFTWARE hive
  - Dedup by (name, dll_path)
- OSInfo() *OsInfo — read HKLM\\...\\Windows NT\\CurrentVersion

Create ${PROJECT}/dump/mui.go:
- FindMUICompanion(dllPath, langCode) string — path construction
- LangCodeToLCID / LCIDToLangCode — conversion table
- Use fs.NormalizePath for WoW64 redirection

Create ${PROJECT}/dump/extractor.go:
- ExtractSingleDLL(dllPath string, providers []ProviderInfo, langs, langCodes []string) *DllResult
  - Read PE file bytes (os.ReadFile)
  - Parse RT_MESSAGETABLE via pe.ParseResourceDirectory + pe.ParseMessageTable
  - Parse WEVT_TEMPLATE via pe.ParseResourceByName → crim.ParseProviderData
  - Extract version via pe.PEVersion
  - Try MUI companion files for each language
  - Merge CRIM metadata (task/opcode/level/keywords names) into messages
- ExtractMUIGrimFromBlobs — CRIM+MUI join logic (EVNT msg_id ←→ MUI msg_id)
- ExtractParamMessages — ParameterMessageFile parsing

Tests should use synthetic data (not real DLLs) for cross-platform testing.
On Windows machines, integration tests with real DLLs are add-ons.

Run: 'cd ${PROJECT} && go build ./dump/'
jj commit -m "feat(dump): registry scanner + extraction orchestration"
`, {
  label: 'Implement dump orchestration with TDD',
  phase: 'Dump',
})

// ── Phase 6: CLI ───────────────────────────────────────────────
phase('CLI')
log('Implementing CLI entry point...')

await agent(`
Read the plan at ${PROJECT}/handoffs/plan.md (Phase: CLI section).

Read the Rust reference:
- ${RUST_REF}/hotech-evtx/src/cmd_dump.rs (lines 56-358)

Create ${PROJECT}/main.go:
- Parse flags: --out-dir, --lang (default "1033"), --split-dlls, --providers, --with-welm, --update
- Call dump pipeline: registry scan → group by DLL → parallel extract → DB write → WELM → param_refs → value_maps → split DLLs
- Print progress messages
- Handle errors gracefully

Create ${PROJECT}/cmd/root.go (optional - can put flags directly in main.go):
- Define DumpArgs struct
- ParseFlags() (*DumpArgs, error)

The CLI should be minimal but functional:
- Print "[info]" progress messages matching Rust output format
- Return non-zero exit code on error
- Flags use Go's standard "flag" package (no external CLI lib)
- Single command: "msgdb-dump [flags]"

No tests needed for CLI (thin wrapper). Just verify it compiles.

Run: 'cd ${PROJECT} && go build .'
jj commit -m "feat(cli): msgdb-dump entry point"
`, {
  label: 'Implement CLI entry point',
  phase: 'CLI',
})

// ── Phase 7: Verify ────────────────────────────────────────────
phase('Verify')
log('Building with nt51 toolchain and verifying...')

await agent(`
The Go project is at ${PROJECT}.

Build with nt51 XP 32-bit toolchain:
```
Set-Location '${PROJECT}'
$env:GO111MODULE = "on"
$env:GOROOT = "$env:USERPROFILE\\sdk\\go1.20-nt51\\go"
& "$env:USERPROFILE\\sdk\\go1.20-nt51\\go\\bin\\go.exe" build -o msgdb-dump-xp.exe .
```

Verify the build succeeded and check:
1. Binary is 32-bit: check with 'file' or PE header
2. Binary size is reasonable (should be ~5-10MB with embedded SQLite)

If compilation fails, diagnose and fix. Common issues:
- modernc.org/sqlite version incompatibility with Go 1.20
- Missing imports or unused variables
- Windows-only API used without build tag (should be fine for dump tool)

Report results. Do NOT attempt to run the binary (needs Windows DLLs).
`, {
  label: 'Build with nt51 + verify',
  phase: 'Verify',
})

// ── Phase 8: Review ────────────────────────────────────────────
phase('Review')
log('Code review all modules...')

await agent(`
Read ALL Go source files in ${PROJECT}:
- **/crim/*.go
- **/pe/*.go
- **/schema/*.go
- **/dump/*.go
- **/main.go
- **/*_test.go

Review for:
1. Correctness: Does each parser match Rust behavior?
   - CRIM GUID matching (uppercase, no braces)
   - CRIM string decoding (4-byte prefix, UTF-16LE)
   - Message text decoding (null-terminated, no whitespace strip)
2. XP compatibility:
   - No wevtapi.dll dependency (ok — this is offline dumper)
   - WoW64 FS redirection for 32-bit on 64-bit Windows
   - ExpandEnvironmentStringsW available on XP
3. KISS: No over-engineering, no premature abstraction
4. TDD adherence: Tests exist for all non-trivial functions
5. jj commits are linear (check 'jj log')

Run all tests: cd ${PROJECT} && go test ./crim/ ./pe/ ./schema/ ./dump/ 2>&1
Report any failures or concerns as a list.

Do NOT modify any code. Only review and report.
`, {
  label: 'Code review all modules',
  phase: 'Review',
})

// ── Phase 9: Delivery documentation ────────────────────────────
phase('Delivery')
log('Writing delivery documentation...')

await agent(`
Read all Go source files and test files in ${PROJECT}.

Write ${PROJECT}/DELIVERY.md covering:
1. Project overview: what msgdb-dump does
2. Architecture: how it works (registry → PE parse → CRIM → SQLite)
3. Package map: crim/, pe/, schema/, dump/, cmd/
4. Test coverage: count tests per package
5. Build instructions for XP 32-bit
6. Differences from Rust dumper (if any)
7. Known limitations
8. Dependencies (modernc.org/sqlite, wcorefx)

Also update ${PROJECT}/README.md with:
- Brief description
- Build instructions
- Usage examples

jj commit -m "docs: delivery documentation + README"
`, {
  label: 'Write delivery docs',
  phase: 'Delivery',
})

log('msgdb-dump build complete!')
