# msgdb-dump Multi-Phase Handoff

## Phase: PLAN
**Agent:** Plan Agent  
**Handoff to:** CRIM Agent  

**Context from user:**
- Rewrite Rust hotech-evtx dumper in Go as `msgdb-dump`
- Uses wcorefx as library (`go mod replace` to `../wcorefx`)
- Target: XP 32-bit, single exe (modernc.org/sqlite embedded)
- Output: SQLite v4 schema compatible with Rust dumper
- KISS + Unix philosophy, no overdesign
- All code via TDD (test first)
- Linear jj version control

**wcorefx changes already done:**
- `internal/winapi/kernel32_procs.go`: added `ProcExpandEnvironmentStringsW`
- `internal/winapi/path.go`: added `ExpandEnvVars()` wrapper

**msgdb-dump already done (partial crim package):**
- `crim/guid.go` — NormalizeGUID, GUIDBytesToString
- `crim/crim.go` — ParseCRIMHeader, ParseEVNTBlock, readCRIMString, ParseTASKBlock, ParseOPCOBlock, ParseLEVLBlock, ParseKEYWBlock, ParseVMAPBlock, ParseBMAPBlock
- Tests pass for header/EVNT/TASK parsers

**Still needed (prioritized):**
1. Complete crim: ParseProviderData (WEVT element dispatch), ParseTTBLBlock
2. pe/: ResourceDirectory + MessageTable parser
3. schema/: SQLite v4 DDL + batch writer
4. dump/: Registry scanner, OS info, MUI, param_refs, CRIM+MUI join
5. cmd/: CLI entry point
6. Verification + docs

**Key design decisions from grill session:**
- Schema compatible (not byte-level identical)
- Text decoding rules must match Rust exactly
- PE resources parsed offline (not via Windows API)  
- CRIM parsing in msgdb-dump, not wcorefx
- ExpandEnvVars via kernel32 API in wcorefx

---

## Phase: CRIM
**Handoff from:** PLAN Agent  
**Handoff to:** PE Agent  

Complete the `crim/` package:
- `ParseProviderData(data []byte, guid string) *ProviderData` — full CRIM→WEVT dispatch
- `ParseTTBLBlock` — template parameter table
- `ProviderData` struct matching Rust `CrimProviderData`
- Use TDD for all new functions
- jj commit after done

---

## Phase: PE
**Handoff from:** CRIM Agent  
**Handoff to:** Writer Agent  

Implement `pe/` package:
- `pe.ResourceDirectory(data []byte, typeID uint32) []ResourceEntry` — traverse PE resource tree
- `pe.ResourceByName(data []byte, typeName string) []ResourceEntry` — named resources (WEVT_TEMPLATE)
- `pe.ParseMessageTable(data []byte) map[uint32]string` — RT_MESSAGETABLE binary parser
- `pe.PEVersion(data []byte) string` — version info resource
- Message text decode: UTF-16LE (flags & 0x0001) else ANSI, trim at first null, no whitespace strip
- All code via TDD
- jj commit after done

---

## Phase: Writer
**Handoff from:** PE Agent  
**Handoff to:** Dump Agent  

Implement schema + SQLite writer:
- `schema/v4.go` — all 6 table DDL constants, INSERT helpers
- `dump/writer_sys.go` — `CreateSystemDB(dbPath, groups, osInfo, langs)` — single transaction
- `dump/writer_dll.go` — per-DLL DB writer
- Use modernc.org/sqlite
- PRAGMA: synchronous=OFF, journal_mode=MEMORY, page_size=65536, cache_size=64000
- Deferred index CREATE + ANALYZE after all data
- jj commit after done

---

## Phase: Dump
**Handoff from:** Writer Agent  
**Handoff to:** CLI Agent  

Implement dump orchestration:
- `dump/scanner.go` — Registry scan via wcorefx/reg: EventLog + WINEVT paths, dedup by (name, dll_path)
- `dump/osinfo.go` — OS detection via wcorefx/reg HKLM\...\Windows NT\CurrentVersion
- `dump/mui.go` — MUI companion path resolution
- `dump/extractor.go` — PE extraction (call pe package), CRIM+MUI join
- `dump/param_refs.go` — ParameterMessageFile message extraction for %%N
- `dump/types.go` — ProviderInfo, DllGroup, OsInfo, PeMessage structs
- jj commit after done

---

## Phase: CLI
**Handoff from:** Dump Agent  
**Handoff to:** Verify Agent  

Implement CLI entry point:
- `cmd/root.go` — flag definitions (--out-dir, --lang, --split-dlls, --providers, --with-welm)
- `main.go` — parse flags, call dump pipeline
- jj commit after done

---

## Phase: Verification
**Handoff from:** CLI Agent  
**Handoff to:** Delivery Agent  

- Build with nt51 toolchain: `GOARCH=386 GOOS=windows`
- Test with real Windows DLLs (adtschema.dll, system-events.dll)
- Compare SQLite output with Rust dumper output
- Document any discrepancies

---

## Phase: Delivery
**Handoff from:** Verify Agent  

- Write `DELIVERY.md`
- Summary of what was built, what works, known gaps
- Build instructions for XP 32-bit
- jj commit
