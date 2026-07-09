//go:build windows

package dump

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kitsch-9527/msgdb-dump/schema"
	"github.com/kitsch-9527/wcorefx/fs"
	"github.com/kitsch-9527/wcorefx/reg"
	"golang.org/x/sys/windows/registry"

	_ "modernc.org/sqlite"
)

// paramRefEntry groups a provider name with its %%N parameter messages.
type paramRefEntry struct {
	ProviderName string
	Messages     map[uint32]string
}

// valueMapEntry groups a provider name with its value maps (VMAP/BMAP).
type valueMapEntry struct {
	ProviderName string
	ValueMaps    map[string]map[string]string
}

// RunDump is the main dump pipeline.
//
// Pipeline (matching Rust cmd_dump.rs run_dump):
//  1. Validate non-Windows at compile time
//  2. Create output directory
//  3. Parse language list (LCID -> language code)
//  4. Enumerate ETW providers from registry
//  5. Filter by --providers glob patterns
//  6. Group by unique DLL path (skip non-existent)
//  7. Extract messages from each DLL (sequential — KISS, no parallelism)
//  8. Build DllGroup array, collect param_refs and value_maps
//  9. CRIM+MUI fallback for event-manifest-only DLLs
//  10. Get OS info, create system DB
//  11. Import WELM seed data
//  12. Write parameter_refs for %%N expansion
//  13. Write value_maps for VMAP/BMAP resolution
//  14. Optionally write per-DLL databases
func RunDump(args *DumpArgs) error {
	// 1. Platform check (runtime guard for build-tag safety)
	if runtime.GOOS != "windows" {
		return fmt.Errorf("the dump command requires Windows registry access and is not available on %s", runtime.GOOS)
	}

	// 2. Create output directory
	if err := os.MkdirAll(args.OutDir, 0755); err != nil {
		return fmt.Errorf("failed to create output dir '%s': %w", args.OutDir, err)
	}

	// 3. Parse language list
	langParts := strings.Split(args.Lang, ",")
	langs := make([]string, 0, len(langParts))
	for _, l := range langParts {
		l = strings.TrimSpace(l)
		if l != "" {
			langs = append(langs, l)
		}
	}
	if len(langs) == 0 {
		return fmt.Errorf("--lang must specify at least one LCID")
	}
	primaryLang := langs[0]
	langCodes := make([]string, len(langs))
	for i, l := range langs {
		langCodes[i] = LCIDToLangCode(l)
	}
	primaryCode := langCodes[0]

	fmt.Printf("[info] languages (LCID→code): ")
	for i := range langs {
		if i > 0 {
			fmt.Printf(", ")
		}
		fmt.Printf("%s→%s", langs[i], langCodes[i])
	}
	fmt.Println()

	// 4. Enumerate providers
	fmt.Println("[info] scanning registry for ETW providers...")
	allProviders, err := EnumETWProviders()
	if err != nil {
		return fmt.Errorf("failed to enumerate providers: %w", err)
	}
	fmt.Printf("[info] found %d total providers\n", len(allProviders))

	// 5. Filter providers by glob patterns
	var filtered []ProviderInfo
	if args.Providers != "" {
		patterns := strings.Split(args.Providers, ",")
		for i := range patterns {
			patterns[i] = strings.TrimSpace(patterns[i])
		}
		fmt.Printf("[info] filtering by %d pattern(s): %v\n", len(patterns), patterns)
		for _, p := range allProviders {
			for _, pat := range patterns {
				if pat != "" && GlobMatch(pat, p.Name) {
					filtered = append(filtered, p)
					break
				}
			}
		}
	} else {
		filtered = allProviders
	}
	if len(filtered) == 0 {
		return fmt.Errorf("no providers matched the filter criteria")
	}
	fmt.Printf("[info] matched %d providers\n", len(filtered))

	// 6. Group by unique DLL (skip non-existent paths)
	dllMap := make(map[string][]ProviderInfo)
	for _, p := range filtered {

		dllPath := fs.NormalizePath(p.DLLPath)
		if _, err := os.Stat(dllPath); os.IsNotExist(err) {
			continue
		}
		dllMap[dllPath] = append(dllMap[dllPath], p)
	}
	totalDLLs := len(dllMap)
	fmt.Printf("[info] unique DLLs: %d\n", totalDLLs)

	// 7. Sequential extraction from unique DLLs
	fmt.Printf("[info] extracting messages from %d unique DLLs...\n", totalDLLs)
	var dllResults []*DLLResult
	for dllPath, providers := range dllMap {
		result := ExtractSingleDLL(dllPath, providers, langs, langCodes)
		if result != nil {
			dllResults = append(dllResults, result)
		}
	}
	if failed := totalDLLs - len(dllResults); failed > 0 {
		fmt.Printf("[warn] %d DLL(s) failed extraction\n", failed)
	}

	// 8. Build DllGroup array, collect param_refs and value_maps
	var dllGroups []DllGroup
	var allParamRefs []paramRefEntry
	var allValueMaps []valueMapEntry

	for _, result := range dllResults {
		group := DllGroup{
			DLLName:        result.DLLName,
			DLLPath:        result.DLLPath,
			PEVersion:      result.Version,
			Providers:      result.Providers,
			MessagesByLang: result.MessagesByLang,
		}

		// Collect param messages for %%N expansion
		if len(result.ParamMessages) > 0 {
			for _, p := range result.Providers {
				allParamRefs = append(allParamRefs, paramRefEntry{
					ProviderName: p.Name,
					Messages:     result.ParamMessages,
				})
			}
		}

		// Collect value maps for VMAP/BMAP resolution
		if len(result.ValueMaps) > 0 {
			for _, p := range result.Providers {
				allValueMaps = append(allValueMaps, valueMapEntry{
					ProviderName: p.Name,
					ValueMaps:    result.ValueMaps,
				})
			}
		}

		// 9. CRIM+MUI fallback: add messages to this group
		if len(group.MessagesByLang) == 0 && len(result.CrimBlobs) > 0 {
			fmt.Printf("[info] CRIM+MUI fallback for '%s' — %d provider(s)\n",
				result.DLLName, len(result.Providers))
			for _, provider := range result.Providers {
				msgs, err := extractMUICRIMFromBlobs(
					result.DLLPath,
					result.CrimBlobs,
					provider.Name,
					provider.GUID,
					primaryLang,
				)
				if err == nil && len(msgs) > 0 {
					fmt.Printf("[info]   MUI+CRIM: %d messages for '%s'\n",
						len(msgs), provider.Name)
					group.MessagesByLang["en-US"] = append(
						group.MessagesByLang["en-US"], msgs...)
				}
			}
		}

		dllGroups = append(dllGroups, group)
	}

	// Count total messages
	totalMsgs := 0
	langSet := make(map[string]bool)
	for _, g := range dllGroups {
		for lang, msgs := range g.MessagesByLang {
			totalMsgs += len(msgs)
			langSet[lang] = true
		}
	}
	if totalMsgs == 0 {
		return fmt.Errorf("no messages could be extracted from any provider DLL")
	}
	var langList []string
	for l := range langSet {
		langList = append(langList, l)
	}
	fmt.Printf("[info] extracted %d total messages across %d language(s): %v\n",
		totalMsgs, len(langList), langList)

	// 9.5 Inject well-known classic messages not covered by DLL extraction
	dllGroups = injectWellKnownMessages(dllGroups, langCodes)

	// 9.55 Merge providers that share the same name across multiple DLLs
	dllGroups = mergeDuplicateProviders(dllGroups)

	// 9.6 Import DLLs from remote machines
	if args.ImportDLL != "" {
		imports := importDLLDir(args.ImportDLL)
		if len(imports) > 0 {
			// Parse alias mappings
			aliasMap := parseAliasFlag(args.Aliases)
			// Merge into dllGroups
			dllGroups = mergeImportResults(dllGroups, imports, aliasMap)
			fmt.Printf("[info] imported %d DLL(s) from %s\n", len(imports), args.ImportDLL)
		}
	}

	// 10. Get OS info and create system DB
	osInfo := GetOSInfo()
	fmt.Printf("[info] OS: %s %s (build %s)\n",
		osInfo.ProductName, osInfo.DisplayVersion, osInfo.BuildNumber)

	sysDBName := SystemDBFilename(osInfo)
	sysDBPath := filepath.Join(args.OutDir, sysDBName)

	if err := CreateSystemDB(sysDBPath, dllGroups, osInfo, langCodes); err != nil {
		return fmt.Errorf("failed to create system DB: %w", err)
	}
	fmt.Printf("[info] created system DB: %s\n", sysDBPath)

	// 11. Import WELM seed data
	if args.WithWELM != "" {
		if _, err := os.Stat(args.WithWELM); os.IsNotExist(err) {
			fmt.Printf("[warn] WELM seed file not found: %s\n", args.WithWELM)
		} else {
			fmt.Printf("[info] importing WELM seed from: %s\n", args.WithWELM)
			db, err := sql.Open("sqlite", sysDBPath)
			if err != nil {
				return fmt.Errorf("failed to open system db for welm import: %w", err)
			}
			imported, err := importWELMSeed(db, args.WithWELM)
			db.Close()
			if err != nil {
				fmt.Printf("[warn] WELM import: %v\n", err)
			} else {
				fmt.Printf("[info] imported %d WELM seed messages\n", imported)
			}
		}
	}

	// 12. Write parameter_refs for %%N expansion
	if len(allParamRefs) > 0 {
		if err := writeParamRefs(sysDBPath, allParamRefs, primaryCode); err != nil {
			return fmt.Errorf("failed to write parameter references: %w", err)
		}
	}

	// 13. Write value_maps for VMAP/BMAP resolution
	if len(allValueMaps) > 0 {
		if err := writeValueMaps(sysDBPath, allValueMaps); err != nil {
			return fmt.Errorf("failed to write value maps: %w", err)
		}
	}

	// 14. Write per-DLL databases
	if args.SplitDLLs {
		if err := writeDLLDBs(args.OutDir, primaryLang, primaryCode, dllGroups); err != nil {
			return fmt.Errorf("failed to write per-DLL databases: %w", err)
		}
	}

	fmt.Printf("[done] dump complete: %s\n", sysDBPath)
	return nil
}

// ---------------------------------------------------------------------------
// OS info
// ---------------------------------------------------------------------------

// GetOSInfo reads OS identification from the Windows registry.
//
// Registry path: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
//   - ProductName   -> OsInfo.ProductName
//   - DisplayVersion -> OsInfo.DisplayVersion
//   - CurrentBuild   -> base build number
//   - UBR (DWORD)    -> append as .UBR suffix
//   - CurrentArchitecture -> OsInfo.Architecture
func GetOSInfo() OsInfo {
	info := OsInfo{
		ProductName:    "Windows",
		DisplayVersion: "0.0",
		BuildNumber:    "0",
	}
	arch := runtime.GOARCH
	info.Architecture = &arch

	const ntvPath = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	k, err := reg.OpenKeyWithFlags(ntvPath, registry.QUERY_VALUE|reg.KEY_WOW64_64KEY)
	if err != nil {
		return info
	}
	defer k.Close()

	if v, _, err := k.GetStringValue("ProductName"); err == nil && v != "" {
		info.ProductName = v
	}
	if v, _, err := k.GetStringValue("DisplayVersion"); err == nil && v != "" {
		info.DisplayVersion = v
	}
	if v, _, err := k.GetStringValue("CurrentBuild"); err == nil && v != "" {
		info.BuildNumber = v
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil && ubr > 0 {
			info.BuildNumber = fmt.Sprintf("%s.%d", v, ubr)
		}
	}
	if v, _, err := k.GetStringValue("CurrentArchitecture"); err == nil && v != "" {
		info.Architecture = &v
	}

	return info
}

// ---------------------------------------------------------------------------
// WELM seed import
// ---------------------------------------------------------------------------

// importWELMSeed imports data from a WELM seed database into the system DB.
//
// Uses ATTACH DATABASE to copy from the seed into the already-open system DB.
func importWELMSeed(db *sql.DB, welmPath string) (uint64, error) {
	// ATTACH the seed database
	_, err := db.Exec(fmt.Sprintf("ATTACH DATABASE '%s' AS seed", escapeSQL(welmPath)))
	if err != nil {
		return 0, fmt.Errorf("attach seed db: %w", err)
	}
	defer db.Exec("DETACH DATABASE seed")

	// Verify that dll_messages table exists in seed
	var tableCount int
	err = db.QueryRow(
		"SELECT COUNT(*) FROM seed.sqlite_master WHERE type='table' AND name='dll_messages'",
	).Scan(&tableCount)
	if err != nil || tableCount == 0 {
		return 0, nil
	}

	// Count rows in seed
	var seedCount int
	err = db.QueryRow("SELECT COUNT(*) FROM seed.dll_messages").Scan(&seedCount)
	if err != nil || seedCount == 0 {
		return 0, nil
	}

	// Import in a transaction
	if _, err := db.Exec("BEGIN"); err != nil {
		return 0, fmt.Errorf("begin welm txn: %w", err)
	}

	// Step 1: Insert dll_entries (IGNORE keeps existing dll_id on path match)
	if _, err := db.Exec(`INSERT OR IGNORE INTO dll_entries
		(dll_name, dll_path, pe_version)
		SELECT dll_name, dll_path, pe_version FROM seed.dll_entries`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import dll_entries: %w", err)
	}

	// Step 2: Insert providers, resolving dll_id to match existing entries
	if _, err := db.Exec(`INSERT OR IGNORE INTO providers
		(provider_name, guid, channel, dll_id)
		SELECT s.provider_name, s.guid, s.channel,
			COALESCE(e.dll_id, s.dll_id)
		FROM seed.providers s
		LEFT JOIN dll_entries e ON e.dll_path = (
			SELECT dll_path FROM seed.dll_entries WHERE dll_id = s.dll_id
		)`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import providers: %w", err)
	}

	// Step 3: Insert messages, resolving dll_id the same way
	if _, err := db.Exec(`INSERT OR IGNORE INTO dll_messages
		(dll_id, lang, event_id, message, level, task, opcode, keywords, parameters, level_name, keywords_name)
		SELECT COALESCE(e.dll_id, s.dll_id), s.lang, s.event_id, s.message,
			s.level, s.task, s.opcode, s.keywords, s.parameters, s.level_name, s.keywords_name
		FROM seed.dll_messages s
		LEFT JOIN dll_entries e ON e.dll_path = (
			SELECT dll_path FROM seed.dll_entries WHERE dll_id = s.dll_id
		)`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import dll_messages: %w", err)
	}

	if _, err := db.Exec("COMMIT"); err != nil {
		return 0, fmt.Errorf("commit welm import: %w", err)
	}

	return uint64(seedCount), nil
}

// ---------------------------------------------------------------------------
// Sub-steps: write param_refs, value_maps, DLL DBs
// ---------------------------------------------------------------------------

// writeParamRefs writes parameter references into the system DB.
func writeParamRefs(dbPath string, refs []paramRefEntry, primaryCode string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open db for param_refs: %w", err)
	}
	defer db.Close()

	if _, err := db.Exec(schema.BulkInsertPragmas); err != nil {
		return fmt.Errorf("pragmas param_refs: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS parameter_refs (
		provider_name TEXT NOT NULL,
		param_id      INTEGER NOT NULL,
		message       TEXT NOT NULL,
		lang          TEXT NOT NULL DEFAULT 'en-US',
		PRIMARY KEY (provider_name, param_id, lang)
	)`); err != nil {
		return fmt.Errorf("create parameter_refs table: %w", err)
	}
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("begin param_refs txn: %w", err)
	}
	written := 0
	for _, ref := range refs {
		for paramID, message := range ref.Messages {
			if err := InsertParameterRef(db, ref.ProviderName, int(paramID), message, primaryCode); err != nil {
				fmt.Printf("[warn] param_ref '%s/%%%d': %v\n", ref.ProviderName, paramID, err)
			} else {
				written++
			}
		}
	}
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("commit param_refs: %w", err)
	}
	fmt.Printf("[info] wrote %d parameter references for %%N expansion\n", written)
	return nil
}

// writeValueMaps writes value map entries into the system DB.
func writeValueMaps(dbPath string, maps []valueMapEntry) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open db for value_maps: %w", err)
	}
	defer db.Close()

	if _, err := db.Exec(schema.BulkInsertPragmas); err != nil {
		return fmt.Errorf("pragmas value_maps: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS value_maps (
		provider_name TEXT NOT NULL,
		map_name      TEXT NOT NULL,
		entry_value   TEXT NOT NULL,
		display_name  TEXT NOT NULL,
		is_bitmap     INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (provider_name, map_name, entry_value)
	)`); err != nil {
		return fmt.Errorf("create value_maps table: %w", err)
	}
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("begin value_maps txn: %w", err)
	}
	written := 0
	for _, vm := range maps {
		for mapName, entries := range vm.ValueMaps {
			isBitmap := strings.HasSuffix(mapName, "_bits")
			for entryValue, displayName := range entries {
				if err := InsertValueMap(db, vm.ProviderName, mapName, entryValue, displayName, isBitmap); err != nil {
					fmt.Printf("[warn] value_map '%s' for '%s': %v\n", mapName, vm.ProviderName, err)
				} else {
					written++
				}
			}
		}
	}
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("commit value_maps: %w", err)
	}
	fmt.Printf("[info] wrote %d value map entries for VMAP/BMAP resolution\n", written)
	return nil
}

// writeDLLDBs creates per-DLL databases.
func writeDLLDBs(outDir, primaryLang, primaryCode string, groups []DllGroup) error {
	dlldbDir := filepath.Join(outDir, "dlldb")
	if err := os.MkdirAll(dlldbDir, 0755); err != nil {
		return fmt.Errorf("create dlldb dir: %w", err)
	}

	count := 0
	for _, group := range groups {
		primaryMsgs := group.MessagesByLang[primaryCode]
		if len(primaryMsgs) == 0 {
			continue
		}

		filename := DLLDBFilename(group.DLLName, primaryLang, group.PEVersion)
		dbPath := filepath.Join(dlldbDir, filename)

		if err := CreateDLLDB(dbPath, group.DLLName, primaryLang, group.PEVersion, primaryMsgs, primaryCode); err != nil {
			fmt.Printf("[warn] failed to create DLL DB for '%s': %v\n", group.DLLName, err)
			continue
		}

		// Merge additional languages
		for lang, msgs := range group.MessagesByLang {
			if lang == primaryCode {
				continue
			}
			if len(msgs) > 0 {
				if err := MergeDLLMessages(dbPath, msgs, lang); err != nil {
					fmt.Printf("[warn] merge lang %s for '%s': %v\n", lang, group.DLLName, err)
				}
			}
		}

		count++
	}
	fmt.Printf("[info] wrote %d per-DLL databases to: %s\n", count, dlldbDir)
	return nil
}
