package dump

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/kitsch-9527/wcorefx/fs"
	_ "modernc.org/sqlite"
)

// paramRefEntry groups a provider name with its %%N parameter messages.
type paramRefEntry struct {
	ProviderName string
	Messages     map[uint32]string
	// MessagesByLang carries non-primary-language %%N rows (v9, 2026-09-29):
	// lang → param_id → text. Written to parameter_refs with its own lang.
	MessagesByLang map[string]map[uint32]string
}

// valueMapEntry groups a provider name with its value maps (VMAP/BMAP).
// v9 (2026-09-30): ValueMapsByLang carries per-language displays
// (lang → map_name → value → display) parsed from each language's MUI
// D2-string overlay; legacy ValueMaps stays as the en-US layer.
type valueMapEntry struct {
	ProviderName    string
	ValueMaps       map[string]map[string]string
	ValueMapsByLang map[string]map[string]map[string]string
}

// RunDump collects registered Windows event resources and writes the system database.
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
			// Step 7.5: Windows API fallback
			// If PE extraction found no messages, try Windows Event Log API
			if len(result.MessagesByLang) == 0 {
				fmt.Printf("[info] PE extraction empty for '%s', trying Windows API fallback...\n", result.DLLName)
				for _, provider := range providers {
					for _, langCode := range langCodes {
						msgs := extractMessagesViaWinAPI(provider.Name, langCode)
						if len(msgs) > 0 {
							// Convert to PeMessage format
							var peMsgs []PeMessage
							for eid, msg := range msgs {
								peMsgs = append(peMsgs, PeMessage{
									EventID: eid,
									Message: msg,
								})
							}
							result.MessagesByLang[langCode] = append(
								result.MessagesByLang[langCode], peMsgs...)
							fmt.Printf("[info]   WinAPI: %d messages for '%s' (lang=%s)\n",
								len(peMsgs), provider.Name, langCode)
						}
					}
				}
			}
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
	var allParamValueMaps []ParamMapRef
	var allParamTypes []ParamTypeRef

	for _, result := range dllResults {
		group := DllGroup{
			DLLName:        result.DLLName,
			DLLPath:        result.DLLPath,
			PEVersion:      result.Version,
			Providers:      result.Providers,
			MessagesByLang: result.MessagesByLang,
		}

		// Collect param messages for %%N expansion (v9: per-language layers)
		if len(result.ParamMessages) > 0 || len(result.ParamMessagesByLang) > 0 {
			for _, p := range result.Providers {
				allParamRefs = append(allParamRefs, paramRefEntry{
					ProviderName:   p.Name,
					Messages:       result.ParamMessages,
					MessagesByLang: result.ParamMessagesByLang,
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

		// Collect per-parameter value map references (TEMP +8 → map)
		if len(result.ParamMapRefs) > 0 {
			allParamValueMaps = append(allParamValueMaps, result.ParamMapRefs...)
		}

		// Collect per-parameter TDH InType/OutType (R10 typed rendering)
		if len(result.ParamTypes) > 0 {
			allParamTypes = append(allParamTypes, result.ParamTypes...)
		}

		// 9. CRIM+MUI fallback: add messages to this group
		// Extract for ALL languages (not just primary)
		if len(group.MessagesByLang) == 0 && len(result.CrimBlobs) > 0 {
			fmt.Printf("[info] CRIM+MUI fallback for '%s' — %d provider(s)\n",
				result.DLLName, len(result.Providers))
			for _, provider := range result.Providers {
				for _, langCode := range langCodes {
					crimResult, err := extractMUICRIMFromBlobs(
						result.DLLPath,
						result.CrimBlobs,
						provider.Name,
						provider.GUID,
						langCode,
					)
					if err == nil && crimResult != nil && len(crimResult.Messages) > 0 {
						fmt.Printf("[info]   MUI+CRIM: %d messages for '%s' (lang=%s)\n",
							len(crimResult.Messages), provider.Name, langCode)
						group.MessagesByLang[langCode] = append(
							group.MessagesByLang[langCode], crimResult.Messages...)
						// Collect per-parameter value map references (first lang only,
						// matching the ValueMaps collection below).
						if langCode == langCodes[0] && len(crimResult.ParamMapRefs) > 0 {
							allParamValueMaps = append(allParamValueMaps, crimResult.ParamMapRefs...)
						}
						// Collect ValueMaps from CRIM+MUI fallback.
						// v9: extractMUICRIMFromBlobs parses with langCode's MUI
						// D2 strings — displays land under their own lang;
						// the primary language also fills the legacy flat layer.
						{
							if result.ValueMapsByLang == nil {
								result.ValueMapsByLang = make(map[string]map[string]map[string]string)
							}
							byMap := result.ValueMapsByLang[langCode]
							if byMap == nil {
								byMap = make(map[string]map[string]string)
							}
							if len(crimResult.ValueMaps) > 0 {
								for mapName, entries := range crimResult.ValueMaps {
									vm := make(map[string]string)
									for val, display := range entries {
										vm[strconv.FormatUint(uint64(val), 10)] = display
									}
									byMap[provider.Name+"."+mapName] = vm
									if langCode == langCodes[0] {
										result.ValueMaps[provider.Name+"."+mapName] = vm
									}
								}
							}
							if len(crimResult.BitMaps) > 0 {
								for mapName, entries := range crimResult.BitMaps {
									vm := make(map[string]string)
									for bitPos, display := range entries {
										vm[strconv.FormatUint(bitPos, 10)] = display
									}
									byMap[provider.Name+"."+mapName+"_bits"] = vm
									if langCode == langCodes[0] {
										result.ValueMaps[provider.Name+"."+mapName+"_bits"] = vm
									}
								}
							}
							result.ValueMapsByLang[langCode] = byMap
						}
					}
				}
			}
		}

		// Collect ValueMaps added during CRIM+MUI fallback
		if len(result.ValueMaps) > 0 || len(result.ValueMapsByLang) > 0 {
			for _, p := range result.Providers {
				allValueMaps = append(allValueMaps, valueMapEntry{
					ProviderName:    p.Name,
					ValueMaps:       result.ValueMaps,
					ValueMapsByLang: result.ValueMapsByLang,
				})
			}
		}

		// Collect ValueMaps from CRIM+MUI fallback (after the loop)
		if len(result.ValueMaps) > 0 || len(result.ValueMapsByLang) > 0 {
			for _, p := range result.Providers {
				allValueMaps = append(allValueMaps, valueMapEntry{
					ProviderName:    p.Name,
					ValueMaps:       result.ValueMaps,
					ValueMapsByLang: result.ValueMapsByLang,
				})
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

	// 9.6 Import DLLs from remote machines
	if args.ImportDLL != "" {
		imports := importDLLDir(args.ImportDLL)
		if len(imports) > 0 {
			// Merge into dllGroups
			dllGroups = mergeImportResults(dllGroups, imports)
			fmt.Printf("[info] imported %d DLL(s) from %s\n", len(imports), args.ImportDLL)
		}
	}

	// 10. Get OS info and create the single-file system DB (schema_version 7,
	// ADR 0003). Provider-center variant extraction; cross-DLL same-name
	// providers are merged into one group (F1 orphan transplant).
	osInfo := GetOSInfo()
	fmt.Printf("[info] OS: %s %s (build %s)\n",
		osInfo.ProductName, osInfo.DisplayVersion, osInfo.BuildNumber)

	sysDBName := SystemDBFilename(osInfo)
	sysDBPath := filepath.Join(args.OutDir, sysDBName)

	variantGroups, variantValueMaps, variantValueMapsByLang, variantParamRefs, variantParamTypes := BuildProviderVariantGroups(dllResults, langCodes)
	if len(variantGroups) == 0 {
		return fmt.Errorf("no provider variant groups could be built")
	}
	variantGroups = mergeDuplicateProvidersVariants(variantGroups)
	// Phase D (2026-09-14): inject well-known classic messages into variant
	// groups — currently EventLog 6013 (netevent.dll MUI RT_MESSAGETABLE
	// 0x8000177D), unreachable by the default extraction path.
	variantGroups = injectWellKnownVariants(variantGroups, langCodes)
	// Fresh build: remove any previous DB first. CREATE TABLE IF NOT EXISTS
	// would otherwise keep a stale layout (2026-09-08: param_name column
	// silently missing because the old file survived).
	if err := os.Remove(sysDBPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove old system db: %w", err)
	}
	if err := CreateSystemDB(sysDBPath, variantGroups, osInfo, langCodes); err != nil {
		return fmt.Errorf("failed to create system DB: %w", err)
	}
	fmt.Printf("[info] created single-file DB: %s (%d providers, %d variant rows)\n",
		sysDBPath, len(variantGroups), countVariantRows(variantGroups))

	// Fold variant-extracted maps into the single file via steps 12/13/13b.
	// variantValueMaps keys are already "Provider.MapName"; split off the
	// provider prefix for the entry's ProviderName.
	for fullKey, v := range variantValueMaps {
		providerName := fullKey
		if idx := strings.Index(fullKey, "."); idx >= 0 {
			providerName = fullKey[:idx]
		}
		allValueMaps = append(allValueMaps, valueMapEntry{ProviderName: providerName, ValueMaps: map[string]map[string]string{fullKey: v}})
	}
	// v9 (2026-09-30): per-language value maps land as lang-scoped rows.
	for lang, byMap := range variantValueMapsByLang {
		for fullKey, v := range byMap {
			providerName := fullKey
			if idx := strings.Index(fullKey, "."); idx >= 0 {
				providerName = fullKey[:idx]
			}
			allValueMaps = append(allValueMaps, valueMapEntry{
				ProviderName:    providerName,
				ValueMapsByLang: map[string]map[string]map[string]string{lang: {fullKey: v}},
			})
		}
	}
	if len(variantParamRefs) > 0 {
		allParamValueMaps = append(allParamValueMaps, variantParamRefs...)
	}
	if len(variantParamTypes) > 0 {
		allParamTypes = append(allParamTypes, variantParamTypes...)
	}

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

	// 11b. Win32 系统错误码（R15）：SCM 7000/7023/7038 的 %%2/%%8/%%21 等参数引用
	// 无 provider ParameterFile（SCM 注册项实测缺失），wevtapi 回退
	// FormatMessage(FROM_SYSTEM)。parameter_refs 现只有 en-US（与现有 5732 行口径一致），
	// 全局 provider 名写入（查询不分 provider，load_param_refs 全表加载）。
	// v9（2026-09-29）：按 langCodes 每种语言各收一套——wevtapi 的系统错误文本
	// 随渲染语言本地化（zh 基线 %%2 = "系统找不到指定的文件。"），主语言层走
	// Messages，其余语言层走 MessagesByLang。
	for i, code := range langCodes {
		lcid, perr := strconv.ParseUint(strings.TrimSpace(langs[i]), 10, 32)
		if perr != nil {
			continue
		}
		sysErrs := collectSystemErrorMessages(16000, uint32(lcid))
		if len(sysErrs) == 0 {
			continue
		}
		entry := paramRefEntry{ProviderName: "Win32-System-Error"}
		if i == 0 {
			entry.Messages = sysErrs
		} else {
			entry.MessagesByLang = map[string]map[uint32]string{code: sysErrs}
		}
		allParamRefs = append(allParamRefs, entry)
		fmt.Printf("[info] Win32 system errors for %%N fallback (%s): %d entries\n", code, len(sysErrs))
	}

	// 11c. NTSTATUS 消息文本（阶段 E）：Ntfs 140 `Failure status`（InType 0x14 /
	// OutType 0x1F）基线渲染为 ntdll 消息表文本。照 R15 模式写全局 provider 组
	// "NTSTATUS-System-Error"（渲染端查表命中才替换，未命中保持原样）。
	// v9：非主语言从 ntdll 的 MUI companion 萃取（zh 基线 NTSTATUS 文本为中文）。
	if ntstatus, err := collectNtstatusMessages(); err != nil {
		fmt.Printf("[warn] NTSTATUS message table: %v\n", err)
	} else if len(ntstatus) > 0 {
		fmt.Printf("[info] NTSTATUS messages from ntdll (Phase E): %d entries\n", len(ntstatus))
		allParamRefs = append(allParamRefs, paramRefEntry{
			ProviderName: "NTSTATUS-System-Error",
			Messages:     ntstatus,
		})
	}
	ntdllPath := filepath.Join(os.Getenv("SystemRoot"), "System32", "ntdll.dll")
	for _, code := range langCodes {
		if code == primaryCode || code == "en-US" {
			continue
		}
		muiPath := FindMUICompanion(ntdllPath, code)
		if muiPath == nil {
			continue
		}
		nts, err := collectNtstatusMessagesFromPath(*muiPath)
		if err != nil || len(nts) == 0 {
			continue
		}
		fmt.Printf("[info] NTSTATUS messages from ntdll MUI (%s): %d entries\n", code, len(nts))
		allParamRefs = append(allParamRefs, paramRefEntry{
			ProviderName:   "NTSTATUS-System-Error",
			MessagesByLang: map[string]map[uint32]string{code: nts},
		})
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

	// 13b. Write param_value_maps linking event parameters to their maps
	// (param_name carried for template-scoped verification at render time).
	if len(allParamValueMaps) > 0 {
		if err := writeParamValueMaps(sysDBPath, allParamValueMaps); err != nil {
			return fmt.Errorf("failed to write param value maps: %w", err)
		}
	}

	// 13c. Write param_types (R10 / ADR 0005): TDH InType/OutType per
	// (provider, event_id, param_index, param_name) for typed rendering.
	if len(allParamTypes) > 0 {
		if err := writeParamTypes(sysDBPath, allParamTypes); err != nil {
			return fmt.Errorf("failed to write param types: %w", err)
		}
	}

	// 14. Registry event source provenance (R12 / ADR 0004): classic EventLog
	// sources union WINEVT publisher names. Optional table; readers treat an
	// empty snapshot as "unknown" and keep legacy fallback rendering.
	if sources, err := CollectEventlogSources(); err != nil {
		fmt.Printf("[warn] eventlog source collection: %v\n", err)
	} else if err := WriteEventlogSources(sysDBPath, sources); err != nil {
		return fmt.Errorf("failed to write eventlog sources: %w", err)
	} else {
		fmt.Printf("[info] wrote %d registered eventlog sources\n", len(sources))
	}

	// 15. R48 contract (2026-10-08): fail the dump when any provider-keyed
	// table holds two provider names differing only by case — the renderer
	// normalizes provider keys to lowercase, a true collision would silently
	// conflate cohorts (Disk/51 production incident).
	if err := ValidateProviderCaseCollisions(sysDBPath); err != nil {
		return fmt.Errorf("case-collision validation failed: %w", err)
	}

	fmt.Printf("[done] dump complete: %s\n", sysDBPath)
	return nil
}

func countVariantRows(groups []ProviderVariantGroup) int {
	n := 0
	for _, g := range groups {
		for _, rows := range g.VariantsByLang {
			n += len(rows)
		}
	}
	return n
}
