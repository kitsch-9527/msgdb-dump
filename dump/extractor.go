package dump

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/kitsch-9527/msgdb-dump/crim"
	"github.com/kitsch-9527/msgdb-dump/pe"
)

// ---------------------------------------------------------------------------
// ExtractSingleDLL — per-DLL extraction
// ---------------------------------------------------------------------------

// ExtractSingleDLL extracts all data from a single message DLL.
//
// Flow (matching Rust cmd_dump.rs extract_single_dll):
//  1. Parameter messages from ParameterMessageFile (%%N expansion)
//  2. Main PE extraction via pe.ExtractAllFromPE
//  3. RT_MESSAGETABLE branch: build PeMessage objects, enrich from CRIM, try MUI
//  4. CRIM+MUI fallback: when DLL has only WEVT_TEMPLATE (no RT_MESSAGETABLE)
func ExtractSingleDLL(dllPath string, providers []ProviderInfo, langLCIDs, langCodes []string) *DLLResult {
	result := &DLLResult{
		DLLName:        filepath.Base(dllPath),
		DLLPath:        dllPath,
		Version:        "0.0.0.0",
		MessagesByLang: make(map[string][]PeMessage),
		Providers:      providers,
		ParamMessages:  make(map[uint32]string),
		ValueMaps:      make(map[string]map[string]string),
	}

	// 1. Extract parameter messages from ParameterMessageFile (%%N expansion)
	seenParamPaths := make(map[string]bool)
	for _, p := range providers {
		if p.ParameterFile != nil && *p.ParameterFile != "" {
			paramPath := *p.ParameterFile
			if !seenParamPaths[paramPath] {
				seenParamPaths[paramPath] = true
				if msgs := extractMessages(paramPath); msgs != nil {
					for eid, msg := range msgs {
						result.ParamMessages[eid] = msg
					}
				}
			}
		}
	}

	// 2. Main PE extraction
	combined, err := pe.ExtractAllFromPE(dllPath)
	if err != nil {
		return result
	}

	result.Version = combined.Version
	result.CrimBlobs = combined.CrimBlobs

	// 3. RT_MESSAGETABLE branch: messages found in DLL
	if len(combined.Messages) > 0 {
		// Build PeMessage objects from flat message map
		primaryMsgs := buildPeMessages(combined.Messages, nil, nil)

		// Apply CRIM message_id -> event_id mapping
		// resource IDs to manifest-defined event IDs.
		msgIDMap := buildMessageIDMap(combined.CrimBlobs, providers)
		if len(msgIDMap) > 0 {
			primaryMsgs = applyCRIMMessageMapping(primaryMsgs, msgIDMap)
		}

		result.MessagesByLang["en-US"] = primaryMsgs

		// Try MUI companions for additional languages
		for _, code := range langCodes {
			if code == "en-US" {
				continue
			}
			muiPath := FindMUICompanion(dllPath, code)
			if muiPath == nil {
				continue
			}
			if muiCombined, err := pe.ExtractAllFromPE(*muiPath); err == nil {
				if len(muiCombined.Messages) > 0 {
					muiMsgs := buildPeMessages(muiCombined.Messages, nil, nil)
					if len(msgIDMap) > 0 {
						muiMsgs = applyCRIMMessageMapping(muiMsgs, msgIDMap)
					}
					result.MessagesByLang[code] = muiMsgs
				}
			}
		}

		// LEVL/KEYW enrichment from CRIM blobs
		enrichFromCRIM(result, providers)
	}

	// 4. CRIM+MUI fallback: no messages, but CRIM blobs exist
	if len(result.MessagesByLang) == 0 && len(combined.CrimBlobs) > 0 {
		for i, code := range langCodes {
			lcid := langLCIDs[i]
			var allMsgs []PeMessage
			for _, p := range providers {
				msgs, err := extractMUICRIMFromBlobs(
					dllPath, combined.CrimBlobs, p.Name, p.GUID, lcid,
				)
				if err == nil && len(msgs) > 0 {
					allMsgs = append(allMsgs, msgs...)
				}
			}
			// Dedup by event_id (first match wins)
			deduped := dedupPeMessages(allMsgs)
			if len(deduped) > 0 {
				result.MessagesByLang[code] = deduped
			}
		}
	}


	// 5. MUI-only fallback: LN DLL has no messages at all
	// Try extracting from MUI companion directly (e.g. IoLogMsg.dll, esent.dll).
	if len(result.MessagesByLang) == 0 && len(combined.CrimBlobs) == 0 {
		// Try each requested language
		for _, code := range langCodes {
			if code == "en-US" {
				continue
			}
			muiPath := FindMUICompanion(dllPath, code)
			if muiPath == nil {
				continue
			}
			if muiCombined, err := pe.ExtractAllFromPE(*muiPath); err == nil {
				if len(muiCombined.Messages) > 0 {
					muiMsgs := buildPeMessages(muiCombined.Messages, nil, nil)
					msgIDMap := buildMessageIDMap(combined.CrimBlobs, providers)
					if len(msgIDMap) > 0 {
						muiMsgs = applyCRIMMessageMapping(muiMsgs, msgIDMap)
					}
					result.MessagesByLang[code] = muiMsgs
				}
			}
		}
		// Also try en-US MUI companion
		muiPath := FindMUICompanion(dllPath, "en-US")
		if muiPath != nil {
			if muiCombined, err := pe.ExtractAllFromPE(*muiPath); err == nil {
				if len(muiCombined.Messages) > 0 {
					muiMsgs := buildPeMessages(muiCombined.Messages, nil, nil)
					msgIDMap := buildMessageIDMap(combined.CrimBlobs, providers)
					if len(msgIDMap) > 0 {
						muiMsgs = applyCRIMMessageMapping(muiMsgs, msgIDMap)
					}
					result.MessagesByLang["en-US"] = muiMsgs
				}
			}
		}
	}
	return result
}

// ---------------------------------------------------------------------------
// extractMessages — thin wrapper to extract message table from a DLL
// ---------------------------------------------------------------------------

func extractMessages(dllPath string) map[uint32]string {
	combined, err := pe.ExtractAllFromPE(dllPath)
	if err != nil {
		return nil
	}
	return combined.Messages
}

// ---------------------------------------------------------------------------
// buildPeMessages — convert flat message map to PeMessage objects
// ---------------------------------------------------------------------------

// buildPeMessages converts a flat map[uint32]string (from ParseMessageTable)
// to a sorted []PeMessage slice, attaching any WEVT template parameters
// and CRIM-provided metadata if available.
//
// When wevtParams or eventMap is nil, PeMessage fields beyond EventID/Message
// remain nil (caller enriches later via enrichFromCRIM).
func buildPeMessages(msgs map[uint32]string, wevtParams map[string]map[string]string, eventMap map[uint32]crim.EventEntry) []PeMessage {
	if len(msgs) == 0 {
		return nil
	}

	// Sort event IDs for deterministic output
	eids := make([]uint32, 0, len(msgs))
	for eid := range msgs {
		eids = append(eids, eid)
	}
	sort.Slice(eids, func(i, j int) bool { return eids[i] < eids[j] })

	pm := make([]PeMessage, 0, len(eids))
	for _, eid := range eids {
		p := PeMessage{
			EventID: eid,
			Message: msgs[eid],
		}

		// Attach WEVT template parameter names if available
		if wevtParams != nil {
			eidStr := strconv.FormatUint(uint64(eid), 10)
			if params, ok := wevtParams[eidStr]; ok && len(params) > 0 {
				p.Parameters = &params
			}
		}

		// Attach CRIM event entry metadata if available
		if eventMap != nil {
			if ev, ok := eventMap[eid]; ok {
				// Level
				if ev.Level != 0 {
					lvl := ev.Level
					p.Level = &lvl
				}
				// Task
				// (task name resolution happens in enrichFromCRIM)
				_ = ev
			}
		}

		pm = append(pm, p)
	}
	return pm
}

// ---------------------------------------------------------------------------
// buildMessageIDMap — build message_id → EventEntry mapping from CRIM blobs
// ---------------------------------------------------------------------------

// buildMessageIDMap parses CRIM blobs for the given providers and builds a
// map of message_identifier → EventEntry. This enables remapping messages
// from RT_MESSAGETABLE resource IDs to manifest-defined event IDs.
//
// Some providers (e.g. Microsoft-Windows-Servicing) store messages in their
// DLL's RT_MESSAGETABLE under resource IDs while the CRIM manifest defines
// event IDs that reference those resource IDs via EventEntry.MessageID.
func buildMessageIDMap(crimBlobs [][]byte, providers []ProviderInfo) map[uint32]crim.EventEntry {
	if len(crimBlobs) == 0 || len(providers) == 0 {
		return nil
	}
	msgIDMap := make(map[uint32]crim.EventEntry)
	for _, p := range providers {
		if p.GUID == nil {
			continue
		}
		for _, blob := range crimBlobs {
			pd := crim.ParseProviderData(blob, *p.GUID)
			if pd == nil || len(pd.Events) == 0 {
				continue
			}
			for _, ev := range pd.Events {
				if ev.MessageID == 0xFFFFFFFF || ev.MessageID == 0 {
					continue
				}
				if _, exists := msgIDMap[ev.MessageID]; !exists {
					msgIDMap[ev.MessageID] = ev
				}
			}
		}
	}
	if len(msgIDMap) == 0 {
		return nil
	}
	return msgIDMap
}

// applyCRIMMessageMapping remaps PeMessage event IDs from resource IDs to
// manifest-defined event IDs using a message_id → EventEntry map.
//
// The returned slice is a new allocation; the input is not modified.
func applyCRIMMessageMapping(msgs []PeMessage, msgIDMap map[uint32]crim.EventEntry) []PeMessage {
	if len(msgs) == 0 {
		return nil
	}
	result := make([]PeMessage, 0, len(msgs))
	seenEIDs := make(map[uint16]bool)
	for _, m := range msgs {
		ev, ok := msgIDMap[m.EventID]
		if !ok {
			result = append(result, m)
			continue
		}
		if seenEIDs[ev.EventID] {
			continue
		}
		seenEIDs[ev.EventID] = true
		p := PeMessage{
			EventID:      uint32(ev.EventID),
			Message:      m.Message,
			ProviderName: m.ProviderName,
		}
		if ev.Level != 0 {
			lvl := ev.Level
			p.Level = &lvl
		}
		result = append(result, p)
	}
	return result
}

// ---------------------------------------------------------------------------
// enrichFromCRIM — apply LEVL/KEYW/TASK/OPCO metadata to all messages
// ---------------------------------------------------------------------------

// enrichFromCRIM iterates over all CRIM blobs in the result, parses provider
// data for each provider, and applies level_name, keywords_name, task, opcode
// to matching PeMessage objects across all languages.
func enrichFromCRIM(result *DLLResult, providers []ProviderInfo) {
	if len(result.CrimBlobs) == 0 {
		return
	}

	for _, p := range providers {
		if p.GUID == nil {
			continue
		}
		for _, blob := range result.CrimBlobs {
			pd := crim.ParseProviderData(blob, *p.GUID)
			if pd == nil || len(pd.Events) == 0 {
				continue
			}

			// Build event_id -> EventEntry map
			eventMap := make(map[uint32]crim.EventEntry)
			for _, ev := range pd.Events {
				eventMap[uint32(ev.EventID)] = ev
			}

			// Apply level_name and keywords_name to messages in all languages
			for lang := range result.MessagesByLang {
				msgs := result.MessagesByLang[lang]
				for i := range msgs {
					ev, ok := eventMap[msgs[i].EventID]
					if !ok {
						continue
					}

					// Level name
					if ev.LevelOffset != nil {
						if name, ok := pd.LevelsByOffset[*ev.LevelOffset]; ok {
							msgs[i].LevelName = &name
						}
					} else if name, ok := pd.Levels[uint32(ev.Level)]; ok {
						msgs[i].LevelName = &name
					}

					// Keywords name
					kws := resolveKeywords(ev.Keywords, pd.KeywordsMap)
					if kws != "" {
						msgs[i].KeywordsName = &kws
					}

					// Task name
					if ev.TaskOffset != nil {
						if name, ok := pd.TasksByOffset[*ev.TaskOffset]; ok {
							msgs[i].Task = &name
						}
					} else if name, ok := pd.Tasks[uint32(ev.Task)]; ok {
						msgs[i].Task = &name
					}

					// Opcode name
					if ev.OpcodeOffset != nil {
						if name, ok := pd.OpcodesByOffset[*ev.OpcodeOffset]; ok {
							msgs[i].Opcode = &name
						}
					} else if name, ok := pd.Opcodes[uint32(ev.Opcode)]; ok {
						msgs[i].Opcode = &name
					}
				}
				result.MessagesByLang[lang] = msgs
			}

			// Extract value maps
			for mapName, entries := range pd.ValueMaps {
				vm := make(map[string]string)
				for val, display := range entries {
					vm[strconv.FormatUint(uint64(val), 10)] = display
				}
				result.ValueMaps[p.Name+"."+mapName] = vm
			}
			for mapName, entries := range pd.BitMaps {
				vm := make(map[string]string)
				for bitPos, display := range entries {
					vm[strconv.FormatUint(bitPos, 10)] = display
				}
				result.ValueMaps[p.Name+"."+mapName+"_bits"] = vm
			}
		}
	}
}

// resolveKeywords checks which keyword masks apply to a given event's keywords
// value and returns a comma-separated list of keyword names.
func resolveKeywords(eventKW uint64, kwMap map[uint64]string) string {
	if len(kwMap) == 0 {
		return ""
	}
	var names []string
	for mask, name := range kwMap {
		if eventKW&mask == mask {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// ---------------------------------------------------------------------------
// extractMUICRIMFromBlobs — CRIM+MUI fallback extraction
// ---------------------------------------------------------------------------

// extractMUICRIMFromBlobs extracts messages from CRIM blobs plus MUI companion
// when the main DLL has no RT_MESSAGETABLE (EventManifest providers).
//
// Flow:
//  1. Parse all CRIM blobs for the target provider
//  2. Find MUI companion for the requested language
//  3. Extract MUI message table
//  4. Match CRIM event entries to MUI messages by message_identifier
//  5. Build PeMessage objects with CRIM metadata
func extractMUICRIMFromBlobs(dllPath string, crimBlobs [][]byte, providerName string, providerGUID *string, langLCID string) ([]PeMessage, error) {
	if len(crimBlobs) == 0 {
		return nil, fmt.Errorf("no CRIM blobs for %s", providerName)
	}

	// 1. Parse CRIM blobs for event entries
	var allEvents []crim.EventEntry
	var allPD *crim.ProviderData

	for _, blob := range crimBlobs {
		if providerGUID != nil {
			pd := crim.ParseProviderData(blob, *providerGUID)
			if pd != nil && len(pd.Events) > 0 {
				if allPD == nil {
					allPD = pd
				} else {
					allPD.Events = append(allPD.Events, pd.Events...)
				}
				allEvents = append(allEvents, pd.Events...)
			}
		} else {
			// No GUID — scan for all EVNT blocks unfiltered
			events := parseCRIMUnfilteredEVNT(blob)
			if len(events) > 0 {
				allEvents = append(allEvents, events...)
			}
		}
	}

	if len(allEvents) == 0 {
		return nil, fmt.Errorf("no events found in CRIM blobs for %s", providerName)
	}

	// 2. Find MUI companion
	langCode := LCIDToLangCode(langLCID)
	muiPath := FindMUICompanion(dllPath, langCode)
	if muiPath == nil {
		return nil, fmt.Errorf("no MUI companion for %s at lang %s", dllPath, langCode)
	}

	// 3. Extract MUI messages
	muiCombined, err := pe.ExtractAllFromPE(*muiPath)
	if err != nil || len(muiCombined.Messages) == 0 {
		return nil, fmt.Errorf("no messages in MUI companion %s: %v", *muiPath, err)
	}

	// 4. Build inverted lookup: message_identifier -> EventEntry
	msgIDMap := make(map[uint32]crim.EventEntry)
	for _, ev := range allEvents {
		if ev.MessageID != 0xFFFFFFFF && ev.MessageID != 0 {
			msgIDMap[ev.MessageID] = ev
		}
	}

	// 5. Match MUI messages to CRIM events by message_identifier
	var msgs []PeMessage
	seenEIDs := make(map[uint32]bool)

	// Sort message IDs for deterministic output
	var msgIDs []uint32
	for mid := range muiCombined.Messages {
		msgIDs = append(msgIDs, mid)
	}
	sort.Slice(msgIDs, func(i, j int) bool { return msgIDs[i] < msgIDs[j] })

	for _, msgID := range msgIDs {
		msgText := muiCombined.Messages[msgID]
		if msgText == "" {
			continue
		}

		ev, ok := msgIDMap[msgID]
		if !ok {
			continue
		}

		eid := uint32(ev.EventID)
		if seenEIDs[eid] {
			continue // dedup by event_id
		}
		seenEIDs[eid] = true

		p := PeMessage{
			EventID:      eid,
			Message:      msgText,
			ProviderName: &providerName,
		}

		// Apply CRIM metadata
		if ev.Level != 0 {
			lvl := ev.Level
			p.Level = &lvl
		}
		if allPD != nil {
			if ev.LevelOffset != nil {
				if name, ok := allPD.LevelsByOffset[*ev.LevelOffset]; ok {
					p.LevelName = &name
				}
			} else if name, ok := allPD.Levels[uint32(ev.Level)]; ok {
				p.LevelName = &name
			}
			if kws := resolveKeywords(ev.Keywords, allPD.KeywordsMap); kws != "" {
				p.KeywordsName = &kws
			}
			if ev.TaskOffset != nil {
				if name, ok := allPD.TasksByOffset[*ev.TaskOffset]; ok {
					p.Task = &name
				}
			} else if name, ok := allPD.Tasks[uint32(ev.Task)]; ok {
				p.Task = &name
			}
			if ev.OpcodeOffset != nil {
				if name, ok := allPD.OpcodesByOffset[*ev.OpcodeOffset]; ok {
					p.Opcode = &name
				}
			} else if name, ok := allPD.Opcodes[uint32(ev.Opcode)]; ok {
				p.Opcode = &name
			}
		}

		msgs = append(msgs, p)
	}

	if len(msgs) == 0 {
		return nil, fmt.Errorf("no matched MUI messages for %s", providerName)
	}
	return msgs, nil
}

// parseCRIMUnfilteredEVNT scans a CRIM blob for all EVNT blocks (unfiltered by
// provider GUID). Used in the CRIM+MUI fallback when no GUID is available.
func parseCRIMUnfilteredEVNT(data []byte) []crim.EventEntry {
	if len(data) < 4 || string(data[:4]) != "CRIM" {
		return nil
	}
	var all []crim.EventEntry
	for i := 0; i <= len(data)-4; i++ {
		if data[i] == 'E' && data[i+1] == 'V' && data[i+2] == 'N' && data[i+3] == 'T' {
			events := crim.ParseEVNTBlock(data, i)
			all = append(all, events...)
		}
	}
	return all
}

// ---------------------------------------------------------------------------
// dedupPeMessages deduplicates PeMessage objects by event_id (first wins).
// ---------------------------------------------------------------------------

func dedupPeMessages(msgs []PeMessage) []PeMessage {
	seen := make(map[uint32]bool)
	var result []PeMessage
	for _, m := range msgs {
		if !seen[m.EventID] {
			seen[m.EventID] = true
			result = append(result, m)
		}
	}
	return result
}

// ---------------------------------------------------------------------------
// GlobMatch
// ---------------------------------------------------------------------------

// GlobMatch checks if name matches a simple glob pattern supporting * and ?.
//
// - '*' matches any sequence of characters (including empty)
// - '?' matches any single character
// - No escape characters
//
// This is a simple recursive/backtracking matcher (not regex-based),
// matching the Rust cmd_dump.rs glob_match behaviour.
func GlobMatch(pattern, name string) bool {
	// Empty pattern matches everything
	if pattern == "" {
		return true
	}

	px := 0 // pattern index
	nx := 0 // name index
	star := -1
	starNx := 0

	for nx < len(name) {
		if px < len(pattern) && (pattern[px] == '?' || pattern[px] == name[nx]) {
			px++
			nx++
		} else if px < len(pattern) && pattern[px] == '*' {
			star = px
			starNx = nx
			px++
		} else if star >= 0 {
			px = star + 1
			starNx++
			nx = starNx
		} else {
			return false
		}
	}

	// Consume trailing * in pattern
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}
