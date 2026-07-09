package dump

import (
	"database/sql"
	"fmt"
)

// fixOrphanedMessages copies messages from DLLs that are not linked to any
// provider into the provider's primary DLL entry. This handles the case where
// EventMessageFile lists multiple DLLs (e.g. "IoLogMsg.dll;hcmon.sys").
//
// The scanner creates separate ProviderInfo entries for each DLL, but
// CreateSystemDB's INSERT OR IGNORE silently drops the second provider
// entry (same provider_name). The second DLL's messages remain under a
// dll_id that no provider points to, making them invisible at query time.
func fixOrphanedMessages(db *sql.DB, groups []DllGroup) error {
	// Step 1: Find all dll_ids that have messages but no provider
	rows, err := db.Query(`
		SELECT m.dll_id, m.lang, m.event_id, m.message,
			m.level, m.task, m.opcode, m.keywords,
			m.parameters, m.level_name, m.keywords_name
		FROM dll_messages m
		WHERE NOT EXISTS (
			SELECT 1 FROM providers p WHERE p.dll_id = m.dll_id
		)
	`)
	if err != nil {
		return fmt.Errorf("query orphaned messages: %w", err)
	}
	defer rows.Close()

	// Step 2: Collect orphaned messages by dll_id
	type orphanMsg struct {
		lang string
		eid  uint32
		msg  string
	}
	orphanedByDLL := make(map[int64][]orphanMsg)

	for rows.Next() {
		var dllID int64
		var lang, msg string
		var eid uint32
		var level, task, opcode, keywords, params, levelName, keywordsName *string
		err := rows.Scan(&dllID, &lang, &eid, &msg,
			&level, &task, &opcode, &keywords,
			&params, &levelName, &keywordsName)
		if err != nil {
			return fmt.Errorf("scan orphaned message: %w", err)
		}
		orphanedByDLL[dllID] = append(orphanedByDLL[dllID], orphanMsg{lang: lang, eid: eid, msg: msg})
		_ = level
		_ = task
		_ = opcode
		_ = keywords
		_ = params
		_ = levelName
		_ = keywordsName
	}
	rows.Close()

	if len(orphanedByDLL) == 0 {
		return nil // no orphaned messages
	}

	// Step 3: For each orphaned dll, find which provider name it belongs to
	// by searching the in-memory groups (we don't have provider_name in dll_messages)
	for dllID := range orphanedByDLL {
		// Find the provider name for this DLL from the groups
		var providerName string
		var found bool
		for _, g := range groups {
			// Get the dll_id for this group's path
			var gDllID int64
			err := db.QueryRow("SELECT dll_id FROM dll_entries WHERE dll_path = ?", g.DLLPath).Scan(&gDllID)
			if err != nil {
				continue
			}
			if gDllID == dllID && len(g.Providers) > 0 {
				providerName = g.Providers[0].Name
				found = true
				break
			}
		}
		if !found {
			// Try by dll_name
			var dllName string
			err := db.QueryRow("SELECT dll_name FROM dll_entries WHERE dll_id = ?", dllID).Scan(&dllName)
			if err == nil {
				for _, g := range groups {
					if g.DLLName == dllName && len(g.Providers) > 0 {
						providerName = g.Providers[0].Name
						found = true
						break
					}
				}
			}
		}
		if !found {
			continue
		}

		// Find the provider's primary DLL
		var primaryDllID int64
		err := db.QueryRow("SELECT dll_id FROM providers WHERE provider_name = ?", providerName).Scan(&primaryDllID)
		if err != nil {
			continue
		}

		// Copy orphaned messages to the primary DLL
		for _, om := range orphanedByDLL[dllID] {
			_, err := db.Exec(
				"INSERT OR IGNORE INTO dll_messages (dll_id, lang, event_id, message) VALUES (?, ?, ?, ?)",
				primaryDllID, om.lang, om.eid, om.msg)
			if err != nil {
				// Silently skip errors (e.g., duplicate key)
				continue
			}
		}

		fmt.Printf("[info] fixed %d orphaned message(s) from dll_id=%d → provider %q (dll_id=%d)\n",
			len(orphanedByDLL[dllID]), dllID, providerName, primaryDllID)
	}

	return nil
}
