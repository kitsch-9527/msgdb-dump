package dump

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	"github.com/kitsch-9527/msgdb-dump/schema"
)

// CreateSystemDB creates the system-level messages database in a single transaction.
//
// Parameters:
//   - dbPath: full path for the output .db file
//   - dllGroups: list of DLL groups with providers and messages per language
//   - osInfo: OS identification data for metadata
//   - langCodes: list of language codes stored in metadata (e.g. ["en-US", "zh-CN"])
//
// Transaction flow (same order as Rust):
//  1. Open/Create dbPath
//  2. Execute BulkInsertPragmas
//  3. BEGIN
//  4. Execute SchemaV4DDL
//  5. For each DllGroup:
//     a. InsertDLLEntry -> dll_id
//     b. InsertProvidersBatch
//     c. For each (lang, messages): InsertDLLMessagesBatch
//  6. Insert metadata
//  7. COMMIT
//  8. Execute SchemaV4Indexes
//  9. ANALYZE
func CreateSystemDB(dbPath string, dllGroups []DllGroup, osInfo OsInfo, langCodes []string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("failed to open system db '%s': %w", dbPath, err)
	}
	defer db.Close()

	// Apply PRAGMAs for bulk write speed
	if _, err := db.Exec(schema.BulkInsertPragmas); err != nil {
		return fmt.Errorf("failed to set PRAGMAs: %w", err)
	}

	// Begin transaction
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	// Create schema (all 6 tables)
	if _, err := db.Exec(schema.SchemaV4DDL); err != nil {
		return fmt.Errorf("failed to create schema: %w", err)
	}

	// Insert DLL entries and related data
	for _, group := range dllGroups {
		dllID, err := insertDLLEntry(db, group.DLLName, group.DLLPath, group.PEVersion)
		if err != nil {
			return err
		}

		if err := insertProvidersBatch(db, dllID, group.Providers); err != nil {
			return err
		}

		for lang, msgs := range group.MessagesByLang {
			if err := insertDLLMessagesBatch(db, dllID, lang, msgs); err != nil {
				return err
			}
		}
	}

	// Insert metadata
	if err := insertSystemMetadata(db, osInfo, langCodes); err != nil {
		return err
	}

	// Commit transaction
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	// Create indexes after bulk insert (deferred for speed)
	if _, err := db.Exec(schema.SchemaV4Indexes); err != nil {
		return fmt.Errorf("failed to create indexes: %w", err)
	}

	// ANALYZE for query planner
	if _, err := db.Exec("ANALYZE"); err != nil {
		return fmt.Errorf("failed to ANALYZE: %w", err)
	}

	// Fix orphaned messages: copy messages from DLLs that have no
	// provider pointing to them into the provider's primary DLL entry.
	// This handles EventMessageFile with multiple DLLs.
	if err := fixOrphanedMessages(db, dllGroups); err != nil {
		return fmt.Errorf("fix orphaned messages: %w", err)
	}

	return nil
}

// InsertParameterRef inserts a single %%N parameter reference.
func InsertParameterRef(db *sql.DB, providerName string, paramID int, message, lang string) error {
	_, err := db.Exec(
		"INSERT OR IGNORE INTO parameter_refs (provider_name, param_id, message, lang) VALUES (?, ?, ?, ?)",
		providerName, paramID, message, lang,
	)
	if err != nil {
		return fmt.Errorf("failed to insert param_ref %s/%%%d: %w", providerName, paramID, err)
	}
	return nil
}

// InsertValueMap inserts a single value map entry (is_bitmap=false).
func InsertValueMap(db *sql.DB, providerName, mapName, entryValue, displayName string, isBitmap bool) error {
	bitmapVal := 0
	if isBitmap {
		bitmapVal = 1
	}
	_, err := db.Exec(
		"INSERT OR IGNORE INTO value_maps (provider_name, map_name, entry_value, display_name, is_bitmap) VALUES (?, ?, ?, ?, ?)",
		providerName, mapName, entryValue, displayName, bitmapVal,
	)
	if err != nil {
		return fmt.Errorf("failed to insert value_map '%s' for %s: %w", mapName, providerName, err)
	}
	return nil
}

// --- Internal helpers -------------------------------------------------------

// insertDLLEntry inserts or ignores a DLL entry, returns dll_id.
// Idempotent: same dll_path -> same dll_id.
func insertDLLEntry(db *sql.DB, dllName, dllPath, peVersion string) (int64, error) {
	_, err := db.Exec(
		"INSERT OR IGNORE INTO dll_entries (dll_name, dll_path, pe_version) VALUES (?, ?, ?)",
		dllName, dllPath, peVersion,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to insert dll_entry '%s': %w", dllPath, err)
	}

	var id int64
	err = db.QueryRow("SELECT dll_id FROM dll_entries WHERE dll_path = ?", dllPath).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("failed to read dll_id for '%s': %w", dllPath, err)
	}
	return id, nil
}

// insertProvidersBatch inserts providers for a DLL using multi-row VALUES syntax.
func insertProvidersBatch(db *sql.DB, dllID int64, providers []ProviderInfo) error {
	if len(providers) == 0 {
		return nil
	}

	stmt := "INSERT OR IGNORE INTO providers (provider_name, guid, channel, dll_id) VALUES "
	for i, p := range providers {
		if i > 0 {
			stmt += ", "
		}
		stmt += fmt.Sprintf("('%s',%s,%s,%d)",
			escapeSQL(p.Name),
			optStrSQL(p.GUID),
			optStrSQL(p.Channel),
			dllID,
		)
	}

	if _, err := db.Exec(stmt); err != nil {
		return fmt.Errorf("failed to batch insert providers for dll_id=%d: %w", dllID, err)
	}
	return nil
}

// insertDLLMessagesBatch inserts messages for a DLL + language combination.
// Uses chunked multi-row INSERT with OR IGNORE (chunk size: 500).
func insertDLLMessagesBatch(db *sql.DB, dllID int64, lang string, messages []PeMessage) error {
	if len(messages) == 0 {
		return nil
	}

	const chunkSize = 500

	for start := 0; start < len(messages); start += chunkSize {
		end := start + chunkSize
		if end > len(messages) {
			end = len(messages)
		}
		chunk := messages[start:end]

		stmt := "INSERT OR IGNORE INTO dll_messages " +
			"(dll_id, lang, event_id, message, level, task, opcode, keywords, parameters, level_name, keywords_name) VALUES "

		for i, msg := range chunk {
			if i > 0 {
				stmt += ", "
			}

			var paramsJSON string
			if msg.Parameters != nil {
				b, err := json.Marshal(*msg.Parameters)
				if err != nil {
					return fmt.Errorf("failed to marshal parameters for event %d: %w", msg.EventID, err)
				}
				paramsJSON = string(b)
			}

			stmt += fmt.Sprintf("(%d,'%s',%d,'%s',%s,%s,%s,%s,%s,%s,%s)",
				dllID,
				escapeSQL(lang),
				msg.EventID,
				escapeSQL(msg.Message),
				optU8SQL(msg.Level),
				optStrSQL(msg.Task),
				optStrSQL(msg.Opcode),
				optStrSQL(msg.Keywords),
				optStrPtr(&paramsJSON, msg.Parameters == nil),
				optStrSQL(msg.LevelName),
				optStrSQL(msg.KeywordsName),
			)
		}

		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("failed to batch insert dll_messages for dll_id=%d: %w", dllID, err)
		}
	}

	return nil
}

// insertSystemMetadata inserts metadata rows about the OS and database creation.
func insertSystemMetadata(db *sql.DB, osInfo OsInfo, langCodes []string) error {
	now := time.Now().UTC().Format(time.RFC3339)

	type kv struct{ key, value string }
	rows := []kv{
		{"product_name", osInfo.ProductName},
		{"display_version", osInfo.DisplayVersion},
		{"build_number", osInfo.BuildNumber},
		{"created_at", now},
		{"schema_version", "4"},
		{"langs", joinLangCodes(langCodes)},
	}

	for _, r := range rows {
		if _, err := db.Exec("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)", r.key, r.value); err != nil {
			return fmt.Errorf("failed to insert metadata '%s': %w", r.key, err)
		}
	}

	if osInfo.Architecture != nil {
		if _, err := db.Exec("INSERT OR REPLACE INTO metadata (key, value) VALUES ('architecture', ?)", *osInfo.Architecture); err != nil {
			return fmt.Errorf("failed to insert architecture: %w", err)
		}
	}

	return nil
}

// --- SQL escaping helpers ---------------------------------------------------

// escapeSQL doubles single quotes for safe SQL string embedding.
func escapeSQL(s string) string {
	escaped := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			escaped = append(escaped, '\'', '\'')
		} else {
			escaped = append(escaped, s[i])
		}
	}
	return string(escaped)
}

// optStrSQL formats an optional string for SQL: wraps in quotes if present, NULL otherwise.
func optStrSQL(s *string) string {
	if s == nil || *s == "" {
		return "NULL"
	}
	return "'" + escapeSQL(*s) + "'"
}

// optStrPtr formats an optional string pointer for SQL.
// If isNil is true, returns NULL; otherwise wraps in quotes.
func optStrPtr(s *string, isNil bool) string {
	if isNil || s == nil {
		return "NULL"
	}
	return "'" + escapeSQL(*s) + "'"
}

// optU8SQL formats an optional uint8 for SQL: number if present, NULL otherwise.
func optU8SQL(v *uint8) string {
	if v == nil {
		return "NULL"
	}
	return fmt.Sprintf("%d", *v)
}

// joinLangCodes joins language codes into a comma-separated string.
func joinLangCodes(codes []string) string {
	result := ""
	for i, c := range codes {
		if i > 0 {
			result += ","
		}
		result += c
	}
	return result
}
