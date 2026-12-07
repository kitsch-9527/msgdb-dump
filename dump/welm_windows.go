package dump

import (
	"database/sql"
	"fmt"
)

// importWELMSeed imports data from a WELM seed database into the system DB.
//
// Only seeds with metadata schema_version=7 are accepted (ADR 0003
// single-file). Copies the 7 entity tables with INSERT OR IGNORE, resolving
// dll_id by dll_path via the existing JOIN logic.
//
// Uses ATTACH DATABASE to copy from the seed into the already-open system DB.
func importWELMSeed(db *sql.DB, welmPath string) (uint64, error) {
	// ATTACH the seed database
	_, err := db.Exec(fmt.Sprintf("ATTACH DATABASE '%s' AS seed", escapeSQL(welmPath)))
	if err != nil {
		return 0, fmt.Errorf("attach seed db: %w", err)
	}
	defer db.Exec("DETACH DATABASE seed")

	// Only schema_version=7 seeds are accepted.
	var schemaVersion string
	err = db.QueryRow("SELECT value FROM seed.metadata WHERE key = 'schema_version'").Scan(&schemaVersion)
	if err != nil {
		return 0, fmt.Errorf("welm seed has no schema_version: %w", err)
	}
	if schemaVersion != "7" {
		return 0, fmt.Errorf("welm seed schema_version=%s not supported (want 7)", schemaVersion)
	}

	// Count rows in seed
	var seedCount int
	err = db.QueryRow("SELECT COUNT(*) FROM seed.provider_message_variants").Scan(&seedCount)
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

	// Step 3: Insert message variants, resolving dll_id the same way
	if _, err := db.Exec(`INSERT OR IGNORE INTO provider_message_variants
		(provider_name, provider_guid, lang, event_id, version, level, opcode, task, keywords, channel, message_identifier, dll_id, message, parameters, level_name, keywords_name)
		SELECT s.provider_name, s.provider_guid, s.lang, s.event_id, s.version, s.level, s.opcode, s.task, s.keywords, s.channel, s.message_identifier,
			COALESCE(e.dll_id, s.dll_id), s.message, s.parameters, s.level_name, s.keywords_name
		FROM seed.provider_message_variants s
		LEFT JOIN dll_entries e ON e.dll_path = (
			SELECT dll_path FROM seed.dll_entries WHERE dll_id = s.dll_id
		)`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import provider_message_variants: %w", err)
	}

	// Step 4: metadata (keep local identity; seeds only contribute new keys)
	if _, err := db.Exec(`INSERT OR IGNORE INTO metadata (key, value)
		SELECT key, value FROM seed.metadata WHERE key NOT IN ('schema_version', 'created_at', 'langs', 'product_name', 'display_version', 'build_number', 'architecture')`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import metadata: %w", err)
	}

	// Step 5: parameter_refs
	if _, err := db.Exec(`INSERT OR IGNORE INTO parameter_refs
		(provider_name, param_id, message, lang)
		SELECT provider_name, param_id, message, lang FROM seed.parameter_refs`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import parameter_refs: %w", err)
	}

	// Step 6: value_maps (v9: the v7 seed has no lang column — seed rows land
	// as the en-US fallback layer via the lang literal)
	if _, err := db.Exec(`INSERT OR IGNORE INTO value_maps
		(provider_name, map_name, entry_value, display_name, is_bitmap, lang)
		SELECT provider_name, map_name, entry_value, display_name, is_bitmap, 'en-US' FROM seed.value_maps`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import value_maps: %w", err)
	}

	// Step 7: param_value_maps
	if _, err := db.Exec(`INSERT OR IGNORE INTO param_value_maps
		(provider_name, event_id, param_index, map_name, is_bitmap)
		SELECT provider_name, event_id, param_index, map_name, is_bitmap FROM seed.param_value_maps`); err != nil {
		db.Exec("ROLLBACK")
		return 0, fmt.Errorf("import param_value_maps: %w", err)
	}

	if _, err := db.Exec("COMMIT"); err != nil {
		return 0, fmt.Errorf("commit welm import: %w", err)
	}

	return uint64(seedCount), nil
}
