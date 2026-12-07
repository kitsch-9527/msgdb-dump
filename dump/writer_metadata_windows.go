package dump

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/kitsch-9527/msgdb-dump/schema"
)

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
		// v9：非主语言层按各自 lang 落行（PK 已含 lang，INSERT OR IGNORE 去重）。
		for lang, msgs := range ref.MessagesByLang {
			for paramID, message := range msgs {
				if err := InsertParameterRef(db, ref.ProviderName, int(paramID), message, lang); err != nil {
					fmt.Printf("[warn] param_ref '%s/%%%d' (%s): %v\n", ref.ProviderName, paramID, lang, err)
				} else {
					written++
				}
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
		lang          TEXT NOT NULL DEFAULT 'en-US',
		PRIMARY KEY (provider_name, map_name, entry_value, lang)
	)`); err != nil {
		return fmt.Errorf("create value_maps table: %w", err)
	}
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("begin value_maps txn: %w", err)
	}
	written := 0
	for _, vm := range maps {
		// v9 (2026-09-30): per-language rows first; the legacy layer lands as
		// en-US (the fallback language every reader keeps).
		for lang, byMap := range vm.ValueMapsByLang {
			for mapName, entries := range byMap {
				isBitmap := strings.HasSuffix(mapName, "_bits")
				for entryValue, displayName := range entries {
					if err := InsertValueMap(db, vm.ProviderName, mapName, entryValue, displayName, isBitmap, lang); err != nil {
						fmt.Printf("[warn] value_map '%s' for '%s' (%s): %v\n", mapName, vm.ProviderName, lang, err)
					} else {
						written++
					}
				}
			}
		}
		for mapName, entries := range vm.ValueMaps {
			isBitmap := strings.HasSuffix(mapName, "_bits")
			for entryValue, displayName := range entries {
				if err := InsertValueMap(db, vm.ProviderName, mapName, entryValue, displayName, isBitmap, "en-US"); err != nil {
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

// writeParamTypes writes the per-parameter TDH InType/OutType hints (R10,
// ADR 0005) into the optional param_types table.
func writeParamTypes(dbPath string, refs []ParamTypeRef) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open db for param_types: %w", err)
	}
	defer db.Close()

	if _, err := db.Exec(schema.BulkInsertPragmas); err != nil {
		return fmt.Errorf("pragmas param_types: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS param_types (
		provider_name TEXT NOT NULL,
		event_id      INTEGER NOT NULL,
		param_index   TEXT NOT NULL,
		in_type       INTEGER NOT NULL,
		out_type      INTEGER NOT NULL,
		PRIMARY KEY (provider_name, event_id, param_index)
	)`); err != nil {
		return fmt.Errorf("create param_types table: %w", err)
	}
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("begin param_types txn: %w", err)
	}
	written := 0
	for _, ref := range refs {
		if _, err := db.Exec(
			"INSERT OR IGNORE INTO param_types(provider_name, event_id, param_index, param_name, in_type, out_type) VALUES(?,?,?,?,?,?)",
			ref.ProviderName, ref.EventID, ref.ParamIndex, ref.ParamName, ref.InType, ref.OutType,
		); err != nil {
			fmt.Printf("[warn] param_type eid=%d idx=%s: %v\n", ref.EventID, ref.ParamIndex, err)
			continue
		}
		written++
	}
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("commit param_types: %w", err)
	}
	fmt.Printf("[info] wrote %d param type hints for typed rendering\n", written)
	return nil
}

// writeParamValueMaps writes the parameter → value map association table.
//
// Each row links (provider_name, event_id, param_index) to the value_maps key
// holding that parameter's display entries. This is the compiled form of the
// manifest's <data name="..." map="..."/> association, extracted from the
// CRIM TEMP item descriptor +8 field.
func writeParamValueMaps(dbPath string, refs []ParamMapRef) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open db for param_value_maps: %w", err)
	}
	defer db.Close()

	if _, err := db.Exec(schema.BulkInsertPragmas); err != nil {
		return fmt.Errorf("pragmas param_value_maps: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS param_value_maps (
		provider_name TEXT NOT NULL,
		event_id      INTEGER NOT NULL,
		param_index   TEXT NOT NULL,
		map_name      TEXT NOT NULL,
		is_bitmap     INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (provider_name, event_id, param_index)
	)`); err != nil {
		return fmt.Errorf("create param_value_maps table: %w", err)
	}
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("begin param_value_maps txn: %w", err)
	}
	written := 0
	for _, ref := range refs {
		bitmap := 0
		if ref.IsBitmap {
			bitmap = 1
		}
		if _, err := db.Exec(
			"INSERT OR IGNORE INTO param_value_maps(provider_name, event_id, param_index, param_name, map_name, is_bitmap) VALUES(?,?,?,?,?,?)",
			ref.ProviderName, ref.EventID, ref.ParamIndex, ref.ParamName, ref.MapName, bitmap,
		); err != nil {
			fmt.Printf("[warn] param_value_map eid=%d idx=%s: %v\n", ref.EventID, ref.ParamIndex, err)
			continue
		}
		written++
	}
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("commit param_value_maps: %w", err)
	}
	fmt.Printf("[info] wrote %d param value map references\n", written)
	return nil
}
