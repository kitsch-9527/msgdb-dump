package schema

import (
	"strings"
	"testing"
)

// tableNames is the expected set of table names in the v4 schema.
var tableNames = []string{
	"dll_entries",
	"dll_messages",
	"metadata",
	"parameter_refs",
	"providers",
	"value_maps",
}

// indexNames is the expected set of index names in the v4 schema.
var indexNames = []string{
	"idx_dll_messages_eid",
	"idx_dll_messages_dll",
	"idx_providers_dll",
}

func TestSchemaV4DDL_ContainsAllTables(t *testing.T) {
	for _, name := range tableNames {
		if !strings.Contains(SchemaV4DDL, "CREATE TABLE IF NOT EXISTS "+name) {
			t.Errorf("SchemaV4DDL missing table: %s", name)
		}
	}
}

func TestSchemaV4DDL_HasPrimaryKeys(t *testing.T) {
	// Each table should have a PRIMARY KEY or be a join table
	expectedPKs := map[string]string{
		"dll_entries":    "PRIMARY KEY",
		"providers":      "PRIMARY KEY",
		"dll_messages":   "PRIMARY KEY",
		"metadata":       "PRIMARY KEY",
		"parameter_refs": "PRIMARY KEY",
		"value_maps":     "PRIMARY KEY",
	}
	for _, name := range tableNames {
		pk := expectedPKs[name]
		if !strings.Contains(SchemaV4DDL, pk) {
			t.Errorf("table %s should contain %q", name, pk)
		}
	}
}

func TestSchemaV4Indexes_ContainsAllIndexes(t *testing.T) {
	for _, name := range indexNames {
		if !strings.Contains(SchemaV4Indexes, "CREATE INDEX IF NOT EXISTS "+name) {
			t.Errorf("SchemaV4Indexes missing index: %s", name)
		}
	}
}

func TestSchemaV4DDL_DLLMessagesCompositePK(t *testing.T) {
	// The dll_messages table uses a composite primary key
	if !strings.Contains(SchemaV4DDL, "PRIMARY KEY (dll_id, lang, event_id)") {
		t.Error("dll_messages should have composite PK (dll_id, lang, event_id)")
	}
}

func TestBulkInsertPragmas_ContainsPragmas(t *testing.T) {
	expectedPragmas := []string{"synchronous=OFF", "journal_mode=MEMORY", "cache_size=-64000", "page_size=65536"}
	for _, p := range expectedPragmas {
		if !strings.Contains(BulkInsertPragmas, p) {
			t.Errorf("BulkInsertPragmas missing: %s", p)
		}
	}
}
