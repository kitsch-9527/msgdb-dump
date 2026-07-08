package dump

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// DLL DB DDL constants (private to this file).
// The DLL DB is a simpler schema: messages table + metadata table.
const (
	dllDBMessagesDDL = `
CREATE TABLE IF NOT EXISTS messages (
    lang       TEXT NOT NULL DEFAULT 'en-US',
    event_id   INTEGER NOT NULL,
    message    TEXT NOT NULL,
    level      INTEGER,
    task       TEXT,
    opcode     TEXT,
    keywords   TEXT,
    parameters TEXT,
    PRIMARY KEY (lang, event_id)
);`

	dllDBMetadataDDL = `
CREATE TABLE IF NOT EXISTS metadata (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
);`

	dllDBMessageIndex = `CREATE INDEX IF NOT EXISTS idx_messages_event_id ON messages(event_id);`
)

// CreateDLLDB creates a per-DLL messages database.
//
// Parameters:
//   - dbPath: full path for the output .db file
//   - dllName: DLL file name (e.g. "adtschema.dll")
//   - lang: language LCID string (e.g. "1033")
//   - peVersion: PE version string (e.g. "10.0.22621.1")
//   - messages: PeMessage slice for this DLL
//   - msgLang: language code to tag all messages with (e.g. "en-US")
//
// Uses WAL journal mode (matching Rust: PRAGMA journal_mode=WAL).
func CreateDLLDB(dbPath, dllName, lang, peVersion string, messages []PeMessage, msgLang string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("failed to open dll db '%s': %w", dbPath, err)
	}
	defer db.Close()

	// Enable WAL mode
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		return fmt.Errorf("failed to set WAL mode: %w", err)
	}

	// Begin transaction
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	// Create schema
	if err := createDLLSchema(db); err != nil {
		return err
	}

	// Insert messages
	if err := insertDLLMessages(db, messages, msgLang); err != nil {
		return err
	}

	// Insert metadata
	if err := insertDLLMetadata(db, dllName, lang, peVersion, msgLang); err != nil {
		return err
	}

	// Commit
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	// ANALYZE
	if _, err := db.Exec("ANALYZE"); err != nil {
		return fmt.Errorf("failed to ANALYZE: %w", err)
	}

	return nil
}

// MergeDLLMessages merges messages for a different language into an existing DLL db.
//
// Parameters:
//   - dbPath: full path to an existing DLL .db file
//   - messages: PeMessage slice for this language
//   - msgLang: language code to tag all messages with (e.g. "zh-CN")
func MergeDLLMessages(dbPath string, messages []PeMessage, msgLang string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("failed to open dll db '%s': %w", dbPath, err)
	}
	defer db.Close()

	// Begin transaction
	if _, err := db.Exec("BEGIN"); err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	// Insert messages for this language
	if err := insertDLLMessages(db, messages, msgLang); err != nil {
		return err
	}

	// Commit
	if _, err := db.Exec("COMMIT"); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// --- Internal helpers -------------------------------------------------------

// createDLLSchema creates the DLL-level tables and indexes.
func createDLLSchema(db *sql.DB) error {
	if _, err := db.Exec(dllDBMessagesDDL); err != nil {
		return fmt.Errorf("failed to create dll messages table: %w", err)
	}
	if _, err := db.Exec(dllDBMetadataDDL); err != nil {
		return fmt.Errorf("failed to create dll metadata table: %w", err)
	}
	if _, err := db.Exec(dllDBMessageIndex); err != nil {
		return fmt.Errorf("failed to create dll message index: %w", err)
	}
	return nil
}

// insertDLLMessages inserts message rows into the DLL DB, tagged with msgLang.
func insertDLLMessages(db *sql.DB, messages []PeMessage, msgLang string) error {
	if len(messages) == 0 {
		return nil
	}

	stmt, err := db.Prepare(
		"INSERT OR IGNORE INTO messages (lang, event_id, message, level, task, opcode, keywords, parameters) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
	)
	if err != nil {
		return fmt.Errorf("failed to prepare dll message insert: %w", err)
	}
	defer stmt.Close()

	for _, msg := range messages {
		var paramsJSON *string
		if msg.Parameters != nil {
			b, err := json.Marshal(*msg.Parameters)
			if err != nil {
				return fmt.Errorf("failed to marshal parameters for event %d: %w", msg.EventID, err)
			}
			s := string(b)
			paramsJSON = &s
		}

		_, err := stmt.Exec(
			msgLang,
			msg.EventID,
			msg.Message,
			msg.Level,
			msg.Task,
			msg.Opcode,
			msg.Keywords,
			paramsJSON,
		)
		if err != nil {
			return fmt.Errorf("failed to insert dll message for event %d: %w", msg.EventID, err)
		}
	}

	return nil
}

// insertDLLMetadata inserts metadata about the DLL and database.
func insertDLLMetadata(db *sql.DB, dllName, lang, peVersion, msgLang string) error {
	now := time.Now().UTC().Format(time.RFC3339)

	rows := []struct{ key, value string }{
		{"dll_name", dllName},
		{"lang", lang},
		{"pe_version", peVersion},
		{"msg_lang", msgLang},
		{"created_at", now},
		{"schema_version", "2"},
	}

	for _, r := range rows {
		if _, err := db.Exec("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)", r.key, r.value); err != nil {
			return fmt.Errorf("failed to insert dll metadata '%s': %w", r.key, err)
		}
	}

	return nil
}
