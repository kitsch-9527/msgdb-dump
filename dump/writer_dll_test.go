package dump

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestCreateDLLDB_Schema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_dll.db")

	messages := []PeMessage{
		{
			EventID: 4624,
			Message: "Logged on: %1",
			Level:   uint8Ptr(0),
			Task:    strPtr("Logon"),
			Opcode:  strPtr("Info"),
			Keywords: strPtr("Audit Success"),
		},
		{
			EventID: 4625,
			Message: "Failed logon: %1",
			Level:   uint8Ptr(0),
			Task:    strPtr("Logon"),
			Opcode:  strPtr("Info"),
			Keywords: strPtr("Audit Failure"),
		},
	}

	err := CreateDLLDB(dbPath, "test.dll", "1033", "10.0.22621.1", messages, "en-US")
	if err != nil {
		t.Fatalf("CreateDLLDB failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// Check tables
	rows, err := db.Query(
		"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
	)
	if err != nil {
		t.Fatalf("failed to query tables: %v", err)
	}
	defer rows.Close()

	var tables []string
	for rows.Next() {
		var name string
		rows.Scan(&name)
		tables = append(tables, name)
	}

	expectedTables := []string{"messages", "metadata"}
	if len(tables) != len(expectedTables) {
		t.Fatalf("got %d tables, want %d: %v", len(tables), len(expectedTables), tables)
	}
	for i, name := range tables {
		if name != expectedTables[i] {
			t.Errorf("table[%d] = %s, want %s", i, name, expectedTables[i])
		}
	}

	// Check message count
	var count int
	db.QueryRow("SELECT COUNT(*) FROM messages").Scan(&count)
	if count != 2 {
		t.Errorf("messages count = %d, want 2", count)
	}

	// Verify event 4624
	var eid int
	var msg, lang string
	err = db.QueryRow(
		"SELECT event_id, message, lang FROM messages WHERE event_id = 4624",
	).Scan(&eid, &msg, &lang)
	if err != nil {
		t.Fatalf("failed to query event 4624: %v", err)
	}
	if eid != 4624 {
		t.Errorf("event_id = %d, want 4624", eid)
	}
	if msg != "Logged on: %1" {
		t.Errorf("message = %s", msg)
	}
	if lang != "en-US" {
		t.Errorf("lang = %s, want en-US", lang)
	}

	// Check metadata
	checkMetadata(t, db, "dll_name", "test.dll")
	checkMetadata(t, db, "lang", "1033")
	checkMetadata(t, db, "pe_version", "10.0.22621.1")
	checkMetadata(t, db, "msg_lang", "en-US")
	checkMetadata(t, db, "schema_version", "2")
}

func TestCreateDLLDB_EmptyMessages(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_empty.db")

	err := CreateDLLDB(dbPath, "empty.dll", "1033", "1.0.0.0", []PeMessage{}, "en-US")
	if err != nil {
		t.Fatalf("CreateDLLDB with empty messages failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	var count int
	db.QueryRow("SELECT COUNT(*) FROM messages").Scan(&count)
	if count != 0 {
		t.Errorf("messages count = %d, want 0", count)
	}

	checkMetadata(t, db, "dll_name", "empty.dll")
}

func TestCreateDLLDB_IDempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_idempotent.db")

	err := CreateDLLDB(dbPath, "test.dll", "1033", "1.0.0.0", []PeMessage{}, "en-US")
	if err != nil {
		t.Fatalf("first create failed: %v", err)
	}

	err = CreateDLLDB(dbPath, "test.dll", "1033", "1.0.0.0", []PeMessage{}, "en-US")
	if err != nil {
		t.Fatalf("second create (idempotent) failed: %v", err)
	}
}

func TestCreateDLLDB_WithParameters(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_params.db")

	params := map[string]string{
		"1": "SubjectUserSid",
		"2": "SubjectUserName",
	}

	messages := []PeMessage{
		{
			EventID:    4624,
			Message:    "Logged on",
			Level:      uint8Ptr(0),
			Task:       strPtr("Logon"),
			Opcode:     strPtr("Info"),
			Keywords:   strPtr("Audit Success"),
			Parameters: &params,
		},
	}

	err := CreateDLLDB(dbPath, "test.dll", "1033", "1.0.0.0", messages, "en-US")
	if err != nil {
		t.Fatalf("CreateDLLDB with params failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	var paramsJSON string
	err = db.QueryRow("SELECT parameters FROM messages WHERE event_id = 4624").Scan(&paramsJSON)
	if err != nil {
		t.Fatalf("failed to query parameters: %v", err)
	}

	var parsed map[string]string
	err = json.Unmarshal([]byte(paramsJSON), &parsed)
	if err != nil {
		t.Fatalf("failed to unmarshal parameters JSON: %v", err)
	}

	if parsed["1"] != "SubjectUserSid" {
		t.Errorf("param[1] = %s, want SubjectUserSid", parsed["1"])
	}
	if parsed["2"] != "SubjectUserName" {
		t.Errorf("param[2] = %s, want SubjectUserName", parsed["2"])
	}
}

func TestMergeDLLMessages(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_merge.db")

	enMsgs := []PeMessage{
		{
			EventID: 100,
			Message: "Logon success in English",
			Level:   uint8Ptr(0),
		},
	}

	zhMsgs := []PeMessage{
		{
			EventID: 100,
			Message: "登录成功（中文）",
			Level:   uint8Ptr(0),
		},
	}

	// Create with English
	err := CreateDLLDB(dbPath, "test.dll", "1033", "1.0.0.0", enMsgs, "en-US")
	if err != nil {
		t.Fatalf("CreateDLLDB failed: %v", err)
	}

	// Merge Chinese
	err = MergeDLLMessages(dbPath, zhMsgs, "zh-CN")
	if err != nil {
		t.Fatalf("MergeDLLMessages failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	var count int
	db.QueryRow("SELECT COUNT(*) FROM messages").Scan(&count)
	if count != 2 {
		t.Fatalf("messages count after merge = %d, want 2", count)
	}

	// Verify English
	var enMsg, enLang string
	err = db.QueryRow(
		"SELECT message, lang FROM messages WHERE event_id=100 AND lang='en-US'",
	).Scan(&enMsg, &enLang)
	if err != nil {
		t.Fatalf("failed to query en-US: %v", err)
	}
	if enMsg != "Logon success in English" {
		t.Errorf("en-US message = %s", enMsg)
	}
	if enLang != "en-US" {
		t.Errorf("en-US lang = %s", enLang)
	}

	// Verify Chinese
	var zhMsg, zhLang string
	err = db.QueryRow(
		"SELECT message, lang FROM messages WHERE event_id=100 AND lang='zh-CN'",
	).Scan(&zhMsg, &zhLang)
	if err != nil {
		t.Fatalf("failed to query zh-CN: %v", err)
	}
	if zhMsg != "登录成功（中文）" {
		t.Errorf("zh-CN message = %s", zhMsg)
	}
	if zhLang != "zh-CN" {
		t.Errorf("zh-CN lang = %s", zhLang)
	}

	// Verify metadata unchanged
	checkMetadata(t, db, "msg_lang", "en-US")
	checkMetadata(t, db, "dll_name", "test.dll")
}

func TestCreateDLLDB_NilPointers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_nil.db")

	messages := []PeMessage{
		{
			EventID:    100,
			Message:    "Message with nil fields",
			Level:      nil,
			Task:       nil,
			Opcode:     nil,
			Keywords:   nil,
			Parameters: nil,
		},
	}

	err := CreateDLLDB(dbPath, "nil.dll", "1033", "1.0.0.0", messages, "en-US")
	if err != nil {
		t.Fatalf("CreateDLLDB with nil fields failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	var level interface{}
	var task, opcode, keywords, params interface{}
	err = db.QueryRow(
		"SELECT level, task, opcode, keywords, parameters FROM messages WHERE event_id = 100",
	).Scan(&level, &task, &opcode, &keywords, &params)
	if err != nil {
		t.Fatalf("failed to query nil fields: %v", err)
	}

	if level != nil {
		t.Errorf("level = %v, want nil", level)
	}
	if task != nil {
		t.Errorf("task = %v, want nil", task)
	}
	if opcode != nil {
		t.Errorf("opcode = %v, want nil", opcode)
	}
	if keywords != nil {
		t.Errorf("keywords = %v, want nil", keywords)
	}
	if params != nil {
		t.Errorf("parameters = %v, want nil", params)
	}
}

// --- helpers -----------------------------------------------------------------

func checkMetadata(t *testing.T, db *sql.DB, key, want string) {
	t.Helper()
	var got string
	err := db.QueryRow("SELECT value FROM metadata WHERE key = ?", key).Scan(&got)
	if err != nil {
		t.Fatalf("failed to query metadata '%s': %v", key, err)
	}
	if got != want {
		t.Errorf("metadata[%s] = %s, want %s", key, got, want)
	}
}

func uint8Ptr(v uint8) *uint8 {
	return &v
}

func strPtr(s string) *string {
	return &s
}
