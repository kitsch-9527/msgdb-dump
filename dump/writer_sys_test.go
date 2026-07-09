package dump

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// Test helpers ----------------------------------------------------------------

func makeTestDLLGroup(dllPath string, providers []ProviderInfo, msgs []PeMessage) DllGroup {
	return DllGroup{
		DLLName:   filepath.Base(dllPath),
		DLLPath:   dllPath,
		PEVersion: "10.0.22621.1",
		Providers: providers,
		MessagesByLang: map[string][]PeMessage{
			"en-US": msgs,
		},
	}
}

func makeTestProvider(name, guid, channel string) ProviderInfo {
	var g, c *string
	if guid != "" {
		g = &guid
	}
	if channel != "" {
		c = &channel
	}
	return ProviderInfo{
		Name:    name,
		GUID:    g,
		DLLPath: "C:\\test.dll",
		Channel: c,
	}
}

func makeTestPeMessage(eid uint32, msg string) PeMessage {
	return PeMessage{
		EventID: eid,
		Message: msg,
	}
}

func countRows(db *sql.DB, table string) int {
	var n int
	db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n)
	return n
}

// Tests ----------------------------------------------------------------------

func TestCreateSystemDB_Schema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_schema.db")

	group := makeTestDLLGroup(
		"C:\\test.dll",
		[]ProviderInfo{makeTestProvider("Test-Provider", "{GUID}", "Application")},
		[]PeMessage{makeTestPeMessage(100, "Test event")},
	)

	osInfo := OsInfo{
		ProductName:    "TestOS",
		DisplayVersion: "1.0",
		BuildNumber:    "1000",
	}

	err := CreateSystemDB(dbPath, []DllGroup{group}, osInfo, []string{"en-US"})
	if err != nil {
		t.Fatalf("CreateSystemDB failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	expectedTables := []string{
		"dll_entries",
		"dll_messages",
		"metadata",
		"parameter_refs",
		"provider_aliases",
		"providers",
		"value_maps",
	}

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

	if len(tables) != len(expectedTables) {
		t.Fatalf("got %d tables, want %d: %v", len(tables), len(expectedTables), tables)
	}
	for i, name := range tables {
		if name != expectedTables[i] {
			t.Errorf("table[%d] = %s, want %s", i, name, expectedTables[i])
		}
	}
}

func TestCreateSystemDB_Roundtrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_roundtrip.db")

	group := makeTestDLLGroup(
		"C:\\test.dll",
		[]ProviderInfo{
			makeTestProvider("Prov-A", "{GUID-A}", "Application"),
			makeTestProvider("Prov-B", "{GUID-B}", "Security"),
		},
		[]PeMessage{
			makeTestPeMessage(100, "Event from shared DLL"),
			makeTestPeMessage(101, "Another event"),
		},
	)

	osInfo := OsInfo{
		ProductName:    "TestOS",
		DisplayVersion: "1.0",
		BuildNumber:    "1000",
	}

	err := CreateSystemDB(dbPath, []DllGroup{group}, osInfo, []string{"en-US"})
	if err != nil {
		t.Fatalf("CreateSystemDB failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// Verify row counts
	if n := countRows(db, "dll_entries"); n != 1 {
		t.Errorf("dll_entries count = %d, want 1", n)
	}
	if n := countRows(db, "providers"); n != 2 {
		t.Errorf("providers count = %d, want 2", n)
	}
	// 2 events shared by 2 providers = 2 rows, not 4
	if n := countRows(db, "dll_messages"); n != 2 {
		t.Errorf("dll_messages count = %d, want 2 (no per-provider duplication)", n)
	}
	if n := countRows(db, "metadata"); n != 6 {
		t.Errorf("metadata count = %d, want 6", n)
	}

	// Verify DLL entry
	var dllName, dllPath, peVersion string
	err = db.QueryRow("SELECT dll_name, dll_path, pe_version FROM dll_entries WHERE dll_id = 1").
		Scan(&dllName, &dllPath, &peVersion)
	if err != nil {
		t.Fatalf("failed to query dll_entry: %v", err)
	}
	if dllName != "test.dll" {
		t.Errorf("dll_name = %s, want test.dll", dllName)
	}
	if dllPath != "C:\\test.dll" {
		t.Errorf("dll_path = %s", dllPath)
	}
	if peVersion != "10.0.22621.1" {
		t.Errorf("pe_version = %s", peVersion)
	}

	// Verify messages via JOIN
	var eid int
	var msg string
	err = db.QueryRow(
		`SELECT m.event_id, m.message FROM dll_messages m
		 JOIN providers p ON p.dll_id = m.dll_id
		 JOIN dll_entries d ON d.dll_id = m.dll_id
		 WHERE p.provider_name = ? AND m.event_id = 100 AND m.lang = 'en-US'`,
		"Prov-A",
	).Scan(&eid, &msg)
	if err != nil {
		t.Fatalf("failed to query message via JOIN: %v", err)
	}
	if eid != 100 {
		t.Errorf("event_id = %d, want 100", eid)
	}
	if msg != "Event from shared DLL" {
		t.Errorf("message = %s", msg)
	}

	// Verify schema_version metadata
	var sv string
	err = db.QueryRow("SELECT value FROM metadata WHERE key = 'schema_version'").Scan(&sv)
	if err != nil {
		t.Fatalf("failed to query schema_version: %v", err)
	}
	if sv != "4" {
		t.Errorf("schema_version = %s, want 4", sv)
	}

	// Verify indexes exist
	indexes := []string{"idx_dll_messages_eid", "idx_dll_messages_dll", "idx_providers_dll"}
	for _, idx := range indexes {
		var name string
		err = db.QueryRow(
			"SELECT name FROM sqlite_master WHERE type='index' AND name = ?", idx,
		).Scan(&name)
		if err != nil {
			t.Errorf("missing index: %s", idx)
		}
	}
}

func TestCreateSystemDB_MultiLang(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_multilang.db")

	group := DllGroup{
		DLLName:   "test.dll",
		DLLPath:   "C:\\test.dll",
		PEVersion: "1.0.0.0",
		Providers: []ProviderInfo{makeTestProvider("Prov-A", "{GUID}", "Application")},
		MessagesByLang: map[string][]PeMessage{
			"en-US": {makeTestPeMessage(100, "Hello")},
			"zh-CN": {makeTestPeMessage(100, "你好")},
		},
	}

	osInfo := OsInfo{
		ProductName:    "TestOS",
		DisplayVersion: "1.0",
		BuildNumber:    "1000",
	}

	err := CreateSystemDB(dbPath, []DllGroup{group}, osInfo, []string{"en-US", "zh-CN"})
	if err != nil {
		t.Fatalf("CreateSystemDB failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// 2 languages = 2 rows
	if n := countRows(db, "dll_messages"); n != 2 {
		t.Fatalf("dll_messages count = %d, want 2", n)
	}

	// Verify English
	var enMsg, enLang string
	err = db.QueryRow(
		"SELECT message, lang FROM dll_messages WHERE dll_id = 1 AND lang='en-US'",
	).Scan(&enMsg, &enLang)
	if err != nil {
		t.Fatalf("failed to query en-US: %v", err)
	}
	if enMsg != "Hello" {
		t.Errorf("en-US message = %s, want Hello", enMsg)
	}
	if enLang != "en-US" {
		t.Errorf("en-US lang = %s", enLang)
	}

	// Verify Chinese
	var zhMsg, zhLang string
	err = db.QueryRow(
		"SELECT message, lang FROM dll_messages WHERE dll_id = 1 AND lang='zh-CN'",
	).Scan(&zhMsg, &zhLang)
	if err != nil {
		t.Fatalf("failed to query zh-CN: %v", err)
	}
	if zhMsg != "你好" {
		t.Errorf("zh-CN message = %s", zhMsg)
	}
	if zhLang != "zh-CN" {
		t.Errorf("zh-CN lang = %s", zhLang)
	}

	// Verify langs metadata
	var langs string
	err = db.QueryRow("SELECT value FROM metadata WHERE key = 'langs'").Scan(&langs)
	if err != nil {
		t.Fatalf("failed to query langs metadata: %v", err)
	}
	if langs != "en-US,zh-CN" {
		t.Errorf("langs = %s, want en-US,zh-CN", langs)
	}
}

func TestCreateSystemDB_EmptyGroups(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_empty.db")

	osInfo := OsInfo{
		ProductName:    "EmptyOS",
		DisplayVersion: "1.0",
		BuildNumber:    "0",
	}

	err := CreateSystemDB(dbPath, []DllGroup{}, osInfo, []string{"en-US"})
	if err != nil {
		t.Fatalf("CreateSystemDB with empty groups failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	if n := countRows(db, "dll_entries"); n != 0 {
		t.Errorf("dll_entries count = %d, want 0", n)
	}
	if n := countRows(db, "dll_messages"); n != 0 {
		t.Errorf("dll_messages count = %d, want 0", n)
	}
	if n := countRows(db, "metadata"); n != 6 { // no architecture, 6 base rows
		t.Errorf("metadata count = %d, want 6", n)
	}
}

func TestCreateSystemDB_IDempotentDLL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_idempotent.db")

	group1 := makeTestDLLGroup(
		"C:\\shared.dll",
		[]ProviderInfo{makeTestProvider("Prov-A", "{GUID}", "App")},
		[]PeMessage{makeTestPeMessage(100, "Event A")},
	)

	group2 := makeTestDLLGroup(
		"C:\\shared.dll", // same path
		[]ProviderInfo{makeTestProvider("Prov-B", "{GUID2}", "Sec")},
		[]PeMessage{makeTestPeMessage(101, "Event B")},
	)

	osInfo := OsInfo{
		ProductName:    "TestOS",
		DisplayVersion: "1.0",
		BuildNumber:    "1000",
	}

	err := CreateSystemDB(dbPath, []DllGroup{group1, group2}, osInfo, []string{"en-US"})
	if err != nil {
		t.Fatalf("CreateSystemDB failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// Same DLL path = 1 dll_entry
	if n := countRows(db, "dll_entries"); n != 1 {
		t.Errorf("dll_entries count = %d, want 1 (same path dedup)", n)
	}
	// 2 providers
	if n := countRows(db, "providers"); n != 2 {
		t.Errorf("providers count = %d, want 2", n)
	}
	// 2 events (no per-provider duplication because same dll_id)
	if n := countRows(db, "dll_messages"); n != 2 {
		t.Errorf("dll_messages count = %d, want 2", n)
	}
}

func TestCreateSystemDB_WithArchitecture(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_arch.db")

	arch := "AMD64"
	osInfo := OsInfo{
		ProductName:    "TestOS",
		DisplayVersion: "1.0",
		BuildNumber:    "1000",
		Architecture:   &arch,
	}

	err := CreateSystemDB(dbPath, []DllGroup{}, osInfo, []string{"en-US"})
	if err != nil {
		t.Fatalf("CreateSystemDB failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	var a string
	err = db.QueryRow("SELECT value FROM metadata WHERE key = 'architecture'").Scan(&a)
	if err != nil {
		t.Fatalf("failed to query architecture: %v", err)
	}
	if a != "AMD64" {
		t.Errorf("architecture = %s, want AMD64", a)
	}
}

func TestInsertParameterRef(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	db.Exec("CREATE TABLE IF NOT EXISTS parameter_refs (provider_name TEXT, param_id INTEGER, message TEXT, lang TEXT, PRIMARY KEY (provider_name, param_id, lang))")

	err = InsertParameterRef(db, "Test-Provider", 1, "User: %1", "en-US")
	if err != nil {
		t.Fatalf("InsertParameterRef failed: %v", err)
	}

	var msg string
	err = db.QueryRow(
		"SELECT message FROM parameter_refs WHERE provider_name = ? AND param_id = 1",
		"Test-Provider",
	).Scan(&msg)
	if err != nil {
		t.Fatalf("failed to query param_ref: %v", err)
	}
	if msg != "User: %1" {
		t.Errorf("message = %s, want 'User: %%1'", msg)
	}
}

func TestInsertValueMap(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	db.Exec("CREATE TABLE IF NOT EXISTS value_maps (provider_name TEXT, map_name TEXT, entry_value TEXT, display_name TEXT, is_bitmap INTEGER, PRIMARY KEY (provider_name, map_name, entry_value))")

	err = InsertValueMap(db, "Test-Provider", "Level", "2", "Error", false)
	if err != nil {
		t.Fatalf("InsertValueMap failed: %v", err)
	}

	var displayName string
	var isBitmap int
	err = db.QueryRow(
		"SELECT display_name, is_bitmap FROM value_maps WHERE provider_name = ? AND map_name = 'Level' AND entry_value = '2'",
		"Test-Provider",
	).Scan(&displayName, &isBitmap)
	if err != nil {
		t.Fatalf("failed to query value_map: %v", err)
	}
	if displayName != "Error" {
		t.Errorf("display_name = %s, want Error", displayName)
	}
	if isBitmap != 0 {
		t.Errorf("is_bitmap = %d, want 0", isBitmap)
	}
}

func TestInsertValueMap_Bitmap(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	db.Exec("CREATE TABLE IF NOT EXISTS value_maps (provider_name TEXT, map_name TEXT, entry_value TEXT, display_name TEXT, is_bitmap INTEGER, PRIMARY KEY (provider_name, map_name, entry_value))")

	err = InsertValueMap(db, "Test-Provider", "Keywords", "0x8020000000000000", "Audit Success", true)
	if err != nil {
		t.Fatalf("InsertValueMap (bitmap) failed: %v", err)
	}

	var isBitmap int
	err = db.QueryRow(
		"SELECT is_bitmap FROM value_maps WHERE provider_name = ? AND map_name = 'Keywords' AND entry_value = '0x8020000000000000'",
		"Test-Provider",
	).Scan(&isBitmap)
	if err != nil {
		t.Fatalf("failed to query bitmap entry: %v", err)
	}
	if isBitmap != 1 {
		t.Errorf("is_bitmap = %d, want 1", isBitmap)
	}
}

func TestEscapeSQL(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"simple", "simple"},
		{"it's", "it''s"},
		{"'single'", "''single''"},
		{"no'quote's", "no''quote''s"},
		{"", ""},
	}
	for _, tt := range tests {
		got := escapeSQL(tt.input)
		if got != tt.want {
			t.Errorf("escapeSQL(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestJoinLangCodes(t *testing.T) {
	tests := []struct {
		input []string
		want  string
	}{
		{[]string{"en-US"}, "en-US"},
		{[]string{"en-US", "zh-CN"}, "en-US,zh-CN"},
		{[]string{}, ""},
		{[]string{"a", "b", "c"}, "a,b,c"},
	}
	for _, tt := range tests {
		got := joinLangCodes(tt.input)
		if got != tt.want {
			t.Errorf("joinLangCodes(%v) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestSQLInjectionPrevention(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_injection.db")

	// Provider name with SQL injection attempt
	group := makeTestDLLGroup(
		"C:\\test.dll",
		[]ProviderInfo{makeTestProvider("Injected'); DROP TABLE providers;--", "", "App")},
		[]PeMessage{makeTestPeMessage(100, "Test")},
	)

	osInfo := OsInfo{
		ProductName:    "TestOS",
		DisplayVersion: "1.0",
		BuildNumber:    "1000",
	}

	err := CreateSystemDB(dbPath, []DllGroup{group}, osInfo, []string{"en-US"})
	if err != nil {
		t.Fatalf("CreateSystemDB with injection attempt failed: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// Verify providers table still exists and has 1 row
	var tableCount int
	db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='providers'").Scan(&tableCount)
	if tableCount != 1 {
		t.Error("providers table was dropped — SQL injection succeeded!")
	}

	var provName string
	err = db.QueryRow("SELECT provider_name FROM providers").Scan(&provName)
	if err != nil {
		t.Fatalf("failed to query provider: %v", err)
	}
	if !strings.Contains(provName, "Injected") {
		t.Errorf("provider_name = %s, should contain 'Injected'", provName)
	}
}
