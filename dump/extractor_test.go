package dump

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kitsch-9527/msgdb-dump/crim"
)

// ---------------------------------------------------------------------------
// GlobMatch tests
// ---------------------------------------------------------------------------

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
		want    bool
	}{
		{"", "anything", true},
		{"Security", "Security", true},
		{"Security", "Security-Auditing", false},
		{"Security*", "Security-Auditing", true},
		{"Microsoft-*", "Microsoft-Windows-Security-Auditing", true},
		{"*Security*", "Microsoft-Windows-Security-Auditing", true},
		{"????", "Secu", true},
		{"????", "Security", false},
		{"*a*b*", "abc", true},
		{"*a*b*", "xyz", false},
		{"*-Auditing", "Security-Auditing", true},
		{"*-Auditing", "Security-Other", false},
		{"*", "anything", true},
		{"a", "b", false},
		{"*a", "xyza", true},
		{"a*", "abc", true},
		{"a*b*c", "axbyc", true},
		{"a*b*c", "axbycz", false},
	}
	for _, tt := range tests {
		got := GlobMatch(tt.pattern, tt.name)
		if got != tt.want {
			t.Errorf("GlobMatch(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// dedupPeMessages tests
// ---------------------------------------------------------------------------

func TestDedupPeMessages(t *testing.T) {
	msgs := []PeMessage{
		{EventID: 100, Message: "first"},
		{EventID: 100, Message: "second"},
		{EventID: 200, Message: "third"},
		{EventID: 100, Message: "fourth"},
	}
	deduped := dedupPeMessages(msgs)
	if len(deduped) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(deduped))
	}
	if deduped[0].EventID != 100 || deduped[0].Message != "first" {
		t.Fatalf("expected event 100 with 'first', got %d: %q", deduped[0].EventID, deduped[0].Message)
	}
	if deduped[1].EventID != 200 {
		t.Fatalf("expected event 200, got %d", deduped[1].EventID)
	}
}

func TestDedupPeMessages_empty(t *testing.T) {
	if result := dedupPeMessages(nil); len(result) != 0 {
		t.Fatal("expected empty result for nil input")
	}
	if result := dedupPeMessages([]PeMessage{}); len(result) != 0 {
		t.Fatal("expected empty result for empty input")
	}
}

// ---------------------------------------------------------------------------
// resolveKeywords tests
// ---------------------------------------------------------------------------

func TestResolveKeywords(t *testing.T) {
	kwMap := map[uint64]string{
		0x8020000000000000: "AuditSuccess",
		0x8010000000000000: "AuditFailure",
		0x8000000000000000: "Classic",
	}

	tests := []struct {
		eventKW uint64
		want    string
	}{
		{0x8020000000000000, "AuditSuccess"},
		{0x8010000000000000, "AuditFailure"},
		{0x8020000000000000 | 0x8000000000000000, "AuditSuccess, Classic"},
		{0, ""},
		{0x0000000000000001, ""},
	}
	for _, tt := range tests {
		got := resolveKeywords(tt.eventKW, kwMap)
		if got != tt.want {
			t.Errorf("resolveKeywords(0x%X) = %q, want %q", tt.eventKW, got, tt.want)
		}
	}
}

func TestResolveKeywords_emptyMap(t *testing.T) {
	if got := resolveKeywords(0x8020000000000000, nil); got != "" {
		t.Errorf("expected empty string for nil map, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// buildPeMessages tests
// ---------------------------------------------------------------------------

func TestBuildPeMessages_empty(t *testing.T) {
	result := buildPeMessages(nil, nil, nil)
	if result != nil {
		t.Fatal("expected nil for nil input")
	}
	result = buildPeMessages(map[uint32]string{}, nil, nil)
	if result != nil {
		t.Fatal("expected nil for empty map")
	}
}

func TestBuildPeMessages_simple(t *testing.T) {
	msgs := map[uint32]string{
		100: "Message one",
		200: "Message two",
	}
	result := buildPeMessages(msgs, nil, nil)
	if len(result) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(result))
	}
	// Should be sorted by event ID
	if result[0].EventID != 100 || result[0].Message != "Message one" {
		t.Fatalf("result[0] = %d: %q", result[0].EventID, result[0].Message)
	}
	if result[1].EventID != 200 || result[1].Message != "Message two" {
		t.Fatalf("result[1] = %d: %q", result[1].EventID, result[1].Message)
	}
}

func TestBuildPeMessages_withParams(t *testing.T) {
	msgs := map[uint32]string{
		4624: "{{Some message}}",
	}
	wevtParams := map[string]map[string]string{
		"4624": {
			"1": "SubjectUserSid",
			"2": "SubjectUserName",
		},
	}
	result := buildPeMessages(msgs, wevtParams, nil)
	if len(result) != 1 {
		t.Fatalf("expected 1 message, got %d", len(result))
	}
	if result[0].Parameters == nil {
		t.Fatal("expected Parameters to be set")
	}
	if (*result[0].Parameters)["1"] != "SubjectUserSid" {
		t.Fatalf("params[1] = %q, want %q", (*result[0].Parameters)["1"], "SubjectUserSid")
	}
}

// ---------------------------------------------------------------------------
// parseCRIMUnfilteredEVNT tests
// ---------------------------------------------------------------------------

func TestParseCRIMUnfilteredEVNT_noCRIM(t *testing.T) {
	result := parseCRIMUnfilteredEVNT([]byte("not crim"))
	if len(result) != 0 {
		t.Fatal("expected empty for non-CRIM data")
	}
	result = parseCRIMUnfilteredEVNT(nil)
	if len(result) != 0 {
		t.Fatal("expected empty for nil data")
	}
}

func TestParseCRIMUnfilteredEVNT_shortData(t *testing.T) {
	result := parseCRIMUnfilteredEVNT([]byte("CRIM"))
	if len(result) != 0 {
		t.Fatal("expected empty for short data")
	}
}

// ---------------------------------------------------------------------------
// ExtractSingleDLL tests (synthetic data)
// ---------------------------------------------------------------------------

func TestExtractSingleDLL_nonexistent(t *testing.T) {
	result := ExtractSingleDLL(
		filepath.Join(t.TempDir(), "nonexistent.dll"),
		[]ProviderInfo{{Name: "Test"}},
		[]string{"1033"},
		[]string{"en-US"},
	)
	if result == nil {
		t.Fatal("ExtractSingleDLL returned nil")
	}
	// Should have basic fields even on failure
	if result.DLLName != "nonexistent.dll" {
		t.Fatalf("DLLName = %q, want %q", result.DLLName, "nonexistent.dll")
	}
}

// ---------------------------------------------------------------------------
// Real DLL extraction tests (Windows only)
// ---------------------------------------------------------------------------

func TestExtractSingleDLL_adtschema(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only test")
	}

	dllPath := `C:\Windows\System32\adtschema.dll`
	if _, err := os.Stat(dllPath); os.IsNotExist(err) {
		t.Skipf("%s not found", dllPath)
	}

	result := ExtractSingleDLL(
		dllPath,
		[]ProviderInfo{{
			Name:    "Microsoft-Windows-Security-Auditing",
			GUID:    strPtr("{54849625-5478-4994-A5BA-3E3B0328C30D}"),
			DLLPath: dllPath,
		}},
		[]string{"1033"},
		[]string{"en-US"},
	)
	if result == nil {
		t.Fatal("ExtractSingleDLL returned nil")
	}
	if result.Version == "0.0.0.0" {
		t.Log("Note: PE version is 0.0.0.0 (may not have version resource)")
	}
	msgs := result.MessagesByLang["en-US"]
	t.Logf("adtschema.dll: %d messages extracted", len(msgs))
	if len(msgs) == 0 {
		t.Log("Note: no messages extracted from adtschema.dll (may be CRIM-only)")
	}
}

func TestExtractSingleDLL_systemEvents(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only test")
	}

	dllPath := `C:\Windows\System32\Microsoft-Windows-System-Events.dll`
	if _, err := os.Stat(dllPath); os.IsNotExist(err) {
		t.Skipf("%s not found", dllPath)
	}

	// System-Events.dll has only CRIM blobs (no RT_MESSAGETABLE)
	// so it tests the CRIM+MUI fallback path.
	result := ExtractSingleDLL(
		dllPath,
		[]ProviderInfo{{
			Name:    "Microsoft-Windows-System-Events",
			GUID:    strPtr("{F1EF270A-0D32-4352-BA52-DBAB41E1D859}"),
			DLLPath: dllPath,
		}},
		[]string{"1033"},
		[]string{"en-US"},
	)
	if result == nil {
		t.Fatal("ExtractSingleDLL returned nil")
	}
	if len(result.CrimBlobs) == 0 {
		t.Fatal("expected CRIM blobs from system-events.dll")
	}
	t.Logf("CRIM blobs: %d", len(result.CrimBlobs))
	msgs := result.MessagesByLang["en-US"]
	t.Logf("Messages via CRIM+MUI: %d", len(msgs))
	if len(msgs) > 0 {
		t.Logf("First message: event=%d text=%q", msgs[0].EventID, truncate(msgs[0].Message, 60))
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
