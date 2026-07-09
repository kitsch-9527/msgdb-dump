package dump

import (
	"os"
	"runtime"
	"testing"
)

func TestMergeDuplicateProviders_noDupes(t *testing.T) {
	groups := []DllGroup{
		{DLLName: "a.dll", Providers: []ProviderInfo{{Name: "ProvA"}},
			MessagesByLang: map[string][]PeMessage{"en-US": {{EventID: 100, Message: "A"}}}},
		{DLLName: "b.dll", Providers: []ProviderInfo{{Name: "ProvB"}},
			MessagesByLang: map[string][]PeMessage{"en-US": {{EventID: 200, Message: "B"}}}},
	}
	result := mergeDuplicateProviders(groups)
	if len(result) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(result))
	}
	if len(result[0].MessagesByLang["en-US"]) != 1 {
		t.Errorf("expected 1 msg in ProvA, got %d", len(result[0].MessagesByLang["en-US"]))
	}
}

func TestMergeDuplicateProviders_merge(t *testing.T) {
	groups := []DllGroup{
		{DLLName: "IoLogMsg.dll", Providers: []ProviderInfo{{Name: "hcmon"}},
			MessagesByLang: map[string][]PeMessage{"en-US": {{EventID: 100, Message: "msg1"}}}},
		{DLLName: "hcmon.sys", Providers: []ProviderInfo{{Name: "hcmon"}},
			MessagesByLang: map[string][]PeMessage{"en-US": {{EventID: 2147483648, Message: "Detected unrecognized USB"}}}},
	}
	result := mergeDuplicateProviders(groups)
	msgs := result[0].MessagesByLang["en-US"]
	if len(msgs) != 2 {
		t.Fatalf("expected 2 merged messages, got %d", len(msgs))
	}
	found100 := false
	foundBig := false
	for _, m := range msgs {
		if m.EventID == 100 {
			found100 = true
		}
		if m.EventID == 2147483648 {
			foundBig = true
		}
	}
	if !found100 {
		t.Error("missing original message EID=100")
	}
	if !foundBig {
		t.Error("missing merged message EID=2147483648")
	}
}

func TestMergeDuplicateProviders_dedup(t *testing.T) {
	groups := []DllGroup{
		{DLLName: "a.dll", Providers: []ProviderInfo{{Name: "P"}},
			MessagesByLang: map[string][]PeMessage{"en-US": {{EventID: 100, Message: "msg1"}}}},
		{DLLName: "b.dll", Providers: []ProviderInfo{{Name: "P"}},
			MessagesByLang: map[string][]PeMessage{"en-US": {{EventID: 100, Message: "msg1 dup"}}}},
	}
	result := mergeDuplicateProviders(groups)
	msgs := result[0].MessagesByLang["en-US"]
	if len(msgs) != 1 {
		t.Errorf("expected 1 (deduped), got %d", len(msgs))
	}
}

func TestMergeDuplicateProviders_hcmonReal(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only test")
	}

	// Simulate the real hcmon scenario by extracting both DLLs
	iologPath := `C:\Windows\System32\IoLogMsg.dll`
	hcmonPath := `C:\Windows\System32\drivers\hcmon.sys`

	if _, err := os.Stat(iologPath); os.IsNotExist(err) {
		t.Skipf("%s not found", iologPath)
	}
	if _, err := os.Stat(hcmonPath); os.IsNotExist(err) {
		t.Skipf("%s not found", hcmonPath)
	}

	// Create groups from real DLL extraction
	iologResult := ExtractSingleDLL(iologPath,
		[]ProviderInfo{{Name: "hcmon", DLLPath: iologPath}},
		[]string{"1033"}, []string{"en-US"})

	hcmonResult := ExtractSingleDLL(hcmonPath,
		[]ProviderInfo{{Name: "hcmon", DLLPath: hcmonPath}},
		[]string{"1033"}, []string{"en-US"})

	groups := []DllGroup{
		{
			DLLName:        iologResult.DLLName,
			DLLPath:        iologResult.DLLPath,
			PEVersion:      iologResult.Version,
			Providers:      []ProviderInfo{{Name: "hcmon", DLLPath: iologPath}},
			MessagesByLang: iologResult.MessagesByLang,
		},
		{
			DLLName:        hcmonResult.DLLName,
			DLLPath:        hcmonResult.DLLPath,
			PEVersion:      hcmonResult.Version,
			Providers:      []ProviderInfo{{Name: "hcmon", DLLPath: hcmonPath}},
			MessagesByLang: hcmonResult.MessagesByLang,
		},
	}

	t.Logf("Before merge: IoLogMsg=%d msgs, hcmon.sys=%d msgs",
		len(groups[0].MessagesByLang["en-US"]),
		len(groups[1].MessagesByLang["en-US"]))

	merged := mergeDuplicateProviders(groups)

	primaryMsgs := merged[0].MessagesByLang["en-US"]
	t.Logf("After merge: primary=%d msgs", len(primaryMsgs))

	// Check hcmon.sys's message was merged
	found := false
	for _, m := range primaryMsgs {
		if m.EventID == 2147483648 {
			found = true
			t.Logf("Found hcmon message: %q", m.Message)
			break
		}
	}
	if !found {
		t.Error("hcmon.sys message (EID=2147483648) was NOT merged into primary group!")
	}
}
