package dump

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEVTXContractDatabase exercises the production writer with the provider
// and event ID in the public System log consumed by the evtx-tools CI job.
func TestEVTXContractDatabase(t *testing.T) {
	path := os.Getenv("EVTX_CONTRACT_DB")
	if path == "" {
		path = filepath.Join(t.TempDir(), "messages.db")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("fixture requires a new database path: %s", path)
	}

	group := ProviderVariantGroup{
		Provider: ProviderInfo{Name: "Service Control Manager"},
		DLLName:  "fixture.dll", DLLPath: "fixture.dll",
		VariantsByLang: map[string][]VariantRow{
			"en-US": {{EventID: 7036, MessageID: 7036, Message: "contract service event"}},
			"zh-CN": {{EventID: 7036, MessageID: 7036, Message: "契约服务事件"}},
		},
	}
	if err := CreateSystemDB(path, []ProviderVariantGroup{group}, OsInfo{}, []string{"en-US", "zh-CN"}); err != nil {
		t.Fatal(err)
	}
}
