package pe

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R27（2026-09-30）活体测试：e1dmsg.dll（DriverStore）单文件内嵌多语言
// RT_MESSAGETABLE（0x409/0x0804/0x0C0A…）。此前 ExtractAllFromPE 把所有语言块
// last-write-wins 合并进 Messages，西语块胜出并被存到 en-US/zh-CN 键下
// （e1dexpress 32×8 假阳性根因）。MessagesPerLang 必须按资源语言 ID 分取。
func TestLiveMessagesPerLangE1d(t *testing.T) {
	p := os.Getenv("MSGDB_E1D_FIXTURE")
	if p == "" {
		t.Skip("set MSGDB_E1D_FIXTURE to the multilingual e1dmsg.dll")
	}
	combined, err := ExtractAllFromPE(p)
	if err != nil {
		t.Fatalf("ExtractAllFromPE: %v", err)
	}
	if len(combined.MessagesPerLang) == 0 {
		t.Fatal("MessagesPerLang empty — per-language message tables not collected")
	}
	en := combined.MessagesPerLang[0x0409]
	zh := combined.MessagesPerLang[0x0804]
	es := combined.MessagesPerLang[0x0C0A]
	t.Logf("langs collected: %d tables (en=%d zh=%d es=%d)",
		len(combined.MessagesPerLang), len(en), len(zh), len(es))
	if len(zh) == 0 {
		t.Fatal("zh-CN (0x0804) table missing from MessagesPerLang")
	}
	foundZh := false
	for _, m := range zh {
		if strings.Contains(m, "网络链接已以") {
			foundZh = true
		}
	}
	if !foundZh {
		t.Error("zh table lacks the baseline network-link text")
	}
	if len(es) > 0 {
		for _, m := range es {
			if strings.Contains(m, "Se ha establecido") {
				return // es block intact under its own language key
			}
		}
	}
	// es 允许缺失（无所谓），但 zh 必须独立成立——上面已断言。
}

// The same resource ID can occur in multiple languages inside one DLL.
func TestExtractLocalizedMessageTables(t *testing.T) {
	const rva = 0x1000
	const id = 42
	languages := []struct {
		id   uint16
		text string
	}{{0x0409, "Network"}, {0x0804, "网络"}}
	// Keep the type and name directories built by the shared PE fixture helper.
	// Follow the language directory header with two entries and their data descriptors.
	resource := buildResourceDir(11, 0, nil)[:0x40]
	binary.LittleEndian.PutUint16(resource[0x3e:], uint16(len(languages)))
	for i, lang := range languages {
		resource = append(resource, le32(uint32(lang.id))...)
		resource = append(resource, le32(uint32(0x50+16*i))...)
	}
	resource = append(resource, make([]byte, 16*len(languages))...)
	for i, lang := range languages {
		data := buildMsgTableOneBlock(true, map[uint32]string{id: lang.text})
		descriptor := resource[0x50+16*i:]
		binary.LittleEndian.PutUint32(descriptor, rva+uint32(len(resource)))
		binary.LittleEndian.PutUint32(descriptor[4:], uint32(len(data)))
		resource = append(resource, data...)
	}
	path := filepath.Join(t.TempDir(), "languages.dll")
	if err := os.WriteFile(path, buildMinimalPE(resource, rva), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := ExtractAllFromPE(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range languages {
		if got := result.MessagesPerLang[lang.id][id]; got != lang.text {
			t.Errorf("language %04x: got %q, want %q", lang.id, got, lang.text)
		}
	}
}
