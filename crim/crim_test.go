package crim

import (
	"testing"
)

func TestParseHeader(t *testing.T) {
	// Synthetic CRIM blob with 1 provider
	data := []byte{
		'C', 'R', 'I', 'M', // signature
		0x00, 0x01, 0x00, 0x00, // size = 256
		0x01, 0x00, // major version = 1
		0x00, 0x00, // minor version = 0
		0x01, 0x00, 0x00, 0x00, // provider_count = 1
	}
	// Fill rest to 256 bytes with zeros
	for len(data) < 256 {
		data = append(data, 0)
	}

	hdr, err := ParseCRIMHeader(data)
	if err != nil {
		t.Fatalf("ParseCRIMHeader() error: %v", err)
	}
	if hdr.Size != 256 {
		t.Errorf("Size = %d, want 256", hdr.Size)
	}
	if hdr.MajorVersion != 1 {
		t.Errorf("MajorVersion = %d, want 1", hdr.MajorVersion)
	}
	if hdr.MinorVersion != 0 {
		t.Errorf("MinorVersion = %d, want 0", hdr.MinorVersion)
	}
	if hdr.ProviderCount != 1 {
		t.Errorf("ProviderCount = %d, want 1", hdr.ProviderCount)
	}
}

func TestParseHeader_invalid(t *testing.T) {
	// Too short
	_, err := ParseCRIMHeader([]byte("CRIM"))
	if err == nil {
		t.Fatal("expected error for short data")
	}
	// Wrong signature
	_, err = ParseCRIMHeader([]byte("XGIM" + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	if err == nil {
		t.Fatal("expected error for bad signature")
	}
}

func TestParseTASKBlock(t *testing.T) {
	// Build synthetic TASK block with 2 tasks
	// TASK record: 28 bytes each: id(u32) + msg_id(u32) + mui_guid(16) + name_offset(u32)
	var data []byte
	data = append(data, []byte("TASK")...)
	strOff := 12 + 2*28 // strings start after the 2 records
	totalSz := uint32(strOff + 8 + 16 + 4 + 10 + 4) // approx
	data = append(data, le32(totalSz)...)
	data = append(data, le32(2)...) // count=2

	// Record 0: id=12544, name at strOff
	data = append(data, le32(12544)...)     // id
	data = append(data, le32(0)...)          // msg_id (none)
	data = append(data, make([]byte, 16)...) // mui_guid placeholder
	data = append(data, le32(uint32(strOff))...) // name_offset

	// Record 1: id=12545, name at strOff+22
	data = append(data, le32(12545)...)     // id
	data = append(data, le32(0)...)          // msg_id
	data = append(data, make([]byte, 16)...) // mui_guid
	data = append(data, le32(uint32(strOff+16))...) // name_offset

	// Name strings: 4-byte alloc_size prefix + UTF-16LE data
	// "Logon\0" = 5 chars = 10 bytes UTF-16LE; alloc_size=4+10=14
	// But CRIM format: 4-byte total allocation INCLUDING prefix
	logon := encodeCRIMString("Logon")
	data = append(data, logon...)
	logoff := encodeCRIMString("Logoff")
	data = append(data, logoff...)

	byID, byOff := ParseTASKBlock(data, 0)
	if len(byID) != 2 {
		t.Fatalf("got %d tasks, want 2", len(byID))
	}
	if byID[12544] != "Logon" {
		t.Errorf("tasks[12544] = %q, want %q", byID[12544], "Logon")
	}
	if byID[12545] != "Logoff" {
		t.Errorf("tasks[12545] = %q, want %q", byID[12545], "Logoff")
	}
	if len(byOff) != 2 {
		t.Fatalf("byOff has %d entries, want 2", len(byOff))
	}
}

// encodeCRIMString builds a CRIM-sized UTF-16LE string.
// Format: 4-byte u32 total_alloc (includes the 4-byte prefix itself) + UTF-16LE data.
func encodeCRIMString(s string) []byte {
	utf16 := make([]uint16, 0, len(s)+1)
	for _, r := range s {
		utf16 = append(utf16, uint16(r))
	}
	utf16 = append(utf16, 0) // null terminator
	total := 4 + len(utf16)*2
	var buf []byte
	buf = append(buf, le32(uint32(total))...)
	for _, w := range utf16 {
		buf = append(buf, byte(w), byte(w>>8))
	}
	return buf
}

func TestParseEVNTBlock(t *testing.T) {
	// Build a synthetic EVNT block with 2 events:
	// Event 4624: level=0, opcode=0, task=12544, keywords=0x8020000000000000
	// Event 4625: level=0, opcode=0, task=12544, keywords=0x8010000000000000
	var data []byte
	data = append(data, []byte("EVNT")...)
	data = append(data, le32(48+2*48)...) // block size = 16 + 2*48
	data = append(data, le32(2)...)       // event count = 2
	data = append(data, le32(0)...)       // unknown

	// Event 0: event_id=4624
	data = append(data, le16(4624)...)    // event_id
	data = append(data, 0, 1, 0, 0)        // version, channel(1=Security), level, opcode
	data = append(data, le16(12544)...)    // task
	data = append(data, le64(0x8020000000000000)...)  // keywords
	data = append(data, le32(0x12345678)...)           // message_identifier
	data = append(data, le32(100)...)                  // template_offset
	data = append(data, le32(200)...)                  // opcode_offset
	data = append(data, le32(0)...)                    // level_offset
	data = append(data, le32(300)...)                  // task_offset
	data = append(data, le32(0)...)
		data = append(data, le32(0)...)
		data = append(data, le32(0)...)  // unknown_count/offset/flags

	// Event 1: event_id=4625
	data = append(data, le16(4625)...)    // event_id
	data = append(data, 0, 1, 0, 0)        // version, channel, level, opcode
	data = append(data, le16(12544)...)    // task
	data = append(data, le64(0x8010000000000000)...)  // keywords
	data = append(data, le32(0x87654321)...)           // message_identifier
	data = append(data, le32(0)...)                    // template_offset (none)
	data = append(data, le32(0)...)                    // opcode_offset
	data = append(data, le32(0)...)                    // level_offset
	data = append(data, le32(0)...)                    // task_offset
	data = append(data, le32(0)...)
		data = append(data, le32(0)...)
		data = append(data, le32(0)...)  // trailing zeros

	events := ParseEVNTBlock(data, 0)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}

	// Event 4624
	if events[0].EventID != 4624 {
		t.Errorf("events[0].EventID = %d, want 4624", events[0].EventID)
	}
	if events[0].Keywords != 0x8020000000000000 {
		t.Errorf("events[0].Keywords = 0x%X, want 0x8020000000000000", events[0].Keywords)
	}
	if events[0].MessageID != 0x12345678 {
		t.Errorf("events[0].MessageID = 0x%X, want 0x12345678", events[0].MessageID)
	}
	if events[0].TemplateOffset == nil || *events[0].TemplateOffset != 100 {
		t.Errorf("events[0].TemplateOffset = %v, want 100", events[0].TemplateOffset)
	}
	if events[0].TaskOffset == nil || *events[0].TaskOffset != 300 {
		t.Errorf("events[0].TaskOffset = %v, want 300", events[0].TaskOffset)
	}

	// Event 4625
	if events[1].EventID != 4625 {
		t.Errorf("events[1].EventID = %d, want 4625", events[1].EventID)
	}
	if events[1].Keywords != 0x8010000000000000 {
		t.Errorf("events[1].Keywords = 0x%X, want 0x8010000000000000", events[1].Keywords)
	}
	if events[1].MessageID != 0x87654321 {
		t.Errorf("events[1].MessageID = 0x%X, want 0x87654321", events[1].MessageID)
	}
	if events[1].TemplateOffset != nil {
		t.Errorf("events[1].TemplateOffset should be nil, got %d", *events[1].TemplateOffset)
	}
}

// le16 returns 2-byte little-endian encoding of v.
func le16(v uint16) []byte { return []byte{byte(v), byte(v >> 8)} }

// le32 returns 4-byte little-endian encoding of v.
func le32(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

// le64 returns 8-byte little-endian encoding of v.
func le64(v uint64) []byte {
	return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24), byte(v >> 32), byte(v >> 40), byte(v >> 48), byte(v >> 56)}
}



