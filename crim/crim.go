package crim

import (
	"encoding/binary"
	"fmt"
)

// CRIMHeader is the top-level CRIM blob header.
//
// Layout:
//
//	+0:4  signature "CRIM"
//	+4:4  total size (including header)
//	+8:2  major version
//	+10:2 minor version
//	+12:4 provider count
//	+16:   provider descriptor table (20 bytes each)
type CRIMHeader struct {
	Size          uint32
	MajorVersion  uint16
	MinorVersion  uint16
	ProviderCount uint32
}

const (
	// CRIMHeaderSize is the fixed header byte count (offset to provider table).
	CRIMHeaderSize = 16
	// ProviderDescSize is the size of each provider descriptor entry.
	ProviderDescSize = 20 // 16 GUID bytes + 4 WEVT offset
	// EventRecordSize is the size of each EVNT record.
	EventRecordSize = 48
)

// ParseCRIMHeader reads the CRIM blob header. Returns an error if the
// signature is wrong or the data is too short.
func ParseCRIMHeader(data []byte) (*CRIMHeader, error) {
	if len(data) < CRIMHeaderSize {
		return nil, fmt.Errorf("crim: data too short (%d bytes, need %d)", len(data), CRIMHeaderSize)
	}
	if string(data[:4]) != "CRIM" {
		return nil, fmt.Errorf("crim: bad signature %q", string(data[:4]))
	}
	return &CRIMHeader{
		Size:          binary.LittleEndian.Uint32(data[4:8]),
		MajorVersion:  binary.LittleEndian.Uint16(data[8:10]),
		MinorVersion:  binary.LittleEndian.Uint16(data[10:12]),
		ProviderCount: binary.LittleEndian.Uint32(data[12:16]),
	}, nil
}

// EventEntry is one event definition from an EVNT block.
// Layout (48 bytes each):
//
//	+0:2  event_id (u16)
//	+2:1  version (u8)
//	+3:1  channel (u8)
//	+4:1  level (u8)
//	+5:1  opcode (u8)
//	+6:2  task (u16)
//	+8:8  keywords (u64)
//	+16:4 message_identifier (u32)
//	+20:4 template_offset (u32, 0 = none)
//	+24:4 opcode_offset (u32, 0 = none)
//	+28:4 level_offset (u32, 0 = none)
//	+32:4 task_offset (u32, 0 = none)
//	+36:4 unknown_count (skip)
//	+40:4 unknown_offset (skip)
//	+44:4 flags (skip)
type EventEntry struct {
	EventID     uint16
	Version     uint8
	Channel     uint8
	Level       uint8
	Opcode      uint8
	Task        uint16
	Keywords    uint64
	MessageID   uint32
	TemplateOffset *uint32
	OpcodeOffset   *uint32
	LevelOffset    *uint32
	TaskOffset     *uint32
}

// ParseEVNTBlock parses EVNT event definition records from data at offset pos.
func ParseEVNTBlock(data []byte, pos int) []EventEntry {
	if pos+16 > len(data) || string(data[pos:pos+4]) != "EVNT" {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 65536 {
		return nil
	}
	minSize := 16 + count*EventRecordSize
	if pos+minSize > len(data) {
		return nil
	}

	events := make([]EventEntry, 0, count)
	start := pos + 16
	for i := 0; i < count; i++ {
		eo := start + i*EventRecordSize
		if eo+EventRecordSize > len(data) {
			break
		}
		msgID := binary.LittleEndian.Uint32(data[eo+16 : eo+20])
		// Skip entries with no message
		if msgID == 0xFFFFFFFF || msgID == 0 {
			continue
		}
		ev := EventEntry{
			EventID:   binary.LittleEndian.Uint16(data[eo : eo+2]),
			Version:   data[eo+2],
			Channel:   data[eo+3],
			Level:     data[eo+4],
			Opcode:    data[eo+5],
			Task:      binary.LittleEndian.Uint16(data[eo+6 : eo+8]),
			Keywords:  binary.LittleEndian.Uint64(data[eo+8 : eo+16]),
			MessageID: msgID,
		}
		if to := binary.LittleEndian.Uint32(data[eo+20 : eo+24]); to != 0 {
			ev.TemplateOffset = &to
		}
		if oo := binary.LittleEndian.Uint32(data[eo+24 : eo+28]); oo != 0 {
			ev.OpcodeOffset = &oo
		}
		if lo := binary.LittleEndian.Uint32(data[eo+28 : eo+32]); lo != 0 {
			ev.LevelOffset = &lo
		}
		if to := binary.LittleEndian.Uint32(data[eo+32 : eo+36]); to != 0 {
			ev.TaskOffset = &to
		}
		events = append(events, ev)
	}
	return events
}


// readCRIMString reads a CRIM-sized UTF-16LE string at offset.
func readCRIMString(data []byte, offset int) string {
	if offset+4 > len(data) {
		return ""
	}
	alloc := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
	if alloc < 4 || alloc > 65536 {
		return ""
	}
	strEnd := offset + alloc
	if strEnd > len(data) {
		strEnd = len(data)
	}
	start := offset + 4
	words := make([]uint16, 0, (strEnd-start)/2)
	for i := start; i+1 < strEnd; i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c == 0 {
			break
		}
		words = append(words, c)
	}
	if len(words) == 0 {
		return ""
	}
	runes := make([]rune, 0, len(words))
	for _, w := range words {
		runes = append(runes, rune(w))
	}
	return string(runes)
}

// ParseTASKBlock parses a TASK block, returns (id→name, offset→name).
func ParseTASKBlock(data []byte, pos int) (map[uint32]string, map[uint32]string) {
	if pos+12 > len(data) || string(data[pos:pos+4]) != "TASK" {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 4096 {
		return nil, nil
	}
	byID := make(map[uint32]string, count)
	byOff := make(map[uint32]string, count)
	for i := 0; i < count; i++ {
		recOff := pos + 12 + i*28
		if recOff+28 > len(data) {
			break
		}
		id := binary.LittleEndian.Uint32(data[recOff : recOff+4])
		nameOff := int(binary.LittleEndian.Uint32(data[recOff+24 : recOff+28]))
		if nameOff > 0 {
			if name := readCRIMString(data, nameOff); name != "" {
				byID[id] = name
				byOff[uint32(recOff)] = name
			}
		}
	}
	return byID, byOff
}

// ParseOPCOBlock parses an OPCO block, returns (id→name, offset→name).
func ParseOPCOBlock(data []byte, pos int) (map[uint32]string, map[uint32]string) {
	if pos+12 > len(data) || string(data[pos:pos+4]) != "OPCO" {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 4096 {
		return nil, nil
	}
	byID := make(map[uint32]string, count)
	byOff := make(map[uint32]string, count)
	for i := 0; i < count; i++ {
		recOff := pos + 12 + i*12
		if recOff+12 > len(data) {
			break
		}
		id := binary.LittleEndian.Uint32(data[recOff : recOff+4])
		nameOff := int(binary.LittleEndian.Uint32(data[recOff+8 : recOff+12]))
		if nameOff > 0 {
			if name := readCRIMString(data, nameOff); name != "" {
				byID[id] = name
				byOff[uint32(recOff)] = name
			}
		}
	}
	return byID, byOff
}

// ParseLEVLBlock parses a LEVL block, returns (id→name, offset→name).
func ParseLEVLBlock(data []byte, pos int) (map[uint32]string, map[uint32]string) {
	if pos+12 > len(data) || string(data[pos:pos+4]) != "LEVL" {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 4096 {
		return nil, nil
	}
	byID := make(map[uint32]string, count)
	byOff := make(map[uint32]string, count)
	for i := 0; i < count; i++ {
		recOff := pos + 12 + i*12
		if recOff+12 > len(data) {
			break
		}
		id := binary.LittleEndian.Uint32(data[recOff : recOff+4])
		nameOff := int(binary.LittleEndian.Uint32(data[recOff+8 : recOff+12]))
		if nameOff > 0 {
			if name := readCRIMString(data, nameOff); name != "" {
				byID[id] = name
				byOff[uint32(recOff)] = name
			}
		}
	}
	return byID, byOff
}

// ParseKEYWBlock parses a KEYW block, returns (mask→name, offset→name).
func ParseKEYWBlock(data []byte, pos int) (map[uint64]string, map[uint32]string) {
	if pos+12 > len(data) || string(data[pos:pos+4]) != "KEYW" {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 4096 {
		return nil, nil
	}
	byMask := make(map[uint64]string, count)
	byOff := make(map[uint32]string, count)
	for i := 0; i < count; i++ {
		recOff := pos + 12 + i*16
		if recOff+16 > len(data) {
			break
		}
		mask := binary.LittleEndian.Uint64(data[recOff : recOff+8])
		nameOff := int(binary.LittleEndian.Uint32(data[recOff+12 : recOff+16]))
		if nameOff > 0 {
			if name := readCRIMString(data, nameOff); name != "" {
				byMask[mask] = name
				byOff[uint32(recOff)] = name
			}
		}
	}
	return byMask, byOff
}

// ParseVMAPBlock parses a VMAP block, returns (map_name, value→display_name).
func ParseVMAPBlock(data []byte, pos int) (string, map[uint32]string) {
	if pos+20 > len(data) || string(data[pos:pos+4]) != "VMAP" {
		return "", nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 4096 {
		return "", nil
	}
	nameOff := int(binary.LittleEndian.Uint32(data[pos+12 : pos+16]))
	mapName := readCRIMString(data, nameOff)
	if mapName == "" {
		return "", nil
	}
	entries := make(map[uint32]string, count)
	for i := 0; i < count; i++ {
		entryOff := pos + 16 + i*8
		if entryOff+8 > len(data) {
			break
		}
		val := binary.LittleEndian.Uint32(data[entryOff : entryOff+4])
		valNameOff := int(binary.LittleEndian.Uint32(data[entryOff+4 : entryOff+8]))
		if valNameOff > 0 {
			if valName := readCRIMString(data, valNameOff); valName != "" {
				entries[val] = valName
			}
		}
	}
	return mapName, entries
}

// ParseBMAPBlock parses a BMAP block, returns (map_name, bit_position→display_name).
func ParseBMAPBlock(data []byte, pos int) (string, map[uint64]string) {
	if pos+20 > len(data) || string(data[pos:pos+4]) != "BMAP" {
		return "", nil
	}
	count := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
	if count <= 0 || count > 4096 {
		return "", nil
	}
	nameOff := int(binary.LittleEndian.Uint32(data[pos+12 : pos+16]))
	mapName := readCRIMString(data, nameOff)
	if mapName == "" {
		return "", nil
	}
	entries := make(map[uint64]string, count)
	for i := 0; i < count; i++ {
		entryOff := pos + 16 + i*8
		if entryOff+8 > len(data) {
			break
		}
		bitPos := uint64(binary.LittleEndian.Uint32(data[entryOff : entryOff+4]))
		valNameOff := int(binary.LittleEndian.Uint32(data[entryOff+4 : entryOff+8]))
		if valNameOff > 0 {
			if valName := readCRIMString(data, valNameOff); valName != "" {
				entries[bitPos] = valName
			}
		}
	}
	return mapName, entries
}

