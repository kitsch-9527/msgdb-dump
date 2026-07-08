// Package pe implements PE (Portable Executable) resource directory traversal
// and message table extraction. All offline binary parsing — no Windows API.
//
// Basic PE file parsing (DOS header, optional header, section headers) is
// delegated to the wcorefx/pe package to avoid duplicating low-level PE
// parsing code across the project.
package pe

import (
	"bytes"
	"fmt"
	"os"

	wcorefxpe "github.com/kitsch-9527/wcorefx/pe"
)

// CombinedPEData is the result of extracting all data from a PE file in one pass.
type CombinedPEData struct {
	Messages  map[uint32]string // event_id → message template (with %N placeholders)
	Version   string            // PE version string like "10.0.22621.1"
	CrimBlobs [][]byte          // raw WEVT_TEMPLATE CRIM blob bytes
}

// resolveRVA converts an RVA to a file offset using PE section headers from
// wcorefx/pe. Replaces the old standalone RVAtoOffset that parsed sections
// from raw bytes.
func resolveRVA(sections []wcorefxpe.ImageSectionHeader, rva uint32) (uint32, error) {
	for _, sec := range sections {
		vaStart := sec.VirtualAddress
		span := sec.SizeOfRawData
		if sec.VirtualSize > span {
			span = sec.VirtualSize
		}
		if rva >= vaStart && rva < vaStart+span {
			return sec.PointerToRawData + (rva - vaStart), nil
		}
	}
	return 0, fmt.Errorf("pe: RVA 0x%X not in any section", rva)
}

// u32max returns the larger of two uint32 values (avoids importing math).
func u32max(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// openPEWithSections reads a PE file and returns its raw bytes, wcorefx PEFile
// (for RVA resolution and section access), and the .rsrc section offset + size.
func openPEWithSections(dllPath string) (peData []byte, sections []wcorefxpe.ImageSectionHeader, rsrcOffset uint32, rsrcSize uint32, err error) {
	peData, err = os.ReadFile(dllPath)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("pe: failed to read %q: %w", dllPath, err)
	}

	peFile, err := wcorefxpe.OpenReader(bytes.NewReader(peData))
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("pe: %q: %w", dllPath, err)
	}

	sections = peFile.Sections

	// Find .rsrc section
	for _, sec := range sections {
		name := string(bytes.TrimRight(sec.Name[:], "\x00"))
		if name == ".rsrc" {
			rsrcOffset = sec.PointerToRawData
			rsrcSize = sec.SizeOfRawData
			if rsrcOffset+rsrcSize > uint32(len(peData)) {
				return nil, nil, 0, 0, fmt.Errorf("pe: %q: .rsrc section extends beyond file", dllPath)
			}
			return peData, sections, rsrcOffset, rsrcSize, nil
		}
	}

	return nil, nil, 0, 0, fmt.Errorf("pe: %q: no .rsrc section found", dllPath)
}

// ExtractAllFromPE opens a PE file once and extracts messages, version, and CRIM blobs.
func ExtractAllFromPE(dllPath string) (*CombinedPEData, error) {
	peData, sections, rsrcOffset, rsrcSize, err := openPEWithSections(dllPath)
	if err != nil {
		return nil, err
	}

	result := &CombinedPEData{
		Messages:  make(map[uint32]string),
		Version:   "0.0.0.0",
		CrimBlobs: nil,
	}

	// Extract RT_MESSAGETABLE (type ID = 11)
	msgEntries, err := GetResourceByTypeID(peData, rsrcOffset, rsrcSize, sections, 11)
	if err == nil {
		for _, dataEntries := range msgEntries {
			for _, de := range dataEntries {
				msgs := ParseMessageTable(de.Data)
				for eid, msg := range msgs {
					// Last write wins on duplicates
					result.Messages[eid] = msg
				}
			}
		}
	}

	// Extract PE version
	result.Version = PEVersion(peData, rsrcOffset, rsrcSize, sections)

	// Extract WEVT_TEMPLATE CRIM blobs
	crimEntries, err := GetResourceByTypeName(peData, rsrcOffset, rsrcSize, sections, "WEVT_TEMPLATE")
	if err == nil {
		for _, dataEntries := range crimEntries {
			for _, de := range dataEntries {
				blob := make([]byte, len(de.Data))
				copy(blob, de.Data)
				result.CrimBlobs = append(result.CrimBlobs, blob)
			}
		}
	}

	if len(result.Messages) == 0 && len(result.CrimBlobs) == 0 {
		// Return what we have anyway; caller decides
	}

	return result, nil
}
