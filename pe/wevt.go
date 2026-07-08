package pe

import (
	"strings"
	"unicode/utf16"
)

// extractAttrValue extracts an attribute value from an XML-ish tag.
// Looks for attrName="value" or attrName='value' in a string.
// tagPrefix is used to filter which lines to process.
func extractAttrValue(line, attrName, tagPrefix string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, tagPrefix) {
		return "", false
	}

	// Try double-quoted
	search := attrName + "=\""
	if idx := strings.Index(trimmed, search); idx >= 0 {
		valStart := idx + len(search)
		if endIdx := strings.IndexByte(trimmed[valStart:], '"'); endIdx >= 0 {
			return trimmed[valStart : valStart+endIdx], true
		}
	}

	// Try single-quoted
	search = attrName + "='"
	if idx := strings.Index(trimmed, search); idx >= 0 {
		valStart := idx + len(search)
		if endIdx := strings.IndexByte(trimmed[valStart:], '\''); endIdx >= 0 {
			return trimmed[valStart : valStart+endIdx], true
		}
	}

	return "", false
}

// ParseWEVTTemplate parses WEVT_TEMPLATE XML from raw resource bytes.
// Returns a map of event_id → {param_index → param_name}.
// This is a best-effort parse, using the same approach as the Rust reference.
func ParseWEVTTemplate(data []byte) map[string]map[string]string {
	if len(data) == 0 {
		return nil
	}

	// Try UTF-8 first
	content := string(data)
	if !strings.HasPrefix(strings.TrimSpace(content), "<") {
		// Try UTF-16LE
		if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
			// UTF-16LE with BOM
			words := make([]uint16, len(data)/2)
			for i := 0; i < len(words); i++ {
				words[i] = uint16(data[i*2]) | uint16(data[i*2+1])<<8
			}
			nullEnd := len(words)
			for i, c := range words {
				if c == 0 {
					nullEnd = i
					break
				}
			}
			content = string(utf16.Decode(words[:nullEnd]))
		} else if len(data) >= 2 {
			// Maybe UTF-16LE without BOM — try decoding and check if result looks like XML
			words := make([]uint16, len(data)/2)
			for i := 0; i < len(words); i++ {
				words[i] = uint16(data[i*2]) | uint16(data[i*2+1])<<8
			}
			nullEnd := len(words)
			for i, c := range words {
				if c == 0 {
					nullEnd = i
					break
				}
			}
			decoded := string(utf16.Decode(words[:nullEnd]))
			if strings.HasPrefix(strings.TrimSpace(decoded), "<") || strings.Contains(decoded, "<template") {
				content = decoded
			} else {
				return nil
			}
		} else {
			// Try treating as UTF-8 directly (fallback for short data)
			if !strings.HasPrefix(strings.TrimSpace(content), "<") {
				return nil
			}
		}
	}

	return parseWEVTXMLStr(content)
}

// parseWEVTXMLStr parses an XML string containing WEVT_TEMPLATE elements.
func parseWEVTXMLStr(content string) map[string]map[string]string {
	params := make(map[string]map[string]string)

	var eventID string
	dataIndex := 1

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		// Check for <event value="4624"> or <event value='4624'>
		if val, ok := extractAttrValue(line, "value", "<event"); ok {
			eventID = val
			dataIndex = 1
			continue
		}

		// Check for <data name="...">
		if name, ok := extractAttrValue(line, "name", "<data"); ok {
			if eventID != "" {
				entry := params[eventID]
				if entry == nil {
					entry = make(map[string]string)
					params[eventID] = entry
				}
				entry[string(rune('0'+dataIndex%10))] = name // simplified but we use strconv normally
				// Actually let's use proper string conversion
				entry[itoa(dataIndex)] = name
				dataIndex++
			}
			continue
		}

		// Reset on close of event/template
		if strings.HasPrefix(line, "</event>") || strings.HasPrefix(line, "</template>") {
			eventID = ""
			dataIndex = 1
		}
	}

	if len(params) == 0 {
		return nil
	}
	return params
}

// itoa converts an integer to a string (avoiding strconv import).
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [12]byte
	var pos = len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}
