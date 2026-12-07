package dump

import (
	"strconv"

	wcorefxevtx "github.com/kitsch-9527/wcorefx/evtx"
)

// extractMessagesViaWinAPI uses Windows Event Log API to extract message templates.
//
// When PE extraction fails (DLL has no RT_MESSAGETABLE/WEVT_TEMPLATE resources),
// this function calls EvtFormatMessage API to get message templates.
//
// Parameters:
//   - providerName: Provider name (e.g. "ESENT")
//   - langLCID: Language code (e.g. "zh-CN")
//
// Returns:
//   - map[uint32]string: EventID → message template
//   - nil: if extraction fails or no messages found
func extractMessagesViaWinAPI(providerName string, langLCID string) map[uint32]string {
	// Convert lang code to LCID
	lcid := LangCodeToLCID(langLCID)
	lcidInt, err := strconv.ParseUint(lcid, 10, 32)
	if err != nil {
		return nil
	}

	msgs := make(map[uint32]string)
	consecutiveFails := 0
	const maxConsecutiveFails = 50

	// Try common event ID ranges (1-1999)
	// Most Windows events are in the 1-999 range
	for eid := 1; eid <= 1999; eid++ {
		msg, err := wcorefxevtx.FormatMessageById(providerName, uint32(eid), uint32(lcidInt))
		if err != nil {
			consecutiveFails++
			if consecutiveFails >= maxConsecutiveFails {
				break // Too many consecutive failures, stop trying
			}
			continue
		}
		if msg != "" {
			msgs[uint32(eid)] = msg
			consecutiveFails = 0 // Reset on success
		}
	}

	if len(msgs) == 0 {
		return nil
	}
	return msgs
}
