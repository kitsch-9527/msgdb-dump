package dump

func mergeDuplicateProviders(groups []DllGroup) []DllGroup {
	if len(groups) == 0 {
		return groups
	}

	type loc struct {
		primaryIdx    int
		secondaryIdxs []int
	}
	pm := make(map[string]*loc)

	for i, g := range groups {
		for _, p := range g.Providers {
			if l, ok := pm[p.Name]; ok {
				l.secondaryIdxs = append(l.secondaryIdxs, i)
			} else {
				pm[p.Name] = &loc{primaryIdx: i}
			}
		}
	}

	for _, l := range pm {
		if len(l.secondaryIdxs) == 0 {
			continue
		}
		primary := &groups[l.primaryIdx]
		for _, si := range l.secondaryIdxs {
			sec := groups[si]
			for lang, msgs := range sec.MessagesByLang {
				if len(msgs) == 0 {
					continue
				}
				existing := primary.MessagesByLang[lang]
				seen := make(map[uint32]bool, len(existing))
				for _, m := range existing {
					seen[m.EventID] = true
				}
				for _, m := range msgs {
					if !seen[m.EventID] {
						existing = append(existing, m)
						seen[m.EventID] = true
					}
				}
				primary.MessagesByLang[lang] = existing
			}
		}
	}

	return groups
}
