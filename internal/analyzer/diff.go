package analyzer

// Diff reports behaviour that appears in a new version but not the old one.
// Compromised releases (event-stream 3.3.6, ua-parser-js 0.7.29, xz 5.6.0)
// are usually a known-good package that suddenly gains a new capability, so
// "what changed" is a stronger signal than "what exists".
func Diff(oldRep, newRep Report) []Finding {
	seen := map[string]bool{}
	for _, f := range oldRep.Findings {
		seen[f.Rule+"|"+f.File] = true
	}
	var added []Finding
	for _, f := range newRep.Findings {
		if !seen[f.Rule+"|"+f.File] && f.Severity != Info {
			added = append(added, f)
		}
	}
	return added
}
