package analyzer

import "strings"

// Diff reports behaviour that appears in a new version but not the old one.
// Compromised releases (event-stream 3.3.6, ua-parser-js 0.7.29, xz 5.6.0)
// are usually a known-good package that suddenly gains a new capability, so
// "what changed" is a stronger signal than "what exists".
//
// Findings are compared by what the code says, not just by rule and file: a
// payload added to a file that already triggered the same rule is reported.
// Line numbers are ignored, so moving code within a file is not a change.
// Occurrences are counted, so a second copy of a flagged line is reported, and
// so is an existing finding whose severity rose (for example because a new
// install hook now runs the file).
func Diff(oldRep, newRep Report) []Finding {
	// Severities already present in the old version, per piece of evidence.
	seen := map[string][]Severity{}
	for _, f := range oldRep.Findings {
		k := diffKey(f)
		seen[k] = append(seen[k], f.Severity)
	}
	var added []Finding
	for _, f := range newRep.Findings {
		k := diffKey(f)
		if i := matchSeverity(seen[k], f.Severity); i >= 0 {
			seen[k] = append(seen[k][:i], seen[k][i+1:]...) // each old finding explains one new one
			continue
		}
		if f.Severity != Info {
			added = append(added, f)
		}
	}
	return added
}

// matchSeverity returns the lowest-severity entry that is at least sev, or -1.
func matchSeverity(old []Severity, sev Severity) int {
	best := -1
	for i, s := range old {
		if s.Weight() >= sev.Weight() && (best < 0 || s.Weight() < old[best].Weight()) {
			best = i
		}
	}
	return best
}

// diffKey identifies a finding by rule, file and evidence. Whitespace is
// collapsed so re-indenting a line is not reported as new behaviour.
func diffKey(f Finding) string {
	ev := f.evidence
	if ev == "" {
		ev = f.Snippet
	}
	return f.Rule + "\x00" + f.File + "\x00" + strings.Join(strings.Fields(ev), " ")
}
