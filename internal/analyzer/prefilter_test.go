package analyzer

import (
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"testing"
)

// sample writes a random string that a parsed pattern matches, so every
// alternative of every rule is exercised without listing them by hand.
func sample(r *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && r.Intn(2) == 0 {
				switch {
				case (c == 's' || c == 'S') && r.Intn(3) == 0:
					c = '\u017f'
				case (c == 'k' || c == 'K') && r.Intn(3) == 0:
					c = '\u212a'
				default:
					c = []rune(strings.ToUpper(string(c)))[0]
				}
			}
			b.WriteRune(c)
		}
	case syntax.OpCharClass:
		i := r.Intn(len(re.Rune)/2) * 2
		lo, hi := re.Rune[i], re.Rune[i+1]
		if hi > lo+40 {
			hi = lo + 40
		}
		b.WriteRune(lo + rune(r.Intn(int(hi-lo)+1)))
	case syntax.OpCapture, syntax.OpConcat:
		for _, s := range re.Sub {
			sample(r, s, b)
		}
	case syntax.OpAlternate:
		sample(r, re.Sub[r.Intn(len(re.Sub))], b)
	case syntax.OpQuest, syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		lo, hi := 0, 1
		switch re.Op {
		case syntax.OpStar:
			hi = 3
		case syntax.OpPlus:
			lo, hi = 1, 3
		case syntax.OpRepeat:
			lo, hi = re.Min, re.Max
			if hi < 0 {
				hi = lo + 2
			}
		}
		for n := lo + r.Intn(hi-lo+1); n > 0; n-- {
			sample(r, re.Sub[0], b)
		}
	}
}

func TestPrefilterNeverHidesAMatch(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, rule := range lineRuleSet {
		if _, ok := ruleNeeds[rule.id]; !ok {
			t.Errorf("%s has no prefilter entry", rule.id)
		}
		re, err := syntax.Parse(rule.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		matched := 0
		for i := 0; i < 20000; i++ {
			var b strings.Builder
			sample(r, re, &b)
			text := b.String()
			if !rule.re.MatchString(text) {
				continue // word boundaries are not generated
			}
			matched++
			if !canMatch(rule.id, foldText(text)) {
				t.Fatalf("%s: prefilter would hide %q", rule.id, text)
			}
		}
		if matched < 5000 {
			t.Errorf("%s: only %d samples matched", rule.id, matched)
		}
	}
	filepath.WalkDir("../../testdata/dataset", func(p string, d fs.DirEntry, _ error) error {
		if d.Type().IsRegular() {
			data, _ := os.ReadFile(p)
			for _, rule := range lineRuleSet {
				if rule.re.Match(data) && !canMatch(rule.id, foldText(string(data))) {
					t.Errorf("%s: prefilter would hide a match in %s", rule.id, p)
				}
			}
		}
		return nil
	})
}
