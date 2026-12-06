package rule

import (
	"strings"
	"testing"
)

// A costly regular expression from a third-party rule is rejected before it
// runs (athar scan, athar.nse).
func TestCheckRegex(t *testing.T) {
	for pat, want := range map[string]string{
		`(?i)^SpiderFoot v[0-9]`:         "",
		`^[a-zA-Z]{10}$`:                 "",
		`[\s\S]{100}x`:                   "",
		`[\s\S]{1000}x`:                  "repeats up to 1000",
		`(?:a{20}){20}`:                  "repeats up to 400",
		`[\s\S]{101}`:                    "repeats up to 101",
		strings.Repeat(`(?:ab|cd)`, 400): "instructions",
		`(`:                              "missing closing",
	} {
		err := CheckRegex(pat)
		switch {
		case want == "" && err != nil:
			t.Errorf("CheckRegex(%.30q): %v", pat, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("CheckRegex(%.30q): want an error containing %q, got %v", pat, want, err)
		}
	}
}
