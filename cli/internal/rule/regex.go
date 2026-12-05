package rule

import (
	"fmt"
	"regexp"
	"regexp/syntax"
)

// Rules come from third parties, and a regular expression's cost grows with
// how many states it keeps alive at once: [\s\S]{1000}x keeps a thousand,
// and on a 1 MiB body that takes seconds per service in athar scan and
// exceeds Nmap's time limit in athar.nse. These bounds keep every regular
// expression a rule may write cheap, and are far above what the rules in
// this repository need.
const (
	// MaxRegexRepeat bounds a counted repetition such as x{n} or x{n,m},
	// nested repetitions multiplied.
	MaxRegexRepeat = 100
	// MaxRegexInsts bounds the size of the compiled program.
	MaxRegexInsts = 2000
)

// CheckRegex reports an error if pat doesn't parse or is too costly to run.
func CheckRegex(pat string) error {
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return err
	}
	if n := maxRepeat(re); n > MaxRegexRepeat {
		return fmt.Errorf("regular expression repeats up to %d times; the limit is %d", n, MaxRegexRepeat)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return err
	}
	if n := len(prog.Inst); n > MaxRegexInsts {
		return fmt.Errorf("regular expression compiles to %d instructions; the limit is %d", n, MaxRegexInsts)
	}
	return nil
}

// CompileRegex checks pat with CheckRegex and compiles it.
func CompileRegex(pat string) (*regexp.Regexp, error) {
	if err := CheckRegex(pat); err != nil {
		return nil, err
	}
	return regexp.Compile(pat)
}

// maxRepeat returns the largest product of nested counted repetitions.
func maxRepeat(re *syntax.Regexp) int {
	inner := 0
	for _, sub := range re.Sub {
		inner = max(inner, maxRepeat(sub))
	}
	if re.Op != syntax.OpRepeat {
		return inner
	}
	n := re.Max
	if n < 0 {
		n = re.Min
	}
	return max(n, 1) * max(inner, 1)
}
