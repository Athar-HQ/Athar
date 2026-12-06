package rule

import (
	"math"
	"regexp"
	"strconv"
)

// decimal is the number syntax every tool reads alike: athar.nse's
// to_number, Nuclei's DSL and the search engines. strconv.ParseFloat also
// takes 0x1p4, 1_000 after a prefix, Inf and NaN, which Nuclei can't compile
// and athar.nse doesn't read.
var decimal = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// ParseNumber parses a finite decimal number.
func ParseNumber(s string) (float64, bool) {
	if !decimal.MatchString(s) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}
