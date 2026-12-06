package rule

import (
	"fmt"
	"regexp"
	"strings"
)

// jsonKey is one segment of a dotted JSON path. Keys are limited to
// identifiers so that every consumer reads the path the same way: Nuclei
// passes it to jq, where a quote, a pipe or a space would change its meaning.
var jsonKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// JSONPathKeys splits a dotted path such as $.a.b into its keys. It is the
// only jsonpath form extract supports for now.
func JSONPathKeys(path string) ([]string, error) {
	rest, ok := strings.CutPrefix(path, "$.")
	if !ok || rest == "" {
		return nil, fmt.Errorf("jsonpath %q: only dotted paths like $.a.b are supported for now", path)
	}
	keys := strings.Split(rest, ".")
	for _, k := range keys {
		if !jsonKey.MatchString(k) {
			return nil, fmt.Errorf("jsonpath %q: key %q must be letters, digits and _, not starting with a digit", path, k)
		}
	}
	return keys, nil
}
