package rule

import (
	"slices"
	"testing"
)

// Before JSONPathKeys, the Nuclei converter dropped the "$" and passed
// the rest to Nuclei's jq (gojq) unchanged. Each of these ran there on
// loopback with Nuclei v3.11.1: an endless loop that ignores -timeout,
// 8 GiB of memory, the scanner's clock, file includes. None may pass.
func TestJSONPathKeysRejectsJq(t *testing.T) {
	for _, p := range []string{
		`$def f: f; f`,
		`$[range(100000000)]|length`,
		`$[limit(10000000;repeat(1))]|length`,
		`$[1|until(.>10000000;.+1)]`,
		`$"x"*100000000|length`,
		`$.a|now`,
		`$.a|env`,
		`$ENV`,
		`$.a|input`,
		`$.a|debug`,
		`$.a|halt_error`,
		`$.a|error("boom")`,
		`$include "x"; .a`,
		`$.j|fromjson|.k`,
		`$.b64|@base64d`,
		`$.a|builtins|length`,
		`$.s|test("(a+)+$")`,
		`$..a`,
		`$.a[0]`,
		`$.a.`,
		`$.a b`,
		`$.a.1b`,
		`$.a-b`,
		`$.["a"]`,
	} {
		if keys, err := JSONPathKeys(p); err == nil {
			t.Errorf("JSONPathKeys(%q) = %q, want an error", p, keys)
		}
	}
}

// jq keywords and builtin names are fine as keys after a dot: Nuclei
// v3.11.1 read every one of these as the key, not as jq syntax.
func TestJSONPathKeysAllowsJqWords(t *testing.T) {
	for _, k := range []string{
		"if", "then", "elif", "else", "end", "and", "or", "not", "as",
		"def", "reduce", "foreach", "try", "catch", "label", "import",
		"include", "__loc__", "env", "input", "now", "halt", "error",
		"true", "null", "nan",
	} {
		keys, err := JSONPathKeys("$.a." + k)
		if err != nil || !slices.Equal(keys, []string{"a", k}) {
			t.Errorf("JSONPathKeys($.a.%s) = %q, %v", k, keys, err)
		}
	}
}
