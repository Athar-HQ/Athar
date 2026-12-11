package eval

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/Athar-HQ/Athar/cli/internal/rule"
)

// regexpFor builds the regular expression that defined plain values before
// literalMatcher: the reference the fast path has to agree with.
func regexpFor(t testing.TB, op, val string, cased bool) *regexp.Regexp {
	t.Helper()
	pat := wildcardToRegexp(val)
	switch op {
	case "contains":
	case "startswith":
		pat = "^" + pat
	case "endswith":
		pat = pat + "$"
	default:
		pat = "^" + pat + "$"
	}
	if cased {
		pat = "(?s)" + pat
	} else {
		pat = "(?is)" + pat
	}
	return regexp.MustCompile(pat)
}

func TestLiteralValue(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"Login", "Login", true},
		{"", "", true},
		{`/login\?next=%2F`, "/login?next=%2F", true},
		{`a\*b\\c`, `a*b\c`, true},
		{`C:\Users`, `C:\Users`, true}, // any other backslash is a literal
		{`trailing\`, `trailing\`, true},
		{"控制台", "控制台", true},
		{"/login?next", "", false},
		{"a*b", "", false},
		{`a\\*b`, "", false}, // escaped backslash, then a wildcard
		{"bad\xff", "", false},
		{"odd\uFFFD", "", false},
	}
	for _, tt := range tests {
		got, ok := literalValue(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("literalValue(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestCompileValuePicksMatcher(t *testing.T) {
	tests := []struct {
		op, val string
		literal bool
	}{
		{"contains", "Grafana", true},
		{"", "200", true},
		{"startswith", `/login\?next=`, true},
		{"contains", "SpiderFoot v?", false},
		{"endswith", "*.example", false},
		{"re", "Grafana", false},
	}
	for _, tt := range tests {
		vm, err := compileValue(tt.op, tt.val, false, false)
		if err != nil {
			t.Fatalf("compileValue(%q, %q): %v", tt.op, tt.val, err)
		}
		if _, literal := vm.(literalMatcher); literal != tt.literal {
			t.Errorf("compileValue(%q, %q) = %T, want literal %v", tt.op, tt.val, vm, tt.literal)
		}
	}
}

// TestLiteralMatchesLikeRegexp checks that the fast path decides every case
// as the regular expression did.
func TestLiteralMatchesLikeRegexp(t *testing.T) {
	values := []string{
		"", "a", "k", "s", "ss", "Login", "LOGIN", "admin panel", "\r\n", "a.b", "(x)[y]{z}^$|+",
		`\?`, `\*`, `\\`, `C:\Users`, `/login\?next=%2F`,
		"é", "É", "straße", "ǅ", "σ", "ς", "Σ", "İ", "ı", "i", "I",
		"控制台", "Консоль", "КОНСОЛЬ", "自律型", "\u212a", "ſ", "Å", "\u212b",
	}
	texts := []string{
		"", "a", "A", "k", "K", "\u212a", "s", "S", "ſ", "ſs", "SS", "ß", "login", "LOGIN", "Login page", "my login",
		"Admin Panel", "an admin panel here", "\r\n", "x\r\ny", "a.b", "axb", "(x)[y]{z}^$|+",
		"?", "*", `\`, `c:\users`, "/login?next=%2F", "/loginXnext=%2F",
		"é", "É", "e\u0301", "STRASSE", "Straße", "ǆ", "ǅ", "Ǆ", "σ", "ς", "Σ", "όσος", "İ", "ı", "i", "I",
		"控制台", "自主渗透测试控制台", "консоль автономного", "КОНСОЛЬ", "自律型ペネトレーション", "å", "Å", "\u212b",
		"bad\xff", "\xffLogin", "Log\xffin", "\xe2Login", "login\xe2\x84", "\uFFFD", "a\nb", "login\n",
	}
	for _, op := range []string{"contains", "startswith", "endswith", ""} {
		for _, cased := range []bool{false, true} {
			for _, val := range values {
				vm, err := compileValue(op, val, cased, false)
				if err != nil {
					t.Fatalf("compileValue(%q, %q): %v", op, val, err)
				}
				if _, ok := vm.(literalMatcher); !ok {
					t.Fatalf("compileValue(%q, %q) = %T, want a literalMatcher", op, val, vm)
				}
				re := regexpFor(t, op, val, cased)
				cache := NewCache()
				for _, text := range texts {
					// Also as part of a long value, which goes through the cache.
					for _, s := range []string{text, text + strings.Repeat(" filler", 60), strings.Repeat("filler ", 60) + text} {
						want := re.MatchString(s)
						if got := vm.match(s, cache); got != want {
							t.Errorf("op %q cased %v value %q on %.40q: got %v, regexp says %v", op, cased, val, s, got, want)
						}
						if got := vm.match(s, cache); got != want { // second read: from the cache
							t.Errorf("op %q cased %v value %q on %.40q (cached): got %v, regexp says %v", op, cased, val, s, got, want)
						}
						if got := vm.match(s, nil); got != want {
							t.Errorf("op %q cased %v value %q on %.40q (no cache): got %v, regexp says %v", op, cased, val, s, got, want)
						}
					}
				}
			}
		}
	}
}

// TestFoldEveryRune checks the case folding against regexp's for every
// character: two characters fold to the same one exactly when (?i) says
// they match.
func TestFoldEveryRune(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF || r == 0xFFFD {
			continue
		}
		s := string(r)
		folded := foldString(s)
		if again := foldString(folded); again != folded {
			t.Fatalf("foldString(%q) = %q, which folds again to %q", s, folded, again)
		}
		// Every member of the orbit has to fold to the same character.
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if got := foldString(string(f)); got != folded {
				t.Fatalf("%q and %q differ only in case but fold to %q and %q", s, string(f), folded, got)
			}
		}
		if folded == s {
			continue
		}
		// Spot-check against the regular expression where folding changed something.
		re := regexp.MustCompile("(?is)^" + regexp.QuoteMeta(s) + "$")
		if !re.MatchString(folded) {
			t.Fatalf("foldString(%q) = %q, which (?i) does not match", s, folded)
		}
	}
}

func TestCacheKeepsLongValuesOnly(t *testing.T) {
	c := NewCache()
	short := "Short Value"
	long := strings.Repeat("Long Value ", 40)
	if got := c.fold(short); got != "short value" {
		t.Errorf("fold(short) = %q", got)
	}
	if got := c.fold(long); got != strings.ToLower(long) {
		t.Errorf("fold(long) = %.30q", got)
	}
	if _, ok := c.folded[short]; ok {
		t.Error("a short value was cached")
	}
	if _, ok := c.folded[long]; !ok {
		t.Error("a long value was not cached")
	}
}

// page returns an HTML page of about size bytes that no value below matches
// before its end.
func page(size int) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><title>Example Page</title></head><body>\n")
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, "<div class=\"Row row-%d\"><a href=\"/item/%d\">Item %d</a> Lorem ipsum dolor sit amet</div>\n", i, i, i)
	}
	b.WriteString("</body></html>")
	return b.String()
}

// BenchmarkContains compares one case-insensitive "contains" on a body that
// doesn't hold the value: the regular expression used before, the literal
// matcher on a body it has to fold first, and on a body already in the cache.
func BenchmarkContains(b *testing.B) {
	const val = "Autonomous Penetration Testing Console"
	for _, size := range []int{16 << 10, 256 << 10, 1 << 20} {
		body := page(size)
		name := fmt.Sprintf("%dKB", size>>10)
		b.Run("regexp/"+name, func(b *testing.B) {
			vm := regexMatcher{regexpFor(b, "contains", val, false)}
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				vm.match(body, nil)
			}
		})
		vm, err := compileValue("contains", val, false, false)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("literal/"+name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				vm.match(body, nil)
			}
		})
		b.Run("literal-cached/"+name, func(b *testing.B) {
			cache := NewCache()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				vm.match(body, cache)
			}
		})
	}
}

// BenchmarkAllRules evaluates every rule of the repository on one service
// whose page none of them matches, as athar scan does for each open port.
func BenchmarkAllRules(b *testing.B) {
	files, err := rule.Files([]string{"../../../rules"})
	if err != nil || len(files) == 0 {
		b.Skipf("no rules to load: %v", err)
	}
	var rules []*Compiled
	for _, f := range files {
		r, err := rule.Load(f)
		if err != nil {
			b.Fatal(err)
		}
		c, _, err := Compile(r)
		if err != nil {
			b.Fatalf("%s: %v", f, err)
		}
		rules = append(rules, c)
	}
	for _, size := range []int{16 << 10, 256 << 10, 1 << 20} {
		body := page(size)
		resp := Responses{DefaultProbe: Fields{
			"service.port":        8080,
			"service.transport":   "tcp",
			"http.status_code":    200,
			"http.title":          "Example Page",
			"http.body":           body,
			"http.headers_raw":    "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n",
			"http.headers.server": "nginx",
		}}
		b.Run(fmt.Sprintf("%dKB", size>>10), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				cache := NewCache()
				for _, c := range rules {
					c.EvalCached(resp, cache)
				}
			}
		})
	}
}
