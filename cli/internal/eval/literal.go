package eval

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Most values in rules are plain text: no wildcard, no regular expression.
// They are matched with the strings package instead of a compiled regular
// expression, which is an order of magnitude faster on a large http.body.
// The result is the same as for the expression wildcardToRegexp builds;
// TestLiteralMatchesLikeRegexp holds the two against each other.

// literalMatcher matches a value without wildcards. With fold set, val is
// case-folded and is compared with the case-folded field.
type literalMatcher struct {
	op   string // contains, startswith, endswith, or "" for the whole value
	val  string
	fold bool
}

func (m literalMatcher) match(v any, cache *Cache) bool {
	s := toString(v)
	if m.fold {
		s = cache.fold(s)
	}
	switch m.op {
	case "contains":
		return strings.Contains(s, m.val)
	case "startswith":
		return strings.HasPrefix(s, m.val)
	case "endswith":
		return strings.HasSuffix(s, m.val)
	}
	return s == m.val
}

// literalValue returns the text a Sigma value stands for if it has no
// wildcard: \*, \? and \\ become *, ? and \. It reports false for values
// with a wildcard, and for values a regular expression treats specially
// (invalid UTF-8, which doesn't compile, and U+FFFD, which also matches an
// invalid byte); those stay with the regular expression.
func literalValue(s string) (string, bool) {
	if !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
		return "", false
	}
	if !strings.ContainsAny(s, `*?\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			b.WriteByte(s[i+1])
			i++
		case c == '*' || c == '?':
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// foldString maps every character to one representative of the characters
// that differ from it only in case, so that two strings are equal under
// case-insensitive matching exactly when their folded forms are equal. It
// follows Unicode simple case folding, as regexp's (?i) does: "K", "k" and
// the Kelvin sign fold to the same character. Invalid UTF-8 becomes U+FFFD.
func foldString(s string) string {
	i := 0
	for i < len(s) && s[i] < utf8.RuneSelf && (s[i] < 'A' || s[i] > 'Z') {
		i++
	}
	if i == len(s) {
		return s // ASCII without capitals: nothing to do
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:i])
	for i < len(s) {
		c := s[i]
		if c < utf8.RuneSelf {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(foldRune(r))
		i += size
	}
	return b.String()
}

// foldRune returns the smallest character of r's case-folding orbit, in
// lower case if that is an ASCII letter.
func foldRune(r rune) rune {
	lowest := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		lowest = min(lowest, f)
	}
	if 'A' <= lowest && lowest <= 'Z' {
		lowest += 'a' - 'A'
	}
	return lowest
}

// Cache holds the case-folded text of the field values of one service. Rules
// evaluated on the same service share it (EvalCached). It is not safe for
// concurrent use.
type Cache struct {
	folded map[string]string
}

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{folded: map[string]string{}} }

// cacheMin is the length from which a folded value is kept. Folding a
// shorter one again costs less than looking it up.
const cacheMin = 256

func (c *Cache) fold(s string) string {
	if c == nil || len(s) < cacheMin {
		return foldString(s)
	}
	if f, ok := c.folded[s]; ok {
		return f
	}
	f := foldString(s)
	c.folded[s] = f
	return f
}
