package eval

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Athar-HQ/Athar/cli/internal/rule"
)

// compile builds a rule from a YAML detection (and optional extra top-level
// YAML) and fails the test on errors.
func compile(t *testing.T, detection string, extra ...string) *Compiled {
	t.Helper()
	c, _, err := compileErr(detection, extra...)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return c
}

func compileErr(detection string, extra ...string) (*Compiled, []rule.Problem, error) {
	src := "title: t\ndetection:\n" + indent(detection) + strings.Join(extra, "\n")
	r, err := rule.Parse([]byte(src), "test.yml")
	if err != nil {
		return nil, nil, err
	}
	return Compile(r)
}

func indent(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		b.WriteString("  " + line + "\n")
	}
	return b.String()
}

func baseline(f Fields) Responses { return Responses{DefaultProbe: f} }

func TestModifiers(t *testing.T) {
	resp := baseline(Fields{
		"http.title":           "NKW — Autonomous Penetration Testing Console",
		"http.body":            "<html>\n<a href=\"/function/tasks\">tasks</a>\n</html>",
		"http.status_code":     200,
		"http.favicon.mmh3":    -576220750,
		"http.headers.server":  []any{"nginx", "envoy"},
		"tls.cert.san":         []any{"a.example", "b.example"},
		"tls.cert.self_signed": true,
		"service.banner":       "\x00\x01SSH-2.0-Go\r\n",
		"x-shodan.ip":          "10.1.2.3",
	})

	tests := []struct {
		sel  string
		want bool
	}{
		// exact match is case-insensitive and anchored
		{"http.title: 'nkw — autonomous penetration testing console'", true},
		{"http.title: 'Autonomous Penetration Testing Console'", false},
		{"http.title|cased: 'nkw — autonomous penetration testing console'", false},
		{"http.title|contains: 'penetration testing'", true},
		{"http.title|contains|cased: 'penetration testing'", false},
		{"http.title|startswith: 'nkw'", true},
		{"http.title|startswith: 'ARTEX'", false},
		{"http.title|endswith: 'CONSOLE'", true},
		// wildcards in plain values
		{"http.title: 'NKW*Console'", true},
		{"http.title: 'NK? —*'", true},
		{"http.title: 'NKW'", false},
		{`http.title|contains: 'Console\*'`, false},
		// contains crosses newlines
		{"http.body|contains: 'function/tasks'", true},
		{"http.body: '*function/tasks*'", true},
		// value lists are OR, |all makes them AND
		{"http.title|contains: ['ARTEX', 'NKW']", true},
		{"http.title|contains|all: ['ARTEX', 'NKW']", false},
		{"http.title|contains|all: ['Console', 'NKW']", true},
		// numbers
		{"http.status_code: 200", true},
		{"http.status_code: '200'", true},
		{"http.status_code|gte: 200", true},
		{"http.status_code|gt: 200", false},
		{"http.status_code|lt: 300", true},
		{"http.favicon.mmh3: -576220750", true},
		{"http.favicon.mmh3: 576220750", false},
		// lists in the response: any element
		{"http.headers.server: envoy", true},
		{"tls.cert.san|endswith: '.example'", true},
		{"tls.cert.self_signed: true", true},
		// re is used as written
		{"http.title|re: '^NKW\\s'", true},
		{"http.title|re: '^nkw\\s'", false},
		{"http.title|re: '(?i)^nkw\\s'", true},
		// hex for binary banners
		{"service.banner|hex|startswith: '0001'", true},
		{"service.banner|hex|contains: '5353482d322e30'", true},
		{"service.banner|hex: '0001'", false},
		// exists and null
		{"http.title|exists: true", true},
		{"ssh.banner|exists: true", false},
		{"ssh.banner|exists: false", true},
		{"ssh.banner: null", true},
		{"http.title: null", false},
		{"ssh.banner|contains: 'x'", false},
		// cidr
		{"x-shodan.ip|cidr: 10.0.0.0/8", true},
		{"x-shodan.ip|cidr: 192.168.0.0/16", false},
	}
	for _, tt := range tests {
		c, _, err := compileErr("sel:\n  " + tt.sel + "\ncondition: sel")
		if err != nil {
			t.Errorf("%s: %v", tt.sel, err)
			continue
		}
		if got := c.Eval(resp).Match; got != tt.want {
			t.Errorf("%s: match = %v, want %v", tt.sel, got, tt.want)
		}
	}
}

func TestSelectionShapes(t *testing.T) {
	resp := baseline(Fields{
		"http.title":       "Login",
		"http.body":        "Autonomous penetration testing platform",
		"http.headers_raw": "Server: nginx\r\nX-Powered-By: Express\r\n",
	})
	tests := []struct {
		det  string
		want bool
	}{
		// a map is AND
		{"sel:\n  http.title: login\n  http.body|contains: platform\ncondition: sel", true},
		{"sel:\n  http.title: login\n  http.body|contains: nope\ncondition: sel", false},
		// a list of maps is OR
		{"sel:\n  - http.title: nope\n  - http.body|contains: platform\ncondition: sel", true},
		// keywords search banner, raw headers and body, case-insensitively
		{"keywords:\n  - 'autonomous PENETRATION testing'\ncondition: keywords", true},
		{"keywords:\n  - 'x-powered-by: express'\ncondition: keywords", true},
		{"keywords:\n  - 'Login'\ncondition: keywords", false}, // title is not a keyword field
		{"keywords: 'platform'\ncondition: keywords", true},
	}
	for _, tt := range tests {
		c := compile(t, tt.det)
		if got := c.Eval(resp).Match; got != tt.want {
			t.Errorf("%q: match = %v, want %v", tt.det, got, tt.want)
		}
	}
}

func TestProbeBinding(t *testing.T) {
	c := compile(t,
		"sel_api:\n  probe: version_api\n  http.body|contains: ExamplePanel\nsel_page:\n  http.title: Example\ncondition: sel_api and sel_page",
		"probes:\n  version_api:\n    protocol: http\n    request:\n      method: GET\n      path: /api/version\n")

	page := Fields{"http.title": "Example"}
	if c.Eval(Responses{DefaultProbe: page}).Match {
		t.Error("matched without the version_api response")
	}
	api := Fields{"http.body": `{"product":"ExamplePanel"}`}
	if !c.Eval(Responses{DefaultProbe: page, "version_api": api}).Match {
		t.Error("no match with both responses")
	}
	// the API field must come from the API probe, not the baseline
	if c.Eval(Responses{DefaultProbe: Fields{"http.title": "Example", "http.body": "ExamplePanel"}}).Match {
		t.Error("baseline body satisfied a selection bound to version_api")
	}
}

func TestMatchedSelections(t *testing.T) {
	c := compile(t, "selection_title:\n  http.title|contains: Console\nselection_route:\n  http.body|contains: /function/tasks\nfilter:\n  http.title: nope\ncondition: selection_title and selection_route and not filter")
	res := c.Eval(baseline(Fields{"http.title": "Console", "http.body": "/function/tasks"}))
	if !res.Match || strings.Join(res.Matched, ",") != "selection_route,selection_title" {
		t.Errorf("got match=%v matched=%v", res.Match, res.Matched)
	}
}

// A condition that holds only through negation has no selection that held.
// Matched is then empty, not nil, so the JSON record has "matched":[].
func TestMatchedSelectionsEmpty(t *testing.T) {
	c := compile(t, "filter:\n  http.title: nope\ncondition: not filter")
	res := c.Eval(baseline(Fields{"http.title": "Console"}))
	if b, _ := json.Marshal(res.Matched); !res.Match || string(b) != "[]" {
		t.Errorf("got match=%v matched=%s, want true and []", res.Match, b)
	}
}

func TestExtract(t *testing.T) {
	c := compile(t, "sel:\n  http.title|contains: Console\ncondition: sel",
		"extract:",
		"  brand:",
		"    field: http.title",
		`    regex: '^(?P<brand>.+?)\s+[—–-]\s+Autonomous Penetration Testing Console'`,
		"  version:",
		"    field: http.body",
		"    jsonpath: $.build.version",
		"  first_group:",
		"    field: http.title",
		`    regex: '^(\w+)'`,
	)
	res := c.Eval(baseline(Fields{
		"http.title": "ARGOS – Autonomous Penetration Testing Console",
		"http.body":  `{"build":{"version":"1.4.2"}}`,
	}))
	want := map[string]string{"brand": "ARGOS", "version": "1.4.2", "first_group": "ARGOS"}
	for k, v := range want {
		if res.Extracted[k] != v {
			t.Errorf("extracted %s = %q, want %q", k, res.Extracted[k], v)
		}
	}

	// no extraction without a match
	if res := c.Eval(baseline(Fields{"http.title": "Other"})); res.Extracted != nil {
		t.Errorf("extracted on no_match: %v", res.Extracted)
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		det   string
		extra string
		want  string
	}{
		{"sel:\n  http.title: x", "", "missing condition"},
		{"sel:\n  http.title: x\ncondition: other", "", "unknown selection"},
		{"sel:\n  http.titel: x\ncondition: sel", "", "unknown field"},
		{"sel:\n  http.headers.Server: x\ncondition: sel", "", "unknown field"},
		{"sel:\n  http.title|wildcard: x\ncondition: sel", "", "unknown modifier"},
		{"sel:\n  http.title|contains|startswith: x\ncondition: sel", "", "can't be combined"},
		{"sel:\n  http.status_code|gt: abc\ncondition: sel", "", "needs a finite decimal number"},
		{"sel:\n  http.status_code|gt: 0x1p4\ncondition: sel", "", "needs a finite decimal number"},
		{"sel:\n  http.status_code|gt: 0x_1p4\ncondition: sel", "", "needs a finite decimal number"},
		{"sel:\n  http.status_code|lt: .inf\ncondition: sel", "", "needs a finite decimal number"},
		{"sel:\n  http.status_code|gt: -.inf\ncondition: sel", "", "needs a finite decimal number"},
		{"sel:\n  http.status_code|gt: .nan\ncondition: sel", "", "needs a finite decimal number"},
		{"sel:\n  http.body|re: '[\\s\\S]{1000}x'\ncondition: sel", "", "repeats up to 1000"},
		{"sel:\n  http.title: x\ncondition: sel", "extract:\n  v:\n    field: http.body\n    regex: '(?:a{20}){20}'\n", "repeats up to 400"},
		{"sel:\n  http.title|re: '(unclosed'\ncondition: sel", "", "missing closing"},
		{"sel:\n  http.title|exists: yes please\ncondition: sel", "", "exists takes true or false"},
		{"sel:\n  service.banner|hex: zz\ncondition: sel", "", "invalid hex"},
		{"sel:\n  probe: missing\n  http.title: x\ncondition: sel", "", "not declared"},
		{"sel:\n  http.title: []\ncondition: sel", "", "empty value list"},
		{"sel:\n  - http.title: x\n  - plain\ncondition: sel", "", "can't also contain plain values"},
		{"sel:\n  http.title: x\ncondition: sel", "extract:\n  v:\n    field: http.title\n", "needs a regex or a jsonpath"},
		{"sel:\n  tls.cert.self_signed: yes\ncondition: sel", "", "holds true or false, got \"yes\""},
		{"sel:\n  tls.cert.self_signed: [true, 'no']\ncondition: sel", "", "holds true or false"},
		{"sel:\n  http.status_code: 2xx\ncondition: sel", "", "holds an integer, got \"2xx\""},
		{"sel:\n  http.favicon.mmh3: 1.5\ncondition: sel", "", "holds an integer"},
		{"sel:\n  http.title: x\ncondition: sel", "extract:\n  v:\n    field: http.body\n    jsonpath: $.a[0]\n", "key \"a[0]\""},
		{"sel:\n  http.title: x\ncondition: sel", "extract:\n  v:\n    field: http.body\n    jsonpath: '$.a|env'\n", "key \"a|env\""},
		{"sel:\n  http.title: x\ncondition: sel", "extract:\n  v:\n    field: http.body\n    jsonpath: '$.a..b'\n", "key \"\""},
		{"sel:\n  http.title: x\ncondition: sel", "extract:\n  v:\n    field: http.body\n    jsonpath: 'a.b'\n", "only dotted paths"},
	}
	for _, tt := range tests {
		_, _, err := compileErr(tt.det, tt.extra)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: got error %v, want one containing %q", tt.det, err, tt.want)
		}
	}
}

func TestUnusedSelectionWarning(t *testing.T) {
	_, warnings, err := compileErr("sel:\n  http.title: x\nfilter:\n  http.body: y\ncondition: sel")
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Msg, `"filter"`) {
		t.Errorf("warnings = %v", warnings)
	}
}

// Tests give custom probe responses under probes, by probe id. A probe a
// test doesn't list got no response.
func TestRunTestsCustomProbes(t *testing.T) {
	c := compile(t, "sel:\n  probe: css\n  http.body.sha256: ab12\ncondition: sel",
		"probes:",
		"  css: { protocol: http, request: { path: /app.css } }",
		"tests:",
		"  - name: file has the hash",
		"    expect: match",
		"    probes: { css: { http.body.sha256: ab12 } }",
		"  - name: baseline body is not the file",
		"    expect: match",
		"    response: { http.body.sha256: ab12 }",
		"  - name: no response from the probe",
		"    expect: no_match",
		"    response: { http.title: Console }",
		"  - name: unknown field in a probe response",
		"    expect: match",
		"    probes: { css: { http.sha256: ab12 } }",
	)
	want := []bool{true, false, true, false}
	for i, r := range c.RunTests() {
		if r.Passed != want[i] {
			t.Errorf("test %q: passed = %v, want %v (%s)", r.Name, r.Passed, want[i], r.Detail)
		}
	}
}

func TestRunTests(t *testing.T) {
	c := compile(t, "sel:\n  http.title|contains: Console\ncondition: sel",
		"extract:",
		"  brand:",
		"    field: http.title",
		`    regex: '^(?P<brand>\w+)'`,
		"tests:",
		"  - name: pass",
		"    expect: match",
		"    extracted: { brand: NKW }",
		"    response: { http.title: 'NKW Console' }",
		"  - name: wrong expectation",
		"    expect: no_match",
		"    response: { http.title: 'NKW Console' }",
		"  - name: wrong extraction",
		"    expect: match",
		"    extracted: { brand: ARTEX }",
		"    response: { http.title: 'NKW Console' }",
		"  - name: unknown field",
		"    expect: match",
		"    response: { http.titel: 'NKW Console' }",
	)
	res := c.RunTests()
	want := []bool{true, false, false, false}
	if len(res) != len(want) {
		t.Fatalf("got %d results, want %d", len(res), len(want))
	}
	for i, r := range res {
		if r.Passed != want[i] {
			t.Errorf("test %q: passed = %v, want %v (%s)", r.Name, r.Passed, want[i], r.Detail)
		}
	}
}

// Values of string fields and hex values are used as written, even where
// YAML reads them as numbers, booleans or dates. Numeric and boolean fields
// keep their YAML value.
func TestValuesAsWritten(t *testing.T) {
	resp := baseline(Fields{
		"http.title":           "1000",
		"http.body":            "build 010",
		"http.status_code":     200,
		"http.favicon.mmh3":    -576220750,
		"http.headers.etag":    "0x1F",
		"http.headers.x-debug": "True",
		"http.headers.x-built": "2026-11-26",
		"tls.cert.serial":      "0100",
		"tls.cert.san":         []any{"1e3", ".5"},
		"tls.cert.self_signed": true,
		"service.banner":       "\x00\x16abc",
		"ssh.banner":           "SSH-1.99-Foo_2",
	})
	tests := []struct {
		sel  string
		want bool
	}{
		{"ssh.banner|contains: 2.0", false},
		{"ssh.banner|contains: 1.99", true},
		{"tls.cert.serial: 0100", true},
		{"tls.cert.serial: 64", false},
		{"service.banner|hex|startswith: 0016", true},
		{"service.banner|hex|startswith: [0016, 17]", true},
		{"http.title: 1_000", false},
		{"http.title: 1000", true},
		{"http.title: 1e3", false},
		{"http.headers.etag: 0x1F", true},
		{"http.headers.etag: 31", false},
		{"tls.cert.san: 1e3", true},
		{"tls.cert.san: [.5, 7]", true},
		{"tls.cert.san: 0.5", false},
		{"http.headers.x-debug|cased: True", true},
		{"http.headers.x-debug|cased: true", false},
		{"http.headers.x-built: 2026-11-26", true},
		// a null value still means the field is absent
		{"tls.jarm: ~", true},
		{"http.title: null", false},
		// numbers and booleans stay what YAML reads
		{"http.status_code: 200", true},
		{"http.status_code: 2_00", true},
		{"http.status_code|lt: 0x12C", true},
		{"http.favicon.mmh3: -576220750", true},
		{"http.favicon.mmh3: '-576220750'", true},
		{"tls.cert.self_signed: True", true},
		{"http.title|exists: True", true},
	}
	for _, tt := range tests {
		c, _, err := compileErr("sel:\n  " + tt.sel + "\ncondition: sel")
		if err != nil {
			t.Errorf("%s: %v", tt.sel, err)
			continue
		}
		if got := c.Eval(resp).Match; got != tt.want {
			t.Errorf("%s: match = %v, want %v", tt.sel, got, tt.want)
		}
	}

	// Keywords are strings too.
	for det, want := range map[string]bool{
		"keywords: [10.0]\ncondition: keywords": false,
		"keywords: [010]\ncondition: keywords":  true,
	} {
		if got := compile(t, det).Eval(resp).Match; got != want {
			t.Errorf("%q: match = %v, want %v", det, got, want)
		}
	}
}

// A test response is typed like a scanned one: string fields hold what the
// test wrote, numeric fields hold numbers.
func TestRunTestsValuesAsWritten(t *testing.T) {
	c := compile(t, "sel:\n  - http.title|re: '^(0100|1000|2\\.0|1_0)$'\n  - tls.cert.san|re: '^0x1F$'\n  - http.status_code: 200\ncondition: sel",
		"extract:",
		"  title: { field: http.title, regex: '.+' }",
		"tests:",
		"  - { name: octal, expect: match, response: { http.title: 0100 }, extracted: { title: '0100' } }",
		"  - { name: int, expect: match, response: { http.title: 1000 } }",
		"  - { name: float, expect: match, response: { http.title: 2.0 } }",
		"  - { name: underscore, expect: match, response: { http.title: 1_0 } }",
		"  - { name: list, expect: match, response: { tls.cert.san: [a, 0x1F] } }",
		"  - { name: number field, expect: match, response: { http.status_code: 2_00 } }",
		"  - { name: quoted number field, expect: match, response: { http.status_code: '200' } }",
		"  - { name: null is absent, expect: no_match, response: { http.title: ~ } }",
	)
	res := c.RunTests()
	if len(res) != 8 {
		t.Fatalf("got %d results, want 8", len(res))
	}
	for _, r := range res {
		if !r.Passed {
			t.Errorf("test %q failed: %s", r.Name, r.Detail)
		}
	}
}

// An optional group that took no part in the match extracts nothing, and the
// next value of a list field is tried.
func TestExtractSkipsUnsetGroup(t *testing.T) {
	c := compile(t, "sel:\n  http.title|exists: true\ncondition: sel",
		"extract:",
		"  version:",
		"    field: http.headers.server",
		`    regex: '^nginx(?:/(?P<version>[\d.]+))?'`,
	)
	res := c.Eval(baseline(Fields{"http.title": "x", "http.headers.server": "nginx"}))
	if v, ok := res.Extracted["version"]; ok {
		t.Errorf("extracted %q from an unset group", v)
	}
	res = c.Eval(baseline(Fields{"http.title": "x", "http.headers.server": []any{"nginx", "nginx/1.25.3"}}))
	if res.Extracted["version"] != "1.25.3" {
		t.Errorf("extracted %v, want version 1.25.3", res.Extracted)
	}
}

// Values a typed field can hold still compile, quoted or not.
func TestTypedFieldValues(t *testing.T) {
	for _, d := range []string{
		"sel:\n  tls.cert.self_signed: false\ncondition: sel",
		"sel:\n  http.status_code: [200, '404']\ncondition: sel",
		"sel:\n  http.favicon.mmh3: -576220750\ncondition: sel",
		"sel:\n  http.status_code|startswith: 2\ncondition: sel",
		"sel:\n  x-fofa.status_code: 2xx\ncondition: sel",
	} {
		if _, _, err := compileErr(d); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
}

// A test may carry x-<engine>. fields for the converters, but its outcome
// must not depend on them: a scan never fills them.
func TestRunTestsEngineFields(t *testing.T) {
	c := compile(t, "sel_app:\n  x-fofa.app: NKW\nsel_title:\n  http.title|contains: Console\ncondition: sel_app or sel_title",
		"tests:",
		"  - name: title alone",
		"    expect: match",
		"    response: { http.title: 'NKW Console', x-fofa.app: NKW }",
		"  - name: app alone",
		"    expect: match",
		"    response: { http.title: 'Login', x-fofa.app: NKW }",
		"  - name: neither",
		"    expect: no_match",
		"    response: { http.title: 'Login', x-fofa.app: Other }",
	)
	res := c.RunTests()
	want := []bool{true, false, true}
	for i, r := range res {
		if r.Passed != want[i] {
			t.Errorf("test %q: passed = %v, want %v (%s)", r.Name, r.Passed, want[i], r.Detail)
		}
	}
	if !strings.Contains(res[1].Detail, "x-<engine>. fields") {
		t.Errorf("detail = %q", res[1].Detail)
	}
}
