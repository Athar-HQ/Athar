package convert

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Athar-HQ/Athar/cli/internal/rule"
)

// These tests run athar.nse's regular expression engine in plain Lua,
// without Nmap: the stub modules below stand in for Nmap's libraries, which
// the engine doesn't use.

func luaBin(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("lua")
	if err != nil {
		if os.Getenv("ATHAR_REQUIRE_SCANNERS") != "" {
			t.Fatal("lua not installed, but ATHAR_REQUIRE_SCANNERS is set")
		}
		t.Skip("lua not installed")
	}
	if testing.Short() {
		t.Skip("runs lua")
	}
	return bin
}

// luaDriver loads athar.nse with stub modules and runs regex_search on each
// case in cases.lua. It prints one line per case: "ok <matched> <start>
// <end>" (positions 0 when there was no match) or "err <message>", then the
// CPU seconds the search took.
const luaDriver = `
local stub = setmetatable({}, {__index = function() return function() return {} end end})
for _, m in ipairs{"base64", "json", "lfs", "nmap", "openssl", "zlib"} do
  package.preload[m] = function() return stub end
end
package.preload.stdnse = function()
  return setmetatable({output_table = function() return setmetatable({}, {}) end},
    {__index = function() return function() end end})
end
local dir = arg[1]
local nse = assert(loadfile(dir .. "/athar_regex.lua", "t"))()
if arg[2] == "extract" then
  -- run_extract with a cheap and a costly expression on one long body.
  local cases = assert(loadfile(dir .. "/cases.lua", "t", {}))()
  local f = assert(io.open(dir .. "/" .. cases[1].subj, "rb"))
  local body = f:read("a")
  f:close()
  local rule = {re = {cases[1].prog, cases[2].prog},
    extract = {{name = "cheap", f = "http.body", r = 1, g = 1}, {name = "costly", f = "http.body", r = 2, g = 1}}}
  local ok, out = pcall(nse.run_extract, rule, {["http.body"] = body})
  print(ok, ok and out.cheap, ok and out.costly)
  return
end
local cases = assert(loadfile(dir .. "/cases.lua", "t", {}))()
local subjects = {}
local out = io.stdout
for _, c in ipairs(cases) do
  local s = subjects[c.subj]
  if not s then
    local f = assert(io.open(dir .. "/" .. c.subj, "rb"))
    s = f:read("a")
    f:close()
    subjects[c.subj] = s
  end
  local t0 = os.clock()
  local ok, m, cap = pcall(nse.regex_search, c.prog, s, 2)
  local dt = os.clock() - t0
  if not ok then
    out:write("err ", tostring(m):gsub("\n", " "), "\t", dt, "\n")
  elseif m then
    out:write("ok true ", cap[1], " ", cap[2], "\t", dt, "\n")
  else
    out:write("ok false 0 0\t", dt, "\n")
  end
end
`

type luaCase struct {
	pat  string // Go pattern; prog is built from it
	subj string // file name of the subject
}

type luaResult struct {
	err        string
	matched    bool
	start, end int // 1-based, end exclusive
	cpu        time.Duration
}

// runLua runs regex_search for every case on the subjects, which map file
// names to contents. prog builds a case's Lua program.
func runLua(t *testing.T, cases []luaCase, subjects map[string]string) []luaResult {
	t.Helper()
	stdout := runLuaDriver(t, cases, subjects)
	return parseLua(t, stdout, cases)
}

// runLuaDriver writes the script, the subjects and the cases to a folder and
// runs the driver there with args.
func runLuaDriver(t *testing.T, cases []luaCase, subjects map[string]string, args ...string) string {
	t.Helper()
	lua := luaBin(t)
	dir := t.TempDir()
	script := NSEScript + "\nreturn {regex_search = regex_search, run_extract = run_extract}\n"
	files := map[string]string{"athar_regex.lua": script, "driver.lua": luaDriver}
	for name, s := range subjects {
		files[name] = s
	}
	var b strings.Builder
	b.WriteString("return {\n")
	for _, c := range cases {
		re, err := compileRegex(c.pat)
		if err != nil {
			t.Fatalf("%q: %v", c.pat, err)
		}
		prog, err := luaProgram(re)
		if err != nil {
			t.Fatalf("%q: %v", c.pat, err)
		}
		fmt.Fprintf(&b, "{prog = %s, subj = %s},\n", prog, luaString(c.subj))
	}
	b.WriteString("}\n")
	files["cases.lua"] = b.String()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(lua, append([]string{filepath.Join(dir, "driver.lua"), dir}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("lua: %v\n%s", err, stderr.String())
	}
	return string(stdout)
}

func parseLua(t *testing.T, stdout string, cases []luaCase) []luaResult {
	t.Helper()
	var res []luaResult
	sc := bufio.NewScanner(strings.NewReader(stdout))
	for sc.Scan() {
		line, cpu, _ := strings.Cut(sc.Text(), "\t")
		secs, err := strconv.ParseFloat(cpu, 64)
		if err != nil {
			t.Fatalf("bad line %q", sc.Text())
		}
		r := luaResult{cpu: time.Duration(secs * float64(time.Second))}
		if msg, ok := strings.CutPrefix(line, "err "); ok {
			r.err = msg
		} else {
			f := strings.Fields(line)
			if len(f) != 4 || f[0] != "ok" {
				t.Fatalf("bad line %q", sc.Text())
			}
			r.matched = f[1] == "true"
			r.start, _ = strconv.Atoi(f[2])
			r.end, _ = strconv.Atoi(f[3])
		}
		res = append(res, r)
	}
	if len(res) != len(cases) {
		t.Fatalf("lua printed %d results for %d cases", len(res), len(cases))
	}
	return res
}

// repoPatterns returns every regular expression athar.nse gets from the
// rules in the repository: |re values, wildcard values and extract regexes.
func repoPatterns(t *testing.T) []string {
	t.Helper()
	files, err := rule.Files([]string{"../../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		r, err := rule.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		e, err := build(r)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		n := &nse{r: r, fold: map[rune]rune{}, progIdx: map[string]int{}}
		c := &converter{b: n, engine: nseTarget}
		c.lower(nnf(e, false))
		n.extract(r)
		for p := range n.progIdx {
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// filler returns n bytes of text: words, markup, digits, line breaks and
// some multi-byte runes, so that patterns run over more than one code path.
func filler(n int) string {
	words := []string{"admin", "Login", "<title>", "</title>", "<div class=\"x\">", "café", "Ünïcode", "日本",
		"server", "nginx", "Apache/2.4", "\r\n", "\n", "\t", " ", "0123456789", "/api/v1", "{\"a\":1}", "ÿ"}
	rng := rand.New(rand.NewSource(1))
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(words[rng.Intn(len(words))])
		b.WriteByte(' ')
	}
	s := b.String()
	for len(s) > n { // cut on a rune boundary
		s = s[:len(s)-1]
	}
	for !utf8Valid(s) {
		s = s[:len(s)-1]
	}
	return s
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }

// The Lua engine finds the same leftmost-first match as Go's regexp for
// every pattern in the repository's rules, on each rule file's own text
// (which holds the strings its tests match) and on 1 MiB of filler with
// that text at the end, and never runs out of its step budget.
func TestNSERegexMatchesGoOnRepoRules(t *testing.T) {
	luaBin(t)
	pats := repoPatterns(t)
	if len(pats) == 0 {
		t.Fatal("no patterns in the repository's rules")
	}
	files, err := rule.Files([]string{"../../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	big := filler(1 << 20)
	subjects := map[string]string{"filler": big}
	var names []string
	for i, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("rule%d", i)
		subjects[name] = string(data)
		subjects[name+"_big"] = big + string(data)
		names = append(names, name, name+"_big")
	}
	names = append(names, "filler")

	// Every pattern runs on every rule's text and on the filler. The 1 MiB
	// subjects are too slow for every pairing, so each pattern gets two of
	// them, chosen by its index.
	nr := len(files)
	var cases []luaCase
	for pi, p := range pats {
		for k := range nr {
			cases = append(cases, luaCase{p, names[2*k]})
			if k == pi%nr || k == (pi*7+3)%nr {
				cases = append(cases, luaCase{p, names[2*k+1]})
			}
		}
		cases = append(cases, luaCase{p, "filler"})
	}
	res := runLua(t, cases, subjects)
	var worst time.Duration
	for i, c := range cases {
		r := res[i]
		if r.err != "" {
			t.Errorf("%q on %s: %s", c.pat, c.subj, r.err)
			continue
		}
		worst = max(worst, r.cpu)
		loc := regexp.MustCompile(c.pat).FindStringIndex(subjects[c.subj])
		if (loc != nil) != r.matched || loc != nil && (loc[0]+1 != r.start || loc[1]+1 != r.end) {
			t.Errorf("%q on %s: Go %v, Lua matched=%v [%d,%d)", c.pat, c.subj, loc, r.matched, r.start-1, r.end-1)
		}
	}
	t.Logf("%d patterns, %d searches, slowest %v", len(pats), len(cases), worst)
}

// A pattern verify rejects as too costly, compiled without the check, stops
// with the budget error instead of running for minutes; and the costliest
// shapes verify accepts finish on 1 MiB within a bounded time, budget error
// or not.
func TestNSERegexBudget(t *testing.T) {
	luaBin(t)
	body := strings.Repeat("a", 1<<20)
	subjects := map[string]string{"body": body}
	cases := []struct {
		pat      string
		verifyOK bool
	}{
		{`[\s\S]{1000}x`, false},
		{`(?s)(.{100}){10}x`, false},
		{`[\s\S]{100}x`, true},
		{`(?s)(?:a|aa|aaa|aaaa){1,100}x`, true},
		{`(?i)(?:\w+\s*){1,100}x`, true},
		{`(a*)*b`, true},
	}
	var lc []luaCase
	for _, c := range cases {
		if err := rule.CheckRegex(c.pat); (err == nil) != c.verifyOK {
			t.Fatalf("CheckRegex(%q) = %v, want accepted=%v", c.pat, err, c.verifyOK)
		}
		lc = append(lc, luaCase{c.pat, "body"})
	}
	res := runLua(t, lc, subjects)
	for i, c := range cases {
		r := res[i]
		t.Logf("%-36q verify=%-5v cpu=%-12v err=%q matched=%v", c.pat, c.verifyOK, r.cpu, r.err, r.matched)
		if w := regexWidth(mustCompile(t, c.pat)); r.err != "" && w <= nseRegexStepsPerByte {
			t.Errorf("%q gave up, but regexWidth is %d", c.pat, w)
		}
		if !c.verifyOK && !strings.Contains(r.err, "too costly") {
			t.Errorf("%q: want the budget error, got %+v", c.pat, r)
		}
		if r.err == "" && r.matched != regexp.MustCompile(c.pat).MatchString(body) {
			t.Errorf("%q: Lua matched=%v, Go disagrees", c.pat, r.matched)
		}
		// 16 steps a byte bound the work; allow slow machines plenty.
		if r.cpu > 60*time.Second {
			t.Errorf("%q: %v of CPU on 1 MiB", c.pat, r.cpu)
		}
	}
}

func mustCompile(t *testing.T, pat string) *syntax.Prog {
	t.Helper()
	p, err := compileRegex(pat)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The script's step budget is the one the converter labels rules by.
func TestNSERegexStepsMatchScript(t *testing.T) {
	want := fmt.Sprintf("local REGEX_STEPS_PER_BYTE, REGEX_STEPS_BASE = %d, %d\n", nseRegexStepsPerByte, nseRegexStepsBase)
	if !strings.Contains(NSEScript, want) {
		t.Fatalf("athar.nse doesn't have %q", want)
	}
}

// regexWidth on shapes whose width is known.
func TestRegexWidth(t *testing.T) {
	for _, c := range []struct {
		pat  string
		wide bool
	}{
		{`^admin$`, false},
		{`(?i)welcome to the admin console`, false},
		{`(?is)^.*gitea.*$`, false},
		{`[\s\S]{100}x`, true},
		{`(?s)(?:a|aa|aaa|aaaa){1,100}x`, true},
		{`a{40}`, true}, // on "aaaa…" every offset is a live thread
	} {
		w := regexWidth(mustCompile(t, c.pat))
		if (w > nseRegexStepsPerByte) != c.wide {
			t.Errorf("regexWidth(%q) = %d, want wide=%v", c.pat, w, c.wide)
		}
	}
}

// A rule whose regular expression athar.nse may give up on converts as
// approximate, with a note; an extract regex only gets the note.
func TestNSELabelsWideRegex(t *testing.T) {
	r := ruleFrom(t, `
sel:
  http.body|re: '[\s\S]{100}x'
condition: sel
`)
	res, err := Convert(r, nseTarget)
	if err != nil {
		t.Fatal(err)
	}
	if res.Fidelity != Approximate || !hasNote(res.Notes, "may give up") {
		t.Fatalf("got %v %q", res.Fidelity, res.Notes)
	}
}

// A costly extract expression loses its own value, not the rule's other
// values or its match.
func TestNSECostlyExtractKeepsOthers(t *testing.T) {
	body := strings.Repeat("a", 1<<20) + "v=42"
	cases := []luaCase{{`v=(\d+)`, "body"}, {`([\s\S]{100})x`, "body"}}
	out := strings.TrimSpace(runLuaDriver(t, cases, map[string]string{"body": body}, "extract"))
	if out != "true\t42\tnil" {
		t.Fatalf("run_extract: %q", out)
	}
}
