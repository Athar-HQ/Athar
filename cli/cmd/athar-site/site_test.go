package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Athar-HQ/Athar/cli/internal/convert"
	"github.com/Athar-HQ/Athar/cli/internal/rule"
)

const rulesDir = "../../../rules"

// The page has to show every rule in the repository for every target.
func TestSiteHasEveryRule(t *testing.T) {
	s, err := load(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := s.write(dir); err != nil {
		t.Fatal(err)
	}
	files, err := rule.Files([]string{rulesDir})
	if err != nil {
		t.Fatal(err)
	}

	var index site
	read(t, filepath.Join(dir, "data", "index.json"), &index)
	listed := map[string][]string{} // rule -> fidelity per target
	for _, svc := range index.Services {
		if svc.Name == "" || len(svc.Categories) == 0 {
			t.Errorf("service %q has no name or category", svc.ID)
		}
		for _, r := range svc.Rules {
			listed[r.Name] = r.Fidelity
			if _, err := os.Stat(filepath.Join(rulesDir, "..", r.Path)); err != nil {
				t.Errorf("%s: the link to the rule is wrong: %v", r.Name, err)
			}
		}
	}
	if len(listed) != len(files) || index.Rules != len(files) {
		t.Errorf("the index lists %d rules and counts %d, want %d", len(listed), index.Rules, len(files))
	}

	for i, tgt := range index.Targets {
		if targetNames[tgt.ID] == "" {
			t.Errorf("target %s has no display name in targetNames", tgt.ID)
		}
		var conv map[string]struct {
			Fidelity, Query, Template, File string
			Notes                           []string
		}
		read(t, filepath.Join(dir, "data", tgt.ID+".json"), &conv)
		if len(conv) != len(files) {
			t.Errorf("%s: %d rules, want %d", tgt.ID, len(conv), len(files))
		}
		usable := 0
		for name, c := range conv {
			if listed[name] == nil || listed[name][i] != c.Fidelity {
				t.Errorf("%s: %s: the index says %v, the data %s", tgt.ID, name, listed[name], c.Fidelity)
			}
			has := c.Query != "" || c.Template != "" && c.File != ""
			if has != (c.Fidelity != convert.Unsupported.String()) {
				t.Errorf("%s: %s: %s, but query or template present: %v", tgt.ID, name, c.Fidelity, has)
			}
			if !has && len(c.Notes) == 0 {
				t.Errorf("%s: %s: unsupported without a reason", tgt.ID, name)
			}
			if has {
				usable++
			}
		}
		if usable != tgt.Rules {
			t.Errorf("%s: counts %d usable rules, has %d", tgt.ID, tgt.Rules, usable)
		}
	}
}

func TestServicesGroupFamilies(t *testing.T) {
	s, err := load(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(s.Services, func(s *service) bool { return s.ID == "artex" })
	if i < 0 {
		t.Fatal("no service artex")
	}
	artex := s.Services[i]
	if artex.Name != "ARTEX" || !slices.Contains(artex.Products, "AntiFox") {
		t.Errorf("artex is named %q with products %q", artex.Name, artex.Products)
	}
	if artex.Rules[0].Name != "aof_artex_nov26" {
		t.Errorf("the family rule should come first, got %s", artex.Rules[0].Name)
	}
}

func TestSpelling(t *testing.T) {
	for _, c := range []struct{ product, key, want string }{
		{"Cobalt Strike", "cobaltstrike", "Cobalt Strike"},
		{"Brute Ratel C4-associated certificate", "brute-ratel-c4", ""},
		{"C3 WebController", "c3", "C3"},
		{"Hak5 Cloud C2", "hak5-cloudc2", "Hak5 Cloud C2"},
		{"AntiFox", "artex", ""},
	} {
		if got := spelling(c.product, c.key); got != c.want {
			t.Errorf("spelling(%q, %q) = %q, want %q", c.product, c.key, got, c.want)
		}
	}
}

// The page's security policy allows nothing from other sites, and rule text
// must not be parsed as HTML.
func TestPageIsSelfContained(t *testing.T) {
	html, err := static.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "default-src 'none'; script-src 'self'") {
		t.Error("index.html has no strict Content-Security-Policy")
	}
	if m := regexp.MustCompile(`(?:src=|<link[^>]*href=)"https?:[^"]*`).FindAll(html, -1); m != nil {
		t.Errorf("index.html loads from other sites: %q", m)
	}
	js, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(`).FindAll(js, -1); m != nil {
		t.Errorf("app.js turns text into HTML or code: %q", m)
	}
}

func read(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}
