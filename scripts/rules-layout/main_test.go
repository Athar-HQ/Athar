package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLayoutAndReplace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules")
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("c2/b_title_nov26.yml", "title: C2 - B panel title\n")
	write("c2/a_cert_nov26.yml", "title: C2 - A default certificate\n")
	write("web-server/plain_nov26.yml", "title: Plain title\n")
	write("empty/readme.txt", "no rules here\n")

	got, err := layout(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := "```text\nrules/\n" +
		"├── c2/\n" +
		"│   ├── a_cert_nov26.yml                                A default certificate\n" +
		"│   └── b_title_nov26.yml                               B panel title\n" +
		"├── web-server/\n" +
		"│   └── plain_nov26.yml                                 Plain title\n" +
		"└── …\n```\n"
	if got != want {
		t.Errorf("layout:\n%s\nwant:\n%s", got, want)
	}

	readme := "# Rules\r\n\r\n" + startMarker + "\r\nold list\r\n" + endMarker + "\r\n\r\nrest\r\n"
	out, err := replace([]byte(readme), got)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(out); !strings.Contains(s, startMarker+"\n"+want+endMarker+"\n\nrest\n") || strings.Contains(s, "old list") {
		t.Errorf("replace gave:\n%s", s)
	}
	if _, err := replace([]byte("no markers"), got); err == nil {
		t.Error("replace without markers: want an error")
	}
}

func TestRuleTitleErrors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.yml")
	if err := os.WriteFile(p, []byte("id: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ruleTitle(p); err == nil {
		t.Error("rule without a title: want an error")
	}
}
