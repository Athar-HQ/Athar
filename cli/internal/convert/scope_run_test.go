package convert

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Athar-HQ/Athar/cli/internal/rule"
)

// rulesEnv limits the tests that run the scanners to some rule files. CI sets
// it for a pull request that changes nothing but rules: the converters are
// the ones main already tested with every rule, so only the changed rules can
// behave differently in Nmap and Nuclei. The value is a list of paths from
// the repository root, separated by whitespace.
const rulesEnv = "ATHAR_TEST_RULES"

// repositoryRules loads the rules the scanner tests check: every rule in
// rules/, or the files rulesEnv names.
func repositoryRules(t *testing.T) []*rule.Rule {
	t.Helper()
	const root = "../../.."
	var files []string
	if only := strings.Fields(os.Getenv(rulesEnv)); len(only) > 0 {
		for _, f := range only {
			files = append(files, filepath.Join(root, filepath.FromSlash(f)))
		}
		t.Logf("%s is set: checking %d rule file(s) only", rulesEnv, len(files))
	} else {
		var err error
		if files, err = rule.Files([]string{filepath.Join(root, "rules")}); err != nil {
			t.Fatal(err)
		}
	}
	var rules []*rule.Rule
	for _, f := range files {
		r, err := rule.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	return rules
}

// converterOnly skips a scanner test that is about the converters and not
// about the repository's rules when rulesEnv says only rules changed.
func converterOnly(t *testing.T) {
	t.Helper()
	if os.Getenv(rulesEnv) != "" {
		t.Skipf("%s is set: only rules changed, and this test is about the converter", rulesEnv)
	}
}

func TestRepositoryRulesSelection(t *testing.T) {
	t.Setenv(rulesEnv, "")
	all := repositoryRules(t)
	if len(all) < 2 {
		t.Fatalf("loaded %d rules from rules/", len(all))
	}
	rel := func(r *rule.Rule) string {
		p, err := filepath.Rel(filepath.FromSlash("../../.."), r.Path)
		if err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(p)
	}
	first, last := all[0], all[len(all)-1]
	t.Setenv(rulesEnv, rel(first)+" \n"+rel(last))
	got := repositoryRules(t)
	if len(got) != 2 || got[0].ID != first.ID || got[1].ID != last.ID {
		t.Errorf("with %s set, loaded %d rules; want the two it names", rulesEnv, len(got))
	}
}
