package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/Athar-HQ/Athar/cli/internal/convert"
	"github.com/Athar-HQ/Athar/cli/internal/eval"
	"github.com/Athar-HQ/Athar/cli/internal/rule"
)

//go:embed static
var static embed.FS

// targetNames are the names people know the targets by. A target that is
// missing here is shown under its -t name.
var targetNames = map[string]string{
	"fofa":    "FOFA",
	"shodan":  "Shodan",
	"censys":  "Censys",
	"zoomeye": "ZoomEye",
	"modat":   "Modat Magnify",
	"urlscan": "urlscan.io",
	"huntio":  "Hunt.io",
	"nuclei":  "Nuclei",
	"nse":     "Nmap script",
}

// site is data/index.json: everything the page needs to list and search the
// rules. The queries and templates are in one file per target, data/<target>.json,
// which the page loads when someone picks that target.
type site struct {
	Commit   string     `json:"commit,omitempty"`
	Rules    int        `json:"rules"`
	Targets  []target   `json:"targets"`
	Services []*service `json:"services"`

	conversions map[string]map[string]conversion // target -> rule name
}

type target struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Scanner bool   `json:"scanner,omitempty"`
	Rules   int    `json:"rules"` // how many rules give a query or template
}

// service groups the rules about one family or product.
type service struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Products   []string    `json:"products,omitempty"` // other names: brands and variants
	Categories []string    `json:"categories"`
	Rules      []ruleEntry `json:"rules"`
}

type ruleEntry struct {
	Name           string   `json:"name"` // file name without .yml
	Path           string   `json:"path"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Author         string   `json:"author"`
	Status         string   `json:"status"`
	Confidence     string   `json:"confidence"`
	Date           string   `json:"date"`
	Modified       string   `json:"modified,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	References     []string `json:"references,omitempty"`
	FalsePositives []string `json:"falsepositives,omitempty"`
	Fidelity       []string `json:"fidelity"` // in the order of site.Targets

	family bool // another rule is a variant of this one
}

type conversion struct {
	Fidelity convert.Fidelity `json:"fidelity"`
	Query    string           `json:"query,omitempty"`
	Template string           `json:"template,omitempty"`
	File     string           `json:"file,omitempty"` // what to save the template as
	Notes    []string         `json:"notes,omitempty"`
}

// load reads and converts the rules under dir. It stops at a rule that does
// not compile; athar verify explains such errors better.
func load(dir string) (*site, error) {
	files, err := rule.Files([]string{dir})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no rules in %s", dir)
	}
	s := &site{conversions: map[string]map[string]conversion{}}
	for _, id := range slices.Concat(convert.Engines, convert.Scanners) {
		name := targetNames[id]
		if name == "" {
			name = id
		}
		s.Targets = append(s.Targets, target{ID: id, Name: name, Scanner: slices.Contains(convert.Scanners, id)})
		s.conversions[id] = map[string]conversion{}
	}

	var rules []*rule.Rule
	families := map[string]bool{}
	for _, f := range files {
		r, err := rule.Load(f)
		if err != nil {
			return nil, err
		}
		if _, _, err := eval.Compile(r); err != nil {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		rules = append(rules, r)
		for _, rel := range r.Related {
			if rel.Type == "variant-of" {
				families[rel.ID] = true
			}
		}
	}

	groups := map[string][]*rule.Rule{}
	entries := map[string][]ruleEntry{}
	seen := map[string]string{}
	for _, r := range rules {
		rel, err := filepath.Rel(dir, r.Path)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		e := ruleEntry{
			Name:           strings.TrimSuffix(path.Base(rel), path.Ext(rel)),
			Path:           path.Join("rules", rel),
			Title:          r.Title,
			Description:    strings.TrimSpace(r.Description),
			Author:         r.Author,
			Status:         r.Status,
			Confidence:     r.Confidence,
			Date:           r.Date,
			Modified:       r.Modified,
			Tags:           r.Tags,
			References:     r.References,
			FalsePositives: r.FalsePositives,
			family:         families[r.ID],
		}
		// Links and the per-target files use the file name.
		if other, dup := seen[e.Name]; dup {
			return nil, fmt.Errorf("%s and %s have the same file name", other, r.Path)
		}
		seen[e.Name] = r.Path
		for i, t := range s.Targets {
			res, err := convert.Convert(r, t.ID)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %v", r.Path, t.ID, err)
			}
			c := conversion{Fidelity: res.Fidelity, Query: res.Query, Template: res.Template, Notes: res.Notes}
			if res.Template != "" {
				c.File = res.TemplateID + ".yaml"
				if t.ID == "nse" {
					c.File = res.TemplateID + ".lua"
				}
			}
			if res.Fidelity != convert.Unsupported {
				s.Targets[i].Rules++
			}
			e.Fidelity = append(e.Fidelity, res.Fidelity.String())
			s.conversions[t.ID][e.Name] = c
		}
		key := r.Identifies.Family
		if key == "" {
			key = r.Identifies.Product
		}
		id := slug(key)
		if id == "" {
			return nil, fmt.Errorf("%s: identifies neither a family nor a product", r.Path)
		}
		groups[id] = append(groups[id], r)
		entries[id] = append(entries[id], e)
		s.Rules++
	}
	for id, rules := range groups {
		s.Services = append(s.Services, newService(id, rules, entries[id]))
	}
	slices.SortFunc(s.Services, func(a, b *service) int {
		return strings.Compare(strings.ToLower(a.Name)+"\x00"+a.ID, strings.ToLower(b.Name)+"\x00"+b.ID)
	})
	return s, nil
}

func newService(id string, rules []*rule.Rule, entries []ruleEntry) *service {
	s := &service{ID: id, Rules: entries}
	var products []string
	for _, r := range rules {
		if p := r.Identifies.Product; p != "" && !slices.Contains(products, p) {
			products = append(products, p)
		}
		if c := r.Identifies.Category; !slices.Contains(s.Categories, c) {
			s.Categories = append(s.Categories, c)
		}
	}
	slices.Sort(s.Categories)

	// A family is a lowercase key such as cobaltstrike; a product that
	// contains it shows how the name is written.
	for _, p := range products {
		if n := spelling(p, id); n != "" && (s.Name == "" || len(n) < len(s.Name)) {
			s.Name = n
		}
	}
	if s.Name == "" && len(products) == 1 {
		s.Name = products[0]
	}
	if s.Name == "" {
		s.Name = rules[0].Identifies.Family
	}
	for _, p := range products {
		if p != s.Name {
			s.Products = append(s.Products, p)
		}
	}
	slices.Sort(s.Products)

	// Family rules first, then the rules to trust most.
	confidence := []string{"certain", "high", "medium", "low"}
	slices.SortStableFunc(s.Rules, func(a, b ruleEntry) int {
		if a.family != b.family {
			if a.family {
				return -1
			}
			return 1
		}
		return slices.Index(confidence, a.Confidence) - slices.Index(confidence, b.Confidence)
	})
	return s
}

// spelling returns the words of product that spell key, ignoring case,
// spaces and punctuation: "Cobalt Strike" for cobaltstrike.
func spelling(product, key string) string {
	key = strings.ReplaceAll(key, "-", "")
	words := strings.Fields(product)
	for i := range words {
		for j := i + 1; j <= len(words); j++ {
			name := strings.Join(words[i:j], " ")
			if strings.ReplaceAll(slug(name), "-", "") == key {
				return name
			}
		}
	}
	return ""
}

// slug turns a name into a lowercase key for links.
func slug(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), "-")
}

// write puts the page, its data and athar.nse into dir.
func (s *site) write(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		return err
	}
	err := fs.WalkDir(static, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(name, "static")))
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		b, err := static.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "athar.nse"), []byte(convert.NSEScript), 0o644); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, "data", "index.json"), s); err != nil {
		return err
	}
	for id, c := range s.conversions {
		if err := writeJSON(filepath.Join(dir, "data", id+".json"), c); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(name, b, 0o644)
}
