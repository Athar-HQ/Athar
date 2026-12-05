package rule

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestSchemaAgreesWithCheck keeps spec/athar-rule.schema.json in step with
// this package: the same controlled values and the same keys at every level.
// The schema is informative, so nothing reads it at run time; without this
// test it would drift from the checks athar verify makes.
func TestSchemaAgreesWithCheck(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "athar-rule.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}

	// at walks the schema by keys.
	at := func(path ...string) any {
		var cur any = schema
		for _, k := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("schema: %s: %q is not an object", strings.Join(path, "."), k)
			}
			cur, ok = m[k]
			if !ok {
				t.Fatalf("schema: %s: missing %q", strings.Join(path, "."), k)
			}
		}
		return cur
	}
	sorted := func(v any) []string {
		var out []string
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				out = append(out, e.(string))
			}
		case map[string]any:
			for k := range x {
				out = append(out, k)
			}
		case map[string]bool:
			for k := range x {
				out = append(out, k)
			}
		case map[string]int:
			for k := range x {
				out = append(out, k)
			}
		default:
			t.Fatalf("unexpected type %T", v)
		}
		sort.Strings(out)
		return out
	}
	same := func(what string, got, want any) {
		t.Helper()
		if g, w := sorted(got), sorted(want); !reflect.DeepEqual(g, w) {
			t.Errorf("%s: schema has %v, the checker has %v", what, g, w)
		}
	}

	same("status", at("properties", "status", "enum"), statuses)
	same("confidence", at("properties", "confidence", "enum"), confidences)
	same("identifies.category", at("properties", "identifies", "properties", "category", "enum"), categories)
	same("related type", at("properties", "related", "items", "properties", "type", "enum"), relatedTypes)
	same("target.transport", at("properties", "target", "properties", "transport", "enum"), transports)
	same("target.tls", at("properties", "target", "properties", "tls", "enum"), tlsModes)
	same("test expect", at("properties", "tests", "items", "properties", "expect", "enum"), expects)

	probe := []string{"properties", "probes", "additionalProperties", "properties"}
	same("probe protocol", at(append(probe, "protocol", "enum")...), probeProtocols)
	same("probe request method", at(append(probe, "request", "properties", "method", "enum")...), safeMethods)

	same("target keys", at("properties", "target", "properties"), targetKeys)
	same("identifies keys", at("properties", "identifies", "properties"), identifiesKeys)
	same("related keys", at("properties", "related", "items", "properties"), relatedKeys)
	same("probe keys", at(probe...), probeKeys)
	same("request keys", at(append(probe, "request", "properties")...), requestKeys)
	same("read keys", at(append(probe, "read", "properties")...), readLimits)
	same("extract keys", at("properties", "extract", "additionalProperties", "properties"), extractKeys)
	same("test keys", at("properties", "tests", "items", "properties"), testKeys)

	// Top-level keys: the yaml tags of Rule.
	var top []any
	rt := reflect.TypeOf(Rule{})
	for i := 0; i < rt.NumField(); i++ {
		if tag := rt.Field(i).Tag.Get("yaml"); tag != "" && tag != "-" {
			top = append(top, tag)
		}
	}
	same("top-level keys", at("properties"), top)

	for key, limit := range readLimits {
		if got := at(append(probe, "read", "properties", key, "maximum")...); got != float64(limit) {
			t.Errorf("read.%s maximum: schema has %v, the checker has %d", key, got, limit)
		}
	}
}
