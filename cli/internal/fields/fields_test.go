package fields

import "testing"

func TestKnown(t *testing.T) {
	for name, want := range map[string]bool{
		"http.title":                      true,
		"http.headers.server":             true,
		"http.headers.Server":             false,
		"http.headers.":                   false,
		"x-censys.host.services.labels":   true,
		"x-huntio.http.headers.x_powered": true,
		"x-fofa.app":                      true,
		"x-fofa.":                         false,
		"x-.app":                          false,
		"x-fofa":                          false,
		"x-fofa.a..b":                     false,
		`x-fofa.app="x" || ip`:            false,
		"x-shodan.http.title:x":           false,
		"x-censys.a (b)":                  false,
		"x-FOFA.app":                      false,
		"nope":                            false,
	} {
		if got := Known(name); got != want {
			t.Errorf("Known(%q) = %v, want %v", name, got, want)
		}
	}
}
