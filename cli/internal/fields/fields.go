// Package fields holds the Athar field taxonomy (spec section 5).
package fields

import (
	"regexp"
	"strings"
)

// taxonomy lists every field a rule may use, as defined in spec section 5.
var taxonomy = map[string]bool{
	"service.port":         true,
	"service.transport":    true,
	"service.protocol":     true,
	"service.banner":       true,
	"http.status_code":     true,
	"http.title":           true,
	"http.body":            true,
	"http.body.mmh3":       true,
	"http.body.sha256":     true,
	"http.headers_raw":     true,
	"http.favicon.mmh3":    true,
	"http.favicon.md5":     true,
	"http.favicon.sha256":  true,
	"tls.version":          true,
	"tls.cipher":           true,
	"tls.alpn":             true,
	"tls.jarm":             true,
	"tls.ja3s":             true,
	"tls.ja4s":             true,
	"tls.cert.subject.cn":  true,
	"tls.cert.subject.o":   true,
	"tls.cert.subject.dn":  true,
	"tls.cert.issuer.cn":   true,
	"tls.cert.issuer.o":    true,
	"tls.cert.issuer.dn":   true,
	"tls.cert.serial":      true,
	"tls.cert.sha256":      true,
	"tls.cert.sha1":        true,
	"tls.cert.san":         true,
	"tls.cert.self_signed": true,
	"tls.cert.ja4x":        true,
	"ssh.banner":           true,
	"ssh.hostkey.sha256":   true,
	"ssh.kex_algorithms":   true,
}

// HeaderPrefix starts a single-header field such as http.headers.server.
const HeaderPrefix = "http.headers."

// Keyword fields are searched by Sigma keyword selections (spec section 6).
var Keyword = []string{"service.banner", "http.headers_raw", "http.body"}

// Type of a typed field. All other fields hold strings.
type Type int

const (
	String Type = iota
	Int
	Bool
)

// typed lists the fields of type int or bool.
var typed = map[string]Type{
	"service.port":         Int,
	"http.status_code":     Int,
	"http.body.mmh3":       Int,
	"http.favicon.mmh3":    Int,
	"tls.cert.self_signed": Bool,
}

// Typed reports whether name is a field whose value is a number or a boolean.
func Typed(name string) bool { return typed[name] != String }

// TypeOf returns the type of a field's values.
func TypeOf(name string) Type { return typed[name] }

// Known reports whether name is a taxonomy field, a single-header field with a
// lowercase name, or an engine-specific x-<engine>. field.
func Known(name string) bool {
	if taxonomy[name] {
		return true
	}
	if h, ok := strings.CutPrefix(name, HeaderPrefix); ok {
		return h != "" && h == strings.ToLower(h)
	}
	return engineField.MatchString(name)
}

// engineField is an x-<engine>.<field> name. Converters copy the field into
// the engine's query as written, so it is limited to dotted names: a quote, a
// space or a parenthesis would change the query around it.
var engineField = regexp.MustCompile(`^x-[a-z0-9]+(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)+$`)

// EngineSpecific reports whether name is in an x-<engine>. namespace, which the
// scanner ignores.
func EngineSpecific(name string) bool {
	return strings.HasPrefix(name, "x-")
}
