package rule

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// Probes must be safe by construction (spec section 4). Rules come from third
// parties, so athar verify reports every reason Unsafe gives as an error, and
// the scanner sends no probe that has one.

var (
	safeMethods = set("GET", "HEAD", "OPTIONS")

	// unsafeHeaders would send credentials, announce a body, ask the server
	// to treat the request as another method or another path, pretend to come
	// from somewhere else, or switch protocols.
	unsafeHeaders = set("authorization", "proxy-authorization", "cookie",
		"content-length", "transfer-encoding", "expect", "te", "upgrade",
		"host", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
		"x-original-url", "x-rewrite-url",
		"x-http-method-override", "x-http-method", "x-method-override")

	// credentialHeader matches header names that usually carry a credential,
	// such as X-Api-Key, X-Auth-Token or X-Session-Id.
	credentialHeader = regexp.MustCompile(`(?i)auth|token|api-?key|secret|passw|session|csrf|xsrf`)

	// requestLine finds an HTTP request line anywhere in a raw payload, so
	// pipelined requests are found too. Servers skip leading whitespace and
	// control bytes, so a method after \r, \v or \x00 counts as well.
	requestLine = regexp.MustCompile(`(?:^|[^A-Za-z])([A-Za-z]+)[\x00-\x20\x7f]+[^\x00-\x20\x7f]+[\x00-\x20\x7f]+(?i:HTTP)/`)
	headerLine  = regexp.MustCompile(`(?m)^[\x00-\x20\x7f]*([!#$%&'*+.^_|~0-9A-Za-z` + "`" + `-]+)[\x00-\x20\x7f]*:`)

	// methodParam asks frameworks such as Rails or Laravel to treat a GET as
	// another method.
	methodParam = regexp.MustCompile(`(?i)[?&](_method|x-http-method-override)=`)
)

const headerRule = "probes send no credentials, no body, no method override, no path override, and no host, forwarding or upgrade headers"

// unsafeHeader reports whether a probe must not send the header name.
func unsafeHeader(name string) bool {
	name = strings.ToLower(name)
	return unsafeHeaders[name] || strings.HasPrefix(name, "proxy-") || credentialHeader.MatchString(name)
}

// Unsafe lists why a probe is not safe to send; nil means it is safe. An
// http probe must use GET, HEAD or OPTIONS, a path that starts with "/", and
// headers without line breaks, credentials, a body or a method override. A
// tcp probe's payload is checked for HTTP requests that break the same
// rules. That check is a heuristic: it can't recognise state-changing
// commands of other protocols.
func (p Probe) Unsafe() []string {
	var why []string
	switch strings.ToLower(p.Protocol) {
	case "http":
		r := p.Request
		if r == nil {
			return nil
		}
		if r.Method != "" && !safeMethods[strings.ToUpper(r.Method)] {
			why = append(why, fmt.Sprintf("method %q is not a safe method (GET, HEAD, OPTIONS)", r.Method))
		}
		if r.Path != "" && !validPath(r.Path) {
			why = append(why, fmt.Sprintf("path %q must start with / and contain no spaces, line breaks or other control characters", r.Path))
		}
		if methodParam.MatchString(r.Path) {
			why = append(why, fmt.Sprintf("path %q asks for a method override", r.Path))
		}
		for _, name := range sortedKeys(r.Headers) {
			switch {
			case !validHeaderName(name):
				why = append(why, fmt.Sprintf("header name %q is not a valid HTTP token", name))
			case unsafeHeader(name):
				why = append(why, fmt.Sprintf("header %q is not allowed: %s", name, headerRule))
			}
			if !validHeaderValue(r.Headers[name]) {
				why = append(why, fmt.Sprintf("header %q: the value contains a line break or another control character", name))
			}
		}
	case "tcp":
		payload, err := Unescape(p.Send)
		if err != nil {
			return nil // a payload that doesn't decode is never sent
		}
		var http bool
		for _, m := range requestLine.FindAllSubmatch(payload, -1) {
			http = true
			if method := strings.ToUpper(string(m[1])); !safeMethods[method] {
				why = append(why, fmt.Sprintf("send contains an HTTP %s request; probes only send GET, HEAD or OPTIONS", method))
			}
		}
		if http {
			for _, m := range headerLine.FindAllSubmatch(payload, -1) {
				// A tcp probe writes the whole request, so it may name the host.
				if name := string(m[1]); unsafeHeader(name) && !strings.EqualFold(name, "host") {
					why = append(why, fmt.Sprintf("send contains the HTTP header %q: %s", name, headerRule))
				}
			}
			if methodParam.Match(payload) {
				why = append(why, "send contains an HTTP request that asks for a method override")
			}
		}
	}
	return why
}

// validPath accepts an origin-form request target. An absolute URL would ask
// a proxy to fetch another host, and spaces or control characters would end
// the request line.
func validPath(s string) bool {
	if !strings.HasPrefix(s, "/") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// validHeaderName reports whether s is an HTTP token (RFC 9110, section 5.6.2).
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// validHeaderValue rejects control characters other than tab.
func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < ' ' && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// Unescape decodes the escapes used in probe payloads, as in
// nmap-service-probes: \xHH, \0, \r, \n, \t and \\.
func Unescape(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		if i+1 >= len(s) {
			return nil, fmt.Errorf("payload ends with a backslash")
		}
		i++
		switch s[i] {
		case 'x':
			if i+2 >= len(s) {
				return nil, fmt.Errorf("incomplete \\x escape")
			}
			b, err := hex.DecodeString(s[i+1 : i+3])
			if err != nil {
				return nil, fmt.Errorf("invalid \\x escape %q", s[i-1:i+3])
			}
			out = append(out, b[0])
			i += 2
		case '0':
			out = append(out, 0)
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case '\\':
			out = append(out, '\\')
		default:
			return nil, fmt.Errorf("unknown escape \\%c", s[i])
		}
	}
	return out, nil
}
