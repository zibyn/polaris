// Package urlcheck is the one URL validation rule: each field says what it
// accepts with an explicit Policy, and the boundaries are stated there.
package urlcheck

import (
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// Policy is what a URL field accepts. Zero value accepts no URL.
type Policy struct {
	// Schemes is the allowed schemes; empty with Absolute accepts any scheme.
	Schemes []string
	// Absolute requires a non-empty scheme.
	Absolute bool
	// LocalhostHTTP also allows http when the host is localhost or a loopback IP.
	LocalhostHTTP bool
	// Host requires a non-empty host.
	Host bool
	// NoFragment refuses a #fragment (even a trailing lone #).
	NoFragment bool
	// NoUserinfo refuses user:password@.
	NoUserinfo bool
	// NoQuery refuses ?query.
	NoQuery bool
	// NoSpace refuses whitespace and control characters anywhere.
	NoSpace bool
	// MaxLen caps the raw length in bytes; 0 means no cap.
	MaxLen int
}

// Valid reports whether s satisfies p.
func Valid(s string, p Policy) bool {
	if p.MaxLen > 0 && len(s) > p.MaxLen {
		return false
	}
	if p.NoSpace && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if p.Absolute && u.Scheme == "" {
		return false
	}
	if len(p.Schemes) > 0 {
		ok := slices.Contains(p.Schemes, u.Scheme)
		if !ok && p.LocalhostHTTP && u.Scheme == "http" && isLocalhost(u.Hostname()) {
			ok = true
		}
		if !ok {
			return false
		}
	}
	if p.Host && u.Host == "" {
		return false
	}
	if p.NoFragment && (u.Fragment != "" || strings.Contains(s, "#")) {
		return false
	}
	if p.NoUserinfo && u.User != nil {
		return false
	}
	if p.NoQuery && u.RawQuery != "" {
		return false
	}
	return true
}

func isLocalhost(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}
