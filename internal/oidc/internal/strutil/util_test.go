package strutil_test

import (
	"strings"
	"testing"

	"github.com/zibyn/polaris/internal/oidc/internal/strutil"
)

func TestContainsOpenID(t *testing.T) {
	tests := []struct {
		name   string
		scopes string
		want   bool
	}{
		{name: "contains openid", scopes: "openid profile email", want: true},
		{name: "missing openid", scopes: "profile email", want: false},
		{name: "openid as substring does not count", scopes: "myopenid profile", want: false},
		{name: "extra whitespace is ignored", scopes: "  openid   profile  ", want: true},
		{name: "empty", scopes: "", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := strutil.ContainsOpenID(test.scopes)
			if got != test.want {
				t.Fatalf("ContainsOpenID(%q) = %v, want %v", test.scopes, got, test.want)
			}
		})
	}
}

func TestRandom(t *testing.T) {
	tests := []struct {
		name   string
		length int
	}{
		{name: "zero length", length: 0},
		{name: "non zero length", length: 32},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := strutil.Random(test.length)
			if len(got) != test.length {
				t.Fatalf("len(Random(%d)) = %d, want %d", test.length, len(got), test.length)
			}
			if strings.ContainsAny(got, "!@#$%^&*()-_=+[]{}<>?/\\|`~ \t\n") {
				t.Fatalf("Random(%d) generated unexpected characters: %q", test.length, got)
			}
		})
	}

	t.Run("different values across calls", func(t *testing.T) {
		first := strutil.Random(32)
		second := strutil.Random(32)
		if first == second {
			t.Fatalf("Random(32) produced the same value twice: %q", first)
		}
	})
}

func TestURLWithQueryParams(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		params map[string]string
		want   string
	}{
		{name: "no params", url: "http://example", params: map[string]string{}, want: "http://example"},
		{name: "single param", url: "http://example", params: map[string]string{"param1": "value1"}, want: "http://example?param1=value1"},
		{name: "keeps existing query", url: "http://example?param=value", params: map[string]string{"param1": "value1"}, want: "http://example?param=value&param1=value1"},
		{name: "multiple params", url: "http://example", params: map[string]string{"param1": "value1", "param2": "value2"}, want: "http://example?param1=value1&param2=value2"},
		{name: "overwrites existing param", url: "http://example?param=value", params: map[string]string{"param": "other"}, want: "http://example?param=other"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := strutil.URLWithQueryParams(test.url, test.params)
			if got != test.want {
				t.Fatalf("URLWithQueryParams(%q) = %q, want %q", test.url, got, test.want)
			}
		})
	}
}

func TestURLWithFragmentParams(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		params map[string]string
		want   string
	}{
		{name: "no params", url: "http://example", params: map[string]string{}, want: "http://example"},
		{name: "single param", url: "http://example", params: map[string]string{"param1": "value1"}, want: "http://example#param1=value1"},
		{name: "escapes values", url: "http://example", params: map[string]string{"param1": "https://localhost"}, want: "http://example#param1=https%3A%2F%2Flocalhost"},
		{name: "keeps query", url: "http://example?param=value", params: map[string]string{"param1": "value1"}, want: "http://example?param=value#param1=value1"},
		{name: "multiple params", url: "http://example", params: map[string]string{"param1": "value1", "param2": "value2"}, want: "http://example#param1=value1&param2=value2"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := strutil.URLWithFragmentParams(test.url, test.params)
			if got != test.want {
				t.Fatalf("URLWithFragmentParams(%q) = %q, want %q", test.url, got, test.want)
			}
		})
	}
}
