package api

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/tessera-notes/tessera-server/internal/config"
)

func TestClientIPTrustedProxy(t *testing.T) {
	s := &Server{cfg: config.Config{TrustedProxies: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8"),
	}}}
	for name, tc := range map[string]struct {
		remote string
		xff    []string
		want   string
	}{
		"no header":              {"203.0.113.5:4000", nil, "203.0.113.5"},
		"untrusted remote":       {"203.0.113.5:4000", []string{"1.2.3.4"}, "203.0.113.5"},
		"trusted remote":         {"10.0.0.1:4000", []string{"1.2.3.4"}, "1.2.3.4"},
		"last untrusted hop":     {"10.0.0.1:4000", []string{"9.9.9.9, 1.2.3.4, 10.0.0.2"}, "1.2.3.4"},
		"several header lines":   {"10.0.0.1:4000", []string{"9.9.9.9", "1.2.3.4", "10.0.0.2"}, "1.2.3.4"},
		"all trusted":            {"10.0.0.1:4000", []string{"10.0.0.3, 10.0.0.2"}, "10.0.0.3"},
		"trusted without header": {"10.0.0.1:4000", nil, "10.0.0.1"},
		"garbage hop":            {"10.0.0.1:4000", []string{"9.9.9.9, nonsense, 10.0.0.2"}, "10.0.0.2"},
		"hop with a port":        {"10.0.0.1:4000", []string{"1.2.3.4:555"}, "1.2.3.4"},
		"IPv6":                   {"[fd00::1]:4000", []string{"2001:db8::7"}, "2001:db8::7"},
		"IPv4 mapped remote":     {"[::ffff:10.0.0.1]:4000", []string{"1.2.3.4"}, "1.2.3.4"},
		"remote without a port":  {"203.0.113.5", nil, "203.0.113.5"},
	} {
		r := &http.Request{RemoteAddr: tc.remote, Header: http.Header{}}
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// from sends a JSON request that a proxy says came from ip.
func (s *testServer) from(ip, path, token, body string) int {
	s.t.Helper()
	req, _ := http.NewRequest("POST", s.URL+"/api/v1"+path, strings.NewReader(body))
	req.Header.Set("X-Forwarded-For", ip)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

func wrongLogin(email string) string {
	return `{"email":"` + email + `","authKey":"` + b64(32) + `","device":{"name":"x","platform":"test"}}`
}

func trustLoopback(c *config.Config) {
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
}

func TestClientIPLimitsLogin(t *testing.T) {
	s := newTestServer(t, trustLoopback)
	for i := range 10 {
		// A different email each time: only the address can add up.
		if got := s.from("1.1.1.1", "/auth/login", "", wrongLogin(b64(9)+"@example.com")); got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if got := s.from("1.1.1.1", "/auth/login", "", wrongLogin("other@example.com")); got != 429 {
		t.Fatalf("11th: %d", got)
	}
	if got := s.from("2.2.2.2", "/auth/login", "", wrongLogin("other@example.com")); got != 401 {
		t.Fatalf("another address: %d", got)
	}
}

func TestClientIPHeaderIgnoredWithoutTrust(t *testing.T) {
	s := newTestServer(t)
	for i := range 10 {
		if got := s.from(b64(4), "/auth/login", "", wrongLogin(b64(9)+"@example.com")); got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if got := s.from("3.3.3.3", "/auth/login", "", wrongLogin("other@example.com")); got != 429 {
		t.Fatalf("11th: %d", got)
	}
}

func TestClientIPLimitsSetupCodeAndPasswordChecks(t *testing.T) {
	s := newTestServer(t, trustLoopback)
	signup := func(ip, code string) int {
		body, _ := jsonMarshal(signupBody("a@example.com", b64(32), code))
		return s.from(ip, "/auth/signup", "", body)
	}
	for i := range 10 {
		if got := signup("1.1.1.1", "AAAA-AAAA-AAAA"); got != 403 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if got := signup("1.1.1.1", s.setupCode); got != 429 {
		t.Fatalf("sign-up over the limit: %d", got)
	}
	if got := signup("2.2.2.2", s.setupCode); got != 200 {
		t.Fatalf("sign-up from another address: %d", got)
	}
	// A signed-in password check counts against the address too.
	a := s.signup("b@example.com")
	if got := s.from("1.1.1.1", "/auth/secrets", a.token, `{"authKey":"`+a.authKey+`"}`); got != 429 {
		t.Fatalf("secrets over the limit: %d", got)
	}
	if got := s.from("2.2.2.2", "/auth/secrets", a.token, `{"authKey":"`+a.authKey+`"}`); got != 200 {
		t.Fatalf("secrets from another address: %d", got)
	}
}
