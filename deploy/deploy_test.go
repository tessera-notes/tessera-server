// Package deploy holds the Docker recipes. These tests read them as text:
// running them needs Docker and is left to make docker-check.
package deploy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCaddyRecipeIsIPv4UnlessTheOverrideIsAdded(t *testing.T) {
	base := read(t, "compose.caddy.yml")
	if strings.Contains(base, "enable_ipv6") || strings.Contains(base, "fd7a:") {
		t.Error("compose.caddy.yml turns on IPv6, which fails where Docker has none")
	}
	v6 := read(t, "compose.caddy-ipv6.yml")
	for _, want := range []string{"enable_ipv6: true", "fd7a:7e55:aa00::/64", "TESSERA_TRUSTED_PROXIES: ${TESSERA_NET:-10.213.84}.0/24,fd7a:7e55:aa00::/64"} {
		if !strings.Contains(v6, want) {
			t.Errorf("compose.caddy-ipv6.yml lacks %q", want)
		}
	}
}

func TestTheServerHasItsOwnNameOnTheProxyNetwork(t *testing.T) {
	alias := regexp.MustCompile(`(?m)^    networks:\n      default:\n(        #.*\n)*        aliases:\n          - tessera-server\n`)
	for _, f := range []string{"compose.caddy.yml", "compose.proxy.yml", "compose.tailscale.yml"} {
		if !alias.MatchString(read(t, f)) {
			t.Errorf("%s: the server has no tessera-server alias on the default network", f)
		}
	}
	for _, f := range []string{"Caddyfile", "tailscale-serve.json", "../docs/self-hosting.md"} {
		s := read(t, f)
		if !strings.Contains(s, "tessera-server:8484") || regexp.MustCompile(`[^-]\bserver:8484`).MatchString(s) {
			t.Errorf("%s does not proxy to tessera-server:8484 only", f)
		}
	}
}

func TestTailscaleKeyComesFromAFile(t *testing.T) {
	s := read(t, "compose.tailscale.yml")
	if regexp.MustCompile(`\$\{TS_AUTHKEY[:}]`).MatchString(s) {
		t.Error("the auth key is interpolated into the compose file")
	}
	for _, want := range []string{"env_file:", "path: .env", "path: ${TS_AUTHKEY_FILE:-tailscale.env}", "required: false"} {
		if !strings.Contains(s, want) {
			t.Errorf("compose.tailscale.yml lacks %q", want)
		}
	}
	if !strings.Contains(read(t, "../.gitignore"), "deploy/tailscale.env") {
		t.Error("the key file is not ignored by git")
	}
}

func TestDockerCheckLeavesARealDeploymentAndNothingBehind(t *testing.T) {
	mk := read(t, "../Makefile")
	if !strings.Contains(mk, "CHECK_PORT ?= 8494") {
		t.Error("docker-check defaults to a port a real deployment uses")
	}
	if !strings.Contains(mk, "docker image rm $(BUILDKIT_IMAGE)") || !strings.Contains(mk, "docker buildx rm $(BUILDER)") {
		t.Error("docker-check leaves the builder or its image behind")
	}
}
