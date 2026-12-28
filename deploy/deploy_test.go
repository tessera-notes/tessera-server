// Package deploy holds the Docker recipes. These tests read them as text:
// running them needs Docker and is left to make docker-check.
package deploy

import (
	"os"
	"os/exec"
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

// The backup endpoints are for the backup container, which reaches the
// server on the recipes' own network. The proxies refuse them from outside.
func TestTheProxiesRefuseTheBackupEndpoints(t *testing.T) {
	caddy := read(t, "Caddyfile")
	block := regexp.MustCompile(`(?m)^\t@backup path /api/v1/admin/backup-\*\n\trespond @backup 404\n`)
	if !block.MatchString(caddy) {
		t.Error("the Caddyfile does not refuse /api/v1/admin/backup-*")
	}
	guide := read(t, "../docs/self-hosting.md")
	for _, want := range []string{
		"\t@backup path /api/v1/admin/backup-*\n\trespond @backup 404\n\treverse_proxy 127.0.0.1:8484\n",
		"    location ^~ /api/v1/admin/backup- {\n        return 404;\n    }\n",
	} {
		if !strings.Contains(guide, want) {
			t.Errorf("the existing-proxy recipe lacks %q", want)
		}
	}
	// The container asks the server itself, past any proxy.
	if !strings.Contains(read(t, "backup/run.sh"), "SERVER=${TESSERA_BACKUP_SERVER:-http://tessera-server:8484}") {
		t.Error("the backup container does not reach the server directly")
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

func TestBackupContainerCanOnlyReadAndNeedsNoDocker(t *testing.T) {
	s := read(t, "compose.backup.yml")
	for _, want := range []string{"      - data:/data:ro\n", "server: service:server", "cap_drop:", "no-new-privileges:true", "create_host_path: false"} {
		if !strings.Contains(s, want) {
			t.Errorf("compose.backup.yml lacks %q", want)
		}
	}
	// Both services get the token.
	if n := strings.Count(s, "TESSERA_BACKUP_TOKEN: ${TESSERA_BACKUP_TOKEN:?"); n != 2 {
		t.Errorf("the token is passed to %d services, want 2", n)
	}
	if strings.Contains(s, "docker.sock") {
		t.Error("the backup container gets the Docker socket")
	}
	d := read(t, "backup/Dockerfile")
	if !regexp.MustCompile(`(?m)^FROM restic/restic:\d+\.\d+\.\d+$`).MatchString(d) {
		t.Error("restic is not pinned to a version")
	}
	if !strings.Contains(d, "\nUSER 65532:65532\n") {
		t.Error("the backup container does not run as the server's user")
	}
	if !strings.Contains(read(t, "../.gitignore"), "deploy/backup-secrets/") {
		t.Error("the backup secrets are not ignored by git")
	}
}

func TestBackupScriptNeverPrintsItsSecrets(t *testing.T) {
	s := read(t, "backup/run.sh")
	if regexp.MustCompile(`(?m)^\s*set -[a-z]*x`).MatchString(s) {
		t.Error("run.sh traces its commands")
	}
	// The token reaches curl on its input, never as an argument.
	if strings.Contains(s, `-H "Authorization`) || !strings.Contains(s, "curl -K -") {
		t.Error("the token is on curl's command line")
	}
	for _, f := range []string{"backup/run.sh", "backup/test.sh"} {
		if out, err := exec.Command("sh", "-n", f).CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", f, err, out)
		}
	}
}
