// Package config reads the server configuration from the environment.
package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Config holds every server setting.
type Config struct {
	Addr          string
	DataDir       string
	PublicURL     string
	SignupMode    string // "open", "invite" or "closed"
	MaxFileMB     int64
	RetentionDays int
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header
	// is believed.
	TrustedProxies []netip.Prefix
}

// Defaults returns the configuration used when no variable is set.
func Defaults() Config {
	return Config{Addr: ":8484", DataDir: "./data", SignupMode: "open", MaxFileMB: 200, RetentionDays: 30}
}

// Load reads TESSERA_* variables over the defaults.
func Load() (Config, error) {
	c := Defaults()
	if v := os.Getenv("TESSERA_ADDR"); v != "" {
		c.Addr = v
	}
	if v := os.Getenv("TESSERA_DATA_DIR"); v != "" {
		c.DataDir = v
	}
	c.PublicURL = os.Getenv("TESSERA_PUBLIC_URL")
	if v := os.Getenv("TESSERA_SIGNUP_MODE"); v != "" {
		if v != "open" && v != "invite" && v != "closed" {
			return c, fmt.Errorf("TESSERA_SIGNUP_MODE must be open, invite or closed, not %q", v)
		}
		c.SignupMode = v
	}
	if v := os.Getenv("TESSERA_MAX_FILE_MB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return c, fmt.Errorf("TESSERA_MAX_FILE_MB must be a positive number, not %q", v)
		}
		c.MaxFileMB = n
	}
	if v := os.Getenv("TESSERA_RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return c, fmt.Errorf("TESSERA_RETENTION_DAYS must be a positive number, not %q", v)
		}
		c.RetentionDays = n
	}
	if v := os.Getenv("TESSERA_TRUSTED_PROXIES"); v != "" {
		for _, s := range strings.Split(v, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return c, fmt.Errorf("TESSERA_TRUSTED_PROXIES must be a comma-separated list of CIDRs, not %q", v)
			}
			c.TrustedProxies = append(c.TrustedProxies, p)
		}
	}
	return c, nil
}
