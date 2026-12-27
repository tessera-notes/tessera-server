// Package config reads the server configuration from the environment.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every server setting.
type Config struct {
	Addr          string
	DataDir       string
	PublicURL     string
	SignupMode    string // "open", "invite" or "closed"
	MaxFileMB     int64
	RetentionDays int
	// RetentionSeconds, from TESSERA_RETENTION_SECONDS, is a test-only
	// override: when above 0 it replaces RetentionDays, so tests can see
	// housekeeping prune versions within seconds. Never set it on a real
	// server: replaced versions would be gone almost at once.
	RetentionSeconds int
	// DefaultQuotaMB is the storage each account may own unless the admin
	// sets another; 0 means unlimited.
	DefaultQuotaMB int64
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header
	// is believed.
	TrustedProxies []netip.Prefix
	// Metrics is the address of a second listener that serves /metrics;
	// empty means off.
	Metrics string
}

// MaxQuotaMB is the largest quota that can be set, a petabyte, so that a
// quota in bytes never overflows.
const MaxQuotaMB = 1 << 30

// MaxRetentionDays (100 years) and MaxFileMB (a terabyte) bound the
// environment's values, so that durations and sizes in bytes never
// overflow.
const (
	MaxRetentionDays = 36500
	MaxFileMB        = 1 << 20
)

// Retention is how long housekeeping keeps replaced versions:
// RetentionDays, or the test-only RetentionSeconds when it is set.
func (c Config) Retention() time.Duration {
	if c.RetentionSeconds > 0 {
		return time.Duration(c.RetentionSeconds) * time.Second
	}
	return time.Duration(c.RetentionDays) * 24 * time.Hour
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
	if v := os.Getenv("TESSERA_METRICS"); v != "" {
		if _, _, err := net.SplitHostPort(v); err != nil {
			return c, fmt.Errorf("TESSERA_METRICS must be a listen address such as 127.0.0.1:9090, not %q", v)
		}
		c.Metrics = v
	}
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
		if n > MaxFileMB {
			return c, fmt.Errorf("TESSERA_MAX_FILE_MB must be at most %d (a terabyte), not %q", MaxFileMB, v)
		}
		c.MaxFileMB = n
	}
	if v := os.Getenv("TESSERA_DEFAULT_QUOTA_MB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > MaxQuotaMB {
			return c, fmt.Errorf("TESSERA_DEFAULT_QUOTA_MB must be 0 (unlimited) or a positive number of megabytes, not %q", v)
		}
		c.DefaultQuotaMB = n
	}
	if v := os.Getenv("TESSERA_RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return c, fmt.Errorf("TESSERA_RETENTION_DAYS must be a positive number, not %q", v)
		}
		if n > MaxRetentionDays {
			return c, fmt.Errorf("TESSERA_RETENTION_DAYS must be at most %d (100 years), not %q", MaxRetentionDays, v)
		}
		c.RetentionDays = n
	}
	// Test-only: see RetentionSeconds.
	if v := os.Getenv("TESSERA_RETENTION_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return c, fmt.Errorf("TESSERA_RETENTION_SECONDS (test-only) must be a positive number, not %q", v)
		}
		c.RetentionSeconds = n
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
