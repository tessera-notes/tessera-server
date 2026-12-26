package config

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestTrustedProxies(t *testing.T) {
	c, err := Load()
	if err != nil || len(c.TrustedProxies) != 0 {
		t.Fatalf("default: %v %v", c.TrustedProxies, err)
	}
	t.Setenv("TESSERA_TRUSTED_PROXIES", "10.0.0.0/8, fd00::/8,192.168.1.7/32")
	c, err = Load()
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("192.168.1.7/32")}
	if err != nil || !slices.Equal(c.TrustedProxies, want) {
		t.Fatalf("parsed: %v %v", c.TrustedProxies, err)
	}
	for _, bad := range []string{"10.0.0.1", "nonsense", "10.0.0.0/8,", "10.0.0.0/33"} {
		t.Setenv("TESSERA_TRUSTED_PROXIES", bad)
		if _, err := Load(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestDefaultQuota(t *testing.T) {
	if c, err := Load(); err != nil || c.DefaultQuotaMB != 0 {
		t.Fatalf("default: %d %v", c.DefaultQuotaMB, err)
	}
	t.Setenv("TESSERA_DEFAULT_QUOTA_MB", "2048")
	if c, err := Load(); err != nil || c.DefaultQuotaMB != 2048 {
		t.Fatalf("set: %d %v", c.DefaultQuotaMB, err)
	}
	for _, bad := range []string{"-1", "lots", "1.5", "1073741825"} {
		t.Setenv("TESSERA_DEFAULT_QUOTA_MB", bad)
		if _, err := Load(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestRetentionSeconds(t *testing.T) {
	c, err := Load()
	if err != nil || c.RetentionSeconds != 0 || c.Retention() != 30*24*time.Hour {
		t.Fatalf("default: %d %v %v", c.RetentionSeconds, c.Retention(), err)
	}
	t.Setenv("TESSERA_RETENTION_DAYS", "7")
	t.Setenv("TESSERA_RETENTION_SECONDS", "3")
	c, err = Load()
	if err != nil || c.RetentionDays != 7 || c.Retention() != 3*time.Second {
		t.Fatalf("set: %d %v %v", c.RetentionDays, c.Retention(), err)
	}
	for _, bad := range []string{"0", "-1", "soon", "1.5"} {
		t.Setenv("TESSERA_RETENTION_SECONDS", bad)
		if _, err := Load(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
