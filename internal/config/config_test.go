package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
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
	if err != nil || c.RetentionSeconds != 0 {
		t.Fatalf("default: %d %v", c.RetentionSeconds, err)
	}
	t.Setenv("TESSERA_RETENTION_DAYS", "7")
	t.Setenv("TESSERA_RETENTION_SECONDS", "3")
	c, err = Load()
	if err != nil || c.RetentionDays != 7 || c.RetentionSeconds != 3 {
		t.Fatalf("set: %d %d %v", c.RetentionDays, c.RetentionSeconds, err)
	}
	for _, bad := range []string{"0", "-1", "soon", "1.5"} {
		t.Setenv("TESSERA_RETENTION_SECONDS", bad)
		if _, err := Load(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestUpperBounds(t *testing.T) {
	t.Setenv("TESSERA_RETENTION_DAYS", "36500")
	t.Setenv("TESSERA_MAX_FILE_MB", "1048576")
	if c, err := Load(); err != nil || c.RetentionDays != 36500 || c.MaxFileMB != 1048576 {
		t.Fatalf("the largest values: %d %d %v", c.RetentionDays, c.MaxFileMB, err)
	}
	t.Setenv("TESSERA_RETENTION_DAYS", "36501")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "at most 36500") {
		t.Errorf("retention over the limit: %v", err)
	}
	t.Setenv("TESSERA_RETENTION_DAYS", "")
	for _, bad := range []string{"1048577", "9223372036854775807"} {
		t.Setenv("TESSERA_MAX_FILE_MB", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "at most 1048576") {
			t.Errorf("max file %s: %v", bad, err)
		}
	}
}

func TestDeletedRetention(t *testing.T) {
	load := func(versions, deleted string) (Config, error) {
		t.Setenv("TESSERA_RETENTION_DAYS", versions)
		t.Setenv("TESSERA_DELETED_RETENTION_DAYS", deleted)
		return Load()
	}
	for _, w := range []struct {
		versions, deleted string
		want              int
	}{
		{"", "", 90}, {"", "30", 30}, {"7", "7", 7}, {"", "36500", 36500},
		// Left unset, it never falls below the version retention.
		{"365", "", 365},
	} {
		if c, err := load(w.versions, w.deleted); err != nil || c.DeletedRetentionDays != w.want {
			t.Fatalf("%+v: %d %v", w, c.DeletedRetentionDays, err)
		}
	}
	for _, bad := range [][2]string{{"", "29"}, {"100", "90"}, {"", "0"}, {"", "x"}, {"", "36501"}} {
		if _, err := load(bad[0], bad[1]); err == nil {
			t.Fatalf("%v was accepted", bad)
		}
	}
}

func TestBackupToken(t *testing.T) {
	if c, err := Load(); err != nil || c.BackupToken != "" {
		t.Fatalf("default: %v", err)
	}
	token := strings.Repeat("k", 32)
	t.Setenv("TESSERA_BACKUP_TOKEN", token+"\n")
	if c, err := Load(); err != nil || c.BackupToken != token {
		t.Fatalf("set: %q %v", c.BackupToken, err)
	}
	t.Setenv("TESSERA_BACKUP_TOKEN", "short-secret")
	if _, err := Load(); err == nil || strings.Contains(err.Error(), "short-secret") {
		t.Fatalf("a short token: %v", err)
	}
}
