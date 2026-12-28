package admin

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/store"
)

func TestBackupWarningAt48Hours(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := New(st, Env{})
	now := time.Now().Truncate(time.Millisecond)
	ok := true
	if err := s.RecordBackup(BackupInput{Kind: "backup", OK: &ok, At: now.UnixMilli()}, now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after time.Duration
		want  string
	}{{48 * time.Hour, ""}, {48*time.Hour + time.Millisecond, "stale"}} {
		b, err := s.Backup(now.Add(c.after))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if b.Warning != nil {
			got = *b.Warning
		}
		if got != c.want {
			t.Errorf("after %v: %q, want %q", c.after, got, c.want)
		}
	}
}

func TestBackupWarnsOfAStaleDrill(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	day := 24 * time.Hour
	type report struct {
		kind string
		ok   bool
		age  time.Duration
	}
	for _, c := range []struct {
		name    string
		reports []report
		want    string
	}{
		{"no drill after 39 days of backups", []report{{"backup", true, 39 * day}, {"backup", true, time.Hour}}, ""},
		{"no drill after 41 days of backups", []report{{"backup", true, 41 * day}, {"backup", true, time.Hour}}, "drill_stale"},
		{"a failed backup counts as a backup", []report{{"backup", false, 41 * day}, {"backup", true, time.Hour}}, "drill_stale"},
		{"a drill 39 days old", []report{{"backup", true, 60 * day}, {"drill", true, 39 * day}, {"backup", true, time.Hour}}, ""},
		{"a drill 41 days old", []report{{"backup", true, 60 * day}, {"drill", true, 41 * day}, {"backup", true, time.Hour}}, "drill_stale"},
		{"a drill 41 days old, with one backup only", []report{{"drill", true, 41 * day}, {"backup", true, time.Hour}}, "drill_stale"},
		{"a failed drill comes first", []report{{"drill", false, 41 * day}, {"backup", true, time.Hour}}, "drill_failed"},
		{"a stale backup comes first", []report{{"backup", true, 60 * day}, {"backup", true, 3 * day}}, "stale"},
		{"a failed backup comes first", []report{{"backup", true, 60 * day}, {"backup", false, time.Hour}}, "failed"},
		{"no backups, only an old drill", []report{{"drill", true, 41 * day}}, "none"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := store.Open(filepath.Join(t.TempDir(), "tessera.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			s := New(st, Env{})
			for _, r := range c.reports {
				ok := r.ok
				if err := s.RecordBackup(BackupInput{Kind: r.kind, OK: &ok, At: now.Add(-r.age).UnixMilli()}, now); err != nil {
					t.Fatal(err)
				}
			}
			b, err := s.Backup(now)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if b.Warning != nil {
				got = *b.Warning
			}
			if got != c.want {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
}
