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
