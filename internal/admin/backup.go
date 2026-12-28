package admin

import (
	"encoding/json"
	"strconv"
	"time"
	"unicode/utf8"
)

// The settings keys the latest report of each kind is stored under, as JSON.
const (
	keyBackupLast = "backup_last"
	keyDrillLast  = "drill_last"
	// keyBackupFirst: when the earliest backup reported ran, in
	// milliseconds, so that drills that never ran are warned of too.
	keyBackupFirst = "backup_first"
)

const (
	// backupStale is how old the last backup may be before it is warned of.
	backupStale = 48 * time.Hour
	// drillStale is how old the last restore drill may be, or how long
	// backups may run without one, before it is warned of. The drill runs
	// monthly.
	drillStale   = 40 * 24 * time.Hour
	maxSnapshot  = 200
	maxBackupErr = 2000
)

// The warnings about the backups.
const (
	warnNone   = "none"   // none was ever reported
	warnFailed = "failed" // the last one failed
	// warnDrillFailed: the last restore drill failed, so the backups may
	// not restore.
	warnDrillFailed = "drill_failed"
	warnStale       = "stale" // the last one is older than backupStale
	// warnDrillStale: no restore drill in drillStale, while backups are
	// reported, so nothing shows that they still restore.
	warnDrillStale = "drill_stale"
)

// BackupReport is how a backup or a restore drill went.
type BackupReport struct {
	OK bool `json:"ok"`
	// At is when it ran, in milliseconds.
	At       int64  `json:"at"`
	Bytes    int64  `json:"bytes"`
	Snapshot string `json:"snapshot"`
	Error    string `json:"error"`
}

// BackupInput is a report as the backup container sends it.
type BackupInput struct {
	Kind     string `json:"kind"` // "backup" or "drill"
	OK       *bool  `json:"ok"`
	At       int64  `json:"at"`
	Bytes    int64  `json:"bytes"`
	Snapshot string `json:"snapshot"`
	Error    string `json:"error"`
}

// BackupState is what the admin section shows about the backups.
type BackupState struct {
	LastBackup *BackupReport `json:"lastBackup"`
	LastDrill  *BackupReport `json:"lastDrill"`
	// Warning is null or the first that applies of "none", "failed",
	// "drill_failed", "stale" and "drill_stale".
	Warning *string `json:"warning"`
}

// RecordBackup stores a report as the latest of its kind. A time after now
// counts as now, so a fast clock cannot keep backups that stopped from
// looking stale.
func (s *Service) RecordBackup(in BackupInput, now time.Time) error {
	key := map[string]string{"backup": keyBackupLast, "drill": keyDrillLast}[in.Kind]
	if key == "" || in.OK == nil || in.At <= 0 || in.Bytes < 0 ||
		utf8.RuneCountInString(in.Snapshot) > maxSnapshot || utf8.RuneCountInString(in.Error) > maxBackupErr {
		return ErrBadRequest
	}
	at := min(in.At, now.UnixMilli())
	b, err := json.Marshal(BackupReport{OK: *in.OK, At: at, Bytes: in.Bytes, Snapshot: in.Snapshot, Error: in.Error})
	if err != nil {
		return err
	}
	if in.Kind == "backup" {
		first, err := s.firstBackup()
		if err != nil {
			return err
		}
		if first == 0 || at < first {
			if err := s.st.SetSetting(keyBackupFirst, strconv.FormatInt(at, 10)); err != nil {
				return err
			}
		}
	}
	return s.st.SetSetting(key, string(b))
}

// firstBackup is when the earliest backup reported ran, or 0.
func (s *Service) firstBackup() (int64, error) {
	v, err := s.st.Setting(keyBackupFirst)
	if err != nil || v == "" {
		return 0, err
	}
	at, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, nil
	}
	return at, nil
}

// Backup reads the latest reports and judges the backups as of now.
func (s *Service) Backup(now time.Time) (BackupState, error) {
	var out BackupState
	for key, into := range map[string]**BackupReport{keyBackupLast: &out.LastBackup, keyDrillLast: &out.LastDrill} {
		v, err := s.st.Setting(key)
		if err != nil {
			return BackupState{}, err
		}
		var r BackupReport
		if v != "" && json.Unmarshal([]byte(v), &r) == nil {
			*into = &r
		}
	}
	first, err := s.firstBackup()
	if err != nil {
		return BackupState{}, err
	}
	// Since when restore drills should have shown the backups restore.
	since := first
	if out.LastDrill != nil {
		since = out.LastDrill.At
	}
	warn := ""
	switch last := out.LastBackup; {
	case last == nil:
		warn = warnNone
	case !last.OK:
		warn = warnFailed
	case out.LastDrill != nil && !out.LastDrill.OK:
		warn = warnDrillFailed
	case now.UnixMilli()-last.At > backupStale.Milliseconds():
		warn = warnStale
	case since > 0 && now.UnixMilli()-since > drillStale.Milliseconds():
		warn = warnDrillStale
	}
	if warn != "" {
		out.Warning = &warn
	}
	return out, nil
}
