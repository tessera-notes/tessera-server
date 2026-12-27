package admin

import (
	"encoding/json"
	"time"
	"unicode/utf8"
)

// The settings keys the latest report of each kind is stored under, as JSON.
const (
	keyBackupLast = "backup_last"
	keyDrillLast  = "drill_last"
)

const (
	// backupStale is how old the last backup may be before it is warned of.
	backupStale  = 48 * time.Hour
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
	// "drill_failed" and "stale".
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
	b, err := json.Marshal(BackupReport{OK: *in.OK, At: min(in.At, now.UnixMilli()), Bytes: in.Bytes, Snapshot: in.Snapshot, Error: in.Error})
	if err != nil {
		return err
	}
	return s.st.SetSetting(key, string(b))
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
	}
	if warn != "" {
		out.Warning = &warn
	}
	return out, nil
}
