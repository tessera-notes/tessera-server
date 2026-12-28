package vaults

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// A rotation that lands while the keys are being read must not show up in
// only part of the reply: clients refuse an envelope for an unlisted epoch.
func TestKeysIsOneSnapshot(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := New(st, blobs.NewDisk(filepath.Join(dir, "blobs")), 1<<20, func() (int64, error) { return 0, nil }, func() (time.Duration, error) { return 30 * 24 * time.Hour, nil })
	for _, q := range []string{
		`INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, box_public, sign_public, enc_private_master, enc_private_recovery, recovery_auth_hash, created) VALUES ('u1','a@x','s','{}','h','b','s','e','r','a',0)`,
		`INSERT INTO vaults (id, owner_id, enc_name, head_seq, created) VALUES ('v1','u1','n',0,0)`,
		`INSERT INTO members (vault_id, user_id, role, status) VALUES ('v1','u1','owner','active')`,
		`INSERT INTO membership (vault_id, version, record, signature) VALUES ('v1',1,'{}','s')`,
		`INSERT INTO epochs (vault_id, epoch, record, signature) VALUES ('v1',1,'{}','s')`,
		`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES ('v1',1,'u1','e1')`,
	} {
		if _, err := st.DB.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}

	rotate := func() error {
		tx, err := st.DB.BeginTx(context.Background(), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for _, q := range []string{
			`INSERT INTO epochs (vault_id, epoch, record, signature) VALUES ('v1',2,'{}','s')`,
			`INSERT INTO envelopes (vault_id, epoch, user_id, sealed) VALUES ('v1',2,'u1','e2')`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	rotated := make(chan error, 1)
	svc.betweenKeyReads = func() {
		done := make(chan struct{})
		go func() {
			rotated <- rotate()
			close(done)
		}()
		// Give the rotation the chance to land between the reads. It cannot
		// while Keys holds the only connection, so do not wait for it forever.
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
	}

	k, err := svc.Keys("v1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if err := <-rotated; err != nil {
		t.Fatalf("rotation: %v", err)
	}
	listed := map[int]bool{}
	for _, e := range k.Epochs {
		listed[e.Epoch] = true
	}
	for _, e := range k.Envelopes {
		if !listed[e.Epoch] {
			t.Errorf("envelope for epoch %d, which the reply does not list", e.Epoch)
		}
	}
	if len(k.Epochs) != len(k.Envelopes) {
		t.Errorf("%d epochs but %d envelopes", len(k.Epochs), len(k.Envelopes))
	}
}
