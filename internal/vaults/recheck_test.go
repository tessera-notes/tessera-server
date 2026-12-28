package vaults

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/tessera-notes/tessera-server/internal/blobs"
	"github.com/tessera-notes/tessera-server/internal/store"
)

// A removal or demotion that lands after the pre-check must stop the write.
func TestWritesRecheckPermissionInTransaction(t *testing.T) {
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
		`INSERT INTO members (vault_id, user_id, role, status) VALUES ('v1','u1','editor','active')`,
		`INSERT INTO epochs (vault_id, epoch, record, signature) VALUES ('v1',1,'{}','s')`,
	} {
		if _, err := st.DB.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	c := ChangeInput{FileID: "AAAAAAAAAAAAAAAAAAAAAA", Epoch: 1, MembershipVersion: 1}
	if _, err := st.DB.Exec(`DELETE FROM members WHERE vault_id = 'v1'`); err != nil {
		t.Fatal(err)
	}
	res, _, err := svc.commitOne(context.Background(), "v1", "u1", "d", c)
	if err != nil || res.OK || res.Error != "forbidden" {
		t.Fatalf("removed member commit: %+v %v", res, err)
	}
	if _, err := svc.PutBlob("v1", "u1", "BBBBBBBBBBBBBBBBBBBBBB", nil, 0); err != ErrNotFound {
		t.Fatalf("pre-check should say not found, got %v", err)
	}
	if err := svc.recordBlob("v1", "u1", "BBBBBBBBBBBBBBBBBBBBBB", 1, 0, quota{}); err != ErrForbidden {
		t.Fatalf("removed member blob insert: %v", err)
	}
}
