package vault

import (
	"context"
	"database/sql"
	"errors"
)

// Export copies a consistent snapshot, including committed WAL frames,
// to a new path. It does not copy plaintext or require a checkpoint.
func (v *Vault) Export(ctx context.Context, path string) error {
	return snapshot(ctx, v.db, path)
}

// Import installs an encrypted snapshot at a new path without requiring
// the old master key. Use Recover to unlock it on another machine.
func Import(ctx context.Context, source, destination string) error {
	db, err := connect(ctx, source, false)
	if err != nil {
		return err
	}
	return errors.Join(snapshot(ctx, db, destination), db.Close())
}

func snapshot(ctx context.Context, db *sql.DB, path string) error {
	return publish(path, func(name string) error {
		if _, err := db.ExecContext(ctx, "VACUUM INTO ?", name); err != nil {
			return err
		}
		_, err := ReadHeader(ctx, name)
		return err
	})
}
