package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// querier is the vault's connection or its pending transaction.
type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Pending begins one transaction for a group of calls that must take effect
// together or not at all: the returned vault reads its own writes, and
// nothing is stored until Commit. It holds the vault's only connection, so
// other callers wait until Commit or Rollback, and every call of the group
// must go through the returned vault.
func (v *Vault) Pending(ctx context.Context) (*Vault, error) {
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin vault transaction: %w", err)
	}
	pending := *v
	pending.tx = tx
	return &pending, nil
}

// Commit stores everything written through a pending vault.
func (v *Vault) Commit() error { return v.tx.Commit() }

// Rollback discards everything written through a pending vault.
func (v *Vault) Rollback() error { return v.tx.Rollback() }

func (v *Vault) conn() querier {
	if v.tx != nil {
		return v.tx
	}
	return v.db
}

// write runs fn in its own transaction, or within a pending vault's
// transaction as a savepoint, so a failed fn never leaves part of its
// writes behind.
func (v *Vault) write(ctx context.Context, fn func(*sql.Tx) error) error {
	if v.tx == nil {
		return transaction(ctx, v.db, fn)
	}
	if _, err := v.tx.ExecContext(ctx, "SAVEPOINT write"); err != nil {
		return fmt.Errorf("begin vault savepoint: %w", err)
	}
	if err := fn(v.tx); err != nil {
		_, undo := v.tx.ExecContext(ctx, "ROLLBACK TO write")
		_, release := v.tx.ExecContext(ctx, "RELEASE write")
		return errors.Join(err, undo, release)
	}
	_, err := v.tx.ExecContext(ctx, "RELEASE write")
	return err
}
