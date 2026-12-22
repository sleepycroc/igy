package vault

import (
	"context"
	"database/sql"
	"errors"

	"github.com/sleepycroc/igy/internal/token"
)

// Ignore decisions remain type-specific even for identical bytes.
func (v *Vault) lookupKey(kind token.Type, value string) ([]byte, error) {
	norm, err := normalized(kind, value)
	if err != nil {
		return nil, err
	}
	return v.digest(string(kind), norm), nil
}

// Ignore marks a normalized false positive. This never clears a denial.
func (v *Vault) Ignore(ctx context.Context, kind token.Type, value string) error {
	key, err := v.lookupKey(kind, value)
	if err != nil {
		return err
	}
	_, err = v.db.ExecContext(ctx, "INSERT INTO ignored VALUES(?) ON CONFLICT DO NOTHING", key)
	return err
}

// Ignored checks a false positive. Check Denied first.
func (v *Vault) Ignored(ctx context.Context, kind token.Type, value string) (bool, error) {
	key, err := v.lookupKey(kind, value)
	if err != nil {
		return false, err
	}
	var ignored bool
	err = v.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM ignored WHERE digest=?)", key).Scan(&ignored)
	return ignored, err
}

// Notice identifies a once-per-session message by token and channel.
type Notice struct {
	Session, Token, Kind string
}

// FirstNotice claims a notice atomically. No session means always show.
func (v *Vault) FirstNotice(ctx context.Context, n Notice) (bool, error) {
	if n.Session == "" {
		return true, nil
	}
	if _, err := token.Parse(n.Token); err != nil {
		return false, err
	}
	if v.stage != nil {
		return v.stageNotice(ctx, n)
	}
	var claimed bool
	err := v.db.QueryRowContext(ctx, `INSERT INTO notices VALUES(?,?,?) ON CONFLICT DO NOTHING RETURNING true`,
		n.Session, n.Token, n.Kind).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return claimed, err
}
