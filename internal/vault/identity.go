package vault

import (
	"context"
	"database/sql"
	"errors"

	"github.com/sleepycroc/igy/internal/token"
)

// An exact byte match never depends on classification. Normalization, on
// the other hand, must use the incoming type: PW never strips quotes.
type identity struct {
	exact, typed, rawDeny, normalizedDeny []byte
}

func normalized(kind token.Type, value string) (string, error) {
	norm, err := token.Normalize(kind, value)
	if err != nil {
		return "", err
	}
	if norm == "" {
		return "", ErrEmpty
	}
	return norm, nil
}

func (v *Vault) identify(kind token.Type, value string) (identity, error) {
	norm, err := normalized(kind, value)
	if err != nil {
		return identity{}, err
	}
	return identity{
		exact:          v.digest("exact", value),
		typed:          v.digest(string(kind), norm),
		rawDeny:        v.digest("deny", value),
		normalizedDeny: v.digest("deny", norm),
	}, nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// One SQLite statement gives readers and the immediate writer the same
// decision. An explicit denial always wins. Prefer the original over a
// typed match, which may be a retired duplicate from a v1 database.
func (id identity) lookup(ctx context.Context, q rowQuerier) (string, error) {
	var handle string
	var deleted bool
	err := q.QueryRowContext(ctx, `
		SELECT token, blocked FROM (
			SELECT token, deleted IS NOT NULL AS blocked, exact=?1 AS priority
			FROM entries WHERE exact=?1 OR lookup=?2
			UNION ALL
			SELECT '', 1, 2 WHERE EXISTS (SELECT 1 FROM deny WHERE digest IN (?3,?4))
		) ORDER BY priority DESC LIMIT 1`,
		id.exact, id.typed, id.rawDeny, id.normalizedDeny).Scan(&handle, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnknown
	}
	if err != nil {
		return "", err
	}
	if deleted {
		return handle, ErrDenied
	}
	return handle, nil
}

// Lookup returns the original token across classifications, or ErrUnknown/ErrDenied.
func (v *Vault) Lookup(ctx context.Context, kind token.Type, value string) (string, error) {
	id, err := v.identify(kind, value)
	if err != nil {
		return "", err
	}
	return id.lookup(ctx, v.db)
}

// v1 has no recoverable plaintext for tombstones. Their deny digests and
// typed reservations remain in place. Authenticate each live value once
// inside the schema transaction; never put plaintext in a staging table.
func (v *Vault) indexOriginals(ctx context.Context, tx *sql.Tx) error {
	handles, err := liveHandles(ctx, tx)
	if err != nil {
		return err
	}
	for _, handle := range handles {
		r, e := v.resolve(tx.QueryRowContext(ctx, selectCiphertext, handle), handle)
		if e != nil {
			return e
		}
		t, e := token.Parse(handle)
		if e != nil {
			return e
		}
		id, e := v.identify(t.Type(), r.Value)
		if e != nil {
			return e
		}
		found, e := id.lookup(ctx, tx)
		switch {
		case errors.Is(e, ErrDenied), e == nil && found != handle:
			// A v1 duplicate must not survive an earlier deletion. Otherwise
			// retain the earliest handle and retire only the redundant copy.
			_, e = tx.ExecContext(ctx, "UPDATE entries SET sealed=NULL, deleted=? WHERE token=?", v.now(), handle)
		case e == nil:
			_, e = tx.ExecContext(ctx, "UPDATE entries SET exact=? WHERE token=?", id.exact, handle)
		}
		if e != nil {
			return e
		}
	}
	return nil
}

func liveHandles(ctx context.Context, tx *sql.Tx) (handles []string, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT token FROM entries WHERE deleted IS NULL ORDER BY created,rowid")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var h string
		if err = rows.Scan(&h); err != nil {
			return nil, err
		}
		handles = append(handles, h)
	}
	return handles, rows.Err()
}
