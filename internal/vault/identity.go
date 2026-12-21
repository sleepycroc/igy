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
// decision. Explicit denial takes precedence over an exact match, which
// takes precedence over a type-specific normalized match.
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
