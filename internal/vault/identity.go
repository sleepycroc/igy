package vault

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"

	"github.com/sleepycroc/igy/internal/token"
)

// Each alias carries the keyed window data needed after deletion. A typed
// digest identifies a classification; scan confirms the bytes without it.
type alias struct {
	digest, fingerprint, scan []byte
	size                      int
}

func (v *Vault) alias(domain, value string) alias {
	return alias{
		digest: v.digest(domain, value), size: len(value),
		fingerprint: binary.LittleEndian.AppendUint64(nil, v.fingerprint(value)),
		scan:        v.digest("deny", value),
	}
}

// Stable fallback order after the requested type and exact bytes.
var kinds = [...]token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.CARD, token.NAME}

type identity struct {
	other        [len(kinds) - 1][]byte
	typed, exact alias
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
	id := identity{typed: v.alias(string(kind), norm), exact: v.alias("exact", value)}
	// D38: incoming passwords are exact only. Even a successful KEY or
	// EMAIL normalization must not collapse password whitespace or case.
	if kind == token.PW {
		return id, nil
	}
	i := 0
	for _, other := range kinds {
		if other == kind {
			continue
		}
		form, e := token.Normalize(other, value)
		if e != nil {
			return identity{}, e
		}
		if form != "" {
			id.other[i] = v.digest(string(other), form)
		}
		i++
	}
	return id, nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Check every denial before ranking live aliases. The scan digests also
// cover a normalized input matching a deleted original of another type.
func (id identity) lookup(ctx context.Context, q rowQuerier) (string, error) {
	var handle sql.NullString
	err := q.QueryRowContext(ctx, `
		WITH candidates(digest,priority) AS (
			VALUES (?,1),(?,2),(?,3),(?,4),(?,5),(?,6),(?,7),(?,8)
		)
		SELECT token FROM (
			SELECT NULL AS token, 0 AS priority WHERE EXISTS (
				SELECT 1 FROM deny WHERE digest IN (SELECT digest FROM candidates) OR scan IN (?,?)
			)
			UNION ALL
			SELECT token,priority FROM candidates JOIN aliases USING(digest)
		) ORDER BY priority LIMIT 1`,
		id.typed.digest, id.exact.digest, id.other[0], id.other[1], id.other[2], id.other[3], id.other[4], id.other[5],
		id.exact.scan, id.typed.scan).Scan(&handle)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnknown
	}
	if err != nil {
		return "", err
	}
	if !handle.Valid {
		return "", ErrDenied
	}
	return handle.String, nil
}

// Only accepted identities are reserved, not speculative fallback forms.
// A later classification must never steal an existing reservation.
func (id identity) reserve(ctx context.Context, tx *sql.Tx, handle string) error {
	a, b := id.typed, id.exact
	_, err := tx.ExecContext(ctx, `INSERT INTO aliases(digest,token,size,fingerprint,scan)
		VALUES (?,?,?,?,?),(?,?,?,?,?) ON CONFLICT(digest) DO NOTHING`,
		a.digest, handle, a.size, a.fingerprint, a.scan, b.digest, handle, b.size, b.fingerprint, b.scan)
	return err
}
