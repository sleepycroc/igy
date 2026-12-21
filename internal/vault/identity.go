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

type identity struct {
	forms        [][]byte
	typed, exact alias
	password     bool
}

// ExactAliases snapshots accepted spellings without reserving new ones.
// Only exact-domain digests can match, never speculative typed forms.
func (v *Vault) ExactAliases(ctx context.Context) (lookup func(string) string, err error) {
	rows, err := v.db.QueryContext(ctx, `SELECT digest,token FROM aliases`)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	owners := make(map[string]string)
	for rows.Next() {
		var digest []byte
		var handle string
		if err = rows.Scan(&digest, &handle); err != nil {
			return nil, err
		}
		owners[string(digest)] = handle
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return func(value string) string { return owners[string(v.digest("exact", value))] }, nil
}

// CredentialClass reports the strongest live credential alias for a handle
// and its resolved value (KEY before PW), or "" if neither was claimed.
// Unlike Lookup it never reserves a spelling. SQL receives only keyed
// digests of the value, never the value itself.
func (v *Vault) CredentialClass(ctx context.Context, handle, value string) (token.Type, error) {
	key, err := v.lookupKey(token.KEY, value)
	if err != nil {
		return "", err
	}
	pw, err := v.lookupKey(token.PW, value)
	if err != nil {
		return "", err
	}
	var kind token.Type
	err = v.db.QueryRowContext(ctx, `
		SELECT CASE digest WHEN ?1 THEN ?4 ELSE ?5 END
		FROM aliases WHERE token=?3 AND digest IN (?1,?2)
		ORDER BY digest=?1 DESC LIMIT 1`, key, pw, handle, token.KEY, token.PW).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return kind, err
}

func (v *Vault) identify(kind token.Type, value string) (identity, error) {
	norm, err := normalized(kind, value)
	if err != nil {
		return identity{}, err
	}
	id := identity{typed: v.alias(string(kind), norm), exact: v.alias("exact", value), password: kind == token.PW}
	for _, candidate := range kinds {
		if form, ok := strictForm(candidate, value); ok {
			id.forms = append(id.forms, v.digest(string(candidate), form))
		}
	}
	return id, nil
}

// Passwords may reuse an entry of any type only if its ciphertext restores
// the exact input. An alternate spelling reserved by KEY is not that proof.
func (id identity) lookup(ctx context.Context, tx *sql.Tx) (string, error) {
	var handle string
	var err error
	if id.password {
		err = tx.QueryRowContext(ctx, `SELECT token FROM entries WHERE exact=? AND deleted IS NULL`,
			id.exact.digest).Scan(&handle)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT token FROM aliases WHERE digest IN (?1,?2)
			ORDER BY digest=?1 DESC LIMIT 1`, id.exact.digest, id.typed.digest).Scan(&handle)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnknown
	}
	return handle, err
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
