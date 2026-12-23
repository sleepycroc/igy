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
	number       *alias
	typed, exact alias
	password     bool
}

// CredentialClass combines explicit aliases with automatic classification
// of the original value. A classification never reserves additional bytes.
func (v *Vault) CredentialClass(ctx context.Context, handle, value string) (token.Type, error) {
	key, err := v.lookupKey(token.KEY, value)
	if err != nil {
		return "", err
	}
	pw, err := v.lookupKey(token.PW, value)
	if err != nil {
		return "", err
	}
	staged := v.stage.credential(handle, key, pw)
	if staged == token.KEY {
		return staged, nil
	}
	var kind token.Type
	err = v.db.QueryRowContext(ctx, `
		SELECT kind FROM (
		  SELECT CASE digest WHEN ?1 THEN ?4 ELSE ?5 END AS kind
		  FROM aliases WHERE token=?3 AND digest IN (?1,?2)
		  UNION ALL SELECT kind FROM credential_classes WHERE token=?3
		) ORDER BY kind LIMIT 1`, key, pw, handle, token.KEY, token.PW).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return staged, nil
	}
	return kind, err
}

func recordClass(ctx context.Context, tx *sql.Tx, handle string, kind token.Type) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO credential_classes(token,kind) VALUES(?,?)
		ON CONFLICT(token) DO UPDATE SET kind=excluded.kind WHERE kind='PW' AND excluded.kind='KEY'`, handle, kind)
	return err
}

func (v *Vault) identify(kind token.Type, value string) (identity, error) {
	norm, err := normalized(kind, value)
	if err != nil {
		return identity{}, err
	}
	id := identity{typed: v.alias(string(kind), norm), exact: v.alias("exact", value), password: kind == token.PW}
	if form := numericForm(kind, value); form != "" {
		number := v.alias(numberDomain, form)
		id.number = &number
	}
	for _, candidate := range kinds {
		if form, ok := strictForm(candidate, value); ok {
			id.forms = append(id.forms, v.digest(string(candidate), form))
		}
	}
	return id, nil
}

// Passwords may reuse an entry of any type only if its ciphertext restores
// the exact input. An alternate spelling reserved by KEY is not that proof.
func (id identity) lookup(ctx context.Context, q rowQuerier) (string, error) {
	var handle string
	var err error
	if id.password {
		err = q.QueryRowContext(ctx, `SELECT token FROM entries WHERE exact=? AND deleted IS NULL`,
			id.exact.digest).Scan(&handle)
	} else {
		err = q.QueryRowContext(ctx, `SELECT token FROM aliases WHERE digest IN (?1,?2)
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
	for _, a := range id.aliases() {
		if err := a.reserve(ctx, tx, handle); err != nil {
			return err
		}
	}
	return nil
}

func (id identity) aliases() []alias {
	if id.number == nil {
		return []alias{id.typed, id.exact}
	}
	return []alias{id.typed, id.exact, *id.number}
}

func (a alias) reserve(ctx context.Context, tx *sql.Tx, handle string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO aliases(digest,token,size,fingerprint,scan)
		VALUES (?,?,?,?,?) ON CONFLICT(digest) DO NOTHING`, a.digest, handle, a.size, a.fingerprint, a.scan)
	return err
}
