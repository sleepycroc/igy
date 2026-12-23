package vault

import (
	"context"
	"database/sql"
	"errors"

	"github.com/sleepycroc/igy/internal/token"
)

// Version 1 did not record whether a later spelling was a CLI save.
// Never guess or erase it. Only migrate aliases provably derived from
// original bytes, including #49's numeric reservations.
var errUnverified = errors.New("[igy] unverified legacy spelling: " +
	"keep the old vault and re-register values in a fresh IGY_HOME")

func (v *Vault) checkLegacy(ctx context.Context, tx *sql.Tx) (err error) {
	rows, err := tx.QueryContext(ctx, `SELECT a.token,e.kind,e.sealed,a.digest
		FROM aliases a LEFT JOIN entries e USING(token)
		WHERE e.token IS NULL OR e.deleted IS NOT NULL OR a.digest NOT IN (e.exact,e.lookup)`)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var handle string
		var kind token.Type
		var sealed, digest []byte
		if err = rows.Scan(&handle, &kind, &sealed, &digest); err != nil {
			return errors.Join(errUnverified, err)
		}
		original, openErr := v.open(sealed, handle)
		if openErr != nil {
			return openErr
		}
		form := numericForm(kind, original)
		if form == "" || string(v.digest(numberDomain, form)) != string(digest) {
			return errUnverified
		}
	}
	return rows.Err()
}

// Spelling is a caller span with its explicit spelling's owner.
type Spelling struct {
	Handle string
	Span
}

// SpellingIndex snapshots only the validated, explicitly registered
// exact spellings. Neither catalog forms nor staged claims are additions.
type SpellingIndex struct {
	v      *Vault
	ctx    context.Context
	data   windows
	owners map[string]string
	// FormSpace means at least one explicit spelling contains an ASCII space.
	FormSpace bool
}

// AddedSpellings returns nil when the catalog alone handles this request.
func (v *Vault) AddedSpellings(ctx context.Context) (index *SpellingIndex, err error) {
	const query = `SELECT size,fingerprint,scan,digest,token,explicit FROM aliases WHERE explicit<>0`
	rows, err := v.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var size, mark int
		var fp, scan, digest []byte
		var owner string
		if err = rows.Scan(&size, &fp, &scan, &digest, &owner, &mark); err != nil {
			return nil, err
		}
		if index == nil {
			index = &SpellingIndex{v: v, ctx: ctx, data: newWindows(), owners: make(map[string]string)}
		}
		index.FormSpace = index.FormSpace || mark == 2
		if err = index.data.add(size, fp, scan); err != nil {
			return nil, err
		}
		index.owners[string(digest)] = owner
	}
	return index, rows.Err()
}

// Scan returns all literal hits in one string, including overlaps.
func (index *SpellingIndex) Scan(text string) ([]Spelling, error) {
	hits, err := index.v.scan(index.ctx, text, index.data)
	if err != nil {
		return nil, err
	}
	var found []Spelling
	for _, span := range hits {
		value := text[span.Start:span.End]
		owner := index.owners[string(index.v.digest("exact", value))]
		if owner == "" || !eligibleSpelling(value) {
			return nil, errUnverified
		}
		found = append(found, Spelling{owner, span})
	}
	return found, nil
}
