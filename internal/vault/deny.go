package vault

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/sleepycroc/igy/internal/token"
)

// Denied checks the original, the requested spelling and all applicable
// strict forms without claiming a live alias.
func (v *Vault) Denied(ctx context.Context, kind token.Type, value string) (bool, error) {
	id, err := v.identify(kind, value)
	if err != nil {
		return false, err
	}
	return id.denied(ctx, v.db)
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (id identity) denied(ctx context.Context, q rowQuerier) (bool, error) {
	var blocked bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM deny WHERE digest=? OR scan IN (?,?)
	)`, id.exact.digest, id.exact.scan, id.typed.scan).Scan(&blocked)
	if err != nil || blocked {
		return blocked, err
	}
	for _, digest := range id.forms {
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deny WHERE digest=?)`, digest).Scan(&blocked)
		if err != nil || blocked {
			return blocked, err
		}
	}
	return false, nil
}

// Delete atomically erases the ciphertext, retaining the token and keyed
// lookup. Repeating a deletion preserves the original tombstone time.
func (v *Vault) Delete(ctx context.Context, handle string) error {
	return transaction(ctx, v.db, func(tx *sql.Tx) error {
		r, err := v.resolve(tx.QueryRowContext(ctx, selectCiphertext, handle), handle)
		if err != nil {
			return err
		}
		switch r.Status {
		case Unknown:
			return ErrUnknown
		case Deleted:
			return nil
		case Live:
			_, err = tx.ExecContext(ctx, `INSERT INTO deny(digest,size,fingerprint,scan)
				SELECT digest,size,fingerprint,scan FROM aliases WHERE token=?`, handle)
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM aliases WHERE token=?`, handle); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE entries SET sealed=NULL,deleted=? WHERE token=?`, v.now(), handle)
		return err
	})
}

// Polynomial over a secret per-byte table, modulo 2^64. This is a cheap
// candidate filter only; a window never matches without its full HMAC.
const base = 257

func (v *Vault) fingerprint(text string) uint64 {
	var h uint64
	for i := range len(text) {
		h = h*base + v.rolling[text[i]]
	}
	return h
}

// Span is a half-open byte interval in the original text.
type Span struct{ Start, End int }

type candidates map[uint64]map[string]bool

func (v *Vault) filters(ctx context.Context) (result map[int]candidates, err error) {
	rows, err := v.db.QueryContext(ctx, `SELECT size,fingerprint,scan FROM deny`)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	groups := make(map[int]candidates)
	for rows.Next() {
		var size int
		var fp, digest []byte
		if err = rows.Scan(&size, &fp, &digest); err != nil {
			return nil, err
		}
		if size <= 0 || len(fp) != 8 || len(digest) != 32 {
			return nil, ErrSchema
		}
		h := binary.LittleEndian.Uint64(fp)
		if groups[size] == nil {
			groups[size] = make(candidates)
		}
		if groups[size][h] == nil {
			groups[size][h] = make(map[string]bool)
		}
		groups[size][h][string(digest)] = true
	}
	return groups, rows.Err()
}

// ScanDenied returns the sorted union of all matching windows, including
// overlaps, so replacing spans cannot leave a deleted suffix exposed.
func (v *Vault) ScanDenied(ctx context.Context, text string) ([]Span, error) {
	groups, err := v.filters(ctx)
	if err != nil {
		return nil, err
	}
	var hits []Span
	for size, group := range groups {
		if size > len(text) {
			continue
		}
		power := uint64(1)
		for range size {
			power *= base
		}
		h := v.fingerprint(text[:size])
		for start := 0; start <= len(text)-size; start++ {
			if start%4096 == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			end := start + size
			if set := group[h]; set != nil && set[string(v.digest("deny", text[start:end]))] {
				hits = append(hits, Span{Start: start, End: end})
			}
			if end < len(text) {
				h = h*base + v.rolling[text[end]] - power*v.rolling[text[start]]
			}
		}
	}
	slices.SortFunc(hits, func(a, b Span) int { return cmp.Compare(a.Start, b.Start) })
	merged := hits[:0]
	for _, hit := range hits {
		last := len(merged) - 1
		if last >= 0 && merged[last].End > hit.Start {
			merged[last].End = max(merged[last].End, hit.End)
		} else {
			merged = append(merged, hit)
		}
	}
	return merged, nil
}
