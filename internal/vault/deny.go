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

const denyQuery = `SELECT EXISTS(SELECT 1 FROM deny WHERE digest=?)`

// Denied checks exact bytes regardless of type, and equivalent spellings
// under the specified type's normalization rule.
func (v *Vault) Denied(ctx context.Context, kind token.Type, value string) (bool, error) {
	key, err := v.lookupKey(kind, value)
	if err != nil {
		return false, err
	}
	var denied bool
	err = v.db.QueryRowContext(ctx, denyQuery+` OR EXISTS(
		SELECT 1 FROM entries WHERE lookup=? AND deleted IS NOT NULL)`, v.digest("deny", value), key).Scan(&denied)
	return denied, err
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
			t, e := token.Parse(handle)
			if e != nil {
				return e
			}
			norm, e := token.Normalize(t.Type(), r.Value)
			if e != nil {
				return e
			}
			for _, value := range []string{r.Value, norm} {
				fp := binary.LittleEndian.AppendUint64(nil, v.fingerprint(value))
				_, e = tx.ExecContext(ctx, `INSERT INTO deny VALUES(?,?,?) ON CONFLICT(digest) DO NOTHING`,
					len(value), fp, v.digest("deny", value))
				if e != nil {
					return e
				}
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
	rows, err := v.db.QueryContext(ctx, `SELECT size,fingerprint,digest FROM deny`)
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
