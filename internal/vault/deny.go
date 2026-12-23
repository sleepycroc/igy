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

// Delete retires the target and all originals equivalent under its own
// type. The retire_aliases trigger moves each affected token's aliases in
// the same statement. Repeating a deletion preserves the tombstone time.
func (v *Vault) Delete(ctx context.Context, handle string) error {
	return v.write(ctx, func(tx *sql.Tx) error {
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
			_, err = tx.ExecContext(ctx, `UPDATE entries SET sealed=NULL,deleted=?1
				WHERE deleted IS NULL AND (token=?2 OR token IN (
					SELECT token FROM original_forms WHERE digest=(SELECT lookup FROM entries WHERE token=?2)
				))`, v.now(), handle)
		}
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

type candidates map[uint64]map[string]string

type windows map[int]candidates

func (groups windows) add(a alias, handle string) {
	h := binary.LittleEndian.Uint64(a.fingerprint)
	if groups[a.size] == nil {
		groups[a.size] = make(candidates)
	}
	if groups[a.size][h] == nil {
		groups[a.size][h] = make(map[string]string)
	}
	groups[a.size][h][string(a.digest)] = handle
}

func (v *Vault) filters(ctx context.Context, query string, args ...any) (result windows, err error) {
	rows, err := v.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	groups := make(windows)
	for rows.Next() {
		var a alias
		var handle string
		if err = rows.Scan(&a.size, &a.fingerprint, &a.digest, &handle); err != nil {
			return nil, err
		}
		if a.size <= 0 || len(a.fingerprint) != 8 || len(a.digest) != 32 {
			return nil, ErrSchema
		}
		groups.add(a, handle)
	}
	return groups, rows.Err()
}

// ScanDeniedOccurrences returns each confirmed byte window once, ordered by
// start then end. Overlaps are retained for callers that count occurrences.
func (v *Vault) ScanDeniedOccurrences(ctx context.Context, text string) ([]Span, error) {
	groups, err := v.filters(ctx, `SELECT size,fingerprint,scan,'' FROM deny`)
	if err != nil {
		return nil, err
	}
	var hits []Span
	err = v.scan(ctx, text, groups, "deny", func(span Span, _ string) {
		hits = append(hits, span)
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(hits, func(a, b Span) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	return hits, nil
}

func (v *Vault) scan(ctx context.Context, text string, groups windows, domain string, hit func(Span, string)) error {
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
				return ctx.Err()
			}
			end := start + size
			if set := group[h]; set != nil {
				if handle, ok := set[string(v.digest(domain, text[start:end]))]; ok {
					hit(Span{Start: start, End: end}, handle)
				}
			}
			if end < len(text) {
				h = h*base + v.rolling[text[end]] - power*v.rolling[text[start]]
			}
		}
	}
	return nil
}

// ScanDenied returns the sorted union of all matching windows, including
// overlaps, so replacing spans cannot leave a deleted suffix exposed.
func (v *Vault) ScanDenied(ctx context.Context, text string) ([]Span, error) {
	hits, err := v.ScanDeniedOccurrences(ctx, text)
	if err != nil {
		return nil, err
	}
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
