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

// windows holds keyed window data (an alias's size, fingerprint and scan
// digest) to look for in a text: the fingerprints per window size, and
// the scan digests that confirm a window.
type windows struct {
	sizes   map[int]map[uint64]bool
	digests map[string]bool
}

func newWindows() windows {
	return windows{sizes: make(map[int]map[uint64]bool), digests: make(map[string]bool)}
}

func (w windows) add(size int, fp, scan []byte) error {
	if size <= 0 || len(fp) != 8 || len(scan) != 32 {
		return ErrSchema
	}
	if w.sizes[size] == nil {
		w.sizes[size] = make(map[uint64]bool)
	}
	w.sizes[size][binary.LittleEndian.Uint64(fp)] = true
	w.digests[string(scan)] = true
	return nil
}

// addRows adds the size, fingerprint and scan columns of each row.
func (w windows) addRows(rows *sql.Rows) (err error) {
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var size int
		var fp, scan []byte
		if err = rows.Scan(&size, &fp, &scan); err != nil {
			return err
		}
		if err = w.add(size, fp, scan); err != nil {
			return err
		}
	}
	return rows.Err()
}

// scan returns each confirmed byte window of text once, ordered by start
// then end. Overlaps are retained for callers that count occurrences.
func (v *Vault) scan(ctx context.Context, text string, w windows) ([]Span, error) {
	var hits []Span
	for size, group := range w.sizes {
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
			if group[h] && w.digests[string(v.digest("deny", text[start:end]))] {
				hits = append(hits, Span{Start: start, End: end})
			}
			if end < len(text) {
				h = h*base + v.rolling[text[end]] - power*v.rolling[text[start]]
			}
		}
	}
	slices.SortFunc(hits, func(a, b Span) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	return hits, nil
}

// ScanDeniedOccurrences returns each confirmed byte window once, ordered by
// start then end. Overlaps are retained for callers that count occurrences.
func (v *Vault) ScanDeniedOccurrences(ctx context.Context, text string) ([]Span, error) {
	rows, err := v.db.QueryContext(ctx, `SELECT size,fingerprint,scan FROM deny`)
	if err != nil {
		return nil, err
	}
	denied := newWindows()
	if err = denied.addRows(rows); err != nil {
		return nil, err
	}
	return v.scan(ctx, text, denied)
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
