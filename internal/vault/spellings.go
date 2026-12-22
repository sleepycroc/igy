package vault

import (
	"context"
	"database/sql"
	"errors"

	"github.com/sleepycroc/igy/internal/token"
)

// Spelling is a window of a text that is an accepted spelling of a live
// saved value: Lookup with Type resolves its bytes to that value's handle.
type Spelling struct {
	Type token.Type
	Span
}

// Types tried for a spelling that is not an exact spelling the store
// accepted, personal types first: a digit run that is a saved phone's form
// is never classed as a key.
var spellingTypes = [...]token.Type{token.PHONE, token.CARD, token.RRN, token.EMAIL, token.NAME, token.KEY}

// ScanSpellings returns every window of text, ordered by start then end,
// that is a spelling the store accepted for a live value: the exact bytes,
// typed form or numeric form of any claim (this staged vault's included)
// and the numeric form of every original. The store keeps only keyed
// digests of these spellings, so the text is scanned for them as it is for
// deleted values. It only reads the store.
func (v *Vault) ScanSpellings(ctx context.Context, text string) ([]Spelling, error) {
	accepted, err := v.spellingWindows(ctx)
	if err != nil {
		return nil, err
	}
	hits, err := v.scan(ctx, text, accepted)
	if err != nil {
		return nil, err
	}
	types := make(map[string]token.Type)
	var found []Spelling
	for _, hit := range hits {
		value := text[hit.Start:hit.End]
		kind, known := types[value]
		if !known {
			if kind, err = v.spellingType(ctx, value); err != nil {
				return nil, err
			}
			types[value] = kind
		}
		if kind != "" {
			found = append(found, Spelling{Type: kind, Span: hit})
		}
	}
	return found, nil
}

// A staged vault reads the store's spellings once, like the rest of one
// unit of work, and adds its own reservations as it makes them.
func (v *Vault) spellingWindows(ctx context.Context) (windows, error) {
	if v.stage == nil {
		return v.storedSpellings(ctx)
	}
	if v.stage.spellings == nil {
		stored, err := v.storedSpellings(ctx)
		if err != nil {
			return windows{}, err
		}
		v.stage.spellings = &stored
	}
	accepted := *v.stage.spellings
	for _, a := range v.stage.aliases {
		if err := accepted.add(a.size, a.fingerprint, a.scan); err != nil {
			return windows{}, err
		}
	}
	return accepted, nil
}

func (v *Vault) storedSpellings(ctx context.Context) (windows, error) {
	accepted := newWindows()
	rows, err := v.db.QueryContext(ctx, `SELECT size,fingerprint,scan FROM aliases`)
	if err != nil {
		return windows{}, err
	}
	if err = accepted.addRows(rows); err != nil {
		return windows{}, err
	}
	err = v.originalNumbers(ctx, func(_, form string) {
		a := v.alias(numberDomain, form)
		err = errors.Join(err, accepted.add(a.size, a.fingerprint, a.scan))
	})
	return accepted, err
}

// spellingType is the first type under which Lookup resolves value to a
// live handle, or "": the type of the entry owning value as an exact
// spelling first, then spellingTypes.
func (v *Vault) spellingType(ctx context.Context, value string) (token.Type, error) {
	kinds := spellingTypes[:]
	owner, err := v.entryKind(ctx, v.digest("exact", value))
	if err != nil {
		return "", err
	}
	if owner != "" {
		kinds = append([]token.Type{owner}, kinds...)
	}
	for _, kind := range kinds {
		id, idErr := v.identify(kind, value)
		if idErr != nil {
			return "", idErr
		}
		lookup := func() (string, error) { return id.lookup(ctx, v.db) }
		if v.stage != nil {
			lookup = func() (string, error) { return v.stagedLookup(ctx, id) }
		}
		_, err = lookup()
		if errors.Is(err, ErrUnknown) {
			continue
		}
		if err != nil {
			return "", err
		}
		return kind, nil
	}
	return "", nil
}

// entryKind is the type of the entry an alias digest belongs to, or "".
func (v *Vault) entryKind(ctx context.Context, digest []byte) (token.Type, error) {
	handle := ""
	if a, ok := v.stage.alias(digest); ok {
		handle = a.handle
	}
	if e := v.stage.entry(handle); e != nil {
		return e.Type, nil
	}
	var kind token.Type
	query, arg := `SELECT e.kind FROM aliases a JOIN entries e ON e.token=a.token WHERE a.digest=?`, any(digest)
	if handle != "" {
		query, arg = `SELECT kind FROM entries WHERE token=?`, handle
	}
	err := v.db.QueryRowContext(ctx, query, arg).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return kind, err
}
