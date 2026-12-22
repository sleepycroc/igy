package vault

import (
	"context"
	"database/sql"
	"errors"
)

// Spelling is a window of a text that is an accepted spelling of the live
// value saved under Handle.
type Spelling struct {
	Handle string
	Span
}

// spellings is the keyed window data of every accepted spelling, plus the
// owner of each original's numeric form a vault written before numeric
// forms were reserved does not hold as an alias.
type spellings struct {
	windows
	originals map[string]string
}

// ScanSpellings returns every window of text, ordered by start then end,
// that is a spelling the store accepted for a live value: the exact bytes,
// typed form or numeric form of any claim (this staged vault's included)
// and the numeric form of every original. The store keeps only keyed
// digests of these spellings, so the text is scanned for them as it is for
// deleted values. A window belongs to the handle owning its bytes as an
// exact spelling, else as a numeric form (as SavedNumbers reads a number),
// else as a typed form. It only reads the store.
func (v *Vault) ScanSpellings(ctx context.Context, text string) ([]Spelling, error) {
	accepted, err := v.spellingIndex(ctx)
	if err != nil {
		return nil, err
	}
	hits, err := v.scan(ctx, text, accepted.windows)
	if err != nil {
		return nil, err
	}
	owners := make(map[string]string)
	var found []Spelling
	for _, hit := range hits {
		value := text[hit.Start:hit.End]
		owner, known := owners[value]
		if !known {
			if owner, err = v.spellingOwner(ctx, value, accepted.originals); err != nil {
				return nil, err
			}
			owners[value] = owner
		}
		if owner != "" {
			found = append(found, Spelling{Handle: owner, Span: hit})
		}
	}
	return found, nil
}

// A staged vault reads the store's spellings once, like the rest of one
// unit of work, and adds its own reservations as it makes them.
func (v *Vault) spellingIndex(ctx context.Context) (spellings, error) {
	if v.stage == nil {
		return v.storedSpellings(ctx)
	}
	if v.stage.spellings == nil {
		stored, err := v.storedSpellings(ctx)
		if err != nil {
			return spellings{}, err
		}
		v.stage.spellings = &stored
	}
	accepted := *v.stage.spellings
	for _, a := range v.stage.aliases {
		if err := accepted.add(a.size, a.fingerprint, a.scan); err != nil {
			return spellings{}, err
		}
	}
	return accepted, nil
}

func (v *Vault) storedSpellings(ctx context.Context) (spellings, error) {
	accepted := spellings{windows: newWindows(), originals: make(map[string]string)}
	rows, err := v.db.QueryContext(ctx, `SELECT size,fingerprint,scan FROM aliases`)
	if err != nil {
		return spellings{}, err
	}
	if err = accepted.addRows(rows); err != nil {
		return spellings{}, err
	}
	err = v.originalNumbers(ctx, func(handle, form string) {
		a := v.alias(numberDomain, form)
		err = errors.Join(err, accepted.add(a.size, a.fingerprint, a.scan))
		if accepted.originals[string(a.digest)] == "" {
			accepted.originals[string(a.digest)] = handle
		}
	})
	return accepted, err
}

// spellingOwner is the handle whose alias value is, or "": as an exact
// spelling, as a numeric form (a reserved one, then an original's), then as
// a typed form in kinds order.
func (v *Vault) spellingOwner(ctx context.Context, value string, originals map[string]string) (string, error) {
	number := v.digest(numberDomain, value)
	digests := [][]byte{v.digest("exact", value), number}
	for _, kind := range kinds {
		if norm, err := normalized(kind, value); err == nil {
			digests = append(digests, v.digest(string(kind), norm))
		}
	}
	for i, digest := range digests {
		owner, err := v.aliasOwner(ctx, digest)
		if err != nil || owner != "" {
			return owner, err
		}
		if i == 1 && originals[string(number)] != "" {
			return originals[string(number)], nil
		}
	}
	return "", nil
}

// aliasOwner is the handle an alias digest is reserved for, staged or
// stored, or "".
func (v *Vault) aliasOwner(ctx context.Context, digest []byte) (string, error) {
	if a, ok := v.stage.alias(digest); ok {
		return a.handle, nil
	}
	var handle string
	err := v.db.QueryRowContext(ctx, `SELECT token FROM aliases WHERE digest=?`, digest).Scan(&handle)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return handle, err
}
