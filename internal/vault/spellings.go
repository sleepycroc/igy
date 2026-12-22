package vault

import (
	"context"
	"errors"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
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
	candidates map[string]string
	owners     map[string]string
	original   map[string]bool
	catalog    map[string]bool
	addedOnly  bool
	output     bool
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
	accepted, err := v.storedSpellings(ctx, false)
	if err != nil {
		return nil, err
	}
	if v.stage != nil {
		for key, a := range v.stage.aliases {
			if err = accepted.add(a.size, a.fingerprint, a.scan); err != nil {
				return nil, err
			}
			accepted.owners[key] = a.handle
		}
	}
	return v.scanAccepted(ctx, text, accepted)
}

// SpellingIndex holds only keyed data for one request, not plaintext aliases.
type SpellingIndex struct {
	v        *Vault
	ctx      context.Context
	accepted spellings
}

// AddedSpellings freezes the saved aliases before request processing. New
// detector claims cannot make the decision depend on member traversal order.
// The original and its automatic catalog normalization belong to the old
// matcher. A later exact claim is independent of that normalization.
// A nil scanner means there are no additional windows to search.
func (v *Vault) AddedSpellings(ctx context.Context) (*SpellingIndex, error) {
	accepted, err := v.storedSpellings(ctx, true)
	if err != nil || len(accepted.digests) == 0 {
		return nil, err
	}
	return &SpellingIndex{v, ctx, accepted}, nil
}

// Scan searches a caller region, without crossing any placeholder.
func (index *SpellingIndex) Scan(text string, output bool) ([]Spelling, error) {
	view := index.accepted
	view.output = output
	return index.v.scanAccepted(index.ctx, text, view)
}

func (v *Vault) scanAccepted(ctx context.Context, text string, accepted spellings) ([]Spelling, error) {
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
			owner = v.spellingOwner(value, accepted)
			owners[value] = owner
		}
		if owner != "" {
			found = append(found, Spelling{Handle: owner, Span: hit})
		}
	}
	return found, nil
}

func (v *Vault) storedSpellings(ctx context.Context, addedOnly bool) (accepted spellings, err error) {
	accepted = spellings{
		windows: newWindows(), owners: make(map[string]string),
		candidates: make(map[string]string),
		original:   make(map[string]bool), catalog: make(map[string]bool), addedOnly: addedOnly,
	}
	// Different domains can reserve the same bytes. Filter by the shared
	// scan digest only after collecting every claim, independent of row order.
	exclude := make(map[string]bool)
	rows, err := v.db.QueryContext(ctx, `SELECT size,fingerprint,scan,digest,token,exact,lookup
		FROM aliases JOIN entries USING(token) WHERE deleted IS NULL`)
	if err != nil {
		return spellings{}, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var size int
		var fp, scan, digest, exact, lookup []byte
		var handle string
		if err = rows.Scan(&size, &fp, &scan, &digest, &handle, &exact, &lookup); err != nil {
			return spellings{}, err
		}
		if addedOnly && string(digest) == string(exact) {
			exclude[string(scan)] = true
		}
		if !addedOnly || string(digest) != string(exact) && string(digest) != string(lookup) {
			accepted.candidates[string(scan)] = handle
			if err = accepted.add(size, fp, scan); err != nil {
				return spellings{}, err
			}
		}
		accepted.owners[string(digest)] = handle
		accepted.original[string(exact)] = true
		accepted.catalog[string(lookup)] = true
	}
	if err = rows.Err(); err != nil {
		return spellings{}, err
	}
	var addErr error
	err = v.originalNumbers(ctx, func(handle, form string) {
		a := v.alias(numberDomain, form)
		if addedOnly && strings.Trim(form, "0123456789") == "" {
			exclude[string(a.scan)] = true
		} else {
			accepted.candidates[string(a.scan)] = handle
			addErr = errors.Join(addErr, accepted.add(a.size, a.fingerprint, a.scan))
		}
		if accepted.owners[string(a.digest)] == "" {
			accepted.owners[string(a.digest)] = handle
		}
	})
	for key := range exclude {
		delete(accepted.digests, key)
		delete(accepted.candidates, key)
	}
	return accepted, errors.Join(err, addErr)
}

// spellingOwner is the handle whose alias value is, or "": as an exact
// spelling, as a numeric form (a reserved one, then an original's), then as
// a typed form in kinds order.
func (v *Vault) spellingOwner(value string, accepted spellings) string {
	exact := v.digest("exact", value)
	if accepted.addedOnly && (accepted.original[string(exact)] || !eligibleSpelling(value)) {
		return ""
	}
	if h := accepted.owners[string(exact)]; h != "" {
		if accepted.addedOnly && !accepted.output && v.expandedName(value, accepted) {
			return ""
		}
		return h
	}
	if h := accepted.owners[string(v.digest(numberDomain, value))]; h != "" {
		return h
	}
	for _, kind := range kinds {
		if norm, err := normalized(kind, value); err == nil {
			key := v.digest(string(kind), norm)
			if h := accepted.owners[string(key)]; h != "" && (!accepted.addedOnly || !accepted.catalog[string(key)]) {
				return h
			}
		}
	}
	return ""
}

// The catalog searches collapsed whitespace for NAME on every turn. Its
// own GetOrCreate records the expanded match as an exact alias; replaying
// it must still use the catalog. The output scan permits no residual match.
func (v *Vault) expandedName(value string, accepted spellings) bool {
	form, ok := strictForm(token.NAME, value)
	return ok && form != value && accepted.catalog[string(v.digest(string(token.NAME), form))]
}
