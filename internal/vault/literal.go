package vault

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"
)

// A classification is evidence for policy, not proof of ownership. Prefer
// original bytes, then an exact reservation, then claimed strict identities
// in kinds order. Finally consider every original under those same forms,
// breaking ties by token. Staged and committed entries use the same order.
func (id identity) maskOwner(ctx context.Context, q rowQuerier, s *stage) (string, error) {
	if s != nil && s.exact[string(id.exact.digest)] != "" {
		return s.exact[string(id.exact.digest)], nil
	}
	var handle string
	err := q.QueryRowContext(ctx, `SELECT token FROM entries WHERE exact=? AND deleted IS NULL`,
		id.exact.digest).Scan(&handle)
	if !errors.Is(err, sql.ErrNoRows) {
		return handle, err
	}
	for _, digest := range append([][]byte{id.exact.digest, id.typed.digest}, id.forms...) {
		if s != nil {
			if a, ok := s.aliases[string(digest)]; ok {
				return a.handle, nil
			}
		}
		err = q.QueryRowContext(ctx, `SELECT token FROM aliases WHERE digest=?`, digest).Scan(&handle)
		if !errors.Is(err, sql.ErrNoRows) {
			return handle, err
		}
	}
	for _, digest := range id.forms {
		var owner string
		err = q.QueryRowContext(ctx, `SELECT token FROM original_forms WHERE digest=? ORDER BY token LIMIT 1`,
			digest).Scan(&owner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if s != nil {
			owner = s.originalOwner(digest, owner)
		}
		if owner != "" {
			return owner, nil
		}
	}
	return "", ErrUnknown
}

func (s *stage) originalOwner(digest []byte, owner string) string {
	for _, e := range s.entries {
		if owner == "" || e.handle < owner {
			if slices.ContainsFunc(e.forms, func(form []byte) bool { return bytes.Equal(form, digest) }) {
				owner = e.handle
			}
		}
	}
	return owner
}

// StagedRevision changes on a new entry, reservation or replay policy.
// An unstaged vault has no request-local lifetime and cannot be cached.
func (v *Vault) StagedRevision() int {
	if v.stage == nil {
		return -1
	}
	return len(v.stage.entries) + len(v.stage.order) + len(v.stage.promoted)
}

// ScanAliases matches only exact reservations, not typed or numeric
// projections. Originals are already in the engine's registered matcher.
func (v *Vault) ScanAliases(ctx context.Context, text string, hit func(Span, string)) error {
	if v.stage != nil && v.stage.literals != nil {
		return v.scan(ctx, text, v.stage.literals, "exact", hit)
	}
	// Load every size once: the first field can be shorter than later ones.
	groups, err := v.filters(ctx, `SELECT a.size,a.fingerprint,a.digest,a.token
		FROM aliases a JOIN entries e ON e.token=a.token
		WHERE a.digest<>e.exact AND a.digest<>e.lookup`)
	if err != nil {
		return err
	}
	if v.stage != nil {
		for _, a := range v.stage.alternates {
			groups.add(a.alias, a.handle)
		}
		v.stage.literals = groups
	}
	return v.scan(ctx, text, groups, "exact", hit)
}

// stagedClaim is claim without writing: the deny check and lookup read the
// store and the stage, and a new entry and its reservations are staged.
func (v *Vault) stagedClaim(ctx context.Context, in pending, create bool) (string, error) {
	blocked, err := in.denied(ctx, v.db)
	if err != nil {
		return "", err
	}
	if blocked {
		return "", ErrDenied
	}
	handle, err := v.stagedLookup(ctx, in.identity)
	if create && errors.Is(err, ErrUnknown) {
		handle, err = v.stageEntry(ctx, in)
	} else if err == nil && create && in.promotes() {
		err = v.stagePromotion(ctx, handle, in.exact.digest)
	}
	if err != nil {
		return "", err
	}
	s := v.stage
	start := len(s.order)
	for _, a := range in.aliases() {
		if err = v.stageAlias(ctx, a, handle); err != nil {
			return "", err
		}
	}
	for _, digest := range s.order[start:] {
		if digest == string(in.exact.digest) && s.exact[digest] == "" {
			if s.literals != nil {
				s.literals.add(in.exact, handle)
			} else {
				s.alternates = append(s.alternates, s.aliases[digest])
			}
		}
	}
	return handle, nil
}

func (v *Vault) stagePromotion(ctx context.Context, handle string, exact []byte) error {
	s := v.stage
	if s.promoted[handle] != nil {
		return nil
	}
	if e := s.entry(handle); e != nil {
		if !e.Contextual || !bytes.Equal(e.exact.digest, exact) {
			return nil
		}
		e.Contextual = false
	} else {
		found, err := v.exists(ctx, `SELECT EXISTS(SELECT 1 FROM entries
			WHERE token=? AND exact=? AND contextual=1 AND deleted IS NULL)`, handle, exact)
		if err != nil || !found {
			return err
		}
	}
	if s.promoted == nil {
		s.promoted = make(map[string][]byte)
	}
	s.promoted[handle] = exact
	return nil
}

func (s *stage) commitPromotions(ctx context.Context, tx *sql.Tx) error {
	for handle, exact := range s.promoted {
		if err := liveIn(ctx, tx, handle); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, promoteExact, handle, exact); err != nil {
			return err
		}
	}
	return nil
}

// stageAlias reserves a spelling the store and the stage do not hold yet.
func (v *Vault) stageAlias(ctx context.Context, a alias, handle string) error {
	s := v.stage
	if _, ok := s.aliases[string(a.digest)]; ok {
		return nil
	}
	held, err := v.exists(ctx, `SELECT EXISTS(SELECT 1 FROM aliases WHERE digest=?)`, a.digest)
	if err != nil || held {
		return err
	}
	s.aliases[string(a.digest)] = stagedAlias{handle: handle, alias: a}
	s.order = append(s.order, string(a.digest))
	return nil
}

// ResetStagedNotices discards provisional claims from request discovery.
// The final pass must claim them in delivery order, not discovery order.
func (v *Vault) ResetStagedNotices() {
	clear(v.stage.notices)
	v.stage.claimed = nil
}
