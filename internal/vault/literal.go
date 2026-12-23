package vault

import (
	"context"
	"errors"
)

// ScanAliases matches only exact reservations, not typed or numeric
// projections. Originals are already in the engine's registered matcher.
func (v *Vault) ScanAliases(ctx context.Context, text string, hit func(Span, string)) error {
	groups, err := v.filters(ctx, `SELECT a.size,a.fingerprint,a.digest,a.token
		FROM aliases a JOIN entries e ON e.token=a.token
		WHERE a.digest<>e.exact AND a.digest<>e.lookup AND a.size<=?`, len(text))
	if err != nil {
		return err
	}
	if v.stage != nil {
		for _, a := range v.stage.alternates {
			groups.add(a.alias, a.handle)
		}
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
			s.alternates = append(s.alternates, s.aliases[digest])
		}
	}
	return handle, nil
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

// ReplayAliases starts a new pass when a later field reserved a spelling
// that an earlier field could have missed. Only the final pass owns notices.
func (v *Vault) ReplayAliases() bool {
	s := v.stage
	if s == nil || s.replayed == len(s.alternates) {
		return false
	}
	s.replayed = len(s.alternates)
	clear(s.notices)
	s.claimed = nil
	return true
}
