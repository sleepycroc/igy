package vault

import (
	"context"
	"database/sql"
	"errors"

	"github.com/sleepycroc/igy/internal/token"
)

// ErrConflict reports that the store changed after staging in a way the
// staged writes depend on (the value was registered or deleted by another
// process); the caller should stage its work again.
var ErrConflict = errors.New("vault: staged writes conflict with the store")

var errStaged = errors.New("vault: operation unavailable on a staged vault")

// stage holds the writes of one staged vault in memory. Reads of that vault
// see them; the store sees nothing until Commit.
type stage struct {
	entries  []sealedEntry
	byHandle map[string]int
	exact    map[string]string
	aliases  map[string]stagedAlias
	numbers  map[string]string
	classes  map[string]token.Type
	order    []string
	touches  []stagedTouch
	notices  map[Notice]bool
	claimed  []Notice
}

type stagedAlias struct {
	handle string
	alias
}

type stagedTouch struct {
	handle string
	event  Usage
	at     int64
}

// Staged returns a vault for one unit of work, such as masking a request.
// It reads the store without a transaction and keeps its writes in memory,
// visible to its own reads, so it never holds a lock while the caller works.
// Commit applies the writes in one short transaction; dropping the vault
// discards them.
func (v *Vault) Staged() *Vault {
	staged := *v
	staged.stage = &stage{
		byHandle: make(map[string]int), exact: make(map[string]string), numbers: make(map[string]string),
		aliases: make(map[string]stagedAlias), notices: make(map[Notice]bool),
		classes: make(map[string]token.Type),
	}
	return &staged
}

func (s *stage) entry(handle string) *sealedEntry {
	if s == nil {
		return nil
	}
	if i, ok := s.byHandle[handle]; ok {
		return &s.entries[i]
	}
	return nil
}

// write runs fn in its own transaction. A staged vault offers only the
// operations it can stage.
func (v *Vault) write(ctx context.Context, fn func(*sql.Tx) error) error {
	if v.stage != nil {
		return errStaged
	}
	return transaction(ctx, v.db, fn)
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
	if err == nil && create && (in.Type == token.KEY || in.Type == token.PW) {
		return handle, v.stageClass(ctx, handle, in)
	}
	if err == nil && create && in.number != nil {
		// #49's second pass can use a detected numeric form in this
		// request only. It is never part of the commit.
		v.stage.numbers[string(in.number.digest)] = handle
	}
	if !create || !errors.Is(err, ErrUnknown) {
		return handle, err
	}
	handle, err = v.stageEntry(ctx, in)
	if err != nil {
		return "", err
	}
	for _, a := range in.aliases() {
		if err = v.stageAlias(ctx, a, handle); err != nil {
			return "", err
		}
	}
	return handle, nil
}

func (v *Vault) stageClass(ctx context.Context, handle string, in pending) error {
	t, err := token.Parse(handle)
	if err != nil || t.Type() == token.KEY || t.Type() == in.Type || v.stage.classes[handle] == token.KEY {
		return err
	}
	r, err := v.Resolve(ctx, handle)
	if err == nil && r.Status == Live && r.Value == in.Value {
		v.stage.classes[handle] = in.Type
	}
	return err
}

// stagedLookup is identity.lookup over the stage and the store, keeping its
// preference for the exact spelling.
func (v *Vault) stagedLookup(ctx context.Context, id identity) (string, error) {
	s := v.stage
	if id.password {
		if handle, ok := s.exact[string(id.exact.digest)]; ok {
			return handle, nil
		}
		return id.lookup(ctx, v.db)
	}
	for _, digest := range [][]byte{id.exact.digest, id.typed.digest} {
		if a, ok := s.aliases[string(digest)]; ok {
			return a.handle, nil
		}
		var handle string
		err := v.db.QueryRowContext(ctx, `SELECT token FROM aliases WHERE digest=?`, digest).Scan(&handle)
		if err == nil {
			return handle, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
	}
	return "", ErrUnknown
}

func (v *Vault) stageEntry(ctx context.Context, in pending) (string, error) {
	s := v.stage
	for range 32 {
		e, err := v.seal(in)
		if err != nil {
			return "", err
		}
		taken, err := v.exists(ctx, `SELECT EXISTS(SELECT 1 FROM entries WHERE token=?)`, e.handle)
		if err != nil {
			return "", err
		}
		if _, staged := s.byHandle[e.handle]; taken || staged {
			continue
		}
		s.byHandle[e.handle] = len(s.entries)
		s.entries = append(s.entries, e)
		s.exact[string(in.exact.digest)] = e.handle
		return e.handle, nil
	}
	return "", ErrCollision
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

func (v *Vault) exists(ctx context.Context, query string, args ...any) (bool, error) {
	var found bool
	err := v.db.QueryRowContext(ctx, query, args...).Scan(&found)
	return found, err
}

func (v *Vault) live(ctx context.Context, handle string) (bool, error) {
	if v.stage.entry(handle) != nil {
		return true, nil
	}
	return v.exists(ctx, `SELECT EXISTS(SELECT 1 FROM entries WHERE token=? AND deleted IS NULL)`, handle)
}

func (v *Vault) stageTouch(ctx context.Context, handle string, event Usage) error {
	switch event {
	case UserInput, AIOutput:
	default:
		return ErrUsage
	}
	found, err := v.live(ctx, handle)
	if err != nil {
		return err
	}
	if !found {
		return ErrUnknown
	}
	v.stage.touches = append(v.stage.touches, stagedTouch{handle, event, v.now()})
	return nil
}

func (v *Vault) stageNotice(ctx context.Context, n Notice) (bool, error) {
	s := v.stage
	if s.notices[n] {
		return false, nil
	}
	shown, err := v.exists(ctx, `SELECT EXISTS(SELECT 1 FROM notices WHERE session=? AND token=? AND kind=?)`,
		n.Session, n.Token, n.Kind)
	if err != nil || shown {
		return false, err
	}
	s.notices[n] = true
	s.claimed = append(s.claimed, n)
	return true, nil
}

// metadata lists the staged entries, which List shows after the store's.
func (s *stage) metadata() []Metadata {
	if s == nil {
		return nil
	}
	list := make([]Metadata, 0, len(s.entries))
	for _, e := range s.entries {
		list = append(list, Metadata{
			Token: e.handle, Type: e.Type, Provider: e.Provider, Evidence: e.Evidence, Label: e.Label,
			Created:    timestamp(sql.NullInt64{Int64: e.created, Valid: true}),
			Credential: s.classes[e.handle],
		})
	}
	return list
}

// Commit applies the staged writes in one short transaction, after checking
// that each still holds: a staged entry's value is neither denied nor
// registered meanwhile, and every token it reserves for or touches is still
// live. Otherwise nothing is written and Commit returns ErrConflict. A
// vault that staged nothing commits without a transaction.
func (v *Vault) Commit(ctx context.Context) error {
	s := v.stage
	if len(s.entries)+len(s.order)+len(s.touches)+len(s.claimed)+len(s.classes) == 0 {
		return nil
	}
	return transaction(ctx, v.db, func(tx *sql.Tx) error {
		for _, e := range s.entries {
			if err := e.commit(ctx, tx); err != nil {
				return err
			}
		}
		if err := s.commitAliases(ctx, tx); err != nil {
			return err
		}
		if err := s.commitTouches(ctx, tx); err != nil {
			return err
		}
		for _, n := range s.claimed {
			if _, err := tx.ExecContext(ctx, `INSERT INTO notices VALUES(?,?,?) ON CONFLICT DO NOTHING`,
				n.Session, n.Token, n.Kind); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *stage) commitAliases(ctx context.Context, tx *sql.Tx) error {
	for handle, kind := range s.classes {
		if err := liveIn(ctx, tx, handle); err != nil {
			return err
		}
		if err := recordClass(ctx, tx, handle, kind); err != nil {
			return err
		}
	}
	for _, digest := range s.order {
		a := s.aliases[digest]
		if err := liveIn(ctx, tx, a.handle); err != nil {
			return err
		}
		if err := a.reserve(ctx, tx, a.handle); err != nil {
			return err
		}
	}
	return nil
}

func (s *stage) commitTouches(ctx context.Context, tx *sql.Tx) error {
	for _, t := range s.touches {
		err := updated(tx.QueryRowContext(ctx, touchUpdate, t.event, t.at, t.handle))
		if errors.Is(err, ErrUnknown) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (e sealedEntry) commit(ctx context.Context, tx *sql.Tx) error {
	blocked, err := e.denied(ctx, tx)
	if err != nil || blocked {
		return errors.Join(err, conflictIf(blocked))
	}
	if _, err = e.lookup(ctx, tx); !errors.Is(err, ErrUnknown) {
		return errors.Join(ErrConflict, err)
	}
	stored, err := e.store(ctx, tx)
	if err != nil || stored {
		return err
	}
	return ErrConflict
}

func conflictIf(found bool) error {
	if found {
		return ErrConflict
	}
	return nil
}

func liveIn(ctx context.Context, tx *sql.Tx, handle string) error {
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM entries WHERE token=? AND deleted IS NULL)`,
		handle).Scan(&found)
	if err == nil && !found {
		return ErrConflict
	}
	return err
}

// credential is CredentialClass's answer from the stage, if any.
func (s *stage) credential(handle string, key, pw []byte) token.Type {
	if s == nil {
		return ""
	}
	if a, ok := s.aliases[string(key)]; s.classes[handle] == token.KEY || ok && a.handle == handle {
		return token.KEY
	}
	if a, ok := s.aliases[string(pw)]; s.classes[handle] == token.PW || ok && a.handle == handle {
		return token.PW
	}
	return ""
}
