package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Entry supplies the original spelling and non-sensitive metadata.
type Entry struct {
	Type                      token.Type
	Value                     string `json:"-"`
	Provider, Evidence, Label string
}

// Status distinguishes a missing token from a permanent tombstone.
type Status string

// Resolution states.
const (
	Unknown Status = "unknown"
	Deleted Status = "deleted"
	Live    Status = "live"
)

// Result carries a value only for a live token.
type Result struct {
	Status Status
	Value  string `json:"-"`
}

// Errors returned without including the supplied value.
var (
	ErrDenied    = errors.New("vault: deleted value")
	ErrEmpty     = errors.New("vault: empty normalized value")
	ErrCollision = errors.New("vault: token collision limit reached")
	ErrIntegrity = errors.New("vault: cannot authenticate entry")
	ErrUnknown   = errors.New("vault: unknown token")
)

func (v *Vault) digest(domain, value string) []byte {
	mac := hmac.New(sha256.New, v.index)
	_, _ = mac.Write([]byte(domain + "\x00" + value)) // hash.Hash.Write is infallible.
	return mac.Sum(nil)
}

// GetOrCreate creates originals but never registers a later spelling.
// Existing entries retain the first spelling, label and provider.
func (v *Vault) GetOrCreate(ctx context.Context, in Entry) (string, error) {
	return v.claim(ctx, in, createEntry)
}

// Register validates a user's explicit addition without changing automatic
// catalog claims. Check the resolved owner in the reservation transaction:
// an original, including a repeated original, is not an added spelling.
func (v *Vault) Register(ctx context.Context, in Entry) (string, error) {
	if v.stage != nil {
		return "", errStaged
	}
	return v.claim(ctx, in, registerEntry)
}

type claimMode uint8

const (
	lookupEntry claimMode = iota
	createEntry
	registerEntry
)

// Lookup identifies an owner without reserving the supplied bytes.
func (v *Vault) Lookup(ctx context.Context, kind token.Type, value string) (string, error) {
	return v.claim(ctx, Entry{Type: kind, Value: value}, lookupEntry)
}

func (v *Vault) claim(ctx context.Context, in Entry, mode claimMode) (string, error) {
	id, err := v.identify(in.Type, in.Value)
	if err != nil {
		return "", err
	}
	if v.stage != nil {
		return v.stagedClaim(ctx, pending{Entry: in, identity: id}, mode != lookupEntry)
	}
	var handle string
	err = v.write(ctx, func(tx *sql.Tx) error {
		blocked, e := id.denied(ctx, tx)
		if e != nil {
			return e
		}
		if blocked {
			return ErrDenied
		}
		found, e := id.lookup(ctx, tx)
		if mode != lookupEntry && errors.Is(e, ErrUnknown) {
			found, e = v.insert(ctx, tx, pending{Entry: in, identity: id})
			if e == nil {
				e = id.reserve(ctx, tx, found)
			}
		} else if e == nil && mode != lookupEntry {
			e = (pending{Entry: in, identity: id}).reuse(ctx, tx, found, mode)
		}
		handle = found
		return e
	})
	if err != nil {
		return "", err
	}
	return handle, nil
}

func (in pending) reuse(ctx context.Context, tx *sql.Tx, handle string, mode claimMode) error {
	// Only a classification of the original bytes can strengthen the
	// catalog's credential policy. Never reserve a detector's variant.
	if mode != registerEntry && in.Type != token.KEY && in.Type != token.PW {
		return nil
	}
	var original bool
	const check = `SELECT exact=? FROM entries WHERE token=?`
	if err := tx.QueryRowContext(ctx, check, in.exact.digest, handle).Scan(&original); err != nil {
		return err
	}
	if mode != registerEntry {
		if original {
			return recordClass(ctx, tx, handle, in.Type)
		}
		return nil
	}
	if !original && !eligibleSpelling(in.Value) {
		return ErrUnsafeAlias
	}
	if err := in.reserve(ctx, tx, handle); err != nil {
		return err
	}
	if in.Type == token.KEY || in.Type == token.PW {
		if err := recordClass(ctx, tx, handle, in.Type); err != nil {
			return err
		}
	}
	if original {
		return nil
	}
	mark := 1
	if strings.Contains(in.Value, " ") {
		mark = 2
	}
	const markSpelling = `UPDATE aliases SET explicit=? WHERE digest=? AND token=?`
	_, err := tx.ExecContext(ctx, markSpelling, mark, in.exact.digest, handle)
	return err
}

type pending struct {
	Entry
	identity
}

func (in Entry) wireLabel() string {
	label := strings.ToLower(strings.Join(strings.Fields(in.Label), "_"))
	if label == "" && in.Type == token.KEY {
		label = strings.ToLower(in.Provider)
	}
	if len(label) > token.MaxLabelLen || strings.ContainsFunc(label, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
	}) {
		return ""
	}
	return label
}

func (v *Vault) insert(ctx context.Context, tx *sql.Tx, in pending) (string, error) {
	for range 32 {
		e, err := v.seal(in)
		if err != nil {
			return "", err
		}
		stored, err := e.store(ctx, tx)
		if err != nil || stored {
			return e.handle, err
		}
	}
	return "", ErrCollision
}

// sealedEntry is a new entry ready to store under a freshly generated token.
type sealedEntry struct {
	handle string
	sealed []byte
	pending
	created int64
}

// seal generates a token and seals the value to it. Generation is
// serialized because the injected random reader need not be safe for
// concurrent use.
func (v *Vault) seal(in pending) (sealedEntry, error) {
	v.gen.Lock()
	defer v.gen.Unlock()
	t, err := token.Generate(in.Type, in.wireLabel(), v.opts.random())
	if err != nil {
		return sealedEntry{}, err
	}
	handle := token.Format(t)
	nonce := make([]byte, v.aead.NonceSize())
	if _, err = io.ReadFull(v.opts.random(), nonce); err != nil {
		return sealedEntry{}, err
	}
	sealed := v.aead.Seal(nonce, nonce, []byte(in.Value), []byte(handle))
	return sealedEntry{pending: in, handle: handle, sealed: sealed, created: v.now()}, nil
}

// store inserts the entry and its original forms, reporting false when its
// token is already taken.
func (e sealedEntry) store(ctx context.Context, tx *sql.Tx) (bool, error) {
	var stored string
	err := tx.QueryRowContext(ctx, `INSERT INTO entries
		(token,kind,lookup,exact,sealed,provider,evidence,label,created)
		VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(token) DO NOTHING RETURNING token`,
		e.handle, e.Type, e.typed.digest, e.exact.digest, e.sealed,
		e.Provider, e.Evidence, e.Label, e.created).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Only originals participate in deletion cascades, never later
	// aliases. Index their strict forms without storing the spellings.
	for _, digest := range e.forms {
		_, err = tx.ExecContext(ctx, `INSERT INTO original_forms(digest,token) VALUES(?,?)`, digest, stored)
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

const selectCiphertext = `SELECT sealed FROM entries WHERE token=?`

// Resolve authenticates the original bytes against the exact token spelling.
func (v *Vault) Resolve(ctx context.Context, handle string) (Result, error) {
	if e := v.stage.entry(handle); e != nil {
		return Result{Status: Live, Value: e.Value}, nil
	}
	return v.resolve(v.db.QueryRowContext(ctx, selectCiphertext, handle), handle)
}

func (v *Vault) resolve(row *sql.Row, handle string) (Result, error) {
	var sealed []byte
	if err := row.Scan(&sealed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Result{Status: Unknown}, nil
		}
		return Result{}, err
	}
	if sealed == nil {
		return Result{Status: Deleted}, nil
	}
	value, err := v.open(sealed, handle)
	if err != nil {
		return Result{}, err
	}
	return Result{Status: Live, Value: value}, nil
}

func (v *Vault) open(sealed []byte, handle string) (string, error) {
	n := v.aead.NonceSize()
	if len(sealed) < n {
		return "", ErrIntegrity
	}
	value, err := v.aead.Open(nil, sealed[:n], sealed[n:], []byte(handle))
	if err != nil {
		return "", ErrIntegrity
	}
	return string(value), nil
}
