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

func (v *Vault) lookupKey(kind token.Type, value string) ([]byte, error) {
	norm, err := token.Normalize(kind, value)
	if err != nil {
		return nil, err
	}
	if norm == "" {
		return nil, ErrEmpty
	}
	return v.digest(string(kind), norm), nil
}

const byValue = `SELECT token,deleted IS NOT NULL FROM entries WHERE lookup=?`

func lookup(row *sql.Row) (string, error) {
	var handle string
	var deleted bool
	if err := row.Scan(&handle, &deleted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrUnknown
		}
		return "", err
	}
	if deleted {
		return handle, ErrDenied
	}
	return handle, nil
}

// Lookup returns the canonical token or ErrUnknown/ErrDenied.
func (v *Vault) Lookup(ctx context.Context, kind token.Type, value string) (string, error) {
	key, err := v.lookupKey(kind, value)
	if err != nil {
		return "", err
	}
	return lookup(v.db.QueryRowContext(ctx, byValue, key))
}

// GetOrCreate serializes the deny check, lookup and insert across processes.
// Existing entries retain the first spelling, label and provider.
func (v *Vault) GetOrCreate(ctx context.Context, in Entry) (string, error) {
	key, err := v.lookupKey(in.Type, in.Value)
	if err != nil {
		return "", err
	}
	var handle string
	err = transaction(ctx, v.db, func(tx *sql.Tx) error {
		var denied bool
		if e := tx.QueryRowContext(ctx, denyQuery, v.digest("deny", in.Value)).Scan(&denied); e != nil {
			return e
		}
		if denied {
			return ErrDenied
		}
		found, e := lookup(tx.QueryRowContext(ctx, byValue, key))
		if !errors.Is(e, ErrUnknown) {
			handle = found
			return e
		}
		handle, e = v.insert(ctx, tx, pending{Entry: in, key: key})
		return e
	})
	if err != nil {
		return "", err
	}
	return handle, nil
}

type pending struct {
	Entry
	key []byte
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
		t, err := token.Generate(in.Type, in.wireLabel(), v.opts.random())
		if err != nil {
			return "", err
		}
		handle := token.Format(t)
		nonce := make([]byte, v.aead.NonceSize())
		if _, err = io.ReadFull(v.opts.random(), nonce); err != nil {
			return "", err
		}
		sealed := v.aead.Seal(nonce, nonce, []byte(in.Value), []byte(handle))
		var stored string
		err = tx.QueryRowContext(ctx, `INSERT INTO entries(token,kind,lookup,sealed,provider,evidence,label,created)
			VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(token) DO NOTHING RETURNING token`,
			handle, in.Type, in.key, sealed, in.Provider, in.Evidence, in.Label, v.now()).Scan(&stored)
		if !errors.Is(err, sql.ErrNoRows) {
			return stored, err
		}
	}
	return "", ErrCollision
}

const selectCiphertext = `SELECT sealed FROM entries WHERE token=?`

// Resolve authenticates the original bytes against the exact token spelling.
func (v *Vault) Resolve(ctx context.Context, handle string) (Result, error) {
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
	n := v.aead.NonceSize()
	if len(sealed) < n {
		return Result{}, ErrIntegrity
	}
	value, err := v.aead.Open(nil, sealed[:n], sealed[n:], []byte(handle))
	if err != nil {
		return Result{}, ErrIntegrity
	}
	return Result{Status: Live, Value: string(value)}, nil
}
