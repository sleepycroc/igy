// Package keystore resolves vault wrapping keys and protects data keys.
// Supply crypto/rand.Reader to all randomness parameters in production.
package keystore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/zalando/go-keyring"
)

// WrappingKey is a master or recovery key, never the vault's data key.
type WrappingKey [32]byte

// NewWrappingKey generates an independent master or recovery key.
func NewWrappingKey(random io.Reader) (WrappingKey, error) {
	var key WrappingKey
	if _, err := io.ReadFull(random, key[:]); err != nil {
		return WrappingKey{}, fmt.Errorf("generate wrapping key: %w", err)
	}
	return key, nil
}

// ErrInvalidKey indicates a malformed credential, not an absent source.
var ErrInvalidKey = errors.New("expected a base64-encoded 32-byte key")

// UnavailableError means no master key could be obtained.
type UnavailableError struct {
	Cause error
}

func (*UnavailableError) Error() string   { return "master key unavailable" }
func (e *UnavailableError) Unwrap() error { return e.Cause }

// OSKeyring identifies one credential by a vault-specific service name.
type OSKeyring struct {
	Service string
}

const account = "master"

// Store writes or replaces the master key during setup or recovery only.
func (k OSKeyring) Store(key WrappingKey) error {
	if err := keyring.Set(k.Service, account, base64.StdEncoding.EncodeToString(key[:])); err != nil {
		return fmt.Errorf("store master key: %w", err)
	}
	return nil
}

// Load reads the encoded credential without creating a missing item.
func (k OSKeyring) Load() (string, error) {
	return keyring.Get(k.Service, account)
}

// Delete removes just this vault's credential.
func (k OSKeyring) Delete() error {
	if err := keyring.Delete(k.Service, account); err != nil {
		return fmt.Errorf("delete master key: %w", err)
	}
	return nil
}

// Keyring reads a single vault's encoded credential.
type Keyring interface {
	Load() (string, error)
}

// Resolver accepts os.LookupEnv, a vault keyring and a hidden-input callback.
// Omit individual sources to disable them, e.g. for passphrase-only setup.
type Resolver struct {
	LookupEnv func(string) (string, bool)
	Keyring   Keyring
	// ReadPassphrase transfers ownership of the buffer to Resolve, which clears it.
	ReadPassphrase func(context.Context) ([]byte, error)
}

// Resolve prefers an explicit environment override, then the OS store,
// then a passphrase when the vault supplies KDF parameters. A malformed
// credential is an error, never permission to select another source.
func (r Resolver) Resolve(ctx context.Context, params *Params) (WrappingKey, error) {
	if err := ctx.Err(); err != nil {
		return WrappingKey{}, err
	}
	if r.LookupEnv != nil {
		if value, ok := r.LookupEnv("IGY_MASTER_KEY"); ok {
			return decodeKey(value)
		}
	}
	var cause error
	if r.Keyring != nil {
		value, err := r.Keyring.Load()
		if err == nil {
			return decodeKey(value)
		}
		cause = err
	}
	if params == nil || r.ReadPassphrase == nil {
		return WrappingKey{}, &UnavailableError{Cause: cause}
	}
	passphrase, err := r.ReadPassphrase(ctx)
	defer clear(passphrase)
	if err != nil {
		return WrappingKey{}, &UnavailableError{Cause: errors.Join(cause, err)}
	}
	return params.Derive(passphrase)
}

func decodeKey(value string) (WrappingKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != len(WrappingKey{}) {
		return WrappingKey{}, ErrInvalidKey
	}
	return WrappingKey(raw), nil
}
