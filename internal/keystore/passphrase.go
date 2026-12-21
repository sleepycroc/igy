package keystore

import (
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

// Params is the public Argon2id header the vault persists with the wrapped key.
type Params struct {
	Salt      [16]byte
	MemoryKiB uint32
	Passes    uint32
	Threads   uint8
}

// NewParams uses the memory-constrained profile from RFC 9106 section 4.
func NewParams(random io.Reader) (Params, error) {
	p := Params{MemoryKiB: 64 * 1024, Passes: 3, Threads: 4}
	if _, err := io.ReadFull(random, p.Salt[:]); err != nil {
		return Params{}, fmt.Errorf("generate Argon2id salt: %w", err)
	}
	return p, nil
}

// ErrInvalidParams rejects unsafe or unsupported vault header costs.
var ErrInvalidParams = errors.New("invalid Argon2id parameters")

// Derive preserves the passphrase bytes exactly. Bound unauthenticated
// header costs before allocating memory or starting Argon2 workers.
func (p Params) Derive(passphrase []byte) (WrappingKey, error) {
	if len(passphrase) == 0 {
		return WrappingKey{}, &UnavailableError{}
	}
	if p.MemoryKiB < 64*1024 || p.MemoryKiB > 256*1024 ||
		p.Passes < 3 || p.Passes > 10 || p.Threads < 1 || p.Threads > 16 {
		return WrappingKey{}, ErrInvalidParams
	}
	key := argon2.IDKey(passphrase, p.Salt[:], p.Passes, p.MemoryKiB, p.Threads, 32)
	return WrappingKey(key), nil
}
