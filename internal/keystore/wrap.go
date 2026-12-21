package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"io"
)

// DataKey encrypts vault entries and is wrapped separately for each unlock method.
type DataKey [32]byte

// WrongKeyError covers wrong credentials and damaged envelopes alike.
type WrongKeyError struct{}

func (*WrongKeyError) Error() string { return "cannot authenticate wrapped data key" }

const domain = "igy:wrapped-data-key:v1"

func newGCM(key WrappingKey) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("initialize AES: %w", err)
	}
	return cipher.NewGCM(block)
}

// Wrap returns the nonce followed by the AES-256-GCM ciphertext and tag.
func Wrap(key WrappingKey, data DataKey, random io.Reader) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, fmt.Errorf("wrap data key: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = io.ReadFull(random, nonce); err != nil {
		return nil, fmt.Errorf("generate wrapping nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, data[:], []byte(domain)), nil
}

// Unwrap returns a data key only after authenticating the entire envelope.
func Unwrap(key WrappingKey, wrapped []byte) (DataKey, error) {
	aead, err := newGCM(key)
	if err != nil {
		return DataKey{}, fmt.Errorf("unwrap data key: %w", err)
	}
	n := aead.NonceSize()
	if len(wrapped) != n+len(DataKey{})+aead.Overhead() {
		return DataKey{}, &WrongKeyError{}
	}
	raw, err := aead.Open(nil, wrapped[:n], wrapped[n:], []byte(domain))
	if err != nil {
		return DataKey{}, &WrongKeyError{}
	}
	return DataKey(raw), nil
}
