package scrub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
)

// Report labels never contain caller-controlled path components (including
// session IDs). The fingerprint distinguishes stores without printing them.
func storeLabel(kind, locator string) string {
	sum := sha256.Sum256([]byte(locator))
	return kind + " #" + hex.EncodeToString(sum[:8])
}

var (
	errStore = errors.New("store access or masking failed")
	errBusy  = errors.New("store is busy or locked")
)

func safeFailure(err error) error {
	for _, known := range []error{
		context.Canceled, context.DeadlineExceeded, ErrTarget, errSchema, errWAL, errRecord, errFile,
	} {
		if errors.Is(err, known) {
			return known
		}
	}
	if errors.Is(err, fs.ErrExist) {
		return errBusy
	}
	var code interface{ Code() int }
	if errors.As(err, &code) {
		switch code.Code() & 255 {
		case 5, 6:
			return errBusy
		}
	}
	return errStore
}

func (r *Report) failure(label string, err error) {
	r.Unscrubbed = append(r.Unscrubbed, label+": "+safeFailure(err).Error())
}
