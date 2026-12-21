package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/sleepycroc/igy/internal/engine"
)

// Hook commands are separate processes. Never use payload identifiers as
// path components or persist either the original or the restored tool input.
func (r *Runtime) sessionDir(session engine.Session) string {
	key := sha256.Sum256([]byte(session))
	return filepath.Join(r.Home, "hooks", hex.EncodeToString(key[:]))
}

func (r *Runtime) firstPrompt(session engine.Session) (bool, error) {
	if session == "" {
		return true, nil
	}
	dir := r.sessionDir(session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	// The protocol has no token to pass to vault.FirstNotice.
	err := os.Mkdir(filepath.Join(dir, "protocol"), 0o700)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	return err == nil, err
}

func (r *Runtime) receipt(req Request) string {
	key := sha256.Sum256([]byte(req.CallID))
	return filepath.Join(r.sessionDir(req.Session), hex.EncodeToString(key[:]))
}

func (r *Runtime) restored(req Request) (string, error) {
	if req.Session == "" || req.CallID == "" {
		return "", nil
	}
	f, err := os.OpenFile(r.receipt(req), os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if r.LockReceipt == nil {
		return "", errors.Join(errInvalidEvent, f.Close())
	}
	if err = r.LockReceipt(f); err != nil {
		return "", errors.Join(err, f.Close())
	}
	data, err := io.ReadAll(f)
	if err != nil || len(data) == 0 {
		return "", errors.Join(err, f.Close())
	}
	r.result = f
	return string(data), nil
}

// publish makes a complete private file visible in one operation. Link
// provides exclusive creation for claims and backups, rename updates config.
func publish(path string, data []byte, replace bool) (err error) {
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".igy-*")
	if err != nil {
		return err
	}
	defer func() {
		if cleanup := os.Remove(f.Name()); !errors.Is(cleanup, os.ErrNotExist) {
			err = errors.Join(err, cleanup)
		}
	}()
	_, writeErr := f.Write(data)
	if err = errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if replace {
		return os.Rename(f.Name(), path)
	}
	return os.Link(f.Name(), path)
}
