package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
)

// Hook commands are separate processes. Never use payload identifiers as
// path components or persist either the original or the restored tool input.
func (r *Runtime) sessionDir(session engine.Session) string {
	key := sha256.Sum256([]byte(session))
	return filepath.Join(r.Home, "hooks", hex.EncodeToString(key[:]))
}

type delivery struct {
	lock                                  *os.File
	protocol, prepared, restored, pending string
}

// Hold the lock through the stdout write. A competing invocation must not
// consume a receipt or retry the same pending notices while delivery is open.
func (r *Runtime) begin(req Request, flow Flow) error {
	dir := r.sessionDir(req.Session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "prompt.lock")
	if flow == PreTool || flow == PostTool {
		path = r.receipt(req) + ".lock"
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	r.delivery.lock = f
	return r.Lock(f)
}

// Finish acknowledges only a complete, successful write of the original
// response, never a fallback denial. Abandon failed pre-tool reservations.
func (r *Runtime) Finish(delivered bool) (err error) {
	d := r.delivery
	if d.lock == nil {
		return nil
	}
	defer func() { err = errors.Join(err, d.lock.Close()) }()
	if !delivered {
		if d.prepared != "" {
			return os.Remove(d.prepared)
		}
		return nil
	}
	if d.protocol != "" {
		err = publish(d.protocol, nil, false)
	}
	for _, path := range []string{d.restored, d.pending} {
		if path != "" {
			err = errors.Join(err, os.Remove(path))
		}
	}
	return err
}

func (r *Runtime) firstPrompt(session engine.Session) (bool, error) {
	if session == "" {
		return true, nil
	}
	path := filepath.Join(r.sessionDir(session), "protocol")
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		r.delivery.protocol = path
		return true, nil
	}
	return false, err
}

func (r *Runtime) receipt(req Request) string {
	key := sha256.Sum256([]byte(req.CallID))
	return filepath.Join(r.sessionDir(req.Session), hex.EncodeToString(key[:]))
}

func (r *Runtime) restored(req Request) (string, error) {
	if req.Session == "" || req.CallID == "" {
		return "", nil
	}
	path := r.receipt(req)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	r.delivery.restored = path
	return string(data), nil
}

// Mask and Annotate atomically claim masked/info in the vault. Retain only
// these safe lines until delivery. Repeated warnings are regenerated, and
// neither raw input nor the replacement is stored in the retry file.
func (r *Runtime) pending(req Request, flow Flow, result engine.Result) ([]string, error) {
	if req.Session == "" {
		return result.Notices, nil
	}
	prefix := filepath.Join(r.sessionDir(req.Session), string(flow))
	if flow == PostTool {
		prefix = r.receipt(req)
	}
	digest := sha256.Sum256([]byte(result.Text))
	path := prefix + "." + hex.EncodeToString(digest[:]) + ".pending"
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var claimed []string
	if len(data) != 0 {
		claimed = strings.Split(string(data), "\n")
		r.delivery.pending = path
	}
	previous := len(claimed)
	lines := append([]string(nil), claimed...)
	for _, line := range result.Notices {
		if strings.HasPrefix(line, "[igy] masked:") || strings.HasPrefix(line, "[igy] token info:") {
			claimed = append(claimed, line)
		}
		lines = append(lines, line)
	}
	if len(claimed) != previous {
		if err = publish(path, []byte(strings.Join(claimed, "\n")), true); err != nil {
			return nil, err
		}
		r.delivery.pending = path
	}
	return lines, nil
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
