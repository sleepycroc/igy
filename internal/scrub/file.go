package scrub

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type rewrite struct {
	src, staged         *os.File
	info                os.FileInfo
	path, label         string
	modified, published bool
}

func (j job) jsonl(ctx context.Context, s target, r *Report) (err error) {
	path := s.path
	// This lock serializes igy writers, not harness appenders. An abandoned
	// lock is reported rather than stolen from a potentially live scrubber.
	lock, err := os.OpenFile(path+".igy-lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close(), os.Remove(lock.Name())) }()
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errFile
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	w := rewrite{src: f, info: info, path: path, label: s.label}
	defer func() {
		if w.published {
			r.Changed = append(r.Changed, s.label)
		}
		err = errors.Join(err, w.close())
	}()
	current, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) {
		return errFile
	}
	w.info = current
	// Read the same bounded snapshot twice under the writer lock. The
	// discovery pass returns original bytes and never publishes a record.
	err = j.engine.Prepare(ctx, func(discover func(string) error) error {
		scan := Options{Engine: j.engine, Offline: j.offline, reserve: discover}
		return w.scan(ctx, scan.replay(), &Report{})
	})
	if err != nil {
		return err
	}
	return w.scan(ctx, j, r)
}

func (w *rewrite) scan(ctx context.Context, j job, r *Report) (err error) {
	f, current := w.src, w.info
	// Never chase a moving EOF. A partial last record belongs to the appender.
	rd := bufio.NewReader(io.NewSectionReader(f, 0, current.Size()))
	var offset int64
	for line := 1; offset < current.Size(); line++ {
		if err = ctx.Err(); err != nil {
			return err
		}
		raw, readErr := rd.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		name := fmt.Sprintf("%s:%d", w.label, line)
		if errors.Is(readErr, io.EOF) && !j.offline {
			r.Deferred = append(r.Deferred, name+": incomplete line")
			break
		}
		result, maskErr := j.record(ctx, raw)
		if !j.offline && maskErr == nil && len(result) > len(raw) {
			// Tokens do not fit in place; redact to the same length instead.
			result, maskErr = j.redact(ctx, raw)
		}
		if errors.Is(maskErr, errRecord) {
			r.Unscrubbed = append(r.Unscrubbed, name+": invalid record")
			result = raw
		} else if maskErr != nil {
			return maskErr
		}
		if err = w.store(j, offset, raw, result); err != nil {
			return err
		}
		offset += int64(len(raw))
	}
	if !w.modified {
		return nil
	}
	return w.finish()
}

func (w *rewrite) store(j job, offset int64, raw, result []byte) error {
	changed := !bytes.Equal(raw, result)
	if changed && !w.modified {
		if err := w.prepare(j, offset); err != nil {
			return err
		}
	}
	if w.staged != nil {
		_, err := w.staged.Write(result)
		return err
	}
	if !changed {
		return nil
	}
	// Only the first snapshot's complete records reach this call in live mode.
	// WriteAt never changes EOF; a previously opened O_APPEND fd remains valid.
	padded := append(result[:len(result)-1:len(result)-1], bytes.Repeat([]byte{' '}, len(raw)-len(result))...)
	padded = append(padded, '\n')
	n, err := w.src.WriteAt(padded, offset)
	if n > 0 {
		w.published = true
	}
	return err
}

func (w *rewrite) prepare(j job, offset int64) error {
	if j.backup {
		if err := w.backup(); err != nil {
			return err
		}
	}
	if j.offline {
		var err error
		w.staged, err = os.CreateTemp(filepath.Dir(w.path), ".igy-rewrite-*")
		if err != nil {
			return err
		}
		if _, err = io.Copy(w.staged, io.NewSectionReader(w.src, 0, offset)); err != nil {
			return err
		}
	}
	w.modified = true
	return nil
}

func (w *rewrite) backup() (err error) {
	f, err := os.CreateTemp(filepath.Dir(w.path), filepath.Base(w.path)+".*.bak")
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			err = errors.Join(err, os.Remove(f.Name()))
		}
	}()
	if _, err = io.CopyN(f, io.NewSectionReader(w.src, 0, w.info.Size()), w.info.Size()); err != nil {
		return err
	}
	return f.Sync()
}

func (w *rewrite) finish() error {
	if w.staged == nil {
		return w.src.Sync()
	}
	if err := w.staged.Chmod(w.info.Mode().Perm()); err != nil {
		return err
	}
	if err := w.staged.Sync(); err != nil {
		return err
	}
	err := os.Rename(w.staged.Name(), w.path)
	w.published = err == nil
	return err
}

func (w *rewrite) close() error {
	err := w.src.Close()
	if w.staged == nil {
		return err
	}
	if w.published {
		return errors.Join(err, w.staged.Close())
	}
	rm := os.Remove(w.staged.Name())
	if errors.Is(rm, os.ErrNotExist) {
		rm = nil
	}
	return errors.Join(err, w.staged.Close(), rm)
}
