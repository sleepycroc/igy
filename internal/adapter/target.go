package adapter

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// An empty ID denotes an absent leaf, never an unverified existing file.
type fileID struct {
	Device string
	Inode  uint64
}

type binding struct {
	Resolved  string
	Directory fileID
}

type target struct {
	root         *os.Root
	binding      binding
	name, staged string
	current      image
}

type image struct {
	Data []byte
	ID   fileID
	Mode os.FileMode
}

type change struct {
	target *target
	entry  *backup
	next   image
}

type installation struct {
	changes       []change
	saved         []backup
	fresh, remove bool
}

func (p installation) commit(ctx context.Context, s Setup) error {
	for _, c := range p.changes {
		id, err := c.target.stage(c.next)
		if err != nil {
			return err
		}
		if p.remove {
			c.entry.Restoring = &id
		} else {
			c.entry.Installed = id
			c.entry.Digest = sha256.Sum256(c.next.Data)
		}
	}
	if len(p.changes) != 0 {
		if err := s.save(p.saved, !p.fresh); err != nil {
			return err
		}
	}
	for _, c := range p.changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.target.apply(); err != nil {
			return err
		}
	}
	if p.remove {
		return os.Remove(s.journal())
	}
	if !p.saved[0].Installing {
		return nil
	}
	for i := range p.saved {
		p.saved[i].Installing = false
	}
	return s.save(p.saved, !p.fresh || len(p.changes) != 0)
}

func openTarget(path string, create, preview bool) (*target, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrChanged
	}
	parent := filepath.Dir(path)
	if create && !preview {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return nil, err
		}
	}
	t := &target{name: filepath.Base(path)}
	resolved, err := filepath.EvalSymlinks(parent)
	if create && preview && errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, errors.Join(ErrChanged, err)
	}
	t.binding.Resolved = filepath.Join(resolved, t.name)
	t.root, err = os.OpenRoot(resolved)
	if err != nil {
		return nil, errors.Join(ErrChanged, err)
	}
	if err = t.inspect(); err != nil {
		return nil, errors.Join(err, t.close())
	}
	return t, nil
}

func (t *target) inspect() (err error) {
	parent, err := t.root.Open(".")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	t.binding.Directory, err = identity(parent)
	if err != nil {
		return err
	}
	t.current, err = t.read()
	return err
}

func (t *target) read() (data image, err error) {
	info, err := t.root.Lstat(t.name)
	if errors.Is(err, os.ErrNotExist) {
		return image{}, nil
	}
	if err != nil {
		return image{}, err
	}
	if !info.Mode().IsRegular() {
		return image{}, ErrChanged
	}
	f, err := t.root.Open(t.name)
	if err != nil {
		return image{}, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return image{}, errors.Join(ErrChanged, err)
	}
	data.ID, err = identity(f)
	if err != nil {
		return image{}, err
	}
	data.Mode = actual.Mode().Perm()
	data.Data, err = io.ReadAll(f)
	return data, err
}

// Stage in the pinned directory so the journal can identify the exact inode
// before the atomic rename, even if the process exits between two files.
func (t *target) stage(next image) (id fileID, err error) {
	if next.Data == nil {
		return fileID{}, nil
	}
	name := ".igy-" + rand.Text()
	f, err := t.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fileID{}, err
	}
	t.staged = name
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err = f.Write(next.Data); err != nil {
		return fileID{}, err
	}
	if err = f.Chmod(next.Mode.Perm()); err != nil {
		return fileID{}, err
	}
	return identity(f)
}

func (t *target) apply() error {
	current, err := t.read()
	if err != nil || !current.matches(t.current) {
		return errors.Join(ErrChanged, err)
	}
	if t.staged == "" {
		return t.root.Remove(t.name)
	}
	if err = t.root.Rename(t.staged, t.name); err != nil {
		return err
	}
	t.staged = ""
	return nil
}

func (t *target) close() error {
	if t.root == nil {
		return nil
	}
	var err error
	if t.staged != "" {
		err = t.root.Remove(t.staged)
	}
	return errors.Join(err, t.root.Close())
}
