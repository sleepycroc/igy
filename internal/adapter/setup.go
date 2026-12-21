package adapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/sleepycroc/igy/internal/config"
)

// ErrChanged protects edits made outside igy since setup.
var ErrChanged = errors.New("harness config changed; reconcile it with the igy backup before retrying")

// Routing binds setup and status to the same D39 decision.
func Routing(cfg config.Config, p Profile) (Route, error) {
	mode := ""
	switch p.Restore {
	case Hook:
		mode = "mask-only"
	case Proxy:
		mode = "restore"
	default:
		return Route{}, ErrDisconnected
	}
	return Route{BaseURL: "http://" + cfg.Proxy.Listen.String(), Command: "igy proxy --mode " + mode}, nil
}

// Setup uses one private recovery journal per harness. Serialize writers
// with the CLI setup lock. A partial install/remove is safe to retry.
type Setup struct {
	Harness Harness
	Route   Route
	Home    string
}

type backup struct {
	Original  File
	Installed [sha256.Size]byte
	Mode      os.FileMode
}

func (s Setup) journal() string {
	return filepath.Join(s.Home, s.Harness.Profile().Name+".igy-backup.json")
}

func (s Setup) load() ([]backup, error) {
	raw, err := os.ReadFile(s.journal())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var saved []backup
	if json.Unmarshal(raw, &saved) != nil || len(saved) == 0 {
		return nil, ErrChanged
	}
	return saved, nil
}

func snapshot(path string) (backup, error) {
	b := backup{Original: File{Path: path}}
	if !filepath.IsAbs(path) {
		return b, os.ErrInvalid
	}
	stat, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if !stat.Mode().IsRegular() {
		return b, os.ErrInvalid
	}
	b.Mode = stat.Mode().Perm()
	b.Original.Data, err = os.ReadFile(path)
	return b, err
}

// Connected checks the actual files, not merely the existence of a backup.
func (s Setup) Connected() (bool, error) {
	saved, err := s.load()
	if err != nil || saved == nil {
		return false, err
	}
	paths, err := s.Harness.ConfigPaths()
	if err != nil || len(paths) != len(saved) {
		return false, err
	}
	for i, path := range paths {
		current, readErr := snapshot(path)
		if readErr != nil {
			return false, readErr
		}
		data := current.Original.Data
		if path != saved[i].Original.Path || data == nil || sha256.Sum256(data) != saved[i].Installed {
			return false, nil
		}
		want, renderErr := s.Harness.Configure(saved[i].Original, s.Route)
		if renderErr != nil || !bytes.Equal(data, want) {
			return false, renderErr
		}
	}
	return true, nil
}

// Apply prepares every file before publishing any. Removal only restores a
// known installed image, never arbitrary paths or edits from the journal.
func (s Setup) Apply(ctx context.Context, remove, dryRun bool) error {
	p := s.Harness.Profile()
	if !remove && p.Restore == Hook && !p.canBlockTools() {
		return ErrDisconnected
	}
	saved, err := s.load()
	if err != nil || (remove && saved == nil) {
		return err
	}
	changes, err := s.prepare(saved, remove, dryRun)
	if err != nil || dryRun {
		return err
	}
	return s.commit(ctx, changes, remove)
}

func (s Setup) prepare(saved []backup, remove, dryRun bool) ([]backup, error) {
	paths, err := s.Harness.ConfigPaths()
	if err != nil {
		return nil, err
	}
	fresh := saved == nil
	if fresh {
		saved = make([]backup, len(paths))
	}
	if len(paths) == 0 || len(saved) != len(paths) {
		return nil, ErrChanged
	}
	changes := make([]backup, 0, len(paths))
	for i, path := range paths {
		current, readErr := snapshot(path)
		if readErr != nil {
			return nil, readErr
		}
		if fresh {
			saved[i] = current
		}
		next, planErr := s.plan(&saved[i], current, remove)
		if planErr != nil {
			return nil, planErr
		}
		if !same(current, next) {
			changes = append(changes, next)
		}
	}
	if fresh && !dryRun {
		return changes, s.save(saved)
	}
	return changes, nil
}

func (s Setup) save(saved []backup) error {
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	return publish(s.journal(), raw, false)
}

func (s Setup) commit(ctx context.Context, changes []backup, remove bool) error {
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := change.write(); err != nil {
			return err
		}
	}
	if remove {
		return os.Remove(s.journal())
	}
	return nil
}

func same(a, b backup) bool {
	x, y := a.Original.Data, b.Original.Data
	return (x == nil) == (y == nil) && bytes.Equal(x, y)
}

func (s Setup) plan(saved *backup, current backup, remove bool) (backup, error) {
	data := current.Original.Data
	installed := data != nil && sha256.Sum256(data) == saved.Installed
	if saved.Original.Path != current.Original.Path || (!installed && !same(current, *saved)) {
		return backup{}, ErrChanged
	}
	if remove {
		return *saved, nil
	}
	original := saved.Original
	original.Data = bytes.Clone(original.Data)
	rendered, err := s.Harness.Configure(original, s.Route)
	if err != nil {
		return backup{}, err
	}
	if rendered == nil {
		return backup{}, ErrDisconnected
	}
	digest := sha256.Sum256(rendered)
	if saved.Installed != [sha256.Size]byte{} && saved.Installed != digest {
		return backup{}, ErrChanged
	}
	saved.Installed = digest
	return backup{Original: File{Path: original.Path, Data: rendered}, Mode: 0o600}, nil
}

func (b backup) write() error {
	f := b.Original
	if f.Data == nil {
		return os.Remove(f.Path)
	}
	if err := publish(f.Path, f.Data, true); err != nil {
		return err
	}
	if b.Mode != 0o600 {
		return os.Chmod(f.Path, b.Mode.Perm())
	}
	return nil
}
