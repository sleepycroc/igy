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

// ErrChanged protects edits and redirected targets since setup.
var ErrChanged = errors.New("harness config or target identity changed; restore the original target and retry")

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
	Restoring  *fileID
	Path       string
	Target     binding
	Installed  fileID
	Original   image
	Digest     [sha256.Size]byte
	Installing bool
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

func (s Setup) save(saved []backup, replace bool) error {
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	return publish(s.journal(), raw, replace)
}

func (a image) matches(b image) bool {
	return a.ID == b.ID && bytes.Equal(a.Data, b.Data)
}

func (b backup) installed(current image) bool {
	return current.Data != nil && current.ID == b.Installed && sha256.Sum256(current.Data) == b.Digest
}

func (b backup) original(current image) bool {
	if b.Original.matches(current) {
		return true
	}
	return b.Restoring != nil && *b.Restoring == current.ID && bytes.Equal(b.Original.Data, current.Data)
}

func (s Setup) render(b backup) ([]byte, error) {
	file := File{Path: b.Path, Data: bytes.Clone(b.Original.Data)}
	data, err := s.Harness.Configure(file, s.Route)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrDisconnected
	}
	return data, nil
}

// Connected verifies both physical identity and the current routing configuration.
func (s Setup) Connected() (bool, error) {
	saved, err := s.load()
	if err != nil || saved == nil {
		return false, err
	}
	paths, err := s.Harness.ConfigPaths()
	if err != nil || len(paths) != len(saved) {
		return false, err
	}
	for i, b := range saved {
		t, openErr := openTarget(paths[i], false, false)
		if errors.Is(openErr, ErrChanged) {
			return false, nil
		}
		if openErr != nil {
			return false, openErr
		}
		if err = t.close(); err != nil {
			return false, err
		}
		if b.Path != paths[i] || b.Target != t.binding || !b.installed(t.current) {
			return false, nil
		}
		want, renderErr := s.render(b)
		if renderErr != nil || !bytes.Equal(t.current.Data, want) {
			return false, renderErr
		}
	}
	return true, nil
}

// Apply pins and validates every target before staging any private data.
func (s Setup) Apply(ctx context.Context, remove, dryRun bool) error {
	p := s.Harness.Profile()
	if !remove && p.Restore == Hook && !p.canBlockTools() {
		return ErrDisconnected
	}
	saved, err := s.load()
	if err != nil || (remove && saved == nil) {
		return err
	}
	plan := installation{saved: saved, fresh: saved == nil, remove: remove}
	return plan.run(ctx, s, dryRun)
}

func (plan installation) run(ctx context.Context, s Setup, dryRun bool) (err error) {
	paths, err := s.Harness.ConfigPaths()
	if err != nil {
		return err
	}
	if plan.fresh {
		plan.saved = make([]backup, len(paths))
	}
	if len(paths) == 0 || len(plan.saved) != len(paths) {
		return ErrChanged
	}
	plan.changes = make([]change, 0, len(paths))
	for i, path := range paths {
		t, openErr := openTarget(path, plan.fresh, dryRun)
		if openErr != nil {
			return openErr
		}
		defer func() { err = errors.Join(err, t.close()) }()
		if plan.fresh {
			plan.saved[i] = backup{
				Path: path, Target: t.binding, Original: t.current, Installing: true,
				Installed: t.current.ID, Digest: sha256.Sum256(t.current.Data),
			}
		}
		b := &plan.saved[i]
		if b.Path != path || b.Target != t.binding {
			return ErrChanged
		}
		next, planErr := s.plan(*b, t.current, plan.remove)
		if planErr != nil {
			return planErr
		}
		if (next.Data == nil) != (t.current.Data == nil) || !bytes.Equal(next.Data, t.current.Data) {
			plan.changes = append(plan.changes, change{t, b, next})
		}
	}
	if dryRun {
		return nil
	}
	return plan.commit(ctx, s)
}

func (s Setup) plan(b backup, current image, remove bool) (image, error) {
	installed := b.installed(current)
	pending := b.Installing || remove && b.Restoring != nil
	if !installed && (!pending || !b.original(current)) {
		return image{}, ErrChanged
	}
	if remove {
		return b.Original, nil
	}
	if b.Restoring != nil {
		return image{}, ErrChanged
	}
	rendered, err := s.render(b)
	if err != nil {
		return image{}, err
	}
	if !b.Installing && sha256.Sum256(rendered) != b.Digest {
		return image{}, ErrChanged
	}
	mode := os.FileMode(0o600)
	if bytes.HasPrefix(rendered, []byte("#!")) {
		// A rendered script is a launcher shim and must stay executable.
		mode = 0o700
	}
	return image{Data: rendered, Mode: mode}, nil
}
