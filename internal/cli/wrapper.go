package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/sleepycroc/igy/internal/adapter"
)

// wrapperState reports whether invoking the harness by name reaches the
// `igy run` shim. A shell alias is invisible here, so it reports as off.
func wrapperState(h adapter.Harness) (string, error) {
	l, ok := h.(adapter.Launcher)
	if !ok {
		return "", nil
	}
	shim, err := l.Shim()
	if err != nil {
		return "", err
	}
	if shim == "" {
		return "; wrapper=unsupported on this OS", nil
	}
	installed, err := os.Stat(shim)
	if errors.Is(err, os.ErrNotExist) {
		return "; wrapper=off (no shim; run igy setup)", nil
	}
	if err != nil {
		return "", err
	}
	name := h.Profile().Name
	found, err := exec.LookPath(name)
	if err == nil {
		resolved, statErr := os.Stat(found)
		if statErr == nil && os.SameFile(installed, resolved) {
			return "; wrapper=on (" + name + " starts through igy run)", nil
		}
	}
	return "; wrapper=off (" + wrapperHint(shim, name) + ")", nil
}

func launcherHint(h adapter.Harness) (string, error) {
	l, ok := h.(adapter.Launcher)
	if !ok {
		return "", nil
	}
	shim, err := l.Shim()
	if err != nil || shim == "" {
		return "", err
	}
	return "; wrapper: " + wrapperHint(shim, h.Profile().Name), nil
}

func wrapperHint(shim, name string) string {
	return "put " + filepath.Dir(shim) + " first on PATH, or alias " + name + "='igy run " + name + "'"
}
