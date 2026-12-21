package cli

import (
	"bytes"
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
	genuine, err := isLauncher(h, shim)
	if err != nil {
		return "", err
	}
	if !genuine {
		return "; wrapper=changed (" + shim + " is not the igy launcher; rerun igy setup)", nil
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

// isLauncher compares the file with the shim the harness renders; PATH
// identity alone cannot tell igy's launcher from a replacement.
func isLauncher(h adapter.Harness, shim string) (bool, error) {
	want, err := h.Configure(adapter.File{Path: shim}, adapter.Route{})
	if err != nil {
		return false, err
	}
	got, err := os.ReadFile(shim)
	return err == nil && bytes.Equal(got, want), err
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
