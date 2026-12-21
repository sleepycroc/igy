package claude

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// ErrHooksDisabled refuses to claim hook protection the user switched off.
var ErrHooksDisabled = errors.New("claude settings set disableAllHooks, so igy hooks would never run; " +
	"remove it (or set it to false) and rerun igy setup")

// Problems lists settings that stop igy's hooks: the user settings igy manages
// and the project and local settings of the current directory. Managed policy
// settings are not inspected.
func (h Harness) Problems() ([]string, error) {
	paths, err := h.ConfigPaths()
	if err != nil {
		return nil, err
	}
	scopes := []string{paths[0]}
	if cwd, cwdErr := os.Getwd(); cwdErr == nil {
		scopes = append(scopes,
			filepath.Join(cwd, ".claude", "settings.json"), filepath.Join(cwd, ".claude", "settings.local.json"))
	}
	var problems []string
	for _, path := range scopes {
		data, readErr := os.ReadFile(path)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		disabled, parseErr := hooksDisabled(data)
		switch {
		case readErr != nil || parseErr != nil:
			problems = append(problems, "cannot read "+path)
		case disabled:
			problems = append(problems, "hooks off: disableAllHooks in "+path)
		}
	}
	return problems, nil
}

func hooksDisabled(data []byte) (bool, error) {
	var s struct {
		Disabled bool `json:"disableAllHooks"`
	}
	err := json.Unmarshal(data, &s)
	return s.Disabled, err
}
