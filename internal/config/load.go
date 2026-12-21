package config

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Paths locates igy's files. Load creates Home but neither file.
type Paths struct {
	Home, VaultDB, ConfigFile string
}

// Config is a fully parsed snapshot of the local configuration.
type Config struct {
	Paths  Paths
	Proxy  Proxy
	Policy Policy
}

type system struct {
	getenv        func(string) string
	userConfigDir func() (string, error)
	mkdirAll      func(string, fs.FileMode) error
	readFile      func(string) ([]byte, error)
}

// Load resolves the igy home and reads its configuration. Callers must stop on error.
func Load(ctx context.Context) (Config, error) {
	return (system{os.Getenv, os.UserConfigDir, os.MkdirAll, os.ReadFile}).load(ctx)
}

func (s system) load(ctx context.Context) (Config, error) {
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	home := s.getenv("IGY_HOME")
	if home == "" {
		dir, err := s.userConfigDir()
		if err != nil {
			return Config{}, fmt.Errorf("resolve igy home: %w", err)
		}
		home = filepath.Join(dir, "igy")
	}
	if !filepath.IsAbs(home) {
		return Config{}, fmt.Errorf("igy home must be absolute: %w", fs.ErrInvalid)
	}
	home = filepath.Clean(home)
	if err := s.mkdirAll(home, 0o700); err != nil {
		return Config{}, fmt.Errorf("create igy home: %w", err)
	}
	paths := Paths{Home: home, VaultDB: filepath.Join(home, "vault.db"), ConfigFile: filepath.Join(home, "config.toml")}
	data, err := s.readFile(paths.ConfigFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return Config{}, fmt.Errorf("read igy config: %w", err)
		}
		data = nil
	}
	cfg, err := parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", paths.ConfigFile, err)
	}
	cfg.Paths = paths
	return cfg, nil
}
