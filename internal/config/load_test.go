package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMissingFileCreatesPrivateDefaultHome(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sys := system{func(string) string { return "" }, func() (string, error) { return dir, nil }, os.MkdirAll, os.ReadFile}

	cfg, err := sys.load(t.Context())

	require.NoError(t, err)
	home := filepath.Join(dir, "igy")
	require.Equal(t, Paths{home, filepath.Join(home, "vault.db"), filepath.Join(home, "config.toml")}, cfg.Paths)
	info, err := os.Stat(home)
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o700), info.Mode().Perm())
	require.NoFileExists(t, cfg.Paths.VaultDB)
	require.NoFileExists(t, cfg.Paths.ConfigFile)
	require.Empty(t, cfg.Policy.AllowedPaths)
	require.Equal(t, "127.0.0.1:8080", cfg.Proxy.Listen.String())
	require.Equal(t, "https://api.anthropic.com", cfg.Proxy.AnthropicBaseURL.String())
	require.Equal(t, "https://api.openai.com", cfg.Proxy.OpenAIBaseURL.String())
}

func TestLoadReadsOverridesFromIGYHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("IGY_HOME", home)
	file := "policy.allowed_paths = [" + strconv.Quote(home+"/a/../private") + `]
[proxy]
listen = "[::1]:9017"
anthropic_base_url = "http://127.0.0.1:65535/anthropic"
openai_base_url = "https://gateway.example/openai"
`
	require.NoError(t, os.WriteFile(filepath.Join(home, "config.toml"), []byte(file), 0o600))

	cfg, err := Load(t.Context())

	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(home, "private")}, cfg.Policy.AllowedPaths)
	require.Equal(t, "[::1]:9017", cfg.Proxy.Listen.String())
	require.Equal(t, "http://127.0.0.1:65535/anthropic", cfg.Proxy.AnthropicBaseURL.String())
	require.Equal(t, "https://gateway.example/openai", cfg.Proxy.OpenAIBaseURL.String())
}

func TestInvalidFileNeverReturnsPartialPolicy(t *testing.T) {
	for name, invalid := range map[string]string{
		"unknown table":      "[extra]",
		"unknown key":        "policy.secret_file_patterns = ['*']",
		"misnamed section":   "Proxy.listen = '127.0.0.1:81'",
		"non-ASCII alias":    `proxy."liſten" = '127.0.0.1:81'`,
		"wrong type":         "proxy.listen = 8081",
		"malformed file":     "[proxy",
		"public listener":    "proxy.listen = '0.0.0.0:80'",
		"invalid upstream":   "proxy.openai_base_url = '/v1'",
		"upstream user info": "proxy.anthropic_base_url = 'https://fake@example.org'",
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("IGY_HOME", home)
			body := "policy.allowed_paths = [" + strconv.Quote(home) + "]\n" + invalid
			require.NoError(t, os.WriteFile(filepath.Join(home, "config.toml"), []byte(body), 0o600))

			cfg, err := Load(t.Context())

			require.ErrorIs(t, err, ErrInvalidConfig)
			require.Zero(t, cfg)
		})
	}
}

func TestInvalidUpstreamPortRejectsConfig(t *testing.T) {
	for _, key := range []string{"proxy.anthropic_base_url", "proxy.openai_base_url"} {
		for _, port := range []string{"0", "65536"} {
			t.Run(key+"/"+port, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("IGY_HOME", home)
				raw := "https://127.0.0.1:" + port + "/private-prefix"
				body := "policy.allowed_paths = [" + strconv.Quote(home) + "]\n" + key + " = " + strconv.Quote(raw)
				require.NoError(t, os.WriteFile(filepath.Join(home, "config.toml"), []byte(body), 0o600))

				cfg, err := Load(t.Context())

				require.ErrorIs(t, err, ErrInvalidConfig)
				require.ErrorContains(t, err, key)
				require.NotContains(t, err.Error(), raw)
				require.NotContains(t, err.Error(), strconv.Quote(port))
				require.Zero(t, cfg)
			})
		}
	}
}

func TestAllowedPathsRejectRelativeAndWrongTypes(t *testing.T) {
	for _, paths := range []string{`["/first", "../relative"]`, `"/scalar"`, `[42]`} {
		t.Run(paths, func(t *testing.T) {
			cfg, err := parse([]byte("policy.allowed_paths = " + paths))
			require.ErrorIs(t, err, ErrInvalidConfig)
			require.Zero(t, cfg)
		})
	}
}

func TestUnreadableFileStopsLoad(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	// Inject EACCES rather than relying on mode 000, which root can read.
	sys := system{
		getenv:   func(string) string { return home },
		mkdirAll: os.MkdirAll,
		readFile: func(path string) ([]byte, error) {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
		},
	}

	cfg, err := sys.load(t.Context())

	require.ErrorIs(t, err, fs.ErrPermission)
	require.Zero(t, cfg)
}
