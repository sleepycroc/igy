package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter/omo"
)

func TestOmoSetupRoutesBuiltinProvidersAndRestoresUserFiles(t *testing.T) {
	omoEnv(t)
	dir := os.Getenv("OMO_CODING_AGENT_DIR")
	models := filepath.Join(dir, "models.json")
	extension := filepath.Join(dir, "extensions", "igy.js")
	const original = `{"providers":{"anthropic":{"apiKey":"fake"},"other":{"baseUrl":"https://example.invalid"}}}`
	require.NoError(t, os.WriteFile(models, []byte(original), 0o600))
	for range 2 {
		require.Contains(t, igy(t, "", "setup", "--harness", "omo"), "igy proxy --mode mask-only")
		require.FileExists(t, extension)
		data, err := os.ReadFile(models)
		require.NoError(t, err)
		require.JSONEq(t, `{"providers":{
			"anthropic":{"apiKey":"fake","baseUrl":"http://127.0.0.1:8080"},
			"openai":{"baseUrl":"http://127.0.0.1:8080/v1"},
			"other":{"baseUrl":"https://example.invalid"}}}`, string(data))
	}
	igy(t, "", "setup", "--harness", "omo", "--remove")
	assertContents(t, models, original)
	require.NoFileExists(t, extension)
}

func TestOmoSetupRefusesToRedirectACustomUpstream(t *testing.T) {
	omoEnv(t)
	dir := os.Getenv("OMO_CODING_AGENT_DIR")
	models := filepath.Join(dir, "models.json")
	const original = `{"providers":{"openai":{"baseUrl":"https://gateway.example.invalid"}}}`
	require.NoError(t, os.WriteFile(models, []byte(original), 0o600))
	root := NewRootCommand()
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"setup", "--harness", "omo"})
	require.ErrorIs(t, root.ExecuteContext(t.Context()), omo.ErrBaseURL)
	assertContents(t, models, original)
	require.NoFileExists(t, filepath.Join(dir, "extensions", "igy.js"))
}
