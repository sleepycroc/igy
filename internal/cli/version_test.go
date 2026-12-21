package cli_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/cli"
)

func TestVersionPrintsDevelopmentVersionByDefault(t *testing.T) {
	t.Parallel()
	var stdout bytes.Buffer
	root := cli.NewRootCommand()
	root.SetArgs([]string{"version"})
	root.SetOut(&stdout)

	err := root.ExecuteContext(t.Context())

	require.NoError(t, err)
	require.Equal(t, "dev\n", stdout.String())
}
