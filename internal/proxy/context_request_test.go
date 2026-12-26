package proxy

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/vault"
)

// DocumentFixture pairs the document test's engine with its backing store.
type DocumentFixture struct {
	Engine *engine.Engine
	Vault  *vault.Vault
}

// MaskChat runs the production request walk without a transport. The
// caller inspects the stage instead of committing it.
func (s DocumentFixture) MaskChat(t *testing.T, mode Mode, body string) string {
	t.Helper()
	x := exchange{handler: &handler{engine: s.Engine, mode: mode}, path: chat}
	_, masked, err := x.maskRequest(t.Context(), s.Vault, nil, []byte(body))
	require.NoError(t, err)
	return string(masked)
}
