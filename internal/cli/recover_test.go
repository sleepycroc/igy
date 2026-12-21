package cli_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestRecoveryKeepsKeyringUnlockableAcrossCommit(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockRestore)
	recovery := initialize(t)
	handle := success(t, "fake@example.org", "add")
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	header, err := vault.ReadHeader(t.Context(), cfg.Paths.VaultDB)
	require.NoError(t, err)
	current := keystore.OSKeyring{Service: "igy:" + header.ID}
	pending := keystore.OSKeyring{Service: current.Service + ":pending"}
	resolver := keystore.Resolver{LookupEnv: os.LookupEnv}
	old, err := resolver.Resolve(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, current.Store(old))
	require.NoError(t, os.Unsetenv("IGY_MASTER_KEY"))

	wrong := keystore.FormatRecovery(keystore.WrappingKey{})
	require.Error(t, execute(t, wrong, "recover").err)
	require.Contains(t, success(t, "", "list"), handle)
	success(t, recovery, "recover")
	next, err := (keystore.Resolver{Keyring: current}).Resolve(t.Context(), nil)
	require.NoError(t, err)
	require.NotEqual(t, old, next)
	_, err = pending.Load()
	require.ErrorIs(t, err, keyring.ErrNotFound)

	// Reconstruct a crash after SQLite committed but before OS promotion.
	require.NoError(t, pending.Store(next))
	require.NoError(t, current.Store(old))
	require.Contains(t, success(t, "", "list"), handle)
	master(t, 1)
	require.Error(t, execute(t, "", "list").err, "explicit override must not fall through to staging")
}
