//go:build keychain

package keystore_test

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/keystore"
)

func TestMacKeychain(t *testing.T) {
	ring := keystore.OSKeyring{Service: "igy-test-" + rand.Text()}
	t.Logf("service=%s", ring.Service)
	key := keystore.WrappingKey{1, 2, 3}
	require.NoError(t, ring.Store(key))
	t.Cleanup(func() {
		require.NoError(t, ring.Delete())
		t.Log("deleted test credential")
	})
	r := keystore.Resolver{Keyring: ring}
	got, err := r.Resolve(t.Context(), nil)
	require.NoError(t, err)
	require.Equal(t, key, got)
	t.Log("stored and retrieved matching fake key")
}
