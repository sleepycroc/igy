package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

const (
	formatted = "010-1234-5678"
	compact   = "01012345678"
)

func TestCredentialClassReadsOnlyAcceptedAliasesAcrossConnections(t *testing.T) {
	v, path := create(t, Options{})
	ctx := t.Context()
	const value = "agent@example.invalid"
	h := add(t, v, Entry{Type: token.EMAIL, Value: value})
	other := add(t, v, Entry{Type: token.EMAIL, Value: "other@example.invalid"})
	reader, err := (Options{}).Open(ctx, path, fakeKeys().Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	_, err = reader.db.ExecContext(ctx, "PRAGMA query_only=ON")
	require.NoError(t, err)

	check := func(handle string, want token.Type) {
		t.Helper()
		got, readErr := reader.CredentialClass(ctx, handle, value)
		require.NoError(t, readErr)
		require.Equal(t, want, got)
		list, readErr := reader.List(ctx)
		require.NoError(t, readErr)
		for _, entry := range list {
			if entry.Token == handle {
				require.Equal(t, want, entry.Credential)
			}
		}
	}
	check(h, "")
	require.Equal(t, h, add(t, v, Entry{Type: token.PW, Value: value}))
	check(h, token.PW)
	require.Equal(t, h, add(t, v, Entry{Type: token.KEY, Value: value}))
	check(h, token.KEY)
	check(other, "")
	require.NoError(t, v.Delete(ctx, h))
	check(h, "")
}

func TestGateAlias(t *testing.T) {
	t.Run("retarget", func(t *testing.T) {
		ctx := t.Context()
		v, path := create(t, Options{})
		other, err := (Options{}).Open(ctx, path, fakeKeys().Master)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, other.Close()) })
		first := add(t, v, Entry{Type: token.PHONE, Value: formatted})
		phone := Entry{Type: token.PHONE, Value: "0101234-5678"}
		claimed, err := other.Register(ctx, phone)
		require.NoError(t, err)
		require.Equal(t, first, claimed)
		key := add(t, v, Entry{Type: token.KEY, Value: phone.Value})
		require.Equal(t, first, add(t, other, phone))
		require.Equal(t, first, key)
		got, err := v.Lookup(ctx, token.PHONE, compact)
		require.NoError(t, err)
		require.Equal(t, first, got)
		list, err := other.List(ctx)
		require.NoError(t, err)
		require.Len(t, list, 1)
		require.Equal(t, token.PHONE, list[0].Type)
		r, err := other.Resolve(ctx, key)
		require.NoError(t, err)
		require.Equal(t, Result{Status: Live, Value: formatted}, r)
	})
	t.Run("reenter", func(t *testing.T) {
		v, _ := create(t, Options{})
		first := add(t, v, Entry{Type: token.PHONE, Value: formatted})
		require.Equal(t, first, add(t, v, Entry{Type: token.PHONE, Value: compact}))
		require.NoError(t, v.Delete(t.Context(), first))
		requireBlocked(t, v, Entry{Type: token.KEY, Value: compact})
		// This international spelling was never registered. Only the
		// fallback PHONE digest can recognize it under a KEY request.
		const international = "+82 10-1234-5678"
		blocked, err := v.Denied(t.Context(), token.KEY, international)
		require.NoError(t, err)
		require.True(t, blocked)
		_, err = v.GetOrCreate(t.Context(), Entry{Type: token.KEY, Value: international})
		require.ErrorIs(t, err, ErrDenied)
	})
}

func TestGateTypedAlias(t *testing.T) {
	v, _ := create(t, Options{})
	const mixed = "Mixed@example.invalid"
	first := add(t, v, Entry{Type: token.KEY, Value: mixed})
	registered, err := v.Register(t.Context(), Entry{Type: token.EMAIL, Value: mixed})
	require.NoError(t, err)
	require.Equal(t, first, registered)
	require.NoError(t, v.Delete(t.Context(), first))
	requireBlocked(t, v, Entry{Type: token.EMAIL, Value: "mixed@example.invalid"})
}

func requireBlocked(t *testing.T, v *Vault, in Entry) {
	t.Helper()
	ctx := t.Context()
	blocked, err := v.Denied(ctx, in.Type, in.Value)
	require.NoError(t, err)
	require.True(t, blocked)
	_, err = v.Lookup(ctx, in.Type, in.Value)
	require.ErrorIs(t, err, ErrDenied)
	got, err := v.GetOrCreate(ctx, in)
	require.ErrorIs(t, err, ErrDenied)
	require.Empty(t, got)
	list, err := v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.False(t, list[0].DeletedAt.IsZero())
	spans, err := v.ScanDenied(ctx, "!"+in.Value+"!")
	require.NoError(t, err)
	require.Equal(t, []Span{{Start: 1, End: 1 + len(in.Value)}}, spans)
}

func TestOnlyRegistrationReservesSpellingsAcrossTypes(t *testing.T) {
	v, _ := create(t, Options{})
	ctx := t.Context()
	first := add(t, v, Entry{Type: token.PHONE, Value: formatted})
	got, err := v.Lookup(ctx, token.KEY, compact)
	require.ErrorIs(t, err, ErrUnknown)
	require.Empty(t, got)
	got, err = v.Lookup(ctx, token.PHONE, compact)
	require.NoError(t, err)
	require.Equal(t, first, got)
	_, err = v.Lookup(ctx, token.KEY, compact)
	require.ErrorIs(t, err, ErrUnknown)
	const alias = "0101234-5678"
	claimed, err := v.Register(ctx, Entry{Type: token.PHONE, Value: alias})
	require.NoError(t, err)
	require.Equal(t, first, claimed)
	require.Equal(t, first, add(t, v, Entry{Type: token.KEY, Value: alias}))
	r, err := v.Resolve(ctx, got)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Live, Value: formatted}, r)
	_, err = v.Lookup(ctx, token.PW, compact)
	require.ErrorIs(t, err, ErrUnknown)
	require.NoError(t, v.Delete(ctx, first))
	requireBlocked(t, v, Entry{Type: token.PW, Value: compact})
}

func TestAlternateTypesCannotNormalizePasswordInputs(t *testing.T) {
	v, _ := create(t, Options{})
	first := add(t, v, Entry{Type: token.KEY, Value: "fake"})
	for _, value := range []string{" fake", "fake ", "'fake'"} {
		h := add(t, v, Entry{Type: token.PW, Value: value})
		require.NotEqual(t, first, h)
		r, err := v.Resolve(t.Context(), h)
		require.NoError(t, err)
		require.Equal(t, value, r.Value)
	}
}

func TestExactPasswordOwnerWinsOverTypedMatch(t *testing.T) {
	v, _ := create(t, Options{})
	password := Entry{Type: token.PW, Value: " 'fake' "}
	pw := add(t, v, password)
	key := add(t, v, Entry{Type: token.KEY, Value: "fake"})
	require.NotEqual(t, pw, key)
	require.Equal(t, pw, add(t, v, Entry{Type: token.KEY, Value: password.Value}))
	require.Equal(t, pw, add(t, v, password))
	require.Equal(t, key, add(t, v, Entry{Type: token.KEY, Value: "fake"}))
	r, err := v.Resolve(t.Context(), pw)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Live, Value: password.Value}, r)
}
