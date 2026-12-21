package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestG3DeletedAlias(t *testing.T) {
	v, _ := create(t, Options{})
	ctx := t.Context()
	key := add(t, v, Entry{Type: token.KEY, Value: compact})
	phone := add(t, v, Entry{Type: token.PHONE, Value: formatted})
	require.NotEqual(t, key, phone)
	accepted := add(t, v, Entry{Type: token.PHONE, Value: compact})
	require.NoError(t, v.Delete(ctx, phone))
	for _, h := range []string{key, phone} {
		r, err := v.Resolve(ctx, h)
		require.NoError(t, err)
		require.Equal(t, Result{Status: Deleted}, r)
	}
	require.Equal(t, key, accepted)
	for _, kind := range []token.Type{token.PHONE, token.KEY, token.PW} {
		blocked, err := v.Denied(ctx, kind, compact)
		require.NoError(t, err)
		require.True(t, blocked)
		_, err = v.GetOrCreate(ctx, Entry{Type: kind, Value: compact})
		require.ErrorIs(t, err, ErrDenied)
	}
	spans, err := v.ScanDenied(ctx, "prefix["+compact+"]suffix")
	require.NoError(t, err)
	require.Equal(t, []Span{{7, 18}}, spans)
}

func TestDeleteCascadesWithoutPriorAliasLookup(t *testing.T) {
	v, path := create(t, Options{})
	ctx := t.Context()
	phone := add(t, v, Entry{Type: token.PHONE, Value: formatted})
	key := add(t, v, Entry{Type: token.KEY, Value: compact})
	pw := add(t, v, Entry{Type: token.PW, Value: "+82 10-1234-5678"})
	const email = "user01012345678@example.invalid"
	independent := add(t, v, Entry{Type: token.EMAIL, Value: email})
	list, err := v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 4)
	other, err := (Options{}).Open(ctx, path, fakeKeys().Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	require.NoError(t, other.Delete(ctx, phone))
	for _, h := range []string{phone, key, pw} {
		r, e := v.Resolve(ctx, h)
		require.NoError(t, e)
		require.Equal(t, Result{Status: Deleted}, r)
	}
	r, err := v.Resolve(ctx, independent)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Live, Value: email}, r)
}
