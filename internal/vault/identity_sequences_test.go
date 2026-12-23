package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestG3Pw(t *testing.T) {
	for _, variant := range []string{" fake", "'fake'"} {
		for _, lookupOnly := range []bool{false, true} {
			v, path := create(t, Options{})
			ctx := t.Context()
			other, err := (Options{}).Open(ctx, path, fakeKeys().Master)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, other.Close()) })
			first := add(t, v, Entry{Type: token.PW, Value: "fake"})
			registered, err := other.Register(ctx, Entry{Type: token.KEY, Value: "fake"})
			require.NoError(t, err)
			require.Equal(t, first, registered)
			if lookupOnly {
				alias, e := v.Lookup(ctx, token.KEY, variant)
				require.NoError(t, e)
				require.Equal(t, first, alias)
			} else {
				require.Equal(t, first, add(t, v, Entry{Type: token.KEY, Value: variant}))
			}
			_, err = other.Lookup(ctx, token.PW, variant)
			require.ErrorIs(t, err, ErrUnknown)
			pw := add(t, other, Entry{Type: token.PW, Value: variant})
			require.NotEqual(t, first, pw)
			r, err := v.Resolve(ctx, pw)
			require.NoError(t, err)
			require.Equal(t, Result{Status: Live, Value: variant}, r)
			got, err := v.Lookup(ctx, token.PW, variant)
			require.NoError(t, err)
			require.Equal(t, pw, got)
		}
	}
}

func TestPasswordReusesOnlyOriginalKeyBytes(t *testing.T) {
	v, _ := create(t, Options{})
	key := add(t, v, Entry{Type: token.KEY, Value: "fake"})
	require.Equal(t, key, add(t, v, Entry{Type: token.PW, Value: "fake"}))
	registered, err := v.Register(t.Context(), Entry{Type: token.KEY, Value: " fake"})
	require.NoError(t, err)
	require.Equal(t, key, registered)
	pw := add(t, v, Entry{Type: token.PW, Value: " fake"})
	require.NotEqual(t, key, pw)
	r, err := v.Resolve(t.Context(), pw)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Live, Value: " fake"}, r)
	require.Equal(t, key, add(t, v, Entry{Type: token.KEY, Value: " fake"}))
}

func TestG3NoLookup(t *testing.T) {
	for _, pair := range [][2]Entry{
		{{Type: token.PHONE, Value: formatted}, {Type: token.EMAIL, Value: "user01012345678@example.invalid"}},
		{{Type: token.CARD, Value: "4111 1111 1111 1111"}, {Type: token.KEY, Value: "sk-demo-4111x1111y1111z1111"}},
	} {
		t.Run(string(pair[0].Type), func(t *testing.T) {
			v, _ := create(t, Options{})
			ctx := t.Context()
			first := add(t, v, pair[0])
			second := add(t, v, pair[1])
			require.NotEqual(t, first, second)
			require.NoError(t, v.Delete(ctx, first))
			blocked, err := v.Denied(ctx, pair[1].Type, pair[1].Value)
			require.NoError(t, err)
			require.False(t, blocked)
			r, err := v.Resolve(ctx, second)
			require.NoError(t, err)
			require.Equal(t, Result{Status: Live, Value: pair[1].Value}, r)
		})
	}
}

func TestMalformedPhoneIsNotReducedToEmbeddedDigits(t *testing.T) {
	v, _ := create(t, Options{})
	phone := add(t, v, Entry{Type: token.PHONE, Value: formatted})
	const opaque = "user01012345678@example.invalid"
	h := add(t, v, Entry{Type: token.PHONE, Value: opaque})
	require.NotEqual(t, phone, h)
	r, err := v.Resolve(t.Context(), h)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Live, Value: opaque}, r)
}
