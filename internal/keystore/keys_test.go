package keystore_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"

	"github.com/sleepycroc/igy/internal/keystore"
)

type fakeEnv map[string]string

func (e fakeEnv) lookup(name string) (string, bool) {
	v, ok := e[name]
	return v, ok
}

type fakeRing struct {
	err   error
	value string
}

func (r fakeRing) Load() (string, error) { return r.value, r.err }

func TestResolvePrecedence(t *testing.T) {
	t.Parallel()
	envKey := keystore.WrappingKey{1}
	osKey := keystore.WrappingKey{2}
	ring := fakeRing{value: base64.StdEncoding.EncodeToString(osKey[:])}
	env := fakeEnv{"IGY_MASTER_KEY": base64.StdEncoding.EncodeToString(envKey[:])}
	offline := fakeRing{err: io.ErrClosedPipe}
	for name, tc := range map[string]struct {
		env     fakeEnv
		wantErr error
		ring    fakeRing
		want    keystore.WrappingKey
	}{
		"environment overrides store": {env: env, ring: ring, want: envKey},
		"store precedes prompt":       {ring: ring, want: osKey},
		"bad encoding stops":          {env: fakeEnv{"IGY_MASTER_KEY": "!"}, ring: ring, wantErr: keystore.ErrInvalidKey},
		"short override stops":        {env: fakeEnv{"IGY_MASTER_KEY": "YQ=="}, ring: ring, wantErr: keystore.ErrInvalidKey},
		"malformed store stops":       {ring: fakeRing{value: "!"}, wantErr: keystore.ErrInvalidKey},
		"headless without store":      {ring: offline, wantErr: io.ErrClosedPipe},
	} {
		t.Run(name, func(t *testing.T) {
			r := keystore.Resolver{LookupEnv: tc.env.lookup, Keyring: tc.ring}
			if tc.ring.err == nil {
				r.ReadPassphrase = func(context.Context) ([]byte, error) {
					t.Fatal("unexpected prompt")
					return nil, io.EOF
				}
			}
			got, err := r.Resolve(t.Context(), &keystore.Params{})
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestResolveUnavailableWithoutCredential(t *testing.T) {
	t.Parallel()
	r := keystore.Resolver{Keyring: fakeRing{err: io.EOF}}
	_, err := r.Resolve(t.Context(), nil)
	var unavailable *keystore.UnavailableError
	require.ErrorAs(t, err, &unavailable)
}

func TestPassphraseFallbackReopensWithPersistedParams(t *testing.T) {
	t.Parallel()
	salt := []byte("fake-salt-123456")
	params, err := keystore.NewParams(bytes.NewReader(salt))
	require.NoError(t, err)
	const phrase = " fake phrase "
	r := keystore.Resolver{
		Keyring:        fakeRing{err: io.EOF},
		ReadPassphrase: func(context.Context) ([]byte, error) { return []byte(phrase), nil },
	}
	want := argon2.IDKey([]byte(phrase), salt, 3, 65536, 4, 32)
	for range 2 {
		got, resolveErr := r.Resolve(t.Context(), &params)
		require.NoError(t, resolveErr)
		require.Equal(t, want, got[:])
	}
}

func TestDeriveRejectsUnsafeHeaderCosts(t *testing.T) {
	t.Parallel()
	for _, p := range []keystore.Params{
		{MemoryKiB: 65536, Threads: 4},
		{MemoryKiB: 65536, Passes: 3},
		{MemoryKiB: 262145, Passes: 3, Threads: 4},
	} {
		_, err := p.Derive([]byte("fake"))
		require.ErrorIs(t, err, keystore.ErrInvalidParams)
	}
}

func TestRecoveryRoundTrip(t *testing.T) {
	t.Parallel()
	want := keystore.WrappingKey{1, 2, 3, 31: 255}
	key, err := keystore.NewWrappingKey(bytes.NewReader(want[:]))
	require.NoError(t, err)
	text := keystore.FormatRecovery(key)
	require.Regexp(t, `^[A-Z2-7]{4}(-[A-Z2-7]{4}){12}$`, text)
	for _, input := range []string{text, strings.ToLower(strings.ReplaceAll(text, "-", "")), strings.ReplaceAll(text, "-", " \t")} {
		got, parseErr := keystore.ParseRecovery(input)
		require.NoError(t, parseErr)
		require.Equal(t, want, got)
	}
}

func TestRecoveryRejectsInvalidLengthAlphabetAndPaddingBits(t *testing.T) {
	t.Parallel()
	for _, suffix := range []string{"", "0", "B", "AA"} {
		_, err := keystore.ParseRecovery(strings.Repeat("A", 51) + suffix)
		require.ErrorIs(t, err, keystore.ErrInvalidRecovery)
	}
}

func TestWrapRoundTripAndAuthentication(t *testing.T) {
	t.Parallel()
	key := keystore.WrappingKey{3}
	data := keystore.DataKey{4, 31: 5}
	nonce := bytes.Repeat([]byte{6}, 12)
	wrapped, err := keystore.Wrap(key, data, bytes.NewReader(nonce))
	require.NoError(t, err)
	require.Equal(t, nonce, wrapped[:12])
	require.NotContains(t, string(wrapped), string(data[:]))
	got, err := keystore.Unwrap(key, wrapped)
	require.NoError(t, err)
	require.Equal(t, data, got)

	damaged := bytes.Clone(wrapped)
	damaged[15] ^= 1
	for name, tc := range map[string]struct {
		input []byte
		key   keystore.WrappingKey
	}{
		"wrong key":           {wrapped, keystore.WrappingKey{9}},
		"modified ciphertext": {damaged, key},
		"truncated":           {wrapped[:5], key},
	} {
		t.Run(name, func(t *testing.T) {
			out, unwrapErr := keystore.Unwrap(tc.key, tc.input)
			var wrong *keystore.WrongKeyError
			require.ErrorAs(t, unwrapErr, &wrong)
			require.Zero(t, out)
		})
	}
}

func TestShortEntropyFailsClosed(t *testing.T) {
	t.Parallel()
	key, err := keystore.NewWrappingKey(strings.NewReader("short"))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Zero(t, key)
	_, err = keystore.NewParams(strings.NewReader("short"))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	_, err = keystore.Wrap(keystore.WrappingKey{}, keystore.DataKey{}, strings.NewReader("short"))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}
