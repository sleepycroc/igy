package vault

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestCheckpointLeavesNoPlaintextInDatabaseOrSidecars(t *testing.T) {
	v, path := create(t, Options{})
	ctx := t.Context()
	live := "fake-live-canary-bf52"
	dead := "fake-deleted-canary-c87e"
	ignored := "fake-ignored-canary-126d"
	add(t, v, Entry{Type: token.PW, Value: live})
	handle := add(t, v, Entry{Type: token.PW, Value: dead})
	require.NoError(t, v.Ignore(ctx, token.PW, ignored))
	require.NoError(t, v.Delete(ctx, handle))
	var busy, frames, done int
	require.NoError(t, v.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(FULL)").Scan(&busy, &frames, &done))
	require.Zero(t, busy)
	require.Positive(t, frames)
	require.Equal(t, frames, done)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(path + suffix)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		for _, value := range []string{live, dead, ignored} {
			require.False(t, bytes.Contains(raw, []byte(value)), "plaintext in vault.db%s", suffix)
		}
		info, err := os.Stat(path + suffix)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		t.Logf("vault.db%s: %d bytes, 0600, no plaintext", suffix, len(raw))
	}
}

func TestDeleteBlocksReentryAndScansOverlappingWindows(t *testing.T) {
	v, _ := create(t, Options{})
	ctx := t.Context()
	value := "fake-aba"
	h := add(t, v, Entry{Type: token.PW, Value: value})
	other := add(t, v, Entry{Type: token.PW, Value: "aba-end"})
	require.NoError(t, v.Delete(ctx, h))
	require.NoError(t, v.Delete(ctx, other))
	r, err := v.Resolve(ctx, h)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Deleted}, r)
	r, err = v.Resolve(ctx, "missing")
	require.NoError(t, err)
	require.Equal(t, Result{Status: Unknown}, r)
	_, err = v.GetOrCreate(ctx, Entry{Type: token.NAME, Value: value})
	require.ErrorIs(t, err, ErrDenied)
	require.NotContains(t, err.Error(), value)
	const text = "전fake-aba-end/fake-abb/fake-aba"
	hits, err := v.ScanDeniedOccurrences(ctx, text)
	require.NoError(t, err)
	require.Equal(t, []Span{{3, 11}, {8, 15}, {25, 33}}, hits)
	spans, err := v.ScanDenied(ctx, text)
	require.NoError(t, err)
	require.Equal(t, []Span{{3, 15}, {25, 33}}, spans)
	list, err := v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.False(t, list[0].DeletedAt.IsZero())
}

func TestExactPasswordsAndAuthenticatedTokenBinding(t *testing.T) {
	v, _ := create(t, Options{})
	ctx := t.Context()
	handles := make([]string, 0, 2)
	for _, value := range []string{"fake-password", ` "fake-password" `} {
		h := add(t, v, Entry{Type: token.PW, Value: value})
		r, err := v.Resolve(ctx, h)
		require.NoError(t, err)
		require.Equal(t, Result{Status: Live, Value: value}, r)
		handles = append(handles, h)
	}
	require.NotEqual(t, handles[0], handles[1])
	_, err := v.db.ExecContext(ctx, "UPDATE entries SET sealed=(SELECT sealed FROM entries WHERE token=?) WHERE token=?", handles[0], handles[1])
	require.NoError(t, err)
	_, err = v.Resolve(ctx, handles[1])
	require.ErrorIs(t, err, ErrIntegrity)
}

func TestMetadataAndNormalizedLookupKeepFirstSpelling(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	v, _ := create(t, Options{Now: func() time.Time { return now }})
	ctx := t.Context()
	in := Entry{Type: token.EMAIL, Value: "Fake@example.invalid", Provider: "example", Evidence: "domain", Label: "test label"}
	h := add(t, v, in)
	lower := "fake@example.invalid"
	got, err := v.Lookup(ctx, token.EMAIL, lower)
	require.NoError(t, err)
	require.Equal(t, h, got)
	require.NoError(t, v.SetLabel(ctx, h, "updated"))
	want := Metadata{Token: h, Type: in.Type, Provider: in.Provider, Evidence: in.Evidence, Label: "updated", Created: now}
	now = now.Add(time.Second)
	require.NoError(t, v.Touch(ctx, h, UserInput))
	want.LastUserInput = now
	now = now.Add(time.Second)
	require.NoError(t, v.Touch(ctx, h, AIOutput))
	want.LastAIOutput = now
	list, err := v.List(ctx)
	require.NoError(t, err)
	require.Equal(t, []Metadata{want}, list)
	r, err := v.Resolve(ctx, h)
	require.NoError(t, err)
	require.Equal(t, in.Value, r.Value)
	require.NoError(t, v.Delete(ctx, h))
	denied, err := v.Denied(ctx, token.EMAIL, "FAKE@example.invalid")
	require.NoError(t, err)
	require.True(t, denied)
	_, err = v.GetOrCreate(ctx, Entry{Type: token.EMAIL, Value: "FAKE@example.invalid"})
	require.ErrorIs(t, err, ErrDenied)
}
