package scrub

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Minimal projection of the M2 thread_history_1 schema. Production also uses
// zero-based rollout ordinals to repair the resume cursor after offline edits.
const schema = `PRAGMA journal_mode=WAL;
CREATE TABLE thread_items(thread_id TEXT, item_json TEXT);
CREATE TABLE thread_realtime_items(thread_id TEXT, item_json TEXT);
CREATE TABLE thread_turns(thread_id TEXT, error_json TEXT, rollout_ordinal INTEGER, rollout_byte_offset INTEGER,rollout_end_ordinal INTEGER, rollout_end_byte_offset INTEGER);
CREATE TABLE thread_history_projection_state(thread_id TEXT, next_rollout_ordinal INTEGER,next_rollout_byte_offset INTEGER);
INSERT INTO thread_items VALUES ('s','{"text":"010-0000-0000"}');
INSERT INTO thread_realtime_items VALUES ('s','{"message":"010-0000-0000"}');
INSERT INTO thread_turns VALUES ('s','{"error":"010-0000-0000"}',1,5,1,10);
INSERT INTO thread_history_projection_state VALUES('s',2,10);`

func TestHistoryTransactionCheckpointBackupAndLock(t *testing.T) {
	o, _ := fixture(t)
	o.Backup = true
	path := filepath.Join(o.Home, "thread_history_1.sqlite")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	ctx := t.Context()
	_, err = db.ExecContext(ctx, schema)
	require.NoError(t, err)
	lock, err := db.Conn(ctx)
	require.NoError(t, err)
	_, err = lock.ExecContext(ctx, "BEGIN EXCLUSIVE")
	require.NoError(t, err)
	var r Report
	offsets := map[string][]int64{"s": {0, 7, 24}}
	require.NoError(t, o.history(ctx, "s", offsets, &r))
	require.Len(t, r.Unscrubbed, 1)
	require.Contains(t, r.Unscrubbed[0], "codex thread history #")
	require.Empty(t, r.Changed)
	_, err = lock.ExecContext(ctx, "COMMIT")
	require.NoError(t, err)
	require.NoError(t, lock.Close())
	r = Report{}
	require.NoError(t, o.history(ctx, "s", offsets, &r))
	require.Empty(t, r.Unscrubbed)
	require.Len(t, r.Changed, 1)
	require.Contains(t, r.Changed[0], "codex thread history #")
	require.NotContains(t, r.Changed[0], path)
	var start, end, cursor int
	require.NoError(t, db.QueryRowContext(ctx, "select rollout_byte_offset,rollout_end_byte_offset from thread_turns").Scan(&start, &end))
	require.Equal(t, 7, start)
	require.Equal(t, 24, end)
	require.NoError(t, db.QueryRowContext(ctx, "select next_rollout_byte_offset from thread_history_projection_state").Scan(&cursor))
	require.Equal(t, 24, cursor)
	for _, query := range []string{"select item_json from thread_items", "select item_json from thread_realtime_items", "select error_json from thread_turns"} {
		var text string
		require.NoError(t, db.QueryRowContext(ctx, query).Scan(&text))
		require.Contains(t, text, "⟦PHONE:")
	}
	require.NotContains(t, string(data(t, path)), "010-0000-0000")
	wal, err := os.ReadFile(path + "-wal")
	require.True(t, err == nil || errors.Is(err, os.ErrNotExist))
	require.Empty(t, wal)
	backups, err := filepath.Glob(path + ".*.bak")
	require.NoError(t, err)
	require.Len(t, backups, 1)
	require.Equal(t, os.FileMode(0o600), stat(t, backups[0]).Mode().Perm())
	orig, err := sql.Open("sqlite", backups[0])
	require.NoError(t, err)
	var original string
	require.NoError(t, orig.QueryRowContext(ctx, "select item_json from thread_items").Scan(&original))
	require.Contains(t, original, "010-0000-0000")
	require.NoError(t, orig.Close())
	r = Report{}
	require.NoError(t, o.history(ctx, "s", offsets, &r))
	require.Equal(t, Report{}, r)
}

func TestHistoryJSONBlobRemainsOpaque(t *testing.T) {
	o, _ := fixture(t)
	db, err := sql.Open("sqlite", filepath.Join(o.Home, "thread_history_1.sqlite"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	ctx := t.Context()
	_, err = db.ExecContext(ctx, schema)
	require.NoError(t, err)
	raw := []byte("{\"prompt\":\"010-0000-0000\"}")
	_, err = db.ExecContext(ctx, "INSERT INTO thread_items VALUES('blob',?)", raw)
	require.NoError(t, err)
	var r Report
	require.NoError(t, o.history(ctx, "", nil, &r))
	var kind string
	var after []byte
	require.NoError(t, db.QueryRowContext(ctx, "SELECT typeof(item_json),item_json FROM thread_items WHERE thread_id='blob'").Scan(&kind, &after))
	require.Equal(t, "blob", kind)
	require.Equal(t, raw, after)
	require.Len(t, r.Unscrubbed, 1)
	require.Contains(t, r.Unscrubbed[0], "opaque")
	require.Len(t, r.Changed, 1)
}
