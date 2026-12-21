package scrub

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"

	"github.com/stretchr/testify/require"
)

func TestStateScrubsTextAndStructuredValuesButReportsOpaqueCells(t *testing.T) {
	o, v := fixture(t)
	path := filepath.Join(o.Home, "state_5.sqlite")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	ctx := t.Context()
	_, err = db.ExecContext(ctx, string(data(t, filepath.Join("testdata", "codex_state.sql"))))
	require.NoError(t, err)
	handle, err := v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: "RESTORED"})
	require.NoError(t, err)
	const prompt = `{"RESTORED":1}`
	const phone = "010-0000-0000"
	const nested = `{ "010-0000-0000" : [ "\u0030\u00310-0000-0000" ], "other" : 1.00 }`
	_, err = db.ExecContext(ctx, `PRAGMA journal_mode=WAL;
 INSERT INTO threads(id,rollout_path,created_at,updated_at,source,model_provider,cwd,title,sandbox_policy,approval_mode,first_user_message,preview) VALUES('s','/file',0,0,'exec','probe','/project',?3,'{}','none',?3,?3),('other','/other',0,0,'exec','probe','/project',?1,'{}','none',?1,?1);
 INSERT INTO thread_dynamic_tools(thread_id,position,name,description,input_schema) VALUES('s',0,'tool',?1,?2);
 INSERT INTO thread_attachments VALUES ('a','s','probe','identity',?2,0);
 INSERT INTO thread_attachments VALUES ('bad','s','probe','broken','broken RESTORED {',0);
 INSERT INTO guardian_review_feedback VALUES ('f','s',x'00ff01');`, phone, nested, prompt)
	require.NoError(t, err)
	lock, err := db.Conn(ctx)
	require.NoError(t, err)
	_, err = lock.ExecContext(ctx, "BEGIN EXCLUSIVE")
	require.NoError(t, err)
	var r Report
	require.NoError(t, o.history(ctx, "s", nil, &r))
	require.Len(t, r.Unscrubbed, 1)
	require.Contains(t, r.Unscrubbed[0], "codex state #")
	require.Empty(t, r.Changed)
	_, err = lock.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)
	require.NoError(t, lock.Close())
	r = Report{}
	require.NoError(t, o.history(ctx, "s", nil, &r))
	require.Len(t, r.Changed, 1)
	require.Contains(t, r.Changed[0], "codex state #")
	require.NotContains(t, r.Changed[0], path)
	require.Len(t, r.Unscrubbed, 1)
	require.Contains(t, r.Unscrubbed[0], "guardian_review_feedback.record: opaque")
	var title, first, preview string
	require.NoError(t, db.QueryRowContext(ctx, "SELECT title,first_user_message,preview FROM threads WHERE id='s'").Scan(&title, &first, &preview))
	require.Equal(t, `{"`+handle+`":1}`, title)
	require.Equal(t, title, first)
	require.Equal(t, title, preview)
	var description, input, payload, other, blob string
	require.NoError(t, db.QueryRowContext(ctx, "SELECT description,input_schema FROM thread_dynamic_tools").Scan(&description, &input))
	require.NoError(t, db.QueryRowContext(ctx, "SELECT payload FROM thread_attachments WHERE id='a'").Scan(&payload))
	require.Contains(t, description, "⟦PHONE:")
	require.Equal(t, `{ "010-0000-0000" : [ "`+description+`" ], "other" : 1.00 }`, input)
	require.Equal(t, input, payload)
	require.NoError(t, db.QueryRowContext(ctx, "SELECT payload FROM thread_attachments WHERE id='bad'").Scan(&payload))
	require.Equal(t, "broken "+handle+" {", payload)
	require.NoError(t, db.QueryRowContext(ctx, "SELECT title FROM threads WHERE id='other'").Scan(&other))
	require.Equal(t, phone, other)
	require.NoError(t, db.QueryRowContext(ctx, "SELECT hex(record) FROM guardian_review_feedback").Scan(&blob))
	require.Equal(t, "00FF01", blob)
	r = Report{}
	require.NoError(t, o.history(ctx, "s", nil, &r))
	require.Empty(t, r.Changed)
	require.Len(t, r.Unscrubbed, 1)
}
