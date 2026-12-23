package scrub

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

var (
	errSchema = errors.New("unsupported Codex history schema")
	errWAL    = errors.New("checkpoint blocked: database WAL may still contain original values")
)

func (o Options) history(ctx context.Context, id string, index map[string][]int64, r *Report) error {
	entries, err := os.ReadDir(o.Home)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		n := entry.Name()
		isState := strings.HasPrefix(n, "state_")
		if !strings.HasSuffix(n, ".sqlite") || (!isState && !strings.HasPrefix(n, "thread_history")) {
			continue
		}
		kind := "codex thread history"
		if isState {
			kind = "codex state"
		}
		s := target{path: filepath.Join(o.Home, n), id: id, label: storeLabel(kind, n)}
		if !entry.Type().IsRegular() || (!isState && n != "thread_history_1.sqlite") {
			r.failure(s.label, errSchema)
			continue
		}
		if e := o.database(ctx, s, index, r); e != nil {
			r.failure(s.label, e)
		}
	}
	return nil
}

type mutation struct {
	query string
	args  []any
}

func (o Options) database(ctx context.Context, s target, index map[string][]int64, r *Report) (err error) {
	q := url.Values{
		"mode": {"rw"}, "_txlock": {"immediate"},
		"_pragma": {"busy_timeout(0)", "secure_delete(ON)", "trusted_schema(OFF)"},
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(s.path), RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		e := tx.Rollback()
		if !errors.Is(e, sql.ErrTxDone) {
			err = errors.Join(err, e)
		}
	}()
	// Discover across the selected rows before computing any edits. Both
	// traversals see the same database snapshot and session selector.
	err = o.Engine.Prepare(ctx, func(discover func(string) error) error {
		scan := o
		scan.reserve = discover
		_, scanErr := scan.storeChanges(ctx, tx, s, index, &Report{})
		return scanErr
	})
	if err != nil {
		return err
	}
	changes, err := o.storeChanges(ctx, tx, s, index, r)
	if err != nil {
		return err
	}
	if len(changes) > 0 && o.Backup {
		if err = backupDB(ctx, db, s.path); err != nil {
			return err
		}
	}
	for _, m := range changes {
		if _, err = tx.ExecContext(ctx, m.query, m.args...); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if len(changes) > 0 {
		r.Changed = append(r.Changed, s.label)
	}
	var busy, total, done int
	err = db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &total, &done)
	if err != nil {
		return err
	}
	if busy != 0 {
		return errWAL
	}
	return nil
}

func backupDB(ctx context.Context, db *sql.DB, path string) (err error) {
	// The immediate transaction prevents competing writers. A second connection
	// can read its committed preimage, including pages still in the WAL.
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.bak")
	if err != nil {
		return err
	}
	if err = f.Close(); err == nil {
		_, err = db.ExecContext(ctx, "VACUUM INTO ?", f.Name())
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

type column struct{ selectSQL, updateSQL string }

func (o Options) payloads(ctx context.Context, tx *sql.Tx, s target, r *Report) ([]mutation, error) {
	var result []mutation
	for _, c := range []struct {
		name string
		column
	}{
		{"thread_items.item_json", column{
			`SELECT rowid,typeof(item_json),CASE WHEN typeof(item_json)='text' THEN item_json END
 FROM thread_items`,
			"UPDATE thread_items SET item_json=? WHERE rowid=?",
		}},
		{"thread_realtime_items.item_json", column{
			`SELECT rowid,typeof(item_json),CASE WHEN typeof(item_json)='text' THEN item_json END
 FROM thread_realtime_items`,
			"UPDATE thread_realtime_items SET item_json=? WHERE rowid=?",
		}},
		{"thread_turns.error_json", column{
			`SELECT rowid,typeof(error_json),CASE WHEN typeof(error_json)='text' THEN error_json END
 FROM thread_turns`,
			"UPDATE thread_turns SET error_json=? WHERE rowid=?",
		}},
	} {
		edits, opaque, err := o.columnChanges(ctx, tx, c.column, s.id)
		if err != nil {
			return nil, err
		}
		if opaque {
			r.Unscrubbed = append(r.Unscrubbed, s.label+": "+c.name+": opaque non-text content left unchanged")
		}
		result = append(result, edits...)
	}
	return result, nil
}

func (o Options) columnChanges(ctx context.Context, tx *sql.Tx, c column, id string,
) (result []mutation, opaque bool, err error) {
	rows, err := tx.QueryContext(ctx, c.selectSQL+" WHERE (?='' OR thread_id=?)", id, id)
	if err != nil {
		return nil, false, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var row int64
		var kind string
		var raw []byte
		if err = rows.Scan(&row, &kind, &raw); err != nil {
			return nil, false, err
		}
		switch kind {
		case "null":
			continue
		case "text":
		default:
			opaque = true
			continue
		}
		masked, e := o.replay().record(ctx, raw)
		if e != nil {
			return nil, false, e
		}
		if !bytes.Equal(raw, masked) {
			result = append(result, mutation{c.updateSQL, []any{string(masked), row}})
		}
	}
	return result, opaque, rows.Err()
}

// Repair from ordinals, not a delta against an assumed previous version.
// This is idempotent even if a previous run renamed a rollout and then hit
// a locked SQLite store before it could update that store's resume cursor.
func offsetChanges(ctx context.Context, tx *sql.Tx, index map[string][]int64) ([]mutation, error) {
	var out []mutation
	for id, positions := range index {
		for _, c := range []column{
			{
				"SELECT rowid,rollout_ordinal,rollout_byte_offset FROM thread_turns",
				"UPDATE thread_turns SET rollout_byte_offset=? WHERE rowid=?",
			},
			{
				"SELECT rowid,rollout_end_ordinal+1,rollout_end_byte_offset FROM thread_turns",
				"UPDATE thread_turns SET rollout_end_byte_offset=? WHERE rowid=?",
			},
			{
				"SELECT rowid,next_rollout_ordinal,next_rollout_byte_offset FROM thread_history_projection_state",
				"UPDATE thread_history_projection_state SET next_rollout_byte_offset=? WHERE rowid=?",
			},
		} {
			items, e := offsetColumn(ctx, tx, c, targetOffsets{id, positions})
			if e != nil {
				return nil, e
			}
			out = append(out, items...)
		}
	}
	return out, nil
}

type targetOffsets struct {
	id        string
	positions []int64
}

func offsetColumn(ctx context.Context, tx *sql.Tx, c column, s targetOffsets) (out []mutation, err error) {
	rows, err := tx.QueryContext(ctx, c.selectSQL+" WHERE thread_id=?", s.id)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var row int64
		var ord, offset sql.NullInt64
		if err = rows.Scan(&row, &ord, &offset); err != nil {
			return nil, err
		}
		if !offset.Valid {
			continue
		}
		if !ord.Valid || ord.Int64 < 0 || ord.Int64 >= int64(len(s.positions)) {
			return nil, errSchema
		}
		v := s.positions[ord.Int64]
		if v != offset.Int64 {
			out = append(out, mutation{c.updateSQL, []any{v, row}})
		}
	}
	return out, rows.Err()
}
