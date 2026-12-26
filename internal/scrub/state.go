package scrub

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
)

func (o Options) storeChanges(ctx context.Context, tx *sql.Tx, s target,
	index map[string][]int64, r *Report,
) ([]mutation, error) {
	if strings.HasPrefix(filepath.Base(s.path), "state_") {
		return o.stateChanges(ctx, tx, s, r)
	}
	edits, err := o.payloads(ctx, tx, s, r)
	if err != nil {
		return nil, err
	}
	offsets, err := offsetChanges(ctx, tx, index)
	return append(edits, offsets...), err
}

// See state-schema.md for the captured schema and which fields are structural.
var contentFields = map[string][]string{
	"threads":              {"title", "first_user_message", "preview", "name", "agent_nickname", "agent_role"},
	"thread_dynamic_tools": {"description", "input_schema"}, "thread_attachments": {"payload"},
	"projects": {"name", "metadata"}, "thread_sections": {"name", "appearance"},
	"external_agent_config_imports": {"successes", "failures"}, "rollout_migration_skipped_rollouts": {"skip_reason"},
}

type stateField struct {
	table, name, owner string
	column
	editable, opaque bool
}

// Schema identifiers can also be user-controlled. Only emit known field names.
func (f stateField) reportField() string {
	feedback := f.table == "guardian_review_feedback" && f.name == "record"
	if feedback || slices.Contains(contentFields[f.table], f.name) {
		return f.table + "." + f.name
	}
	return "unrecognized or operational column"
}

// Generate statements with SQLite’s %w identifier escaping. All values bind separately.
func stateFields(ctx context.Context, tx *sql.Tx) (fields []stateField, err error) {
	const catalog = `SELECT t.name,c.name,c.type,c.pk,c.hidden,
 printf('SELECT rowid,"%w" FROM "%w" WHERE typeof("%w") IN (''text'',''blob'')',c.name,t.name,c.name),
 printf('UPDATE "%w" SET "%w"=? WHERE rowid=?',t.name,c.name),
 CASE WHEN t.name='threads' THEN 'id'
 WHEN EXISTS(SELECT 1 FROM pragma_table_xinfo(t.name) x WHERE x.name='thread_id') THEN 'thread_id' ELSE '' END
 FROM pragma_table_list t, pragma_table_xinfo(t.name) c
 WHERE t.schema='main' AND t.type='table' AND t.name NOT GLOB 'sqlite_*' AND t.name<>'_sqlx_migrations'
 ORDER BY t.name,c.cid`
	rows, err := tx.QueryContext(ctx, catalog)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var f stateField
		var decl string
		var pk, hidden int
		if err = rows.Scan(&f.table, &f.name, &decl, &pk, &hidden, &f.selectSQL, &f.updateSQL, &f.owner); err != nil {
			return nil, err
		}
		f.opaque = strings.EqualFold(decl, "BLOB")
		f.editable = pk == 0 && hidden == 0 && slices.Contains(contentFields[f.table], f.name)
		fields = append(fields, f)
	}
	return fields, rows.Err()
}

func (o Options) stateChanges(ctx context.Context, tx *sql.Tx, s target, r *Report) ([]mutation, error) {
	fields, err := stateFields(ctx, tx)
	if err != nil {
		return nil, err
	}
	var changes []mutation
	for _, f := range fields {
		if s.id != "" && f.owner == "" {
			continue
		}
		edits, reason, e := o.fieldChanges(ctx, tx, f, s.id)
		if e != nil {
			return nil, e
		}
		if reason != "" {
			r.Unscrubbed = append(r.Unscrubbed, s.label+": "+f.reportField()+": "+reason)
		}
		changes = append(changes, edits...)
	}
	return changes, nil
}

func (o Options) fieldChanges(ctx context.Context, tx *sql.Tx, f stateField, id string,
) (edits []mutation, reason string, err error) {
	query := f.selectSQL
	var args []any
	if id != "" {
		if f.owner == "id" {
			query += " AND id=?"
		} else {
			query += " AND thread_id=?"
		}
		args = []any{id}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var row int64
		var value any
		if err = rows.Scan(&row, &value); err != nil {
			return nil, "", err
		}
		text, ok := value.(string)
		if !ok || f.opaque || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			reason = "opaque or binary content left unchanged"
			continue
		}
		masked, e := o.maskStateText(ctx, f, text)
		if errors.Is(e, errRecord) {
			reason = "invalid structured content left unchanged"
			continue
		}
		if e != nil {
			return nil, "", e
		}
		if masked == text {
			continue
		}
		if !f.editable {
			reason = "sensitive operational or unrecognized field left unchanged"
			continue
		}
		edits = append(edits, mutation{f.updateSQL, []any{masked, row}})
	}
	return edits, reason, rows.Err()
}

func (o Options) maskStateText(ctx context.Context, f stateField, s string) (string, error) {
	schema := f.table == "thread_dynamic_tools" && f.name == "input_schema"
	metadata := f.table == "projects" && f.name == "metadata"
	attachment := f.table == "thread_attachments" && f.name == "payload"
	if (schema || metadata || attachment) && json.Valid([]byte(s)) {
		j := o.replay()
		j.root = detect.Schema
		v, err := j.record(ctx, []byte(s))
		return string(v), err
	}
	return o.replay().mask(ctx, s, detect.Protocol.Member(f.name))
}
