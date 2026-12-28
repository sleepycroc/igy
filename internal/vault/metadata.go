package vault

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/sleepycroc/igy/internal/token"
)

// Metadata never contains a decrypted value. Unobserved times are zero.
type Metadata struct {
	Created, LastUserInput, LastAIOutput, DeletedAt time.Time
	Token                                           string
	Type                                            token.Type
	Provider, Evidence, Label                       string
}

func timestamp(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return time.Unix(0, n.Int64).UTC()
}

// List includes tombstones and orders entries by creation time then token.
func (v *Vault) List(ctx context.Context) (entries []Metadata, err error) {
	rows, err := v.db.QueryContext(ctx,
		`SELECT token,kind,provider,evidence,label,created,user_input,ai_output,deleted
		FROM entries ORDER BY created,token`)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var m Metadata
		var created, input, output, deleted sql.NullInt64
		err = rows.Scan(&m.Token, &m.Type, &m.Provider, &m.Evidence, &m.Label, &created, &input, &output, &deleted)
		if err != nil {
			return nil, err
		}
		t, parseErr := token.Parse(m.Token)
		if parseErr != nil || t.Type() != m.Type {
			return nil, ErrSchema
		}
		m.Created, m.LastUserInput = timestamp(created), timestamp(input)
		m.LastAIOutput, m.DeletedAt = timestamp(output), timestamp(deleted)
		entries = append(entries, m)
	}
	return append(entries, v.stage.metadata()...), rows.Err()
}

// ListMetadata reads the clear-text metadata columns of the vault at path
// over a read-only connection, without any key. The handle it lists through
// has no data key, so a caller of this function cannot decrypt a value.
func ListMetadata(ctx context.Context, path string) (entries []Metadata, err error) {
	db, err := privateDB(ctx, path, false)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if _, err = readHeader(db.QueryRowContext(ctx, selectHeader)); err != nil {
		return nil, err
	}
	return (&Vault{db: db}).List(ctx)
}

func updated(row *sql.Row) error {
	var handle string
	err := row.Scan(&handle)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnknown
	}
	return err
}

// SetLabel updates display metadata without changing the wire token.
func (v *Vault) SetLabel(ctx context.Context, handle, label string) error {
	return updated(v.db.QueryRowContext(ctx,
		"UPDATE entries SET label=? WHERE token=? RETURNING token", label, handle))
}

// Usage identifies the observed event, not a transmission.
type Usage string

// Supported usage events.
const (
	UserInput Usage = "input"
	AIOutput  Usage = "output"
)

// ErrUsage indicates an unsupported timestamp.
var ErrUsage = errors.New("vault: invalid usage")

// Touch records the latest observation of a live token.
func (v *Vault) Touch(ctx context.Context, handle string, event Usage) error {
	if v.stage != nil {
		return v.stageTouch(ctx, handle, event)
	}
	switch event {
	case UserInput, AIOutput:
		return updated(v.db.QueryRowContext(ctx, touchUpdate, event, v.now(), handle))
	default:
		return ErrUsage
	}
}

const touchUpdate = `UPDATE entries SET
	user_input=CASE WHEN ?1='input' THEN max(coalesce(user_input,?2),?2) ELSE user_input END,
	ai_output=CASE WHEN ?1='output' THEN max(coalesce(ai_output,?2),?2) ELSE ai_output END
	WHERE token=?3 AND deleted IS NULL RETURNING token`
