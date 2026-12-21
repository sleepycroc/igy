// Package vault stores encrypted original values. Tokens, labels, provider
// evidence and timestamps are public metadata; never put secrets in them.
package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // Register the pure-Go SQLite driver.
)

// ErrSchema indicates an unsupported or invalid vault format.
var ErrSchema = errors.New("vault: unsupported or corrupt schema")

var migrations = [...]string{`
CREATE TABLE header (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL,
 version INTEGER NOT NULL, master BLOB NOT NULL, recovery BLOB NOT NULL, params BLOB
) STRICT;
CREATE TABLE entries (
 token TEXT PRIMARY KEY, kind TEXT NOT NULL, lookup BLOB UNIQUE NOT NULL,
 sealed BLOB, provider TEXT NOT NULL, evidence TEXT NOT NULL, label TEXT NOT NULL,
 created INTEGER NOT NULL, user_input INTEGER, ai_output INTEGER, deleted INTEGER,
 CHECK ((sealed IS NULL) = (deleted IS NOT NULL))
) STRICT;
CREATE TABLE deny (
 size INTEGER NOT NULL CHECK(size>0), fingerprint BLOB NOT NULL, digest BLOB PRIMARY KEY
) STRICT;
CREATE TABLE ignored (digest BLOB PRIMARY KEY) STRICT;
CREATE TABLE notices (
 session TEXT NOT NULL, token TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(session,token,kind)
) STRICT;`, `
ALTER TABLE entries ADD COLUMN exact BLOB;
CREATE UNIQUE INDEX entries_exact ON entries(exact);`}

func connect(path string, writable bool) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	name := filepath.ToSlash(abs)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	u := url.URL{Scheme: "file", Path: name}
	q := url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(10000)", "trusted_schema(OFF)"}, "_txlock": {"immediate"}}
	if writable {
		q.Set("mode", "rw")
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "secure_delete(ON)")
	}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("connect vault: %w", err)
	}
	// A writer holds this connection from BEGIN IMMEDIATE through commit.
	// This also serializes access to the handle's injected random reader.
	db.SetMaxOpenConns(1)
	return db, nil
}

func transaction(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin vault transaction: %w", err)
	}
	if err = fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

func migrate(ctx context.Context, tx *sql.Tx, version int) error {
	if version < 0 || version > len(migrations) {
		return ErrSchema
	}
	for _, ddl := range migrations[version:] {
		if _, err := tx.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("migrate vault: %w", err)
		}
	}
	if version > 0 && version < len(migrations) {
		_, err := tx.ExecContext(ctx, "UPDATE header SET version=?", len(migrations))
		return err
	}
	return nil
}

// Build the database privately, then publish without replacing an existing
// file. Only closed, self-contained snapshots can be linked this way.
func publish(path string, build func(string) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".igy-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() { err = errors.Join(err, os.Remove(name)) }()
	if err = f.Close(); err != nil {
		return err
	}
	if err = build(name); err != nil {
		return err
	}
	return os.Link(name, path)
}
