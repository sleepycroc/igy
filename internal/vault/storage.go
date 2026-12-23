// Package vault stores encrypted original values. Tokens, labels, provider
// evidence and timestamps are public metadata; never put secrets in them.
//
// Lookup and GetOrCreate prefer the exact spelling's owner, regardless of
// type. Only the requested type's normalized form may supply a second
// match. Normalization requires a whole-value shape match; otherwise the
// input is opaque. Only Register reserves a new spelling of an existing
// value. An automatic match never extends the saved spelling set.
//
// Passwords are byte-exact (D38): they may reuse an original of any type,
// but never an alternate alias that would restore different bytes.
//
// Denial is broader than live lookup. It checks exact bytes and every
// applicable strict typed form. Delete denies the entry's aliases and
// typed identity and tombstones any other original equivalent under the
// deleted entry's type, transferring its aliases in the same transaction.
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
 token TEXT PRIMARY KEY, kind TEXT NOT NULL, lookup BLOB UNIQUE NOT NULL, exact BLOB UNIQUE NOT NULL,
 sealed BLOB, provider TEXT NOT NULL, evidence TEXT NOT NULL, label TEXT NOT NULL,
 created INTEGER NOT NULL, user_input INTEGER, ai_output INTEGER, deleted INTEGER,
 CHECK ((sealed IS NULL) = (deleted IS NOT NULL))
) STRICT;
CREATE TABLE aliases (
 digest BLOB PRIMARY KEY, token TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>0),
 fingerprint BLOB NOT NULL, scan BLOB NOT NULL
) STRICT;
CREATE INDEX aliases_by_token ON aliases(token);
CREATE TABLE original_forms (
 digest BLOB NOT NULL, token TEXT NOT NULL, PRIMARY KEY(digest,token)
) STRICT;
CREATE INDEX forms_by_token ON original_forms(token);
CREATE TABLE deny (
 digest BLOB PRIMARY KEY, size INTEGER NOT NULL CHECK(size>0), fingerprint BLOB NOT NULL, scan BLOB NOT NULL
) STRICT;
CREATE INDEX deny_by_scan ON deny(scan);
CREATE TRIGGER retire_aliases AFTER UPDATE OF deleted ON entries
WHEN OLD.deleted IS NULL AND NEW.deleted IS NOT NULL
BEGIN
 INSERT INTO deny(digest,size,fingerprint,scan)
 SELECT digest,size,fingerprint,scan FROM aliases WHERE token=NEW.token;
 DELETE FROM aliases WHERE token=NEW.token;
 DELETE FROM original_forms WHERE token=NEW.token;
END;
CREATE TABLE ignored (digest BLOB PRIMARY KEY) STRICT;
CREATE TABLE notices (
 session TEXT NOT NULL, token TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(session,token,kind)
) STRICT;`, `
ALTER TABLE aliases ADD COLUMN explicit INTEGER NOT NULL DEFAULT 0 CHECK(explicit IN (0,1,2));
CREATE TABLE credential_classes (
 token TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('KEY','PW'))
) STRICT;
CREATE TRIGGER retire_class AFTER UPDATE OF deleted ON entries
WHEN OLD.deleted IS NULL AND NEW.deleted IS NOT NULL
BEGIN
 DELETE FROM credential_classes WHERE token=NEW.token;
END;
CREATE INDEX explicit_spellings ON aliases(token) WHERE explicit<>0;`}

// SQLite derives sidecar permissions from the database even for read-only
// header inspection. Tighten it first, then cover files created on first
// access without changing the process-wide umask. Import only runs the
// sidecar checks because the external database must retain its mode.
func privateDB(ctx context.Context, path string, writable bool) (*sql.DB, error) {
	if err := secureFile(path); err != nil {
		return nil, fmt.Errorf("secure vault: %w", err)
	}
	return connect(ctx, path, writable)
}

func connect(ctx context.Context, path string, writable bool) (*sql.DB, error) {
	if err := secureSidecars(path); err != nil {
		return nil, err
	}
	db, err := openSQLite(path, writable)
	if err != nil {
		return nil, err
	}
	// SQLite can reset even pre-existing empty sidecars to the database
	// mode on first access. Secure both before handing out the connection,
	// including when reading the schema failed partway through.
	_, err = db.ExecContext(ctx, "PRAGMA schema_version")
	err = errors.Join(err, secureSidecars(path))
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

func secureSidecars(path string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		err := secureFile(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("secure vault%s: %w", suffix, err)
		}
	}
	return nil
}

func secureFile(path string) (err error) {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrSchema
	}
	if info.Mode().Perm() == 0o600 {
		return nil
	}
	// Never chmod by name after Lstat: a link substituted between the two
	// calls could otherwise change permissions on an unrelated file.
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	current, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) {
		return ErrSchema
	}
	return f.Chmod(0o600)
}

func openSQLite(path string, writable bool) (*sql.DB, error) {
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
