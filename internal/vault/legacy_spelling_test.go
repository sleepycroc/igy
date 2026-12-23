package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

// Build the v1 alias table without provenance, just like an imported
// snapshot. Opening must never silently lose the unverified reservation.
func TestLegacySpellingRequiresProvenance(t *testing.T) {
	for _, extra := range []bool{false, true} {
		v, path := create(t, Options{})
		ctx := t.Context()
		h := add(t, v, Entry{Type: token.PHONE, Value: "1-202-555-0175"})
		_, err := v.db.ExecContext(ctx, `DROP TRIGGER IF EXISTS retire_class;
			DROP TABLE IF EXISTS credential_classes;
			DROP TRIGGER retire_aliases;
			CREATE TABLE old_aliases AS SELECT digest,token,size,fingerprint,scan FROM aliases;
			DROP TABLE aliases;
			ALTER TABLE old_aliases RENAME TO aliases;
			CREATE UNIQUE INDEX by_digest ON aliases(digest);
			UPDATE header SET version=1`)
		require.NoError(t, err)
		if extra {
			a := v.alias("exact", "1.202.555.0175")
			_, err = v.db.ExecContext(ctx, `INSERT INTO aliases VALUES(?,?,?,?,?)`, a.digest, h, a.size, a.fingerprint, a.scan)
			require.NoError(t, err)
		}
		opened, err := (Options{}).Open(ctx, path, fakeKeys().Master)
		if opened != nil {
			require.NoError(t, opened.Close())
		}
		if extra {
			require.ErrorContains(t, err, "[igy]")
			header, readErr := ReadHeader(ctx, path)
			require.NoError(t, readErr)
			require.Equal(t, 1, header.Version)
		} else {
			require.NoError(t, err)
		}
	}
}
