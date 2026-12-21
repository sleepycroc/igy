package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sleepycroc/igy/internal/keystore"
)

// Options defaults to the system clock and cryptographic random source.
type Options struct {
	Random io.Reader
	Now    func() time.Time
}

// Keys supplies independent keys for creation or recovery. Params is non-nil
// only when Master was derived from a passphrase using those parameters.
type Keys struct {
	Params           *keystore.Params
	Master, Recovery keystore.WrappingKey
}

// Header holds public information needed before resolving a master key.
type Header struct {
	Params  *keystore.Params
	ID      string
	Version int
}

// Vault is an unlocked, concurrency-safe handle. Close it when finished.
type Vault struct {
	db      *sql.DB
	aead    cipher.AEAD
	opts    Options
	index   []byte
	rolling [256]uint64
}

// Close releases the SQLite connection.
func (v *Vault) Close() error { return v.db.Close() }

func (o Options) random() io.Reader {
	if o.Random == nil {
		return rand.Reader
	}
	return o.Random
}

func (v *Vault) now() int64 {
	if v.opts.Now == nil {
		return time.Now().UnixNano()
	}
	return v.opts.Now().UnixNano()
}

// Create initializes a new vault without replacing an existing file.
func (o Options) Create(ctx context.Context, path string, k Keys) (*Vault, error) {
	var data keystore.DataKey
	var id [16]byte
	if _, err := io.ReadFull(o.random(), data[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(o.random(), id[:]); err != nil {
		return nil, err
	}
	master, err := keystore.Wrap(k.Master, data, o.random())
	if err != nil {
		return nil, err
	}
	recovery, err := keystore.Wrap(k.Recovery, data, o.random())
	if err != nil {
		return nil, err
	}
	params, err := json.Marshal(k.Params)
	if err != nil {
		return nil, err
	}
	err = publish(path, func(name string) (result error) {
		db, openErr := connect(name, true)
		if openErr != nil {
			return openErr
		}
		defer func() { result = errors.Join(result, db.Close()) }()
		return transaction(ctx, db, func(tx *sql.Tx) error {
			if e := migrate(ctx, tx, 0); e != nil {
				return e
			}
			_, e := tx.ExecContext(ctx, `INSERT INTO header VALUES(1,?,?,?,?,?)`,
				hex.EncodeToString(id[:]), len(migrations), master, recovery, params)
			return e
		})
	})
	if err != nil {
		return nil, err
	}
	return o.Open(ctx, path, k.Master)
}

type envelope struct {
	Header
	master, recovery []byte
}

func readHeader(row *sql.Row) (envelope, error) {
	var h envelope
	var params []byte
	if err := row.Scan(&h.ID, &h.Version, &h.master, &h.recovery, &params); err != nil {
		return envelope{}, fmt.Errorf("read vault header: %w", err)
	}
	if h.Version < 1 || h.Version > len(migrations) || len(h.ID) != 32 || json.Unmarshal(params, &h.Params) != nil {
		return envelope{}, ErrSchema
	}
	return h, nil
}

const selectHeader = `SELECT id,version,master,recovery,params FROM header WHERE singleton=1`

// ReadHeader reads public KDF parameters without unlocking the vault.
func ReadHeader(ctx context.Context, path string) (Header, error) {
	db, err := connect(path, false)
	if err != nil {
		return Header{}, err
	}
	h, err := readHeader(db.QueryRowContext(ctx, selectHeader))
	return h.Header, errors.Join(err, db.Close())
}

func writableDB(path string) (*sql.DB, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrSchema
	}
	if info.Mode().Perm() != 0o600 {
		if err = os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
	}
	return connect(path, true)
}

// Recover replaces the master envelope and KDF parameters atomically.
func (o Options) Recover(ctx context.Context, path string, k Keys) (err error) {
	db, err := writableDB(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return transaction(ctx, db, func(tx *sql.Tx) error {
		h, e := readHeader(tx.QueryRowContext(ctx, selectHeader))
		if e != nil {
			return e
		}
		data, e := keystore.Unwrap(k.Recovery, h.recovery)
		if e != nil {
			return e
		}
		wrapped, e := keystore.Wrap(k.Master, data, o.random())
		if e != nil {
			return e
		}
		params, e := json.Marshal(k.Params)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "UPDATE header SET master=?,params=?", wrapped, params)
		return e
	})
}

// Open authenticates the master key before migrating an existing vault.
func (o Options) Open(ctx context.Context, path string, key keystore.WrappingKey) (*Vault, error) {
	db, err := writableDB(path)
	if err != nil {
		return nil, err
	}
	v := &Vault{db: db, opts: o}
	err = transaction(ctx, db, func(tx *sql.Tx) error {
		h, e := readHeader(tx.QueryRowContext(ctx, selectHeader))
		if e != nil {
			return e
		}
		data, e := keystore.Unwrap(key, h.master)
		if e != nil {
			return e
		}
		if e = v.unlock(data); e != nil {
			return e
		}
		if e = migrate(ctx, tx, h.Version); e != nil {
			return e
		}
		if h.Version == 1 {
			return v.indexOriginals(ctx, tx)
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return v, nil
}

func (v *Vault) unlock(data keystore.DataKey) error {
	block, err := aes.NewCipher(data[:])
	if err != nil {
		return err
	}
	v.aead, err = cipher.NewGCM(block)
	if err != nil {
		return err
	}
	v.index, err = hkdf.Key(sha256.New, data[:], nil, "igy:vault:index:v1", 32)
	if err != nil {
		return err
	}
	for i := range v.rolling {
		v.rolling[i] = binary.LittleEndian.Uint64(v.digest("roll", string(rune(i))))
	}
	return nil
}
