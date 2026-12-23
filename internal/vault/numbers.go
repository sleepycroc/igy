package vault

import (
	"context"
	"errors"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
)

// A JSON number can carry a saved value only in a spelling the store
// accepted. Each accepted PHONE, CARD or RRN spelling reserves its numeric
// form in the "number" domain, so a later spelling of a value counts too.
const numberDomain = "number"

var separators = strings.NewReplacer("(", "", ")", "", " ", "", "-", "")

// numericForm is the JSON number literal of a spelling with its type's full
// shape and valid digits, or "". A phone's decimal point is not a
// separator: it stays in the literal.
func numericForm(kind token.Type, value string) string {
	raw := strings.TrimSpace(value)
	switch kind {
	case token.PHONE, token.CARD, token.RRN:
		if _, ok := strictForm(kind, raw); !ok {
			return ""
		}
	case token.KEY, token.PW, token.EMAIL, token.NAME:
		return ""
	}
	literal := separators.Replace(strings.TrimPrefix(raw, "+"))
	digits := strings.ReplaceAll(literal, ".", "")
	switch kind {
	case token.PHONE:
		if len(digits) >= 8 && strings.Count(literal, ".") <= 1 {
			return literal
		}
	case token.CARD:
		if len(digits) >= 13 && len(digits) <= 19 && detect.Luhn(digits) {
			return digits
		}
	case token.RRN:
		if validRRN(digits) {
			return digits
		}
	case token.KEY, token.PW, token.EMAIL, token.NAME:
	}
	return ""
}

func validRRN(digits string) bool {
	if len(digits) != 13 {
		return false
	}
	sum := 0
	for i := range 12 {
		sum += int(digits[i]-'0') * (i%8 + 2)
	}
	return (11-sum%11)%10 == int(digits[12]-'0')
}

// SavedNumbers snapshots the owner of every JSON number literal that is a
// saved spelling or the numeric form of one. It only reads the store.
func (v *Vault) SavedNumbers(ctx context.Context) (func(literal string) string, error) {
	owners, err := v.aliasOwners(ctx)
	if err != nil {
		return nil, err
	}
	err = v.originalNumbers(ctx, func(handle, form string) {
		if key := string(v.digest(numberDomain, form)); owners[key] == "" {
			owners[key] = handle
		}
	})
	if err != nil {
		return nil, err
	}
	return func(literal string) string {
		if handle := owners[string(v.digest("exact", literal))]; handle != "" {
			return handle
		}
		return owners[string(v.digest(numberDomain, literal))]
	}, nil
}

func (v *Vault) aliasOwners(ctx context.Context) (owners map[string]string, err error) {
	rows, err := v.db.QueryContext(ctx, `SELECT digest,token FROM aliases`)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	owners = make(map[string]string)
	for rows.Next() {
		var digest []byte
		var handle string
		if err = rows.Scan(&digest, &handle); err != nil {
			return nil, err
		}
		owners[string(digest)] = handle
	}
	if v.stage != nil {
		for digest, a := range v.stage.aliases {
			owners[digest] = a.handle
		}
		for digest, owner := range v.stage.numbers {
			if owners[digest] == "" {
				owners[digest] = owner
			}
		}
	}
	return owners, rows.Err()
}

// A vault written before numeric forms were reserved still has each
// original value; derive each live original's form without writing
// anything and pass it to found with the original's handle.
func (v *Vault) originalNumbers(ctx context.Context, found func(handle, form string)) (err error) {
	rows, err := v.db.QueryContext(ctx, `SELECT token,kind,sealed FROM entries
		WHERE deleted IS NULL AND kind IN (?,?,?)`, token.PHONE, token.CARD, token.RRN)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var handle string
		var kind token.Type
		var sealed []byte
		if err = rows.Scan(&handle, &kind, &sealed); err != nil {
			return err
		}
		value, openErr := v.open(sealed, handle)
		if openErr != nil {
			return openErr
		}
		if form := numericForm(kind, value); form != "" {
			found(handle, form)
		}
	}
	return rows.Err()
}
