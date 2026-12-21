package token_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestNormalizeLookupForms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind token.Type
		raw  string
		want string
	}{
		{token.PHONE, "010-1234-5678", "+821012345678"},
		{token.PHONE, "01012345678", "+821012345678"},
		{token.PHONE, "+82 10-1234-5678", "+821012345678"},
		{token.PHONE, "02-000-0000", "+8220000000"},
		{token.PHONE, "+1 (202) 555-0100", "+12025550100"},
		{token.EMAIL, "\tFake@EXAMPLE.COM ", "fake@example.com"},
		{token.CARD, "0000 0000-0000 0000", "0000000000000000"},
		{token.RRN, "000000-0000000", "0000000000000"},
		{token.KEY, "\t' \"fake key\" ' ", "fake key"},
		{token.PW, "fake", "fake"},
		{token.PW, " fake ", " fake "},
		{token.PW, `"fake"`, `"fake"`},
		{token.PW, "\x00\xff\n", "\x00\xff\n"},
		{token.NAME, "  홍\t 길동  ", "홍 길동"},
	} {
		got, err := token.Normalize(tc.kind, tc.raw)
		require.NoError(t, err)
		require.Equal(t, tc.want, got, tc.kind)
	}
}

func TestNormalizeRejectsUnknownType(t *testing.T) {
	t.Parallel()
	_, err := token.Normalize("pw", "fake")
	require.ErrorIs(t, err, token.ErrInvalidType)
}
