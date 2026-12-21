package token_test

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestGenerateDesignExamples(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind  token.Type
		label string
		want  string
		input []byte
	}{
		{token.KEY, "openai_test", "⟦KEY:openai_test_7f3aQ⟧", []byte{252, 7, 15, 3, 10}},
		{token.PHONE, "", "⟦PHONE:k29dX⟧", []byte{20, 2, 9, 13}},
		{token.RRN, "", "⟦RRN:p81mZ⟧", []byte{25, 8, 1, 22}},
		{token.EMAIL, "", "⟦EMAIL:a4c2T⟧", []byte{10, 4, 12, 2}},
	} {
		got, err := token.Generate(tc.kind, tc.label, bytes.NewReader(tc.input))
		require.NoError(t, err)
		require.Equal(t, tc.want, token.Format(got))
	}
}

func TestGenerateRejectsInvalidInputsAndShortReads(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		want  error
		kind  token.Type
		label string
	}{
		{token.ErrInvalidType, "OTHER", ""},
		{token.ErrMalformed, token.KEY, "Upper"},
		{token.ErrMalformed, token.KEY, "a-b"},
		{token.ErrMalformed, token.KEY, strings.Repeat("a", token.MaxLabelLen+1)},
		{io.EOF, token.KEY, ""},
	} {
		_, err := token.Generate(tc.kind, tc.label, strings.NewReader("abc"))
		require.ErrorIs(t, err, tc.want)
	}
}

var grammar = regexp.MustCompile(`^⟦(KEY|PW|PHONE|EMAIL|RRN|CARD|NAME):([a-z0-9_]{1,32}_)?[a-z0-9]{4}[A-Z0-9_]⟧$`)

func TestRoundTripAndEverySingleTypo(t *testing.T) {
	t.Parallel()
	for _, kind := range []token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.CARD, token.NAME} {
		for _, label := range []string{"", "a_0", strings.Repeat("az_1", 8)} {
			original, err := token.Generate(kind, label, bytes.NewReader([]byte{35, 0, 1, 9}))
			require.NoError(t, err)
			wire := token.Format(original)
			parsed, err := token.Parse(wire)
			require.NoError(t, err)
			require.Equal(t, original, parsed)
			require.Equal(t, kind, parsed.Type())
			require.Equal(t, label, parsed.Label())
			checkTypos(t, []rune(wire))
		}
	}
}

func checkTypos(t *testing.T, wire []rune) {
	t.Helper()
	for i, current := range wire {
		for _, replacement := range "⟦⟧:_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" {
			if replacement != current {
				wire[i] = replacement
				requireRejected(t, string(wire))
				wire[i] = current
			}
		}
		if i > 0 && wire[i-1] != current {
			wire[i-1], wire[i] = current, wire[i-1]
			requireRejected(t, string(wire))
			wire[i], wire[i-1] = current, wire[i]
		}
	}
}

func requireRejected(t *testing.T, wire string) {
	t.Helper()
	want := token.ErrMalformed
	if grammar.MatchString(wire) {
		want = token.ErrBadCheck
	}
	_, err := token.Parse(wire)
	require.ErrorIs(t, err, want, wire)
}

func TestScanPreservesMixedSpansAndRecoversAtNextToken(t *testing.T) {
	t.Parallel()
	cases := []struct {
		err error
		raw string
	}{
		{nil, "⟦PHONE:k29dX⟧"},
		{token.ErrBadCheck, "⟦PHONE:k29dY⟧"},
		{token.ErrMalformed, "⟦KY:bad label_7f3aQ⟧"},
		{token.ErrMalformed, "⟦KEY:7f3aQ"},
		{nil, "⟦RRN:p81mZ⟧"},
		{token.ErrMalformed, "EMAIL:a4c2T⟧"},
	}
	parts := make([]string, len(cases))
	for i, tc := range cases {
		parts[i] = tc.raw
	}
	text := "앞에 " + strings.Join(parts, "") + " 뒤에"
	spans := token.Scan(text)
	require.Len(t, spans, len(cases))
	for i, tc := range cases {
		got := spans[i]
		require.Equal(t, tc.raw, text[got.Start:got.End])
		require.ErrorIs(t, got.Err, tc.err)
		if tc.err == nil {
			require.Equal(t, tc.raw, token.Format(got.Token))
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("⟦KEY:openai_test_7f3aQ⟧")
	f.Add("⟦PW:0000A⟧")
	f.Add("⟦PW:_0000A⟧")
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := token.Parse(raw)
		switch {
		case !grammar.MatchString(raw):
			require.ErrorIs(t, err, token.ErrMalformed)
		case err != nil:
			require.ErrorIs(t, err, token.ErrBadCheck)
		default:
			require.Equal(t, raw, token.Format(got))
		}
	})
}

func FuzzScan(f *testing.F) {
	f.Add("⟦KEY:openai_test_7f3aQ⟧⟦PHONE:k29dY⟧")
	f.Add("⟦⟦\xff⟧")
	f.Fuzz(func(t *testing.T, prefix string) {
		const last = "⟦EMAIL:a4c2T⟧"
		text := prefix + last
		end := 0
		for _, span := range token.Scan(text) {
			if span.Start < end || span.End <= span.Start || span.End > len(text) {
				t.Fatal("invalid or overlapping span")
			}
			got, err := token.Parse(text[span.Start:span.End])
			if !errors.Is(span.Err, err) || got != span.Token {
				t.Fatal("span disagrees with Parse")
			}
			end = span.End
		}
		require.Equal(t, len(text), end)
	})
}
