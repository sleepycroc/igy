package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

func TestKoreanPhoneEndsBeforeNextGroup(t *testing.T) {
	t.Parallel()
	const phone = "+82 10-0000-0000"
	opts := detect.Options{
		Registered: []detect.Registered{{Type: detect.Phone, Normalized: "+821000000000"}},
		Normalize: func(_ detect.Kind, raw string) string {
			digits := strings.NewReplacer("-", "", " ", "").Replace(raw)
			if strings.HasPrefix(digits, "0") {
				return "+82" + digits[1:]
			}
			return digits
		},
	}
	first := detect.Finding{Type: detect.Phone, End: len(phone), Registered: true}
	for _, tc := range []struct {
		text string
		want []detect.Finding
	}{
		{phone + " 1명", []detect.Finding{first}},
		{phone + " 010-0000-0000", []detect.Finding{first, {Type: detect.Phone, Start: 17, End: 30, Registered: true}}},
		{"+82 2-000-0000 1명", []detect.Finding{{Type: detect.Phone, End: 14}}},
		{"+82 99-0000-0000", nil},
		{phone + "1", nil},
	} {
		t.Run(tc.text, func(t *testing.T) {
			require.Equal(t, tc.want, detect.Detect(tc.text, opts))
		})
	}
}

func TestEncodedNumericCollisions(t *testing.T) {
	t.Parallel()
	const (
		id   = "41111111-1111-4115-8111-123456789abc"
		blob = "QWJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12345678/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ=="
	)
	for _, tc := range []struct {
		name, text string
		want       []detect.Finding
	}{
		{"UUID", id, nil},
		{"Base64", blob, nil},
		{"hex", "ffee4111111111111111abcd", nil},
		{"slash delimiter", "01000000000/01000000000", []detect.Finding{
			{Type: detect.Phone, End: 11}, {Type: detect.Phone, Start: 12, End: 23},
		}},
		{"separate card", id + " 4111111111111111", []detect.Finding{{Type: detect.Card, Start: 37, End: 53}}},
		{"separate phone", blob + " +12345678", []detect.Finding{{Type: detect.Phone, Start: len(blob) + 1, End: len(blob) + 10}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, detect.Detect(tc.text, detect.Options{}))
		})
	}
	t.Run("explicit registration", func(t *testing.T) {
		opts := detect.Options{Registered: []detect.Registered{{Type: detect.Phone, Normalized: "+12345678"}}}
		require.Equal(t, []detect.Finding{{Type: detect.Phone, Start: 32, End: 41, Registered: true}}, detect.Detect(blob, opts))
	})
}

func TestEmailApostrophePreservesRegisteredSpan(t *testing.T) {
	t.Parallel()
	opts := detect.Options{
		Registered: []detect.Registered{{Type: detect.Email, Normalized: "o'connor@sample.invalid"}},
		Normalize:  func(_ detect.Kind, raw string) string { return strings.ToLower(raw) },
	}
	for _, tc := range []struct {
		text, value string
		registered  bool
	}{
		{"O'Connor@sample.invalid", "O'Connor@sample.invalid", true},
		{"'O'Connor@sample.invalid'", "O'Connor@sample.invalid", true},
		{"'fake@sample.invalid'", "fake@sample.invalid", false},
		{"fake!tag@sample.invalid", "fake!tag@sample.invalid", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			start := strings.Index(tc.text, tc.value)
			require.Equal(t, []detect.Finding{{
				Type: detect.Email, Start: start, End: start + len(tc.value), Registered: tc.registered,
			}}, detect.Detect(tc.text, opts))
		})
	}
}
