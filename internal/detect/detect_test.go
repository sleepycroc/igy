package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

func TestDetectPersonalSpans(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, value string
		kind        detect.Kind
	}{
		{"email", "fake.user+tag@example.invalid", detect.Email},
		{"mobile", "010-0000-0000", detect.Phone},
		{"Seoul", "02 000 0000", detect.Phone},
		{"regional", "0310000000", detect.Phone},
		{"international Korean", "+82 10-0000-0000", detect.Phone},
		{"international", "+12025550123", detect.Phone},
		{"international separated", "+44 20 7946 0000", detect.Phone},
		{"legacy valid checksum", "900101-1000006", detect.RRN},
		{"modern checksum would be 5", "2010013000000", detect.RRN},
		{"leap year 2000", "000229-3000000", detect.RRN},
		{"Visa", "4111-1111-1111-1111", detect.Card},
		{"short Visa", "4222222222222", detect.Card},
		{"long Visa", "4000000000000000006", detect.Card},
		{"Mastercard", "5555 5555 5555 4444", detect.Card},
		{"Amex", "378282246310005", detect.Card},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const intro = "확인: "
			got := detect.Detect(intro+tc.value+".", detect.Options{})
			require.Equal(t, []detect.Finding{{Type: tc.kind, Start: len(intro), End: len(intro + tc.value)}}, got)
		})
	}
}

func TestDetectLeavesNonSecretsVisible(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"UUID":              "550e8400-e29b-41d4-a716-446655440000",
		"git SHA":           "4fb43823ef3d152d239e92d7d5cb04783b548062",
		"hash":              strings.Repeat("abcdef01", 8),
		"base64":            strings.Repeat("ZmFrZQ==", 16),
		"variable names":    "OPENAI_API_KEY_TEST\nnpm_config_registry=https://example.invalid",
		"empty":             "API_KEY=  # unset\nSECRET=''\nTOKEN=  \n",
		"placeholders":      "API_KEY=YOUR_API_KEY\nTOKEN=xxx\nSECRET=<api_key>\nAPI_KEY='changeme'\nKEY=${VAR}",
		"already masked":    "OPENAI_API_KEY=⟦KEY:openai_test_7f3aQ⟧",
		"not a key":         "ghp_ sk- AIza AKIA sk-ant-",
		"public PEM":        "-----BEGIN PUBLIC KEY-----\nFAKE\n-----END PUBLIC KEY-----",
		"email":             "bad..name@example.invalid fake@localhost",
		"short phone":       "010-123-45",
		"country code":      "+01234567890",
		"long phone":        "+1234567890123456",
		"invalid region":    "+82-99-0000-0000",
		"invalid day":       "230229-3000000",
		"invalid century":   "000229-1000000",
		"invalid month":     "991301-2000000",
		"invalid gender":    "900101-5000000",
		"bad Luhn":          "4111111111111112",
		"unknown IIN":       "3300000000000001",
		"wrong card size":   "41111111111111111111",
		"unregistered name": "Fake Person",
	} {
		t.Run(name, func(t *testing.T) {
			require.Empty(t, detect.Detect(text, detect.Options{}))
		})
	}
}

func TestDetectRegisteredValuesUseOriginalOffsets(t *testing.T) {
	t.Parallel()
	opts := detect.Options{
		Registered: []detect.Registered{
			{Type: detect.Password, Normalized: " 'fake' "},
			{Type: detect.Name, Normalized: "가 나"},
			{Type: detect.Phone, Normalized: "+821000000000"},
			{Type: detect.Email, Normalized: "fake@example.invalid"},
			{Type: detect.Password, Normalized: "example.invalid"},
			{Type: detect.Password, Normalized: "abcd"},
			{Type: detect.Password, Normalized: "bc"},
		},
		Normalize: func(kind detect.Kind, raw string) string {
			if kind == detect.Phone {
				return "+82" + strings.ReplaceAll(strings.TrimPrefix(raw, "0"), "-", "")
			}
			return strings.ToLower(raw)
		},
	}
	const text = "한 'fake' ; 가 \t 나; 010-0000-0000; FAKE@example.invalid; abc; fake"
	got := detect.Detect(text, opts)

	want := []string{" 'fake' ", "가 \t 나", "010-0000-0000", "FAKE@example.invalid", "bc"}
	require.Len(t, got, len(want))
	for i, f := range got {
		require.True(t, f.Registered)
		require.Equal(t, want[i], text[f.Start:f.End])
	}
}

func TestCandidatesKeepOverlappingFormatsAndRegistrations(t *testing.T) {
	t.Parallel()
	const prefix, key, pw = "앞 ", "ghp_FAKE", "demoSecret"
	const text = prefix + key + "+" + pw + "@example.invalid"
	opts := detect.Options{Registered: []detect.Registered{{Type: detect.Password, Normalized: pw}}}
	got := detect.Candidates(text, opts)
	want := []detect.Finding{
		{
			Type: detect.Key, Start: len(prefix), End: len(prefix + key),
			Provider: "github", ProviderEvidence: detect.Prefix, Purpose: "unknown", PurposeEvidence: detect.Unknown,
			Status: detect.KeyStatus{Prefix: "ghp_", Truncated: true},
		},
		{Type: detect.Email, Start: len(prefix), End: len(text)},
		{Type: detect.Password, Start: len(prefix + key + "+"), End: len(prefix + key + "+" + pw), Registered: true},
	}
	require.ElementsMatch(t, want, got)
	require.Equal(t, []detect.Finding{want[0], want[2]}, detect.Detect(text, opts))
}

func TestDetectPriority(t *testing.T) {
	t.Parallel()
	const text = "TOKEN=fake@example.invalid"
	for _, tc := range []struct {
		name string
		want detect.Kind
		opts detect.Options
	}{
		{"specific beats generic", detect.Email, detect.Options{}},
		{"registered beats specific", detect.Password, detect.Options{Registered: []detect.Registered{
			{Type: detect.Password, Normalized: "fake@example.invalid"},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := detect.Detect(text, tc.opts)
			require.Len(t, got, 1)
			require.Equal(t, tc.want, got[0].Type)
			require.Equal(t, "fake@example.invalid", text[got[0].Start:got[0].End])
		})
	}
}

func TestDetectAdjacentNumbersRemainSeparate(t *testing.T) {
	t.Parallel()
	const text = "201001-3000000 4111 1111 1111 1111 02-000-0000"
	got := detect.Detect(text, detect.Options{})
	require.Equal(t, []detect.Finding{
		{Type: detect.RRN, Start: 0, End: 14},
		{Type: detect.Card, Start: 15, End: 34},
		{Type: detect.Phone, Start: 35, End: len(text)},
	}, got)
}
