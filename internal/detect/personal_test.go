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
		{
			"phone path with raw Base64 query", "https://example.invalid/contact/01000000000?data=" + strings.TrimSuffix(blob, "=="),
			[]detect.Finding{{Type: detect.Phone, Start: 32, End: 43}},
		},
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

func TestURLPathPreservesNumericValues(t *testing.T) {
	t.Parallel()
	const path = "https://example.invalid/contact/"
	for _, tc := range []struct {
		raw, normalized string
		kind            detect.Kind
	}{
		{"010-0000-0000", "+821000000000", detect.Phone},
		{"+82-10-0000-0000", "+821000000000", detect.Phone},
		{"01000000000", "+821000000000", detect.Phone},
		{"4111-1111-1111-1111", "4111111111111111", detect.Card},
		{"900101-1000006", "9001011000006", detect.RRN},
	} {
		for _, mode := range []string{"automatic", "registered"} {
			t.Run(mode+"/"+tc.raw, func(t *testing.T) {
				var opts detect.Options
				if mode == "registered" {
					opts.Registered = []detect.Registered{{Type: tc.kind, Normalized: tc.normalized}}
					opts.Normalize = func(kind detect.Kind, raw string) string {
						digits := strings.ReplaceAll(raw, "-", "")
						if kind == detect.Phone && strings.HasPrefix(digits, "0") {
							return "+82" + digits[1:]
						}
						return digits
					}
				}
				text := path + tc.raw
				require.Equal(t, []detect.Finding{{
					Start: len(path), End: len(text), Type: tc.kind, Registered: mode == "registered",
				}}, detect.Detect(text, opts))
			})
		}
	}
}

func TestBase64LeadingPhoneRequiresRegistration(t *testing.T) {
	t.Parallel()
	const (
		phone = "+12345678"
		blob  = phone + "/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ=="
	)
	for _, prefix := range []string{"", "data:application/octet-stream;base64,"} {
		t.Run("automatic/"+prefix, func(t *testing.T) {
			text := prefix + blob + " " + phone
			require.Equal(t, []detect.Finding{{
				Type: detect.Phone, Start: len(prefix + blob + " "), End: len(text),
			}}, detect.Detect(text, detect.Options{}))
		})
	}
	t.Run("explicit", func(t *testing.T) {
		opts := detect.Options{Registered: []detect.Registered{{Type: detect.Phone, Normalized: phone}}}
		require.Equal(t, []detect.Finding{{Type: detect.Phone, End: len(phone), Registered: true}}, detect.Detect(blob, opts))
	})
	t.Run("normalized registration inside UUID", func(t *testing.T) {
		opts := detect.Options{
			Registered: []detect.Registered{{Type: detect.Card, Normalized: "4111111111114115"}},
			Normalize:  func(_ detect.Kind, raw string) string { return strings.ReplaceAll(raw, "-", "") },
		}
		got := detect.Detect("41111111-1111-4115-8111-123456789abc", opts)
		require.Equal(t, []detect.Finding{{Type: detect.Card, End: 18, Registered: true}}, got)
	})
}

func TestEncodedFieldBoundaries(t *testing.T) {
	t.Parallel()
	const (
		slash  = "/WJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12345678/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ=="
		suffix = "QWJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12025550123"
		data   = "data:application/octet-stream;base64,"
		url    = "https://example.invalid/"
	)
	for _, tc := range []struct {
		name, text string
	}{
		{"F14", data + "Q" + slash[1:]},
		{"short media type", "data:text/plain;base64," + slash},
		{"label", "b64=" + suffix},
		{"quoted label", `{"Base64": "` + slash + `"}`},
		{"labeled encoded card", "base64: QUJD/4111111111111111/AA"},
		{"query", url + "?blob=" + slash},
		{"fragment", url + "#" + suffix},
		{"second parameter", url + "?lang=en&blob=" + suffix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Empty(t, detect.Detect(tc.text, detect.Options{}))
		})
	}
	t.Run("F13", func(t *testing.T) {
		opts := detect.Options{Registered: []detect.Registered{{Type: detect.Phone, Normalized: "+12345678"}}}
		require.Equal(t, []detect.Finding{{Type: detect.Phone, Start: 69, End: 78, Registered: true}}, detect.Detect(data+slash, opts))
	})
	t.Run("invalid whole field", func(t *testing.T) {
		text := "b64=" + slash + "!"
		require.Equal(t, []detect.Finding{{Type: detect.Phone, Start: 36, End: 45}}, detect.Detect(text, detect.Options{}))
	})
}
