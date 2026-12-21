package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

// All reviews share a single gate. Offsets refer to the original bytes,
// including when the same digits occur in a blob and as an independent value.
type reviewHit struct {
	kind       detect.Kind
	start, end int
	registered bool
}

type reviewCase struct {
	name, text string
	provider   string
	lastPrefix string
	padding    string
	registry   []detect.Registered
	want       []reviewHit
}

const (
	reviewPhone = "+12345678"
	leadingBlob = reviewPhone + "/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ=="
	reviewBlob  = "QWJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj" + leadingBlob
	reviewUUID  = "41111111-1111-4115-8111-123456789abc"
	handle      = "⟦KEY:github_pat_1234T⟧"
)

func TestReviewCorpus(t *testing.T) {
	t.Parallel()
	pat := "ghp_" + strings.Repeat("Zq4K2t", 6)
	cases := append(personalCases(), encodedCases()...)
	cases = append(cases, referenceCases(pat)...)
	cases = append(cases, quotedCases(pat)...)
	cases = append(cases, providerCases(pat)...)
	cases = append(cases, reviewFourCases(pat)...)
	cases = append(cases, reviewFiveCases()...)
	cases = append(cases, reviewSixCases()...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := detect.Options{Registered: tc.registry, Normalize: normalizeReviewValue}
			got := detect.Detect(tc.text, opts)
			require.Len(t, got, len(tc.want), "findings: %+v", got)
			for i, f := range got {
				actual := reviewHit{f.Type, f.Start, f.End, f.Registered}
				require.Equal(t, tc.want[i], actual)
				if tc.lastPrefix != "" && i == len(got)-1 {
					require.Equal(t, tc.lastPrefix, f.Status.Prefix)
				}
				if tc.provider != "" && (tc.lastPrefix == "" || i == len(got)-1) {
					require.Equal(t, tc.provider, f.Provider)
					require.Equal(t, detect.Prefix, f.ProviderEvidence)
					require.True(t, f.Status.ExpectedLength)
				}
				if tc.padding != "" {
					require.True(t, f.Status.Quoted)
					require.Equal(t, tc.padding == "padded", f.Status.Whitespace)
				}
			}
		})
	}
}

func normalizeReviewValue(kind detect.Kind, raw string) string {
	switch kind {
	case detect.Email:
		return strings.ToLower(raw)
	case detect.Phone, detect.Card, detect.RRN:
		digits := strings.NewReplacer("-", "", " ", "").Replace(raw)
		if kind == detect.Phone && strings.HasPrefix(digits, "0") {
			return "+82" + digits[1:]
		}
		return digits
	case detect.Key, detect.Password, detect.Name:
		return raw
	}
	return ""
}

func personalCases() []reviewCase {
	email := []detect.Registered{{Type: detect.Email, Normalized: "o'connor@sample.invalid"}}
	fixed := []reviewCase{
		{name: "email/lower", text: "o'connor@sample.invalid", registry: email, want: []reviewHit{{detect.Email, 0, 23, true}}},
		{name: "email/mixed", text: "O'Connor@sample.invalid", registry: email, want: []reviewHit{{detect.Email, 0, 23, true}}},
		{name: "email/quoted", text: "'O'Connor@sample.invalid'", registry: email, want: []reviewHit{{detect.Email, 1, 24, true}}},
		{name: "phone/invalid", text: "+82 99-0000-0000"},
		{name: "phone/slash", text: "01000000000/01000000000", want: []reviewHit{{detect.Phone, 0, 11, false}, {detect.Phone, 12, 23, false}}},
		{name: "RRN/legacy", text: "900101-1000006", want: []reviewHit{{detect.RRN, 0, 14, false}}},
		{name: "RRN/modern", text: "201001-3000000", want: []reviewHit{{detect.RRN, 0, 14, false}}},
		{name: "card/bad checksum", text: "4111111111111112"},
		{name: "RRN/invalid day", text: "230229-3000000"},
		{name: "RRN/invalid century", text: "000229-1000000"},
		{name: "RRN/invalid month", text: "991301-2000000"},
		{name: "RRN/invalid gender", text: "900101-5000000"},
		{name: "UUID/ordinary", text: "550e8400-e29b-41d4-a716-446655440000"},
		{name: "hash/git", text: "c403595f07b8a28ea6d76d0f463f880ad36cdf98"},
		{name: "hash/SHA256", text: "08634903ebb36f3ecc440ba2575824418d7655f443ac23e79fa39df660f2be3a"},
		{name: "blob/ordinary", text: "ZmFrZQ=="},
		{name: "phone/invalid region", text: "+82-99-0000-0000"},
		{name: "phone/Seoul", text: "+82 2-000-0000 1명", want: []reviewHit{{detect.Phone, 0, 14, false}}},
		{name: "phone/extra digit", text: "+82 10-0000-00001"},
		{name: "email/ordinary quoted", text: "'fake@sample.invalid'", want: []reviewHit{{detect.Email, 1, 20, false}}},
		{name: "email/other atom", text: "fake!tag@sample.invalid", want: []reviewHit{{detect.Email, 0, 23, false}}},
		{name: "password/exact", text: "한 'fake' ; fake", registry: []detect.Registered{{Type: detect.Password, Normalized: " 'fake' "}}, want: []reviewHit{{detect.Password, 3, 11, true}}},
		{name: "password/priority", text: "TOKEN=fake@example.invalid", registry: []detect.Registered{{Type: detect.Password, Normalized: "fake@example.invalid"}}, want: []reviewHit{{detect.Password, 6, 26, true}}},
	}
	cases := make([]reviewCase, 0, len(fixed)+16)
	cases = append(cases, fixed...)
	for _, mode := range []string{"automatic", "registered"} {
		reg := mode == "registered"
		var registry []detect.Registered
		if reg {
			registry = []detect.Registered{
				{Type: detect.Phone, Normalized: "+821000000000"},
				{Type: detect.Card, Normalized: "4111111111111111"},
				{Type: detect.RRN, Normalized: "9001011000006"},
			}
		}
		for _, suffix := range []string{"", " 1명", " 010-0000-0000"} {
			want := []reviewHit{{detect.Phone, 0, 16, reg}}
			if strings.Contains(suffix, "010") {
				want = append(want, reviewHit{detect.Phone, 17, 30, reg})
			}
			cases = append(cases, reviewCase{name: "phone/" + mode + suffix, text: "+82 10-0000-0000" + suffix, registry: registry, want: want})
		}
		for _, v := range []struct {
			raw  string
			kind detect.Kind
		}{
			{"010-0000-0000", detect.Phone},
			{"+82-10-0000-0000", detect.Phone},
			{"01000000000", detect.Phone},
			{"4111-1111-1111-1111", detect.Card},
			{"900101-1000006", detect.RRN},
		} {
			cases = append(cases, reviewCase{
				name: "path/" + mode + "/" + v.raw, text: "https://example.invalid/contact/" + v.raw,
				registry: registry, want: []reviewHit{{v.kind, 32, 32 + len(v.raw), reg}},
			})
		}
	}
	return cases
}

func encodedCases() []reviewCase {
	const (
		data = "data:application/octet-stream;base64,"
		url  = "https://example.invalid/"
		frag = url + "#base64=" + reviewBlob
	)
	phone := []detect.Registered{{Type: detect.Phone, Normalized: reviewPhone}}
	return []reviewCase{
		{name: "UUID/collision", text: reviewUUID},
		{name: "UUID/control", text: strings.Replace(reviewUUID, "4115", "4116", 1)},
		{name: "UUID/neighbor", text: reviewUUID + " 4111111111111111", want: []reviewHit{{detect.Card, 37, 53, false}}},
		{name: "UUID/registered", text: reviewUUID, registry: []detect.Registered{{Type: detect.Card, Normalized: "4111111111114115"}}, want: []reviewHit{{detect.Card, 0, 18, true}}},
		{name: "blob/interior", text: reviewBlob},
		{name: "blob/interior registered", text: reviewBlob, registry: phone, want: []reviewHit{{detect.Phone, 32, 41, true}}},
		{name: "blob/interior neighbor", text: reviewBlob + " " + reviewPhone, want: []reviewHit{{detect.Phone, 69, 78, false}}},
		{name: "blob/leading", text: leadingBlob},
		{name: "blob/leading registered", text: leadingBlob, registry: phone, want: []reviewHit{{detect.Phone, 0, 9, true}}},
		{name: "blob/leading neighbor", text: leadingBlob + " " + reviewPhone, want: []reviewHit{{detect.Phone, 37, 46, false}}},
		{name: "blob/data URI", text: data + leadingBlob},
		{name: "blob/data registered", text: data + leadingBlob, registry: phone, want: []reviewHit{{detect.Phone, 37, 46, true}}},
		{name: "blob/data neighbor", text: data + leadingBlob + " " + reviewPhone, want: []reviewHit{{detect.Phone, 74, 83, false}}},
		{name: "encoded field/CSV", text: url + "," + reviewBlob},
		{name: "encoded field/space", text: url + ", " + reviewBlob},
		{name: "encoded field/fragment", text: frag},
		{name: "encoded field/fragment neighbor", text: frag + " " + reviewPhone, want: []reviewHit{{detect.Phone, 101, 110, false}}},
		{name: "encoded field/fragment registered", text: frag, registry: phone, want: []reviewHit{{detect.Phone, 64, 73, true}}},
		{name: "encoded field/raw", text: strings.TrimSuffix(reviewBlob, "==")},
	}
}
