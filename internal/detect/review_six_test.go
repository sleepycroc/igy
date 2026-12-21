package detect_test

import "github.com/sleepycroc/igy/internal/detect"

func reviewSixCases() []reviewCase {
	const (
		url    = "https://example.invalid/"
		card   = "4111111111111111"
		phone  = "01000000000"
		rrn    = "9001011000006"
		slash  = "/WJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12345678/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ=="
		suffix = "QWJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12025550123"
	)
	return []reviewCase{
		{name: "N1", text: url + "?card=" + card, want: []reviewHit{{detect.Card, 30, 46, false}}},
		{name: "N2", text: url + "?phone=" + phone, want: []reviewHit{{detect.Phone, 31, 42, false}}},
		{name: "N3", text: url + "?tel=+12025550123", want: []reviewHit{{detect.Phone, 29, 41, false}}},
		{name: "N4", text: url + "?lang=en&card=" + card, want: []reviewHit{{detect.Card, 38, 54, false}}},
		{name: "N5", text: url + "#/wallet/" + card + "?blob=" + slash, want: []reviewHit{{detect.Card, 33, 49, false}}},
		{name: "N6", text: url + "?base64=" + suffix + "&phone=010-0000-0000", want: []reviewHit{{detect.Phone, 83, 96, false}}},
		{
			name: "N7", text: url + "?card=" + card, registry: []detect.Registered{{Type: detect.Card, Normalized: card}},
			want: []reviewHit{{detect.Card, 30, 46, true}},
		},
		{name: "N8", text: "data:image/png;BASE64," + slash + " +12025550123", want: []reviewHit{{detect.Phone, 91, 103, false}}},
		{name: "D1", text: url + "#contact/" + phone, want: []reviewHit{{detect.Phone, 33, 44, false}}},
		{name: "D2", text: url + "#card=" + card, want: []reviewHit{{detect.Card, 30, 46, false}}},
		{name: "D3", text: url + "?card=5555555555554444", want: []reviewHit{{detect.Card, 30, 46, false}}},
		{name: "query/compact RRN", text: url + "?rrn=" + rrn, want: []reviewHit{{detect.RRN, 29, 42, false}}},
		{name: "query/card beside blob", text: url + "?card=" + card + "&b64=" + slash, want: []reviewHit{{detect.Card, 30, 46, false}}},
		{name: "query/phone after blob", text: url + "?blob=" + suffix + "&phone=" + phone, want: []reviewHit{{detect.Phone, 81, 92, false}}},
		{name: "query/dotted phone", text: url + "?phone=010.0000.0000", want: []reviewHit{{detect.Phone, 31, 44, false}}},
		{name: "path/compact card", text: url + "wallet/" + card, want: []reviewHit{{detect.Card, 31, 47, false}}},
		{name: "path/international", text: url + "tel/+12025550123", want: []reviewHit{{detect.Phone, 28, 40, false}}},
		{name: "path/compact RRN", text: url + "users/" + rrn, want: []reviewHit{{detect.RRN, 30, 43, false}}},
		{name: "fragment/compact phone", text: url + "#tel=+12025550123", want: []reviewHit{{detect.Phone, 29, 41, false}}},
		{name: "fragment/compact RRN", text: url + "#rrn=" + rrn, want: []reviewHit{{detect.RRN, 29, 42, false}}},
		{name: "fragment/relative card", text: url + "#wallet/" + card, want: []reviewHit{{detect.Card, 32, 48, false}}},
		{name: "fragment/relative RRN", text: url + "#users/" + rrn, want: []reviewHit{{detect.RRN, 31, 44, false}}},
		{name: "numeric/labeled card", text: "base64: " + card, want: []reviewHit{{detect.Card, 8, 24, false}}},
		{name: "numeric/labeled phone", text: "b64=+12025550123", want: []reviewHit{{detect.Phone, 4, 16, false}}},
	}
}
